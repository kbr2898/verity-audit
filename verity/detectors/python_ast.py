from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass
from pathlib import Path

from verity.models import Finding, Severity


@dataclass(frozen=True)
class FunctionFingerprint:
    file: str
    name: str
    line: int
    ast_hash: str
    stmt_count: int


_ASSERT_METHOD_PREFIXES = ("assert", "fail")
_MOCK_NAMES = {"Mock", "MagicMock", "AsyncMock", "NonCallableMock", "patch", "mocker", "monkeypatch"}
_CONTEXT_ASSERT_ATTRS = {"raises", "warns", "deprecated_call"}


def is_test_file(path: Path) -> bool:
    name = path.name.lower()
    parts = {p.lower() for p in path.parts}
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
        or "tests" in parts
        or "__tests__" in parts
    )


def _get_line_snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _expr_key(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def _is_constant_bool(node: ast.AST, expected: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is expected


def _is_tautological_compare(node: ast.Compare) -> bool:
    if len(node.ops) == 1 and len(node.comparators) == 1:
        op = node.ops[0]
        left = node.left
        right = node.comparators[0]
        if isinstance(op, (ast.Eq, ast.Is)) and _expr_key(left) == _expr_key(right):
            return True
    return False


def _is_trivial_body(stmts: list[ast.stmt]) -> bool:
    meaningful = [
        s for s in stmts
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
    ]
    if not meaningful:
        return True
    if len(meaningful) == 1:
        s = meaningful[0]
        if isinstance(s, ast.Pass):
            return True
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis:
            return True
    return False


def _is_silent_except_body(stmts: list[ast.stmt]) -> bool:
    if _is_trivial_body(stmts):
        return True
    meaningful = [
        s for s in stmts
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
    ]
    if len(meaningful) == 1 and isinstance(meaningful[0], ast.Return):
        val = meaningful[0].value
        if val is None:
            return True
        if isinstance(val, ast.Constant) and val.value in (None, False):
            return True
        if isinstance(val, (ast.List, ast.Dict, ast.Set)) and not (
            getattr(val, "elts", None) or getattr(val, "keys", None)
        ):
            return True
    return False


def _has_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef, names: set[str]) -> bool:
    for dec in node.decorator_list:
        dumped = ast.dump(dec)
        if any(n in dumped for n in names):
            return True
    return False


class _Normalizer(ast.NodeTransformer):
    """Normalize identifier names and constants for structural duplicate detection."""

    def visit_Name(self, node: ast.Name) -> ast.AST:
        return ast.copy_location(ast.Name(id="_var", ctx=node.ctx), node)

    def visit_arg(self, node: ast.arg) -> ast.AST:
        return ast.copy_location(ast.arg(arg="_arg", annotation=None), node)

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str):
            return ast.copy_location(ast.Constant(value="_str"), node)
        if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return ast.copy_location(ast.Constant(value=0), node)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        node = self.generic_visit(node)  # type: ignore[assignment]
        node.name = "_fn"
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        node = self.generic_visit(node)  # type: ignore[assignment]
        node.name = "_fn"
        return node


def _count_statements(node: ast.AST) -> int:
    return sum(1 for n in ast.walk(node) if isinstance(n, ast.stmt))


def _fingerprint_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef, file_str: str
) -> FunctionFingerprint | None:
    # Strip docstring before hashing
    body = list(node.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if len(body) < 4:
        return None
    stmt_count = sum(_count_statements(s) for s in body)
    if stmt_count < 5:
        return None
    clone = ast.Module(body=body, type_ignores=[])
    normalized = _Normalizer().visit(clone)
    dumped = ast.dump(normalized, include_attributes=False)
    ast_hash = hashlib.sha256(dumped.encode("utf-8")).hexdigest()[:16]
    return FunctionFingerprint(
        file=file_str,
        name=node.name,
        line=node.lineno,
        ast_hash=ast_hash,
        stmt_count=stmt_count,
    )


def _max_nesting_depth(node: ast.AST, depth: int = 0) -> int:
    nested_types = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
    best = depth
    for child in ast.iter_child_nodes(node):
        # In Python's AST, `elif` is an `ast.If` inside `parent.orelse` — treat it as flat.
        is_elif = (
            isinstance(node, ast.If)
            and isinstance(child, ast.If)
            and len(node.orelse) == 1
            and node.orelse[0] is child
        )
        next_d = depth if is_elif else (depth + 1 if isinstance(child, nested_types) else depth)
        best = max(best, _max_nesting_depth(child, next_d))
    return best


def _check_unused_imports(tree: ast.Module, file_str: str, lines: list[str], findings: list[Finding]) -> None:
    if Path(file_str).name == "__init__.py":
        return
    imported: list[tuple[str, int]] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                imported.append((bound, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                imported.append((bound, node.lineno))

    if not imported:
        return

    used_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used_names.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            used_names.add(node.value.id)

    for name, lineno in imported:
        if name not in used_names:
            findings.append(
                Finding(
                    rule_id="unused-import",
                    severity=Severity.WARN,
                    category="code-debt",
                    file=file_str,
                    line=lineno,
                    message=f"Unused import `{name}`.",
                    suggestion="Remove the unused import.",
                    snippet=_get_line_snippet(lines, lineno),
                )
            )


def analyze_python_file(
    path: Path, source: str, max_mocks_per_test: int = 3
) -> tuple[list[Finding], list[FunctionFingerprint]]:
    findings: list[Finding] = []
    fingerprints: list[FunctionFingerprint] = []
    file_str = str(path)
    lines = source.splitlines()

    try:
        tree = ast.parse(source, filename=file_str)
    except SyntaxError as exc:
        findings.append(
            Finding(
                rule_id="syntax-error",
                severity=Severity.ERROR,
                category="code-debt",
                file=file_str,
                line=exc.lineno or 1,
                message=f"Python syntax error: {exc.msg}",
                suggestion="Fix the syntax error before committing.",
                snippet=_get_line_snippet(lines, exc.lineno or 1),
            )
        )
        return findings, fingerprints

    in_test_file = is_test_file(path)
    test_fn_count = 0
    _check_unused_imports(tree, file_str, lines, findings)

    for node in ast.walk(tree):
        # 1. Silent exception swallowing (anywhere)
        if isinstance(node, ast.ExceptHandler):
            is_broad = node.type is None or (
                isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}
            )
            if is_broad and _is_silent_except_body(node.body):
                findings.append(
                    Finding(
                        rule_id="silent-except",
                        severity=Severity.ERROR,
                        category="code-debt",
                        file=file_str,
                        line=node.lineno,
                        message="Broad exception handler silently swallows errors without logging or re-raising.",
                        suggestion="Log the error, handle a specific exception type, or re-raise.",
                        snippet=_get_line_snippet(lines, node.lineno),
                    )
                )

        # 2. Unreachable code after return/raise/break/continue
        if hasattr(node, "body") and isinstance(getattr(node, "body"), list):
            _check_unreachable(node.body, file_str, lines, findings)
        if hasattr(node, "orelse") and isinstance(getattr(node, "orelse"), list):
            _check_unreachable(node.orelse, file_str, lines, findings)

        # 3. Debug leftovers
        if isinstance(node, ast.Call):
            call_str = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
            if call_str in {"breakpoint", "pdb.set_trace", "ipdb.set_trace"}:
                findings.append(
                    Finding(
                        rule_id="debug-leftover",
                        severity=Severity.ERROR,
                        category="code-debt",
                        file=file_str,
                        line=node.lineno,
                        message=f"Debugger call `{call_str}()` left in code.",
                        suggestion="Remove debugger breakpoint before committing.",
                        snippet=_get_line_snippet(lines, node.lineno),
                    )
                )

        # 4. Function-level checks
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in [*node.args.defaults, *[d for d in node.args.kw_defaults if d is not None]]:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    findings.append(
                        Finding(
                            rule_id="mutable-default-arg",
                            severity=Severity.WARN,
                            category="code-debt",
                            file=file_str,
                            line=node.lineno,
                            message=f"Function `{node.name}` uses a mutable default argument (`[]`/`{{}}`/`set()`).",
                            suggestion="Default to `None` and initialize inside the function body.",
                            snippet=_get_line_snippet(lines, node.lineno),
                        )
                    )
                    break

            is_test_fn = in_test_file and node.name.startswith("test_")

            if not is_test_fn and not path.suffix == ".pyi":
                stmt_count = _count_statements(node)
                depth = _max_nesting_depth(node)
                if stmt_count > 80 or depth >= 6:
                    findings.append(
                        Finding(
                            rule_id="god-function",
                            severity=Severity.WARN,
                            category="code-debt",
                            file=file_str,
                            line=node.lineno,
                            message=f"Function `{node.name}` is overly complex ({stmt_count} statements, max nesting {depth}).",
                            suggestion="Split into smaller, single-purpose helper functions.",
                            snippet=_get_line_snippet(lines, node.lineno),
                        )
                    )
                fp = _fingerprint_function(node, file_str)
                if fp is not None:
                    fingerprints.append(fp)

                # Stub implementation check
                if not _has_decorator(node, {"abstractmethod", "overload"}):
                    body_no_doc = [
                        s for s in node.body
                        if not (
                            isinstance(s, ast.Expr)
                            and isinstance(s.value, ast.Constant)
                            and isinstance(s.value.value, str)
                        )
                    ]
                    is_not_impl = (
                        len(body_no_doc) == 1
                        and isinstance(body_no_doc[0], ast.Raise)
                        and body_no_doc[0].exc is not None
                        and "NotImplementedError" in ast.dump(body_no_doc[0].exc)
                    )
                    if _is_trivial_body(node.body) or is_not_impl:
                        findings.append(
                            Finding(
                                rule_id="stub-implementation",
                                severity=Severity.WARN,
                                category="code-debt",
                                file=file_str,
                                line=node.lineno,
                                message=f"Function `{node.name}` is a stub/placeholder implementation.",
                                suggestion="Implement the function or mark it @abstractmethod if intentional.",
                                snippet=_get_line_snippet(lines, node.lineno),
                            )
                        )

            if is_test_fn:
                test_fn_count += 1
                _analyze_python_test_fn(node, file_str, lines, findings, max_mocks_per_test)

    if (
        in_test_file
        and test_fn_count == 0
        and path.name not in {"conftest.py", "__init__.py"}
        and (path.name.startswith("test_") or path.name.endswith("_test.py"))
    ):
        findings.append(
            Finding(
                rule_id="empty-test-file",
                severity=Severity.WARN,
                category="fake-green-test",
                file=file_str,
                line=1,
                message=f"Test file `{path.name}` contains zero `test_*` functions.",
                suggestion="Add actual test functions or remove the empty test file.",
            )
        )

    return findings, fingerprints


def _check_unreachable(
    stmts: list[ast.stmt], file_str: str, lines: list[str], findings: list[Finding]
) -> None:
    terminated = False
    for stmt in stmts:
        if terminated:
            findings.append(
                Finding(
                    rule_id="unreachable-code",
                    severity=Severity.WARN,
                    category="code-debt",
                    file=file_str,
                    line=stmt.lineno,
                    message="Unreachable statement after return/raise/break/continue.",
                    suggestion="Remove dead code or fix control flow.",
                    snippet=_get_line_snippet(lines, stmt.lineno),
                )
            )
            break
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            terminated = True


def _analyze_python_test_fn(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    file_str: str,
    lines: list[str],
    findings: list[Finding],
    max_mocks_per_test: int,
) -> None:
    # Check skipped decorator
    if _has_decorator(node, {"skip", "skipIf", "skipUnless"}):
        findings.append(
            Finding(
                rule_id="skipped-test",
                severity=Severity.WARN,
                category="fake-green-test",
                file=file_str,
                line=node.lineno,
                message=f"Test `{node.name}` is marked as skipped.",
                suggestion="Fix and re-enable the test, or document why it is skipped.",
                snippet=_get_line_snippet(lines, node.lineno),
            )
        )

    assertion_count = 0
    strong_assertion_count = 0
    mock_count = 0
    mock_var_names: set[str] = set()
    mock_assert_count = 0

    for dec in node.decorator_list:
        if "patch" in ast.dump(dec):
            mock_count += 1

    # Track local variables assigned from Mock/MagicMock/patch
    for sub in ast.walk(node):
        if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Call):
            fn_dump = ast.dump(sub.value.func)
            if any(m in fn_dump for m in _MOCK_NAMES):
                for t in sub.targets:
                    if isinstance(t, ast.Name):
                        mock_var_names.add(t.id)

    for sub in ast.walk(node):
        if isinstance(sub, ast.Assert):
            assertion_count += 1
            is_tautology = (
                _is_constant_bool(sub.test, True)
                or (
                    isinstance(sub.test, ast.UnaryOp)
                    and isinstance(sub.test.op, ast.Not)
                    and _is_constant_bool(sub.test.operand, False)
                )
                or (isinstance(sub.test, ast.Compare) and _is_tautological_compare(sub.test))
            )
            if is_tautology:
                findings.append(
                    Finding(
                        rule_id="tautological-assert",
                        severity=Severity.ERROR,
                        category="fake-green-test",
                        file=file_str,
                        line=sub.lineno,
                        message="Tautological assertion always evaluates to True.",
                        suggestion="Assert on actual behavior/output instead of a constant or self-comparison.",
                        snippet=_get_line_snippet(lines, sub.lineno),
                    )
                )
            elif not _is_weak_assert_expr(sub.test):
                strong_assertion_count += 1

        elif isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Attribute):
                attr = sub.func.attr
                if attr.startswith(_ASSERT_METHOD_PREFIXES) or attr in _CONTEXT_ASSERT_ATTRS:
                    assertion_count += 1
                    root = _root_name(sub.func.value)
                    if root in mock_var_names:
                        mock_assert_count += 1
                    elif attr not in {"assertIsNotNone", "assertIsNone", "assertTrue"}:
                        strong_assertion_count += 1
                if attr == "skip" and isinstance(sub.func.value, ast.Name) and sub.func.value.id == "pytest":
                    findings.append(
                        Finding(
                            rule_id="skipped-test",
                            severity=Severity.WARN,
                            category="fake-green-test",
                            file=file_str,
                            line=sub.lineno,
                            message=f"Test `{node.name}` calls `pytest.skip()`.",
                            suggestion="Avoid skipping tests dynamically unless gated on an optional environment.",
                            snippet=_get_line_snippet(lines, sub.lineno),
                        )
                    )
                if attr in {"patch", "setattr"}:
                    mock_count += 1
            elif isinstance(sub.func, ast.Name) and sub.func.id in _MOCK_NAMES:
                mock_count += 1

        elif isinstance(sub, ast.ExceptHandler):
            if _is_trivial_body(sub.body):
                findings.append(
                    Finding(
                        rule_id="swallowed-test-error",
                        severity=Severity.ERROR,
                        category="fake-green-test",
                        file=file_str,
                        line=sub.lineno,
                        message=f"Test `{node.name}` catches and swallows an exception without failing.",
                        suggestion="Use `pytest.raises(...)` to assert expected exceptions, or let unexpected ones fail.",
                        snippet=_get_line_snippet(lines, sub.lineno),
                    )
                )

    if assertion_count == 0 and not _has_decorator(node, {"skip", "skipIf", "skipUnless"}):
        findings.append(
            Finding(
                rule_id="no-assertions",
                severity=Severity.ERROR,
                category="fake-green-test",
                file=file_str,
                line=node.lineno,
                message=f"Test `{node.name}` has zero assertions (fake-green test).",
                suggestion="Add meaningful assertions verifying return values, state changes, or raised exceptions.",
                snippet=_get_line_snippet(lines, node.lineno),
            )
        )
    elif assertion_count > 0 and strong_assertion_count == 0 and mock_assert_count == 0:
        findings.append(
            Finding(
                rule_id="weak-assert-only",
                severity=Severity.WARN,
                category="fake-green-test",
                file=file_str,
                line=node.lineno,
                message=f"Test `{node.name}` only checks truthiness/`is not None` without verifying values.",
                suggestion="Assert specific expected values, fields, or state changes.",
                snippet=_get_line_snippet(lines, node.lineno),
            )
        )

    if mock_count > 0 and assertion_count > 0 and mock_assert_count == assertion_count:
        findings.append(
            Finding(
                rule_id="mock-only-test",
                severity=Severity.WARN,
                category="fake-green-test",
                file=file_str,
                line=node.lineno,
                message=f"Test `{node.name}` only asserts on mock calls without verifying real output/state.",
                suggestion="Assert on the return value or side effects of the unit under test.",
                snippet=_get_line_snippet(lines, node.lineno),
            )
        )

    if mock_count > max_mocks_per_test:
        findings.append(
            Finding(
                rule_id="over-mocked-test",
                severity=Severity.WARN,
                category="fake-green-test",
                file=file_str,
                line=node.lineno,
                message=f"Test `{node.name}` uses {mock_count} mocks (threshold: {max_mocks_per_test}).",
                suggestion="Over-mocked tests often test mock setup rather than real logic. Use real objects or fakes.",
                snippet=_get_line_snippet(lines, node.lineno),
            )
        )


def _root_name(expr: ast.AST) -> str | None:
    while isinstance(expr, ast.Attribute):
        expr = expr.value
    return expr.id if isinstance(expr, ast.Name) else None


def _is_weak_assert_expr(expr: ast.AST) -> bool:
    """Return True if an assert expression only checks `x is not None` or bare `x`."""
    if isinstance(expr, ast.Name):
        return True
    if (
        isinstance(expr, ast.Compare)
        and len(expr.ops) == 1
        and isinstance(expr.ops[0], (ast.IsNot, ast.Is))
        and len(expr.comparators) == 1
        and isinstance(expr.comparators[0], ast.Constant)
        and expr.comparators[0].value is None
    ):
        return True
    return False

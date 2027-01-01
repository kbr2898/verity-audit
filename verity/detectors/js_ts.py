from __future__ import annotations

import hashlib
import re
from pathlib import Path

from verity.detectors.common import extract_brace_block as _extract_brace_block
from verity.detectors.python_ast import FunctionFingerprint
from verity.detectors.treesitter_backend import analyze_js_with_treesitter
from verity.models import Finding, Severity

_TEST_CALL_RE = re.compile(r"\b(it|test)\s*\(\s*(['\"`])(.+?)\2\s*,")
_SKIP_RE = re.compile(r"\b(it\.skip|test\.skip|describe\.skip|xit|xtest)\s*\(")
_EMPTY_CATCH_RE = re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_NOT_IMPL_RE = re.compile(r"throw\s+new\s+Error\s*\(\s*['\"`](?:not\s+implemented|todo)['\"`]\s*\)", re.IGNORECASE)
_TAUTOLOGY_RE = re.compile(
    r"expect\s*\(\s*(true|false|\d+)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*\1\s*\)"
)
_ASSERTION_RE = re.compile(r"\b(expect\s*\(|assert(?:\.|s?\s*\()|\.should\b|toThrow)")
_WEAK_JS_ASSERT_RE = re.compile(
    r"expect\s*\([^)]+\)\s*\.\s*(?:not\s*\.\s*)?(?:toBeDefined|toBeNull|toBeTruthy|toBeUndefined)\s*\(\s*\)"
)
_MOCK_RE = re.compile(r"\b(jest\.fn|jest\.mock|jest\.spyOn|vi\.fn|vi\.mock|vi\.spyOn|sinon\.(?:stub|mock|spy))\b")
_DEBUGGER_RE = re.compile(r"^\s*debugger\s*;?\s*$")
_JS_FN_RE = re.compile(
    r"(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::[^{]+)?\{"
    r"|(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\([^)]*\)\s*(?::[^=]+)?=>\s*\{"
)
_IDENT_RE = re.compile(r"\b[A-Za-z_$][\w$]*\b")
_JS_KEYWORDS = {
    "const", "let", "var", "if", "else", "for", "while", "return", "throw",
    "try", "catch", "finally", "async", "await", "new", "true", "false", "null", "undefined",
}


def is_js_test_file(path: Path) -> bool:
    name = path.name.lower()
    parts = {p.lower() for p in path.parts}
    return (
        ".test." in name
        or ".spec." in name
        or "__tests__" in parts
        or "tests" in parts
    )


_JS_IMPORT_RE = re.compile(
    r"^\s*import\s+(?:type\s+)?(?:(\*\s+as\s+[A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)|\{([^}]+)\})\s+from\s+['\"`][^'\"`]+['\"`]\s*;?",
    re.MULTILINE,
)
_JS_TERMINATOR_RE = re.compile(r"^(?:return\b|throw\b|break\s*;?$|continue\s*;?$)")


def _check_js_unused_imports(path: Path, source: str, lines: list[str], findings: list[Finding]) -> None:
    imported: list[tuple[str, int, tuple[int, int]]] = []
    for m in _JS_IMPORT_RE.finditer(source):
        lineno = _line_of_offset(source, m.start())
        span = m.span()
        star_alias, default_name, named_block = m.group(1), m.group(2), m.group(3)
        if star_alias:
            alias = star_alias.split()[-1]
            imported.append((alias, lineno, span))
        elif default_name:
            imported.append((default_name, lineno, span))
        elif named_block:
            for part in named_block.split(","):
                cleaned = re.sub(r"^\s*type\s+", "", part.strip())
                if not cleaned:
                    continue
                ident = cleaned.split(" as ")[-1].strip()
                if ident:
                    imported.append((ident, lineno, span))

    if not imported:
        return

    # Build source with import statements blanked out and comments stripped
    masked = list(source)
    for _, _, (start, end) in imported:
        for i in range(start, end):
            if masked[i] != "\n":
                masked[i] = " "
    body_only = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", "".join(masked))

    is_jsx = path.suffix.lower() in {".jsx", ".tsx"}
    seen: set[tuple[str, int]] = set()
    for ident, lineno, _ in imported:
        if (ident, lineno) in seen:
            continue
        seen.add((ident, lineno))
        if is_jsx and ident == "React":
            continue
        if not re.search(rf"\b{re.escape(ident)}\b", body_only):
            findings.append(
                Finding(
                    rule_id="unused-import",
                    severity=Severity.WARN,
                    category="code-debt",
                    file=str(path),
                    line=lineno,
                    message=f"Unused import `{ident}`.",
                    suggestion="Remove the unused import.",
                    snippet=lines[lineno - 1].strip() if lineno <= len(lines) else "",
                )
            )


def _check_js_unreachable(block: str, start_line: int, file_str: str, lines: list[str], findings: list[Finding]) -> None:
    depth = 0
    terminated_at_depth: dict[int, bool] = {}
    for offset, raw in enumerate(block.splitlines()):
        stripped = re.sub(r"//[^\n]*$", "", raw).strip()
        if not stripped:
            continue
        if stripped.startswith("}"):
            terminated_at_depth.pop(depth, None)
        elif terminated_at_depth.get(depth) and not stripped.startswith(("case ", "default:", "//", "/*")):
            lineno = start_line + offset
            findings.append(
                Finding(
                    rule_id="unreachable-code",
                    severity=Severity.WARN,
                    category="code-debt",
                    file=file_str,
                    line=lineno,
                    message="Unreachable statement after return/throw/break/continue.",
                    suggestion="Remove dead code or fix control flow.",
                    snippet=lines[lineno - 1].strip() if lineno <= len(lines) else "",
                )
            )
            terminated_at_depth[depth] = False

        if _JS_TERMINATOR_RE.match(stripped) and stripped.endswith(";"):
            terminated_at_depth[depth] = True

        depth += stripped.count("{") - stripped.count("}")


def _line_of_offset(source: str, offset: int) -> int:
    return source.count("\n", 0, offset) + 1


def _normalize_js_block(block: str) -> str:
    no_comments = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", block)
    no_strings = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", "_str", no_comments)
    no_nums = re.sub(r"\b\d+(?:\.\d+)?\b", "0", no_strings)
    normalized = _IDENT_RE.sub(
        lambda m: m.group(0) if m.group(0) in _JS_KEYWORDS else "_id",
        no_nums,
    )
    return re.sub(r"\s+", " ", normalized).strip()


def analyze_js_ts_file(
    path: Path, source: str, max_mocks_per_test: int = 3
) -> tuple[list[Finding], list[FunctionFingerprint]]:
    findings: list[Finding] = []
    fingerprints: list[FunctionFingerprint] = []
    file_str = str(path)
    lines = source.splitlines()
    in_test = is_js_test_file(path)

    _check_js_unused_imports(path, source, lines, findings)

    ts_findings = analyze_js_with_treesitter(path, source)
    if ts_findings is not None:
        # Merge tree-sitter AST findings without duplicating regex hits on same (rule, line)
        seen_ts = {(f.rule_id, f.line) for f in findings}
        for tf in ts_findings:
            if (tf.rule_id, tf.line) not in seen_ts:
                findings.append(tf)

    # Silent catch blocks
    for m in _EMPTY_CATCH_RE.finditer(source):
        line = _line_of_offset(source, m.start())
        rule = "swallowed-test-error" if in_test else "silent-except"
        cat = "fake-green-test" if in_test else "code-debt"
        findings.append(
            Finding(
                rule_id=rule,
                severity=Severity.ERROR,
                category=cat,
                file=file_str,
                line=line,
                message="Empty catch block silently swallows errors.",
                suggestion="Log/handle the error or re-throw it.",
                snippet=lines[line - 1].strip() if line <= len(lines) else "",
            )
        )

    # Stub throw new Error("Not implemented")
    for m in _NOT_IMPL_RE.finditer(source):
        line = _line_of_offset(source, m.start())
        findings.append(
            Finding(
                rule_id="stub-implementation",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Placeholder `Not implemented` / `TODO` error found.",
                suggestion="Complete the implementation before merging.",
                snippet=lines[line - 1].strip() if line <= len(lines) else "",
            )
        )

    # Empty function stubs and function fingerprinting (non-test files)
    if not in_test:
        for m in _JS_FN_RE.finditer(source):
            fn_name = m.group(1) or m.group(2) or "<anonymous>"
            line = _line_of_offset(source, m.start())
            brace_idx = m.end() - 1
            block = _extract_brace_block(source, brace_idx)
            if block is None:
                continue
            inner = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", block[1:-1]).strip()
            if not inner:
                findings.append(
                    Finding(
                        rule_id="stub-implementation",
                        severity=Severity.WARN,
                        category="code-debt",
                        file=file_str,
                        line=line,
                        message=f"Function `{fn_name}` has an empty body.",
                        suggestion="Implement the function or remove the dead stub.",
                        snippet=lines[line - 1].strip() if line <= len(lines) else "",
                    )
                )
            else:
                _check_js_unreachable(block, line, file_str, lines, findings)
                stmt_lines = [ln for ln in inner.splitlines() if ln.strip()]
                if len(stmt_lines) > 80:
                    findings.append(
                        Finding(
                            rule_id="god-function",
                            severity=Severity.WARN,
                            category="code-debt",
                            file=file_str,
                            line=line,
                            message=f"Function `{fn_name}` is overly long ({len(stmt_lines)} lines).",
                            suggestion="Split into smaller, single-purpose helper functions.",
                            snippet=lines[line - 1].strip() if line <= len(lines) else "",
                        )
                    )
                if len(stmt_lines) >= 5:
                    norm = _normalize_js_block(block)
                    ast_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
                    fingerprints.append(
                        FunctionFingerprint(
                            file=file_str,
                            name=fn_name,
                            line=line,
                            ast_hash=ast_hash,
                            stmt_count=len(stmt_lines),
                        )
                    )

    # debugger; statements
    for idx, raw_line in enumerate(lines, start=1):
        if _DEBUGGER_RE.match(raw_line):
            findings.append(
                Finding(
                    rule_id="debug-leftover",
                    severity=Severity.ERROR,
                    category="code-debt",
                    file=file_str,
                    line=idx,
                    message="`debugger;` statement left in code.",
                    suggestion="Remove debugger statement.",
                    snippet=raw_line.strip(),
                )
            )

    if not in_test:
        return findings, fingerprints

    # Skipped tests
    for m in _SKIP_RE.finditer(source):
        line = _line_of_offset(source, m.start())
        findings.append(
            Finding(
                rule_id="skipped-test",
                severity=Severity.WARN,
                category="fake-green-test",
                file=file_str,
                line=line,
                message=f"Skipped test `{m.group(1)}` detected.",
                suggestion="Fix and re-enable the test.",
                snippet=lines[line - 1].strip() if line <= len(lines) else "",
            )
        )

    # Tautological assertions
    for m in _TAUTOLOGY_RE.finditer(source):
        line = _line_of_offset(source, m.start())
        findings.append(
            Finding(
                rule_id="tautological-assert",
                severity=Severity.ERROR,
                category="fake-green-test",
                file=file_str,
                line=line,
                message="Tautological assertion always passes.",
                suggestion="Assert against real computed output.",
                snippet=lines[line - 1].strip() if line <= len(lines) else "",
            )
        )

    # Assertion-less, weak-assert-only & over-mocked tests
    js_test_count = 0
    for m in _TEST_CALL_RE.finditer(source):
        js_test_count += 1
        test_name = m.group(3)
        line = _line_of_offset(source, m.start())
        brace_idx = source.find("{", m.end())
        if brace_idx == -1:
            continue
        block = _extract_brace_block(source, brace_idx)
        if block is None:
            continue
        all_asserts = _ASSERTION_RE.findall(block)
        if not all_asserts:
            findings.append(
                Finding(
                    rule_id="no-assertions",
                    severity=Severity.ERROR,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message=f"Test `{test_name}` has no assertions (fake-green test).",
                    suggestion="Add `expect(...)` or `assert(...)` verifying real behavior.",
                    snippet=lines[line - 1].strip() if line <= len(lines) else "",
                )
            )
        else:
            weak_asserts = _WEAK_JS_ASSERT_RE.findall(block)
            if len(weak_asserts) == len(all_asserts):
                findings.append(
                    Finding(
                        rule_id="weak-assert-only",
                        severity=Severity.WARN,
                        category="fake-green-test",
                        file=file_str,
                        line=line,
                        message=f"Test `{test_name}` only uses existence/truthiness assertions.",
                        suggestion="Assert specific expected values or state changes.",
                        snippet=lines[line - 1].strip() if line <= len(lines) else "",
                    )
                )

        mocks = len(_MOCK_RE.findall(block))
        if mocks > max_mocks_per_test:
            findings.append(
                Finding(
                    rule_id="over-mocked-test",
                    severity=Severity.WARN,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message=f"Test `{test_name}` creates {mocks} mocks (threshold: {max_mocks_per_test}).",
                    suggestion="Reduce mocking so the test exercises real code.",
                    snippet=lines[line - 1].strip() if line <= len(lines) else "",
                )
            )

    if js_test_count == 0 and (".test." in path.name.lower() or ".spec." in path.name.lower()):
        findings.append(
            Finding(
                rule_id="empty-test-file",
                severity=Severity.WARN,
                category="fake-green-test",
                file=file_str,
                line=1,
                message=f"Test file `{path.name}` contains zero `it(...)` or `test(...)` blocks.",
                suggestion="Add test cases or remove the empty test file.",
            )
        )

    return findings, fingerprints

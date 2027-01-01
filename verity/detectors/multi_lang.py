from __future__ import annotations

import hashlib
import re
from pathlib import Path

from verity.detectors.common import extract_brace_block as _extract_brace_block
from verity.detectors.python_ast import FunctionFingerprint
from verity.detectors.treesitter_backend import analyze_go_with_treesitter, analyze_rust_with_treesitter
from verity.models import Finding, Severity

GO_EXTS = {".go"}
RUST_EXTS = {".rs"}
JVM_CS_EXTS = {".java", ".kt", ".kts", ".cs"}
RUBY_EXTS = {".rb"}
PHP_EXTS = {".php"}
SWIFT_EXTS = {".swift"}
DART_EXTS = {".dart"}
SHELL_EXTS = {".sh", ".bash"}
OTHER_CODE_EXTS = {".c", ".h", ".cpp", ".hpp", ".cc", ".scala"}

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("OpenAI/Stripe-style Key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

_PLACEHOLDER_COMMENT_RE = re.compile(
    r"(?://|#)\s*(?:TODO|FIXME)\s*:\s*(?:implement|add logic|stub|replace mock|finish)",
    re.IGNORECASE,
)

# --- Go patterns ---
_GO_EMPTY_ERR_RE = re.compile(r"if\s+err\s*!=\s*nil\s*\{\s*(?://[^\n]*\s*)*\}")
_GO_TEST_FN_RE = re.compile(r"^func\s+(Test\w+)\s*\([^)]*\*testing\.[TB]\)\s*\{", re.MULTILINE)
_GO_TEST_ASSERT_RE = re.compile(
    r"\b(?:t\.(?:Fatal|Fatalf|Error|Errorf|Fail|FailNow)|assert\.|require\.|cmp\.Diff)\b"
)
_GO_SKIP_RE = re.compile(r"\bt\.(?:Skip|Skipf|SkipNow)\s*\(")
_GO_FN_RE = re.compile(r"^func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\([^)]*\)[^{]*\{", re.MULTILINE)
_GO_PANIC_STUB_RE = re.compile(r'panic\s*\(\s*["`](?:not implemented|todo|unimplemented)["`]\s*\)', re.IGNORECASE)

# --- Rust patterns ---
_RS_TODO_MACRO_RE = re.compile(r"\b(?:todo|unimplemented)!\s*\(")
_RS_TEST_ATTR_RE = re.compile(r"#\[(?:tokio::)?test\]\s*(?:#\[[^\]]+\]\s*)*(?:async\s+)?fn\s+(\w+)\s*\([^)]*\)\s*(?:->\s*[^{]+)?\{")
_RS_IGNORE_ATTR_RE = re.compile(r"#\[ignore\b")
_RS_ASSERT_RE = re.compile(r"\b(?:assert!|assert_eq!|assert_ne!|debug_assert!|matches!|should_panic)\b")
_RS_FN_RE = re.compile(r"(?:pub(?:\([^)]+\))?\s+)?(?:async\s+)?fn\s+(\w+)\s*(?:<[^>]+>)?\s*\([^)]*\)[^{]*\{")

# --- Java / Kotlin / C# patterns ---
_JVM_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_JVM_NOT_IMPL_RE = re.compile(
    r"throw\s+new\s+(?:UnsupportedOperationException|NotImplementedException|NotImplementedError)\b"
)
_JVM_SKIP_RE = re.compile(r"@(?:Disabled|Ignore)\b|\[Ignore\b")
_JVM_TEST_RE = re.compile(
    r"(?:@Test\b|\[(?:Fact|Theory|Test)\b\])[\s\S]{0,160}?(?:void|fun|public\s+\w+|async\s+Task)\s+(\w+)\s*\([^)]*\)\s*\{"
)
_JVM_ASSERT_RE = re.compile(r"\b(?:assert\w*|Assert\.\w+|Assertions\.\w+|verify\s*\(|expect\s*\(|Should\w+)\b")

_IDENT_RE = re.compile(r"\b[A-Za-z_]\w*\b")


def _line_of(source: str, offset: int) -> int:
    return source.count("\n", 0, offset) + 1


def _snippet(lines: list[str], line: int) -> str:
    return lines[line - 1].strip() if 1 <= line <= len(lines) else ""


def _hash_normalized_block(block: str) -> str:
    no_comments = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", block)
    no_strings = re.sub(r'(["\'])(?:\\.|(?!\1).)*\1', "_str", no_comments)
    norm = re.sub(r"\s+", " ", _IDENT_RE.sub("_id", no_strings)).strip()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def scan_universal_rules(path: Path, source: str, is_test: bool = False) -> list[Finding]:
    """Rules that apply across all programming languages."""
    findings: list[Finding] = []
    file_str = str(path)
    lines = source.splitlines()

    if not is_test:
        for label, pat in _SECRET_PATTERNS:
            for m in pat.finditer(source):
                line = _line_of(source, m.start())
                findings.append(
                    Finding(
                        rule_id="hardcoded-secret",
                        severity=Severity.ERROR,
                        category="code-debt",
                        file=file_str,
                        line=line,
                        message=f"Potential hardcoded {label} detected.",
                        suggestion="Move credentials to environment variables or a secret manager.",
                        snippet=_snippet(lines, line),
                    )
                )

    for m in _PLACEHOLDER_COMMENT_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="stub-implementation",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Unfinished AI/developer placeholder comment found.",
                suggestion="Complete the implementation or convert to a tracked issue.",
                snippet=_snippet(lines, line),
            )
        )

    return findings


def analyze_go_file(path: Path, source: str) -> tuple[list[Finding], list[FunctionFingerprint]]:
    is_test = path.name.endswith("_test.go")
    findings = scan_universal_rules(path, source, is_test=is_test)
    fingerprints: list[FunctionFingerprint] = []
    file_str = str(path)
    lines = source.splitlines()

    for m in _GO_EMPTY_ERR_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="silent-except",
                severity=Severity.ERROR,
                category="code-debt",
                file=file_str,
                line=line,
                message="Empty `if err != nil {}` block silently ignores errors.",
                suggestion="Return, wrap, or log the error.",
                snippet=_snippet(lines, line),
            )
        )

    for m in _GO_PANIC_STUB_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="stub-implementation",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Stub `panic(\"not implemented\")` found.",
                suggestion="Implement the function before merging.",
                snippet=_snippet(lines, line),
            )
        )

    if is_test:
        for m in _GO_SKIP_RE.finditer(source):
            line = _line_of(source, m.start())
            findings.append(
                Finding(
                    rule_id="skipped-test",
                    severity=Severity.WARN,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message="Go test calls `t.Skip()`.",
                    suggestion="Fix and re-enable the test.",
                    snippet=_snippet(lines, line),
                )
            )
        for m in _GO_TEST_FN_RE.finditer(source):
            fn_name = m.group(1)
            line = _line_of(source, m.start())
            block = _extract_brace_block(source, m.end() - 1)
            if block and not _GO_TEST_ASSERT_RE.search(block):
                findings.append(
                    Finding(
                        rule_id="no-assertions",
                        severity=Severity.ERROR,
                        category="fake-green-test",
                        file=file_str,
                        line=line,
                        message=f"Go test `{fn_name}` has no assertions or `t.Error`/`t.Fatal` checks.",
                        suggestion="Add assertions or `t.Errorf`/`t.Fatalf` checks.",
                        snippet=_snippet(lines, line),
                    )
                )
    else:
        for m in _GO_FN_RE.finditer(source):
            fn_name = m.group(1)
            line = _line_of(source, m.start())
            block = _extract_brace_block(source, m.end() - 1)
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
                        message=f"Go function `{fn_name}` has an empty body.",
                        suggestion="Implement the function or remove the stub.",
                        snippet=_snippet(lines, line),
                    )
                )
            elif len([ln for ln in inner.splitlines() if ln.strip()]) >= 5:
                fingerprints.append(
                    FunctionFingerprint(
                        file=file_str,
                        name=fn_name,
                        line=line,
                        ast_hash=_hash_normalized_block(block),
                        stmt_count=len([ln for ln in inner.splitlines() if ln.strip()]),
                    )
                )

    ts_go = analyze_go_with_treesitter(path, source)
    if ts_go is not None:
        seen_go = {(f.rule_id, f.line) for f in findings}
        for tf in ts_go:
            if (tf.rule_id, tf.line) not in seen_go:
                findings.append(tf)

    return findings, fingerprints


# --- Ruby ---
_RB_EMPTY_RESCUE_RE = re.compile(r"^\s*rescue(?:\s+[\w:]+)?\s*\n(?:\s*#[^\n]*\n)*\s*end\b", re.MULTILINE)
_RB_NOT_IMPL_RE = re.compile(r"\braise\s+NotImplementedError\b")
_RB_SKIP_RE = re.compile(r"\b(?:skip|xit|xdescribe|pending)\b")

# --- PHP ---
_PHP_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*\s*|#[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_PHP_SKIP_RE = re.compile(r"\$this->markTestSkipped\s*\(")

# --- Swift ---
_SWIFT_EMPTY_CATCH_RE = re.compile(r"catch\s*(?:[^\{]*)\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_SWIFT_FATAL_STUB_RE = re.compile(r'fatalError\s*\(\s*"(?:not implemented|todo)"', re.IGNORECASE)
_SWIFT_SKIP_RE = re.compile(r"\bXCTSkip\s*\(")

# --- Dart ---
_DART_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_DART_UNIMPL_RE = re.compile(r"throw\s+UnimplementedError\s*\(")
_DART_SKIP_RE = re.compile(r"\bskip\s*:\s*true\b")

# --- Shell ---
_SH_DEBUG_RE = re.compile(r"^\s*set\s+-x\b", re.MULTILINE)



def analyze_rust_file(path: Path, source: str) -> tuple[list[Finding], list[FunctionFingerprint]]:
    is_test = path.name.endswith("_test.rs") or "tests" in {p.lower() for p in path.parts} or "#[test]" in source
    findings = scan_universal_rules(path, source, is_test=is_test)
    fingerprints: list[FunctionFingerprint] = []
    file_str = str(path)
    lines = source.splitlines()

    for m in _RS_TODO_MACRO_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="stub-implementation",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Unfinished `todo!()` or `unimplemented!()` macro.",
                suggestion="Complete the implementation before merging.",
                snippet=_snippet(lines, line),
            )
        )

    for m in _RS_IGNORE_ATTR_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="skipped-test",
                severity=Severity.WARN,
                category="fake-green-test",
                file=file_str,
                line=line,
                message="Rust test is marked `#[ignore]`.",
                suggestion="Fix and re-enable the test.",
                snippet=_snippet(lines, line),
            )
        )

    for m in _RS_TEST_ATTR_RE.finditer(source):
        fn_name = m.group(1)
        line = _line_of(source, m.start())
        block = _extract_brace_block(source, m.end() - 1)
        if block and not _RS_ASSERT_RE.search(block) and "should_panic" not in m.group(0):
            findings.append(
                Finding(
                    rule_id="no-assertions",
                    severity=Severity.ERROR,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message=f"Rust test `{fn_name}` has no `assert!` / `assert_eq!` checks.",
                    suggestion="Add assertions verifying expected behavior.",
                    snippet=_snippet(lines, line),
                )
            )

    if not is_test:
        for m in _RS_FN_RE.finditer(source):
            fn_name = m.group(1)
            line = _line_of(source, m.start())
            block = _extract_brace_block(source, m.end() - 1)
            if block is None:
                continue
            inner = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", block[1:-1]).strip()
            stmt_lines = [ln for ln in inner.splitlines() if ln.strip()]
            if len(stmt_lines) >= 5:
                fingerprints.append(
                    FunctionFingerprint(
                        file=file_str,
                        name=fn_name,
                        line=line,
                        ast_hash=_hash_normalized_block(block),
                        stmt_count=len(stmt_lines),
                    )
                )

    ts_rs = analyze_rust_with_treesitter(path, source)
    if ts_rs is not None:
        seen_rs = {(f.rule_id, f.line) for f in findings}
        for tf in ts_rs:
            if (tf.rule_id, tf.line) not in seen_rs:
                findings.append(tf)

    return findings, fingerprints


# --- Ruby ---
_RB_EMPTY_RESCUE_RE = re.compile(r"^\s*rescue(?:\s+[\w:]+)?\s*\n(?:\s*#[^\n]*\n)*\s*end\b", re.MULTILINE)
_RB_NOT_IMPL_RE = re.compile(r"\braise\s+NotImplementedError\b")
_RB_SKIP_RE = re.compile(r"\b(?:skip|xit|xdescribe|pending)\b")

# --- PHP ---
_PHP_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*\s*|#[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_PHP_SKIP_RE = re.compile(r"\$this->markTestSkipped\s*\(")

# --- Swift ---
_SWIFT_EMPTY_CATCH_RE = re.compile(r"catch\s*(?:[^\{]*)\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_SWIFT_FATAL_STUB_RE = re.compile(r'fatalError\s*\(\s*"(?:not implemented|todo)"', re.IGNORECASE)
_SWIFT_SKIP_RE = re.compile(r"\bXCTSkip\s*\(")

# --- Dart ---
_DART_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_DART_UNIMPL_RE = re.compile(r"throw\s+UnimplementedError\s*\(")
_DART_SKIP_RE = re.compile(r"\bskip\s*:\s*true\b")

# --- Shell ---
_SH_DEBUG_RE = re.compile(r"^\s*set\s+-x\b", re.MULTILINE)



def analyze_jvm_cs_file(path: Path, source: str) -> list[Finding]:
    name_lower = path.name.lower()
    is_test = "test" in name_lower or "spec" in name_lower or "tests" in {p.lower() for p in path.parts}
    findings = scan_universal_rules(path, source, is_test=is_test)
    file_str = str(path)
    lines = source.splitlines()

    for m in _JVM_EMPTY_CATCH_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="swallowed-test-error" if is_test else "silent-except",
                severity=Severity.ERROR,
                category="fake-green-test" if is_test else "code-debt",
                file=file_str,
                line=line,
                message="Empty catch block silently swallows exceptions.",
                suggestion="Log, handle, or re-throw the exception.",
                snippet=_snippet(lines, line),
            )
        )

    for m in _JVM_NOT_IMPL_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="stub-implementation",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Stub `NotImplemented` / `UnsupportedOperation` exception found.",
                suggestion="Implement the method before merging.",
                snippet=_snippet(lines, line),
            )
        )

    if is_test:
        for m in _JVM_SKIP_RE.finditer(source):
            line = _line_of(source, m.start())
            findings.append(
                Finding(
                    rule_id="skipped-test",
                    severity=Severity.WARN,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message="Test is disabled/ignored.",
                    suggestion="Fix and re-enable the test.",
                    snippet=_snippet(lines, line),
                )
            )
        for m in _JVM_TEST_RE.finditer(source):
            fn_name = m.group(1)
            line = _line_of(source, m.start())
            block = _extract_brace_block(source, m.end() - 1)
            if block and not _JVM_ASSERT_RE.search(block):
                findings.append(
                    Finding(
                        rule_id="no-assertions",
                        severity=Severity.ERROR,
                        category="fake-green-test",
                        file=file_str,
                        line=line,
                        message=f"Test `{fn_name}` has no assertions.",
                        suggestion="Add `assert*` / `Assert.*` / `verify(...)` checks.",
                        snippet=_snippet(lines, line),
                    )
                )

    return findings


# --- Ruby ---
_RB_EMPTY_RESCUE_RE = re.compile(r"^\s*rescue(?:\s+[\w:]+)?\s*\n(?:\s*#[^\n]*\n)*\s*end\b", re.MULTILINE)
_RB_NOT_IMPL_RE = re.compile(r"\braise\s+NotImplementedError\b")
_RB_SKIP_RE = re.compile(r"\b(?:skip|xit|xdescribe|pending)\b")

# --- PHP ---
_PHP_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*\s*|#[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_PHP_SKIP_RE = re.compile(r"\$this->markTestSkipped\s*\(")

# --- Swift ---
_SWIFT_EMPTY_CATCH_RE = re.compile(r"catch\s*(?:[^\{]*)\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_SWIFT_FATAL_STUB_RE = re.compile(r'fatalError\s*\(\s*"(?:not implemented|todo)"', re.IGNORECASE)
_SWIFT_SKIP_RE = re.compile(r"\bXCTSkip\s*\(")

# --- Dart ---
_DART_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*\s*|/\*[\s\S]*?\*/\s*)*\}")
_DART_UNIMPL_RE = re.compile(r"throw\s+UnimplementedError\s*\(")
_DART_SKIP_RE = re.compile(r"\bskip\s*:\s*true\b")

# --- Shell ---
_SH_DEBUG_RE = re.compile(r"^\s*set\s+-x\b", re.MULTILINE)


def analyze_ruby_file(path: Path, source: str) -> list[Finding]:
    name_lower = path.name.lower()
    is_test = "_spec.rb" in name_lower or "_test.rb" in name_lower or "spec" in {p.lower() for p in path.parts}
    findings = scan_universal_rules(path, source, is_test=is_test)
    file_str = str(path)
    lines = source.splitlines()

    for m in _RB_EMPTY_RESCUE_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="swallowed-test-error" if is_test else "silent-except",
                severity=Severity.ERROR,
                category="fake-green-test" if is_test else "code-debt",
                file=file_str,
                line=line,
                message="Empty `rescue` block silently swallows errors.",
                suggestion="Log, handle, or re-raise the exception.",
                snippet=_snippet(lines, line),
            )
        )
    for m in _RB_NOT_IMPL_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="stub-implementation",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Stub `raise NotImplementedError` found.",
                suggestion="Implement the method before merging.",
                snippet=_snippet(lines, line),
            )
        )
    if is_test:
        for m in _RB_SKIP_RE.finditer(source):
            line = _line_of(source, m.start())
            findings.append(
                Finding(
                    rule_id="skipped-test",
                    severity=Severity.WARN,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message=f"Ruby test uses `{m.group(0)}`.",
                    suggestion="Fix and re-enable the test.",
                    snippet=_snippet(lines, line),
                )
            )
    return findings


def analyze_php_file(path: Path, source: str) -> list[Finding]:
    is_test = "test" in path.name.lower() or "tests" in {p.lower() for p in path.parts}
    findings = scan_universal_rules(path, source, is_test=is_test)
    file_str = str(path)
    lines = source.splitlines()

    for m in _PHP_EMPTY_CATCH_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="swallowed-test-error" if is_test else "silent-except",
                severity=Severity.ERROR,
                category="fake-green-test" if is_test else "code-debt",
                file=file_str,
                line=line,
                message="Empty PHP `catch` block silently swallows exceptions.",
                suggestion="Log, handle, or re-throw the exception.",
                snippet=_snippet(lines, line),
            )
        )
    if is_test:
        for m in _PHP_SKIP_RE.finditer(source):
            line = _line_of(source, m.start())
            findings.append(
                Finding(
                    rule_id="skipped-test",
                    severity=Severity.WARN,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message="PHPUnit test calls `markTestSkipped()`.",
                    suggestion="Fix and re-enable the test.",
                    snippet=_snippet(lines, line),
                )
            )
    return findings


def analyze_swift_file(path: Path, source: str) -> list[Finding]:
    is_test = "test" in path.name.lower() or "tests" in {p.lower() for p in path.parts}
    findings = scan_universal_rules(path, source, is_test=is_test)
    file_str = str(path)
    lines = source.splitlines()

    for m in _SWIFT_EMPTY_CATCH_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="swallowed-test-error" if is_test else "silent-except",
                severity=Severity.ERROR,
                category="fake-green-test" if is_test else "code-debt",
                file=file_str,
                line=line,
                message="Empty Swift `catch` block silently swallows errors.",
                suggestion="Handle or rethrow the error.",
                snippet=_snippet(lines, line),
            )
        )
    for m in _SWIFT_FATAL_STUB_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="stub-implementation",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Stub `fatalError(\"not implemented\")` found.",
                suggestion="Implement the method before merging.",
                snippet=_snippet(lines, line),
            )
        )
    if is_test:
        for m in _SWIFT_SKIP_RE.finditer(source):
            line = _line_of(source, m.start())
            findings.append(
                Finding(
                    rule_id="skipped-test",
                    severity=Severity.WARN,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message="Swift test calls `XCTSkip()`.",
                    suggestion="Fix and re-enable the test.",
                    snippet=_snippet(lines, line),
                )
            )
    return findings


def analyze_dart_file(path: Path, source: str) -> list[Finding]:
    is_test = path.name.lower().endswith("_test.dart") or "test" in {p.lower() for p in path.parts}
    findings = scan_universal_rules(path, source, is_test=is_test)
    file_str = str(path)
    lines = source.splitlines()

    for m in _DART_EMPTY_CATCH_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="swallowed-test-error" if is_test else "silent-except",
                severity=Severity.ERROR,
                category="fake-green-test" if is_test else "code-debt",
                file=file_str,
                line=line,
                message="Empty Dart `catch` block silently swallows errors.",
                suggestion="Log, handle, or rethrow the error.",
                snippet=_snippet(lines, line),
            )
        )
    for m in _DART_UNIMPL_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="stub-implementation",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Stub `UnimplementedError()` found.",
                suggestion="Implement the method before merging.",
                snippet=_snippet(lines, line),
            )
        )
    if is_test:
        for m in _DART_SKIP_RE.finditer(source):
            line = _line_of(source, m.start())
            findings.append(
                Finding(
                    rule_id="skipped-test",
                    severity=Severity.WARN,
                    category="fake-green-test",
                    file=file_str,
                    line=line,
                    message="Dart test has `skip: true`.",
                    suggestion="Fix and re-enable the test.",
                    snippet=_snippet(lines, line),
                )
            )
    return findings


def analyze_shell_file(path: Path, source: str) -> list[Finding]:
    findings = scan_universal_rules(path, source, is_test=False)
    file_str = str(path)
    lines = source.splitlines()
    for m in _SH_DEBUG_RE.finditer(source):
        line = _line_of(source, m.start())
        findings.append(
            Finding(
                rule_id="debug-leftover",
                severity=Severity.WARN,
                category="code-debt",
                file=file_str,
                line=line,
                message="Shell trace mode `set -x` left enabled.",
                suggestion="Remove `set -x` to avoid leaking sensitive env vars in CI logs.",
                snippet=_snippet(lines, line),
            )
        )
    return findings

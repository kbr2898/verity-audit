from __future__ import annotations

from pathlib import Path

from verity.models import Finding, Severity

try:
    import tree_sitter  # type: ignore[import-not-found]
    import tree_sitter_javascript as ts_js  # type: ignore[import-not-found]
    HAS_TREESITTER = True
except ImportError:
    tree_sitter = None  # type: ignore[assignment]
    ts_js = None  # type: ignore[assignment]
    HAS_TREESITTER = False


def treesitter_status() -> str:
    return "available (tree-sitter)" if HAS_TREESITTER else "fallback (zero-dep regex/brace)"


def analyze_js_with_treesitter(path: Path, source: str) -> list[Finding] | None:
    """Optional tree-sitter AST pass for JS files; returns None if tree-sitter is unavailable."""
    if not HAS_TREESITTER or path.suffix.lower() not in {".js", ".mjs", ".cjs", ".jsx"}:
        return None

    lang = tree_sitter.Language(ts_js.language())
    parser = tree_sitter.Parser(lang)
    tree = parser.parse(source.encode("utf-8"))
    lines = source.splitlines()
    findings: list[Finding] = []
    file_str = str(path)

    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "debugger_statement":
            ln = node.start_point[0] + 1
            findings.append(
                Finding(
                    rule_id="debug-leftover",
                    severity=Severity.ERROR,
                    category="code-debt",
                    file=file_str,
                    line=ln,
                    message="`debugger;` statement left in code.",
                    suggestion="Remove debugger statement.",
                    snippet=lines[ln - 1].strip() if ln <= len(lines) else "",
                )
            )
        elif node.type == "catch_clause":
            body = node.child_by_field_name("body")
            if body is not None and len(body.named_children) == 0:
                ln = node.start_point[0] + 1
                findings.append(
                    Finding(
                        rule_id="silent-except",
                        severity=Severity.ERROR,
                        category="code-debt",
                        file=file_str,
                        line=ln,
                        message="Empty catch block silently swallows errors.",
                        suggestion="Log/handle the error or re-throw it.",
                        snippet=lines[ln - 1].strip() if ln <= len(lines) else "",
                    )
                )
        stack.extend(node.children)

    return findings

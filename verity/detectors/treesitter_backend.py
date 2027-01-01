from __future__ import annotations

from pathlib import Path
from typing import Any

from verity.models import Finding, Severity

try:
    import tree_sitter  # type: ignore[import-not-found]
    HAS_TS_CORE = True
except ImportError:
    tree_sitter = None  # type: ignore[assignment]
    HAS_TS_CORE = False


def _load_lang(module_name: str, attr: str = "language") -> Any | None:
    if not HAS_TS_CORE:
        return None
    try:
        mod = __import__(module_name, fromlist=[attr])
        fn = getattr(mod, attr)
        return tree_sitter.Language(fn())
    except (ImportError, AttributeError):
        return None


_JS_LANG = _load_lang("tree_sitter_javascript")
_TS_LANG = _load_lang("tree_sitter_typescript", "language_typescript")
_TSX_LANG = _load_lang("tree_sitter_typescript", "language_tsx")
_GO_LANG = _load_lang("tree_sitter_go")
_RUST_LANG = _load_lang("tree_sitter_rust")

HAS_TREESITTER = any(x is not None for x in (_JS_LANG, _TS_LANG, _TSX_LANG, _GO_LANG, _RUST_LANG))


def treesitter_status() -> str:
    available = [
        name
        for name, lang in (
            ("JS", _JS_LANG),
            ("TS", _TS_LANG),
            ("Go", _GO_LANG),
            ("Rust", _RUST_LANG),
        )
        if lang is not None
    ]
    if available:
        return f"available ({', '.join(available)})"
    return "fallback (zero-dep regex/brace)"


def _parse_tree(lang_obj: Any, source: str) -> Any:
    parser = tree_sitter.Parser(lang_obj)
    return parser.parse(source.encode("utf-8"))


def analyze_js_with_treesitter(path: Path, source: str) -> list[Finding] | None:
    """Optional tree-sitter AST pass for JS/TS/TSX; returns None if grammar is unavailable."""
    ext = path.suffix.lower()
    if ext in {".js", ".mjs", ".cjs", ".jsx"}:
        lang_obj = _JS_LANG
    elif ext == ".ts":
        lang_obj = _TS_LANG
    elif ext == ".tsx":
        lang_obj = _TSX_LANG
    else:
        return None

    if lang_obj is None:
        return None

    tree = _parse_tree(lang_obj, source)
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


def analyze_go_with_treesitter(path: Path, source: str) -> list[Finding] | None:
    """Optional tree-sitter AST pass for Go; returns None if tree-sitter-go is unavailable."""
    if _GO_LANG is None or path.suffix.lower() != ".go":
        return None

    tree = _parse_tree(_GO_LANG, source)
    lines = source.splitlines()
    findings: list[Finding] = []
    file_str = str(path)

    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "function_declaration":
            body = node.child_by_field_name("body")
            name_node = node.child_by_field_name("name")
            if body is not None and len(body.named_children) == 0 and name_node is not None:
                ln = node.start_point[0] + 1
                fn_name = source[name_node.start_byte : name_node.end_byte]
                findings.append(
                    Finding(
                        rule_id="stub-implementation",
                        severity=Severity.WARN,
                        category="code-debt",
                        file=file_str,
                        line=ln,
                        message=f"Go function `{fn_name}` has an empty body.",
                        suggestion="Implement the function or remove the stub.",
                        snippet=lines[ln - 1].strip() if ln <= len(lines) else "",
                    )
                )
        stack.extend(node.children)

    return findings


def analyze_rust_with_treesitter(path: Path, source: str) -> list[Finding] | None:
    """Optional tree-sitter AST pass for Rust; returns None if tree-sitter-rust is unavailable."""
    if _RUST_LANG is None or path.suffix.lower() != ".rs":
        return None

    tree = _parse_tree(_RUST_LANG, source)
    lines = source.splitlines()
    findings: list[Finding] = []
    file_str = str(path)

    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "macro_invocation":
            macro_node = node.child_by_field_name("macro")
            if macro_node is not None:
                m_name = source[macro_node.start_byte : macro_node.end_byte]
                if m_name in {"todo", "unimplemented"}:
                    ln = node.start_point[0] + 1
                    findings.append(
                        Finding(
                            rule_id="stub-implementation",
                            severity=Severity.WARN,
                            category="code-debt",
                            file=file_str,
                            line=ln,
                            message=f"Unfinished `{m_name}!()` macro.",
                            suggestion="Complete the implementation before merging.",
                            snippet=lines[ln - 1].strip() if ln <= len(lines) else "",
                        )
                    )
        stack.extend(node.children)

    return findings

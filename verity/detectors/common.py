from __future__ import annotations


def extract_brace_block(source: str, open_brace_idx: int) -> str | None:
    """Extract a balanced `{ ... }` block starting at open_brace_idx, ignoring strings."""
    depth = 0
    in_str: str | None = None
    escaped = False
    for i in range(open_brace_idx, len(source)):
        ch = source[i]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str:
            escaped = True
            continue
        if in_str:
            if ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace_idx : i + 1]
    return None

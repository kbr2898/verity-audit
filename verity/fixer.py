from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_FIXABLE_LINE_RE = re.compile(
    r"^\s*(?:breakpoint\s*\(\s*\)|pdb\.set_trace\s*\(\s*\)|ipdb\.set_trace\s*\(\s*\)|debugger\s*;?)\s*$"
)


@dataclass(frozen=True)
class FixAction:
    file: str
    line: int
    removed_text: str


def apply_safe_fixes(files: list[Path], dry_run: bool = False) -> list[FixAction]:
    """Safely remove standalone debugger leftovers (`breakpoint()`, `debugger;`, etc.)."""
    actions: list[FixAction] = []

    for path in files:
        try:
            original = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        lines = original.splitlines(keepends=True)
        new_lines: list[str] = []
        changed = False

        for idx, line in enumerate(lines, start=1):
            if _FIXABLE_LINE_RE.match(line.rstrip("\r\n")):
                actions.append(FixAction(file=str(path), line=idx, removed_text=line.strip()))
                changed = True
            else:
                new_lines.append(line)

        if changed and not dry_run:
            path.write_text("".join(new_lines), encoding="utf-8")

    return actions

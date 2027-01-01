from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

from verity.models import Finding, Severity


@dataclass(frozen=True)
class CustomRule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: Severity
    message: str
    suggestion: str = "Review and fix this project-specific rule violation."
    file_glob: str = "*"


def run_custom_rules(path: Path, source: str, rules: list[CustomRule]) -> list[Finding]:
    if not rules:
        return []
    findings: list[Finding] = []
    file_str = str(path)
    lines = source.splitlines()
    name = path.name
    posix = path.as_posix()

    for rule in rules:
        if rule.file_glob != "*":
            if not (fnmatch.fnmatch(name, rule.file_glob) or fnmatch.fnmatch(posix, rule.file_glob)):
                continue
        for m in rule.pattern.finditer(source):
            line = source.count("\n", 0, m.start()) + 1
            snippet = lines[line - 1].strip() if 1 <= line <= len(lines) else ""
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    category="custom-rule",
                    file=file_str,
                    line=line,
                    message=rule.message,
                    suggestion=rule.suggestion,
                    snippet=snippet,
                )
            )
    return findings

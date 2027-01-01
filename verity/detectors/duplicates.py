from __future__ import annotations

from collections import defaultdict

from verity.detectors.python_ast import FunctionFingerprint
from verity.models import Finding, Severity


def find_duplicate_functions(fingerprints: list[FunctionFingerprint]) -> list[Finding]:
    by_hash: dict[str, list[FunctionFingerprint]] = defaultdict(list)
    for fp in fingerprints:
        by_hash[fp.ast_hash].append(fp)

    findings: list[Finding] = []
    for ast_hash, group in by_hash.items():
        if len(group) < 2:
            continue
        # Sort deterministically so the first occurrence is the canonical reference
        ordered = sorted(group, key=lambda f: (f.file, f.line))
        canonical = ordered[0]
        for dup in ordered[1:]:
            findings.append(
                Finding(
                    rule_id="duplicate-logic",
                    severity=Severity.WARN,
                    category="code-debt",
                    file=dup.file,
                    line=dup.line,
                    message=(
                        f"Function `{dup.name}` is structurally identical to "
                        f"`{canonical.name}` at {canonical.file}:{canonical.line} "
                        f"({dup.stmt_count} statements/lines, hash {ast_hash})."
                    ),
                    suggestion="Extract or reuse the existing helper instead of duplicating logic.",
                )
            )
    return findings

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from verity.models import Finding


def finding_fingerprint(f: Finding, root: Path) -> str:
    """Create a stable fingerprint for a finding relative to repo root."""
    try:
        rel = Path(f.file).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = Path(f.file).as_posix()
    raw = f"{f.rule_id}|{rel}|{f.snippet or f.message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def save_baseline(path: Path, findings: list[Finding], root: Path) -> int:
    fingerprints = sorted({finding_fingerprint(f, root) for f in findings})
    payload = {
        "version": 1,
        "count": len(fingerprints),
        "fingerprints": fingerprints,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(fingerprints)


def load_baseline(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        fps = data.get("fingerprints", [])
        return {str(x) for x in fps} if isinstance(fps, list) else set()
    except (OSError, json.JSONDecodeError):
        return set()


def filter_baselined(findings: list[Finding], baseline: set[str], root: Path) -> list[Finding]:
    if not baseline:
        return findings
    return [f for f in findings if finding_fingerprint(f, root) not in baseline]

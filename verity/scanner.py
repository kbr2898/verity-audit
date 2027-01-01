from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from verity.config import ScanConfig
from verity.detectors.duplicates import find_duplicate_functions
from verity.detectors.js_ts import analyze_js_ts_file, is_js_test_file
from verity.detectors.multi_lang import (
    GO_EXTS,
    JVM_CS_EXTS,
    OTHER_CODE_EXTS,
    RUST_EXTS,
    analyze_go_file,
    analyze_jvm_cs_file,
    analyze_rust_file,
    scan_universal_rules,
)
from verity.detectors.python_ast import FunctionFingerprint, analyze_python_file, is_test_file
from verity.models import Finding, Severity

PYTHON_EXTS = {".py", ".pyi"}
JS_TS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
SUPPORTED_EXTS = PYTHON_EXTS | JS_TS_EXTS | GO_EXTS | RUST_EXTS | JVM_CS_EXTS | OTHER_CODE_EXTS

_SUPPRESS_RE = re.compile(r"(?:#|//)\s*verity:\s*ignore(?:\[([^\]]+)\])?", re.IGNORECASE)
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_MINIFIED_SUFFIXES = (".min.js", ".min.mjs", ".min.cjs", ".bundle.js")


@dataclass
class ScanResult:
    files_scanned: int
    findings: list[Finding]

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warn_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARN)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)


def _is_excluded(path: Path, root: Path, exclude_globs: list[str]) -> bool:
    if not exclude_globs:
        return False
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(path.name, pat) for pat in exclude_globs)


def _is_supported_source(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower.endswith(_MINIFIED_SUFFIXES):
        return False
    return path.suffix.lower() in SUPPORTED_EXTS


def collect_files(target: Path, config: ScanConfig) -> list[Path]:
    if target.is_file():
        return [target] if _is_supported_source(target) else []

    files: list[Path] = []
    for item in sorted(target.rglob("*")):
        if any(part in config.ignore_dirs for part in item.parts):
            continue
        if item.is_file() and _is_supported_source(item):
            if not _is_excluded(item, target, config.exclude_globs):
                files.append(item)
    return files


def get_git_changed_lines(
    repo_root: Path, staged: bool = False, base: str | None = None
) -> dict[Path, set[int]]:
    """Return mapping of changed file Path -> set of added/modified 1-based line numbers."""
    cmd = ["git", "-C", str(repo_root), "diff", "-U0", "--diff-filter=ACMR"]
    if staged:
        cmd.append("--cached")
    elif base:
        cmd.append(f"{base}...HEAD")
    else:
        cmd.append("HEAD")

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git diff failed")

    changed: dict[Path, set[int]] = {}
    current_file: Path | None = None

    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            rel = line[6:].strip()
            p = (repo_root / rel).resolve()
            if p.is_file() and _is_supported_source(p):
                current_file = p
                changed.setdefault(current_file, set())
            else:
                current_file = None
        elif line.startswith("+++ /dev/null"):
            current_file = None
        elif current_file is not None and line.startswith("@@ "):
            m = _HUNK_RE.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                if count > 0:
                    changed[current_file].update(range(start, start + count))

    return changed


def _is_suppressed(lines: list[str], lineno: int, rule_id: str) -> bool:
    for check_ln in (lineno, lineno - 1):
        if 1 <= check_ln <= len(lines):
            m = _SUPPRESS_RE.search(lines[check_ln - 1])
            if m:
                rules_raw = m.group(1)
                if not rules_raw:
                    return True
                allowed = {r.strip() for r in rules_raw.split(",") if r.strip()}
                if rule_id in allowed:
                    return True
    return False


def scan_files(
    files: list[Path],
    config: ScanConfig | None = None,
    changed_lines: dict[Path, set[int]] | None = None,
) -> ScanResult:
    cfg = config or ScanConfig()
    all_findings: list[Finding] = []
    all_fingerprints: list[FunctionFingerprint] = []
    file_lines_cache: dict[str, list[str]] = {}

    for path in files:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        file_lines_cache[str(path)] = source.splitlines()
        ext = path.suffix.lower()
        if ext in PYTHON_EXTS:
            findings, fps = analyze_python_file(
                path, source, max_mocks_per_test=cfg.max_mocks_per_test
            )
            all_findings.extend(findings)
            all_findings.extend(scan_universal_rules(path, source, is_test=is_test_file(path)))
            all_fingerprints.extend(fps)
        elif ext in JS_TS_EXTS:
            findings, fps = analyze_js_ts_file(
                path, source, max_mocks_per_test=cfg.max_mocks_per_test
            )
            all_findings.extend(findings)
            all_findings.extend(scan_universal_rules(path, source, is_test=is_js_test_file(path)))
            all_fingerprints.extend(fps)
        elif ext in GO_EXTS:
            findings, fps = analyze_go_file(path, source)
            all_findings.extend(findings)
            all_fingerprints.extend(fps)
        elif ext in RUST_EXTS:
            findings, fps = analyze_rust_file(path, source)
            all_findings.extend(findings)
            all_fingerprints.extend(fps)
        elif ext in JVM_CS_EXTS:
            all_findings.extend(analyze_jvm_cs_file(path, source))
        elif ext in OTHER_CODE_EXTS:
            is_t = "test" in path.name.lower() or "spec" in path.name.lower()
            all_findings.extend(scan_universal_rules(path, source, is_test=is_t))

    all_findings.extend(find_duplicate_functions(all_fingerprints))

    filtered: list[Finding] = []
    for f in all_findings:
        if f.rule_id in cfg.ignore_rules:
            continue
        lines = file_lines_cache.get(f.file)
        if lines and _is_suppressed(lines, f.line, f.rule_id):
            continue
        if changed_lines is not None:
            allowed_lines = changed_lines.get(Path(f.file).resolve())
            if allowed_lines is not None and f.line not in allowed_lines:
                continue
        filtered.append(f)

    severity_order = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    filtered.sort(key=lambda f: (severity_order[f.severity], f.file, f.line))

    return ScanResult(files_scanned=len(files), findings=filtered)

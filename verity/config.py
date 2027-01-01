from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from verity.custom_rules import CustomRule
from verity.models import Severity

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback
    try:
        import tomli as tomllib  # type: ignore[import-not-found,no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

DEFAULT_IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "out",
    ".next",
    ".turbo",
    ".cache",
    "coverage",
    "vendor",
    "target",
}


@dataclass
class ScanConfig:
    max_mocks_per_test: int = 3
    ignore_rules: set[str] = field(default_factory=set)
    ignore_dirs: set[str] = field(default_factory=lambda: set(DEFAULT_IGNORE_DIRS))
    exclude_globs: list[str] = field(default_factory=list)
    custom_rules: list[CustomRule] = field(default_factory=list)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)


def _parse_simple_toml(raw: str) -> dict[str, Any]:
    """Minimal Python 3.10 fallback parser for `.verity.toml` when tomllib is unavailable."""
    out: dict[str, Any] = {}
    custom_list: list[dict[str, Any]] = []
    current_custom: dict[str, Any] | None = None
    current_subtable: dict[str, Any] | None = None

    for line in raw.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if stripped == "[[verity.custom_rules]]":
            current_custom = {}
            current_subtable = None
            custom_list.append(current_custom)
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_custom = None
            sec_name = stripped[1:-1].strip()
            if sec_name.startswith("verity."):
                sub_key = sec_name.split(".", 1)[1]
                current_subtable = out.setdefault(sub_key, {})
            else:
                current_subtable = None
            continue
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        try:
            parsed = ast.literal_eval(val)
        except (ValueError, SyntaxError):
            continue
        if current_custom is not None:
            current_custom[key] = parsed
        elif current_subtable is not None:
            current_subtable[key] = parsed
        else:
            out[key] = parsed

    if custom_list:
        out["custom_rules"] = custom_list
    return {"verity": out}


def _build_custom_rules(raw_rules: Any) -> list[CustomRule]:
    if not isinstance(raw_rules, list):
        return []
    compiled: list[CustomRule] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("id", "")).strip()
        pattern_str = str(item.get("pattern", "")).strip()
        message = str(item.get("message", "")).strip()
        if not (rule_id and pattern_str and message):
            continue
        try:
            pattern = re.compile(pattern_str)
        except re.error:
            continue
        sev_raw = str(item.get("severity", "warn")).lower()
        sev = Severity.ERROR if sev_raw == "error" else (Severity.INFO if sev_raw == "info" else Severity.WARN)
        suggestion = str(item.get("suggestion", "Review and fix this project-specific rule violation."))
        file_glob = str(item.get("file_glob", "*"))
        compiled.append(
            CustomRule(
                rule_id=rule_id,
                pattern=pattern,
                severity=sev,
                message=message,
                suggestion=suggestion,
                file_glob=file_glob,
            )
        )
    return compiled


def load_config(start_dir: Path) -> ScanConfig:
    """Load `.verity.toml` from start_dir or its parents if present."""
    cfg = ScanConfig()
    search_dir = start_dir if start_dir.is_dir() else start_dir.parent

    config_path: Path | None = None
    for candidate_dir in [search_dir, *search_dir.parents]:
        candidate = candidate_dir / ".verity.toml"
        if candidate.is_file():
            config_path = candidate
            break

    if config_path is None:
        return cfg

    try:
        raw = config_path.read_text(encoding="utf-8")
        if tomllib is not None:
            data = tomllib.loads(raw)
        else:
            data = _parse_simple_toml(raw)
    except (OSError, ValueError):
        return cfg

    verity_sec = data.get("verity", data)
    if not isinstance(verity_sec, dict):
        return cfg

    if isinstance(verity_sec.get("max_mocks_per_test"), int):
        cfg.max_mocks_per_test = verity_sec["max_mocks_per_test"]
    if isinstance(verity_sec.get("ignore_rules"), list):
        cfg.ignore_rules = {str(r).strip() for r in verity_sec["ignore_rules"] if str(r).strip()}
    if isinstance(verity_sec.get("ignore_dirs"), list):
        cfg.ignore_dirs.update(str(d).strip() for d in verity_sec["ignore_dirs"] if str(d).strip())
    if isinstance(verity_sec.get("exclude"), list):
        cfg.exclude_globs = [str(g).strip() for g in verity_sec["exclude"] if str(g).strip()]
    if isinstance(verity_sec.get("severity_overrides"), dict):
        for k, v in verity_sec["severity_overrides"].items():
            sv = str(v).lower().strip()
            if sv in {"error", "warn", "info"}:
                cfg.severity_overrides[str(k).strip()] = Severity(sv)
    cfg.custom_rules = _build_custom_rules(verity_sec.get("custom_rules"))

    return cfg

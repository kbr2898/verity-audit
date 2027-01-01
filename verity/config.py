from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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


def _parse_simple_toml(raw: str) -> dict[str, Any]:
    """Minimal Python 3.10 fallback parser for `.verity.toml` when tomllib is unavailable."""
    out: dict[str, Any] = {}
    for line in raw.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith("[") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        try:
            out[key] = ast.literal_eval(val)
        except (ValueError, SyntaxError):
            continue
    return {"verity": out}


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

    return cfg

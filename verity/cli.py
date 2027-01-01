from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from verity import __version__
from verity.baseline import load_baseline, save_baseline
from verity.config import load_config
from verity.detectors.treesitter_backend import treesitter_status
from verity.fixer import apply_safe_fixes
from verity.mcp_server import serve_stdio
from verity.reporters import format_html, format_json, format_markdown, format_sarif, format_text
from verity.rules import RULES
from verity.scanner import collect_files, get_git_changed_lines, scan_files

_STARTER_CONFIG = """[verity]
max_mocks_per_test = 3
ignore_rules = []
exclude = []
"""

_AGENT_SNIPPET = """## Verity Quality Gate (For AI Coding Agents)
Before finishing any code or test edit, run:
```bash
verity scan . --diff --fail-on error
```
Fix any `no-assertions`, `tautological-assert`, `weak-assert-only`, `mock-only-test`, `silent-except`, or `hardcoded-secret` findings before reporting completion.

### MCP Server Config (Claude Code, Cursor, Antigravity, Windsurf, Codex)
```json
{
  "mcpServers": {
    "verity": {
      "command": "verity",
      "args": ["mcp"]
    }
  }
}
```
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verity",
        description="Audit repos and git diffs for AI-generated code debt and fake-green tests.",
    )
    parser.add_argument("--version", action="version", version=f"verity {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_p = subparsers.add_parser("scan", help="Scan a path or git diff")
    scan_p.add_argument("path", nargs="?", default=".", help="File or directory to scan (default: .)")
    scan_p.add_argument("--diff", action="store_true", help="Only scan lines changed vs HEAD")
    scan_p.add_argument("--staged", action="store_true", help="Only scan staged git lines")
    scan_p.add_argument("--base", default=None, help="Scan lines changed since <base>...HEAD")
    scan_p.add_argument(
        "--whole-file",
        action="store_true",
        help="With --diff/--staged/--base, report findings across the entire changed file",
    )
    scan_p.add_argument(
        "--baseline",
        default=None,
        help="Path to baseline JSON file; suppresses pre-existing baselined findings",
    )
    scan_p.add_argument(
        "--format",
        choices=["text", "json", "sarif", "html", "markdown"],
        default="text",
        help="Output format",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=["error", "warn", "never"],
        default="error",
        help="Exit non-zero threshold (default: error)",
    )
    scan_p.add_argument(
        "--max-mocks",
        type=int,
        default=None,
        help="Max mocks allowed per test before flagging over-mocking (default: 3)",
    )
    scan_p.add_argument(
        "--ignore",
        default="",
        help="Comma-separated rule IDs to ignore (e.g. stub-implementation,over-mocked-test)",
    )
    scan_p.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="Parallel worker threads for large codebases (default: auto)",
    )
    scan_p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    doc_p = subparsers.add_parser("doctor", help="Check repository setup, config, baseline, and CI readiness")
    doc_p.add_argument("path", nargs="?", default=".", help="Repository path (default: .)")

    base_p = subparsers.add_parser("baseline", help="Snapshot existing findings into .verity-baseline.json")
    base_p.add_argument("path", nargs="?", default=".", help="Directory to baseline (default: .)")
    base_p.add_argument("-o", "--output", default=".verity-baseline.json", help="Output baseline file")

    watch_p = subparsers.add_parser("watch", help="Watch a directory and re-scan modified files live")
    watch_p.add_argument("path", nargs="?", default=".", help="Directory to watch (default: .)")
    watch_p.add_argument("--interval", type=float, default=1.0, help="Poll interval in seconds (default: 1.0)")

    fix_p = subparsers.add_parser("fix", help="Safely remove debugger leftovers (breakpoint(), debugger;)")
    fix_p.add_argument("path", nargs="?", default=".", help="File or directory to fix (default: .)")
    fix_p.add_argument("--dry-run", action="store_true", help="Preview fixes without modifying files")

    init_p = subparsers.add_parser("init", help="Create a starter .verity.toml in the target directory")
    init_p.add_argument("path", nargs="?", default=".", help="Directory to initialize (default: .)")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing .verity.toml")

    rules_p = subparsers.add_parser("rules", help="List all supported Verity rules")
    rules_p.add_argument("--format", choices=["text", "json"], default="text", help="Output format")

    subparsers.add_parser("mcp", help="Start Verity as a stdio MCP server for AI coding agents")

    agent_p = subparsers.add_parser("agent-setup", help="Print or write drop-in AI agent instructions")
    agent_p.add_argument("--write", default=None, help="Directory to write AGENTS.md / .cursorrules into")
    agent_p.add_argument(
        "--target",
        choices=["agents", "cursor", "claude", "all"],
        default="agents",
        help="Which agent instruction file(s) to write with --write",
    )
    return parser


def _write_agent_files(dest_dir: Path, target: str) -> list[Path]:
    mapping = {
        "agents": ["AGENTS.md"],
        "cursor": [".cursorrules"],
        "claude": ["CLAUDE.md"],
        "all": ["AGENTS.md", ".cursorrules", "CLAUDE.md"],
    }
    written: list[Path] = []
    for fname in mapping[target]:
        p = dest_dir / fname
        existing = p.read_text(encoding="utf-8") if p.exists() else ""
        if "Verity Quality Gate" not in existing:
            sep = "\n\n" if existing and not existing.endswith("\n\n") else ""
            p.write_text(existing + sep + _AGENT_SNIPPET, encoding="utf-8")
        written.append(p)
    return written


def _run_watch(target: Path, interval: float) -> int:
    config = load_config(target)
    use_color = sys.stdout.isatty()
    mtimes: dict[Path, float] = {}
    for p in collect_files(target, config):
        try:
            mtimes[p] = p.stat().st_mtime
        except OSError:
            pass

    print(f"Watching {len(mtimes)} file(s) in {target} (Ctrl+C to stop)...")
    try:
        while True:
            time.sleep(interval)
            changed: list[Path] = []
            for p in collect_files(target, config):
                try:
                    mt = p.stat().st_mtime
                except OSError:
                    continue
                if mtimes.get(p) != mt:
                    mtimes[p] = mt
                    changed.append(p)
            if changed:
                res = scan_files(changed, config)
                print(format_text(res, use_color))
    except KeyboardInterrupt:
        return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path does not exist: {target}", file=sys.stderr)
        return 2

    config = load_config(target)
    if args.max_mocks is not None:
        config.max_mocks_per_test = args.max_mocks
    if args.ignore:
        config.ignore_rules.update(r.strip() for r in args.ignore.split(",") if r.strip())

    root_dir = target if target.is_dir() else target.parent
    baseline_set: set[str] | None = None
    if args.baseline:
        bp = Path(args.baseline)
        if not bp.is_absolute():
            bp = root_dir / bp
        baseline_set = load_baseline(bp)

    changed_lines: dict[Path, set[int]] | None = None
    try:
        if args.staged or args.diff or args.base:
            diff_map = get_git_changed_lines(root_dir, staged=args.staged, base=args.base)
            files = sorted(diff_map.keys())
            if not args.whole_file:
                changed_lines = diff_map
        else:
            files = collect_files(target, config)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    result = scan_files(
        files,
        config,
        changed_lines=changed_lines,
        baseline=baseline_set,
        root=root_dir,
        jobs=args.jobs,
    )

    if args.format == "json":
        print(format_json(result))
    elif args.format == "sarif":
        print(format_sarif(result))
    elif args.format == "html":
        print(format_html(result))
    elif args.format == "markdown":
        print(format_markdown(result))
    else:
        use_color = sys.stdout.isatty() and not args.no_color
        print(format_text(result, use_color))

    if args.fail_on == "error" and result.error_count > 0:
        return 1
    if args.fail_on == "warn" and (result.error_count > 0 or result.warn_count > 0):
        return 1
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.is_dir():
        print(f"Error: directory does not exist: {target}", file=sys.stderr)
        return 2
    cfg = load_config(target)
    files = collect_files(target, cfg)
    has_git = (target / ".git").exists()
    has_cfg = (target / ".verity.toml").is_file()
    has_base = (target / ".verity-baseline.json").is_file()
    has_ci = (target / ".github" / "workflows").is_dir()
    has_agents = any((target / f).is_file() for f in ("AGENTS.md", ".cursorrules", "CLAUDE.md"))
    print(f"Verity {__version__} Doctor — {target}")
    print(f"  Git repository : {'yes' if has_git else 'no'}")
    print(f"  .verity.toml   : {'found' if has_cfg else 'not found (run `verity init`)'}")
    print(f"  Baseline file  : {'found' if has_base else 'not found (optional: `verity baseline`)'}")
    print(f"  GitHub CI dir  : {'found' if has_ci else 'not found'}")
    print(f"  Agent guide    : {'found' if has_agents else 'not found (run `verity agent-setup --write .`)'}")
    print(f"  JS/TS parser   : {treesitter_status()}")
    print(f"  Supported files: {len(files)}")
    return 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path does not exist: {target}", file=sys.stderr)
        return 2
    config = load_config(target)
    files = collect_files(target, config)
    result = scan_files(files, config)
    out_path = Path(args.output)
    if not out_path.is_absolute():
        out_path = (target if target.is_dir() else target.parent) / out_path
    count = save_baseline(out_path, result.findings, target if target.is_dir() else target.parent)
    print(f"Saved {count} finding fingerprint(s) to {out_path}")
    return 0


def _cmd_fix(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path does not exist: {target}", file=sys.stderr)
        return 2
    config = load_config(target)
    files = collect_files(target, config)
    actions = apply_safe_fixes(files, dry_run=args.dry_run)
    prefix = "[dry-run] " if args.dry_run else ""
    for act in actions:
        print(f"{prefix}Removed `{act.removed_text}` at {act.file}:{act.line}")
    print(f"{prefix}Fixed {len(actions)} debugger leftover(s) across {len(files)} file(s).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "doctor":
        return _cmd_doctor(args)
    if args.command == "mcp":
        return serve_stdio()
    if args.command == "baseline":
        return _cmd_baseline(args)
    if args.command == "fix":
        return _cmd_fix(args)
    if args.command == "scan":
        return _cmd_scan(args)

    if args.command == "agent-setup":
        if args.write:
            dest = Path(args.write).resolve()
            if not dest.is_dir():
                print(f"Error: directory does not exist: {dest}", file=sys.stderr)
                return 2
            written = _write_agent_files(dest, args.target)
            for p in written:
                print(f"Updated {p}")
            return 0
        print(_AGENT_SNIPPET)
        return 0

    if args.command == "rules":
        if args.format == "json":
            print(json.dumps([r.__dict__ for r in RULES], indent=2))
        else:
            for r in RULES:
                print(f"{r.rule_id:22} [{r.severity:5}] ({r.languages}) - {r.summary}")
        return 0

    if args.command == "init":
        target_dir = Path(args.path).resolve()
        if not target_dir.is_dir():
            print(f"Error: directory does not exist: {target_dir}", file=sys.stderr)
            return 2
        cfg_path = target_dir / ".verity.toml"
        if cfg_path.exists() and not args.force:
            print(f"Already exists: {cfg_path} (use --force to overwrite)")
            return 0
        cfg_path.write_text(_STARTER_CONFIG, encoding="utf-8")
        print(f"Created {cfg_path}")
        return 0

    if args.command == "watch":
        target = Path(args.path).resolve()
        if not target.exists():
            print(f"Error: path does not exist: {target}", file=sys.stderr)
            return 2
        return _run_watch(target, args.interval)

    return 0


if __name__ == "__main__":
    sys.exit(main())

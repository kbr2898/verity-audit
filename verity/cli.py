from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from verity import __version__
from verity.config import load_config
from verity.fixer import apply_safe_fixes
from verity.mcp_server import serve_stdio
from verity.reporters import format_html, format_json, format_sarif, format_text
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
        "--format",
        choices=["text", "json", "sarif", "html"],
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
    scan_p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    fix_p = subparsers.add_parser("fix", help="Safely remove debugger leftovers (breakpoint(), debugger;)")
    fix_p.add_argument("path", nargs="?", default=".", help="File or directory to fix (default: .)")
    fix_p.add_argument("--dry-run", action="store_true", help="Preview fixes without modifying files")

    init_p = subparsers.add_parser("init", help="Create a starter .verity.toml in the target directory")
    init_p.add_argument("path", nargs="?", default=".", help="Directory to initialize (default: .)")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing .verity.toml")

    rules_p = subparsers.add_parser("rules", help="List all supported Verity rules")
    rules_p.add_argument("--format", choices=["text", "json"], default="text", help="Output format")

    subparsers.add_parser("mcp", help="Start Verity as a stdio MCP server for AI coding agents")
    subparsers.add_parser("agent-setup", help="Print drop-in instructions and MCP config for AI agents")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        return serve_stdio()

    if args.command == "agent-setup":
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

    if args.command == "fix":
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

    if args.command == "scan":
        target = Path(args.path).resolve()
        if not target.exists():
            print(f"Error: path does not exist: {target}", file=sys.stderr)
            return 2

        config = load_config(target)
        if args.max_mocks is not None:
            config.max_mocks_per_test = args.max_mocks
        if args.ignore:
            config.ignore_rules.update(r.strip() for r in args.ignore.split(",") if r.strip())

        changed_lines: dict[Path, set[int]] | None = None
        try:
            if args.staged or args.diff or args.base:
                repo_root = target if target.is_dir() else target.parent
                diff_map = get_git_changed_lines(repo_root, staged=args.staged, base=args.base)
                files = sorted(diff_map.keys())
                if not args.whole_file:
                    changed_lines = diff_map
            else:
                files = collect_files(target, config)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        result = scan_files(files, config, changed_lines=changed_lines)

        if args.format == "json":
            print(format_json(result))
        elif args.format == "sarif":
            print(format_sarif(result))
        elif args.format == "html":
            print(format_html(result))
        else:
            use_color = sys.stdout.isatty() and not args.no_color
            print(format_text(result, use_color))

        if args.fail_on == "error" and result.error_count > 0:
            return 1
        if args.fail_on == "warn" and (result.error_count > 0 or result.warn_count > 0):
            return 1
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())

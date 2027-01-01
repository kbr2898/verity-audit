from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from verity import __version__
from verity.config import load_config
from verity.mcp_server import serve_stdio
from verity.models import Severity
from verity.rules import RULES, RULES_BY_ID
from verity.scanner import ScanResult, collect_files, get_git_changed_lines, scan_files

_COLORS = {
    "red": "\033[91m",
    "yellow": "\033[93m",
    "cyan": "\033[96m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def _c(text: str, color: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{_COLORS[color]}{text}{_COLORS['reset']}"


def _format_text(result: ScanResult, use_color: bool) -> str:
    lines: list[str] = []
    if not result.findings:
        lines.append(
            _c(
                f"OK: Scanned {result.files_scanned} file(s) — no fake-green tests or code debt found.",
                "cyan",
                use_color,
            )
        )
        return "\n".join(lines)

    for f in result.findings:
        if f.severity == Severity.ERROR:
            sev_badge = _c("ERROR", "red", use_color)
        elif f.severity == Severity.WARN:
            sev_badge = _c("WARN ", "yellow", use_color)
        else:
            sev_badge = _c("INFO ", "cyan", use_color)

        loc = _c(f"{f.file}:{f.line}", "bold", use_color)
        rule = _c(f"[{f.rule_id}]", "dim", use_color)
        lines.append(f"{sev_badge} {loc} {rule} {f.message}")
        if f.snippet:
            snip = f.snippet if len(f.snippet) <= 140 else f.snippet[:137] + "..."
            lines.append(f"      {_c('|', 'dim', use_color)} {snip}")
        lines.append(f"      {_c('fix:', 'cyan', use_color)} {f.suggestion}")

    lines.append("")
    summary = (
        f"Scanned {result.files_scanned} file(s): "
        f"{result.error_count} error(s), {result.warn_count} warning(s), {result.info_count} info."
    )
    lines.append(_c(summary, "bold", use_color))
    return "\n".join(lines)


def _format_json(result: ScanResult) -> str:
    by_category: dict[str, int] = {}
    for f in result.findings:
        by_category[f.category] = by_category.get(f.category, 0) + 1
    payload = {
        "files_scanned": result.files_scanned,
        "summary": {
            "errors": result.error_count,
            "warnings": result.warn_count,
            "info": result.info_count,
            "by_category": by_category,
        },
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2)


def _format_sarif(result: ScanResult) -> str:
    sarif_level = {
        Severity.ERROR: "error",
        Severity.WARN: "warning",
        Severity.INFO: "note",
    }
    rules_seen: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for f in result.findings:
        if f.rule_id not in rules_seen:
            spec = RULES_BY_ID.get(f.rule_id)
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": spec.summary if spec else f.rule_id},
                "help": {"text": f.suggestion},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": sarif_level[f.severity],
                "message": {"text": f"{f.message} Fix: {f.suggestion}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": Path(f.file).as_posix()},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "verity",
                        "version": __version__,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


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
    scan_p.add_argument("--format", choices=["text", "json", "sarif"], default="text", help="Output format")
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

    init_p = subparsers.add_parser("init", help="Create a starter .verity.toml in the target directory")
    init_p.add_argument("path", nargs="?", default=".", help="Directory to initialize (default: .)")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing .verity.toml")

    rules_p = subparsers.add_parser("rules", help="List all supported Verity rules")
    rules_p.add_argument("--format", choices=["text", "json"], default="text", help="Output format")

    subparsers.add_parser("mcp", help="Start Verity as a stdio MCP server for AI coding agents")
    subparsers.add_parser("agent-setup", help="Print drop-in instructions and MCP config for AI agents")
    return parser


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
            print(_format_json(result))
        elif args.format == "sarif":
            print(_format_sarif(result))
        else:
            use_color = sys.stdout.isatty() and not args.no_color
            print(_format_text(result, use_color))

        if args.fail_on == "error" and result.error_count > 0:
            return 1
        if args.fail_on == "warn" and (result.error_count > 0 or result.warn_count > 0):
            return 1
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())

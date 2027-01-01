from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from verity import __version__
from verity.baseline import save_baseline
from verity.config import load_config
from verity.fixer import apply_safe_fixes
from verity.rules import RULES
from verity.scanner import collect_files, get_git_changed_lines, scan_files

_TOOLS = [
    {
        "name": "verity_scan",
        "description": (
            "Audit a codebase or git diff for AI-generated code debt (silent errors, stubs, "
            "duplicate logic, hardcoded secrets, unreachable code) and fake-green tests "
            "(zero assertions, tautologies, weak-only assertions, mock-only tests, skipped tests)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory or file path to scan (default: .)"},
                "diff": {"type": "boolean", "description": "Only scan lines changed vs HEAD"},
                "staged": {"type": "boolean", "description": "Only scan staged git lines"},
                "base": {"type": "string", "description": "Only scan lines changed vs <base>...HEAD"},
            },
        },
    },
    {
        "name": "verity_init",
        "description": "Create a starter .verity.toml configuration file in a repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory to initialize (default: .)"},
            },
        },
    },
    {
        "name": "verity_list_rules",
        "description": "List all Verity rules, severities, supported languages, and descriptions.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "verity_fix",
        "description": "Safely remove debugger leftovers (breakpoint(), pdb.set_trace(), debugger;).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory or file path (default: .)"},
                "dry_run": {"type": "boolean", "description": "Preview fixes without modifying files"},
            },
        },
    },
    {
        "name": "verity_baseline",
        "description": "Snapshot existing findings into .verity-baseline.json so only new issues fail.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory to baseline (default: .)"},
            },
        },
    },
]


def _run_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "verity_scan":
        target = Path(str(arguments.get("path", "."))).resolve()
        if not target.exists():
            return {"content": [{"type": "text", "text": f"Path not found: {target}"}], "isError": True}

        config = load_config(target)
        staged = bool(arguments.get("staged", False))
        diff = bool(arguments.get("diff", False))
        base = arguments.get("base")
        changed_lines: dict[Path, set[int]] | None = None

        if staged or diff or base:
            repo_root = target if target.is_dir() else target.parent
            diff_map = get_git_changed_lines(repo_root, staged=staged, base=base)
            files = sorted(diff_map.keys())
            changed_lines = diff_map
        else:
            files = collect_files(target, config)

        result = scan_files(files, config, changed_lines=changed_lines)
        payload = {
            "files_scanned": result.files_scanned,
            "summary": {
                "errors": result.error_count,
                "warnings": result.warn_count,
                "info": result.info_count,
            },
            "findings": [f.to_dict() for f in result.findings],
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}

    if name == "verity_init":
        target = Path(str(arguments.get("path", "."))).resolve()
        cfg = target / ".verity.toml"
        if not cfg.exists():
            cfg.write_text("[verity]\nmax_mocks_per_test = 3\nignore_rules = []\nexclude = []\n", encoding="utf-8")
        return {"content": [{"type": "text", "text": f"Initialized {cfg}"}]}

    if name == "verity_list_rules":
        return {"content": [{"type": "text", "text": json.dumps([r.__dict__ for r in RULES], indent=2)}]}

    if name == "verity_fix":
        target = Path(str(arguments.get("path", "."))).resolve()
        dry_run = bool(arguments.get("dry_run", False))
        files = collect_files(target, load_config(target))
        actions = apply_safe_fixes(files, dry_run=dry_run)
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        {"dry_run": dry_run, "fixed_count": len(actions), "actions": [a.__dict__ for a in actions]},
                        indent=2,
                    ),
                }
            ]
        }

    if name == "verity_baseline":
        target = Path(str(arguments.get("path", "."))).resolve()
        cfg = load_config(target)
        res = scan_files(collect_files(target, cfg), cfg)
        root_dir = target if target.is_dir() else target.parent
        out_path = root_dir / ".verity-baseline.json"
        count = save_baseline(out_path, res.findings, root_dir)
        return {"content": [{"type": "text", "text": f"Saved {count} finding fingerprint(s) to {out_path}"}]}

    return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "verity", "version": __version__},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        try:
            res = _run_tool(tool_name, arguments)
        except Exception as exc:  # verity: ignore[silent-except]
            res = {"content": [{"type": "text", "text": f"Tool error: {exc}"}], "isError": True}
        return {"jsonrpc": "2.0", "id": req_id, "result": res}

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0

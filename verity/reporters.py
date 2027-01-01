from __future__ import annotations

import html
import json
from pathlib import Path

from verity import __version__
from verity.models import Severity
from verity.rules import RULES_BY_ID
from verity.scanner import ScanResult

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


def format_text(result: ScanResult, use_color: bool) -> str:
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


def format_json(result: ScanResult) -> str:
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
            "by_language": result.files_by_language,
        },
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2)


def format_sarif(result: ScanResult) -> str:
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


def format_markdown(result: ScanResult) -> str:
    if not result.findings:
        return f"### Verity Audit: Passed\n\nScanned **{result.files_scanned}** file(s) — no fake-green tests or code debt found."
    lines = [
        "### Verity Audit Report",
        "",
        f"Scanned **{result.files_scanned}** file(s): **{result.error_count}** error(s), **{result.warn_count}** warning(s), **{result.info_count}** info.",
        "",
        "| Severity | Rule | Location | Message |",
        "|---|---|---|---|",
    ]
    for f in result.findings:
        loc = f"`{Path(f.file).name}:{f.line}`"
        msg = f.message.replace("|", "\\|")
        lines.append(f"| `{f.severity.value.upper()}` | `{f.rule_id}` | {loc} | {msg} |")
    return "\n".join(lines)


def format_html(result: ScanResult) -> str:
    rows_html: list[str] = []
    for f in result.findings:
        sev = f.severity.value
        rows_html.append(
            f'<tr data-sev="{html.escape(sev)}" data-cat="{html.escape(f.category)}">'
            f'<td><span class="badge {html.escape(sev)}">{html.escape(sev.upper())}</span></td>'
            f'<td><code>{html.escape(f.rule_id)}</code></td>'
            f'<td><code>{html.escape(f.file)}:{f.line}</code></td>'
            f'<td>{html.escape(f.message)}<div class="fix">Fix: {html.escape(f.suggestion)}</div></td>'
            f'</tr>'
        )
    langs = ", ".join(f"{k} ({v})" for k, v in sorted(result.files_by_language.items())) or "None"
    tbody = "\n".join(rows_html) if rows_html else '<tr><td colspan="4" class="empty">No findings detected.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Verity Audit Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 24px; }}
  h1 {{ margin: 0 0 8px; font-size: 22px; }}
  .meta {{ color: #8b949e; margin-bottom: 20px; font-size: 14px; }}
  .cards {{ display: flex; gap: 12px; margin-bottom: 20px; flex-wrap: wrap; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 12px 18px; min-width: 120px; }}
  .card .num {{ font-size: 24px; font-weight: 700; }}
  .err {{ color: #f85149; }} .warn {{ color: #d29922; }} .ok {{ color: #3fb950; }}
  input {{ background: #161b22; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; padding: 8px 12px; width: 320px; margin-bottom: 14px; }}
  table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #21262d; vertical-align: top; font-size: 13px; }}
  th {{ background: #1f242c; color: #8b949e; }}
  .badge {{ padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 700; }}
  .badge.error {{ background: rgba(248,81,73,0.18); color: #f85149; }}
  .badge.warn {{ background: rgba(210,153,34,0.18); color: #d29922; }}
  .badge.info {{ background: rgba(56,139,253,0.18); color: #58a6ff; }}
  .fix {{ color: #8b949e; font-size: 12px; margin-top: 4px; }}
  .empty {{ text-align: center; color: #3fb950; padding: 24px; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
</style>
</head>
<body>
  <h1>Verity Audit Report</h1>
  <div class="meta">Files scanned: {result.files_scanned} &middot; Languages: {html.escape(langs)}</div>
  <div class="cards">
    <div class="card"><div class="num err">{result.error_count}</div><div>Errors</div></div>
    <div class="card"><div class="num warn">{result.warn_count}</div><div>Warnings</div></div>
    <div class="card"><div class="num ok">{result.files_scanned}</div><div>Files Scanned</div></div>
  </div>
  <input id="q" type="text" placeholder="Filter by file, rule, or message..." oninput="filterRows()">
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details</th></tr></thead>
    <tbody id="tb">{tbody}</tbody>
  </table>
<script>
function filterRows() {{
  const q = document.getElementById('q').value.toLowerCase();
  for (const tr of document.querySelectorAll('#tb tr')) {{
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  }}
}}
</script>
</body>
</html>
"""

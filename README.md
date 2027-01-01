# Verity

[![CI](https://github.com/kbr2898/verity-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/kbr2898/verity-audit/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Catch AI-generated code debt and "fake green" tests across any language and AI coding agent before they hit `main`.**

```text
ERROR tests/test_auth.py:14 [no-assertions] Test `test_refresh_token` has zero assertions (fake-green test).
      | def test_refresh_token():
      fix: Add meaningful assertions verifying return values, state changes, or raised exceptions.
ERROR src/api.ts:42 [silent-except] Empty catch block silently swallows errors.
      | } catch (err) {
      fix: Log/handle the error or re-throw it.
WARN  src/billing.py:88 [duplicate-logic] Function `calc_tax` is structurally identical to `compute_tax` at src/utils.py:19.
      | def calc_tax(amount, rate):
      fix: Extract or reuse the existing helper instead of duplicating logic.
```

AI coding assistants (Claude Code, Cursor, Codex, Antigravity, Windsurf, Copilot) make it fast to generate code and tests — and just as fast to introduce silent regressions:
- **Fake-green tests**: tests with zero assertions, tautological asserts (`assert True`), weak existence-only asserts (`assert res is not None`), mock-only tests, swallowed exceptions, skipped tests, or over-mocked tests.
- **AI code debt**: broad `except Exception: pass` / `return None` / empty `catch {}` / empty `if err != nil {}`, duplicate re-implementations of existing helpers, unreachable dead code, stub `NotImplementedError` / `todo!()` / empty `{}` leftovers, mutable default args, hardcoded secrets, and leftover `breakpoint()` / `debugger;`.

Zero external dependencies. Supports **Python, TypeScript/JavaScript, Go, Rust, Java, Kotlin, C#, Ruby, PHP, Swift, Dart, Shell**, plus universal secret/placeholder scanning for C/C++ and Scala.

## Quickstart

```bash
pip install git+https://github.com/kbr2898/verity-audit.git
# Optional tree-sitter AST backend for JS, TS, Go, and Rust:
# pip install "verity-audit[treesitter] @ git+https://github.com/kbr2898/verity-audit.git"
# Or run without installing permanently via uv:
# uvx --from git+https://github.com/kbr2898/verity-audit.git verity scan .

# Create a starter .verity.toml
verity init

# Scan a directory
verity scan .

# Scan only staged git lines (great for pre-commit)
verity scan . --staged

# Scan a PR diff against main, output SARIF for GitHub Code Scanning
verity scan . --base main --format sarif --fail-on warn

# Generate a self-contained HTML audit report or Markdown PR summary
verity scan . --format html > verity-report.html
verity scan . --base main --format markdown

# Safely remove debugger leftovers (breakpoint(), debugger;)
verity fix . --dry-run
verity fix .

# Snapshot legacy debt into a baseline and fail only on NEW issues
verity baseline .
verity scan . --baseline .verity-baseline.json --fail-on error

# Watch directory live while coding or running AI agents
verity watch .

# Check repository readiness, config, baseline, and CI setup
verity doctor .
```

## Use With Any AI Coding Agent (MCP & `AGENTS.md`)

Verity includes a built-in, zero-dependency **MCP stdio server** (`verity mcp`) and an agent instruction generator:

```bash
# Print drop-in AGENTS.md / .cursorrules instructions and MCP config
verity agent-setup

# Or write AGENTS.md, .cursorrules, and CLAUDE.md directly into your repo
verity agent-setup --write . --target all

# Or run the MCP server directly
verity mcp
```

## Configuration (`.verity.toml`)

```toml
[verity]
max_mocks_per_test = 3
ignore_rules = ["stub-implementation"]
exclude = ["scripts/*", "*.generated.ts"]

[[verity.custom_rules]]
id = "no-print-in-prod"
pattern = "\\bprint\\("
severity = "warn"
message = "Use structured logger instead of print()."
file_glob = "src/*.py"
```

Suppress specific lines inline with `# verity: ignore` or `# verity: ignore[silent-except]` (`// verity: ignore` in JS/TS/Go/Rust/Java/C#).

## Rules

| Rule ID | Category | Severity | What it catches |
|---|---|---|---|
| `no-assertions` | fake-green-test | `error` | Test function with 0 assertions (Python, JS/TS, Go, Rust, JVM/C#) |
| `empty-test-file` | fake-green-test | `warn` | Test file contains zero test functions (Python, JS/TS) |
| `tautological-assert` | fake-green-test | `error` | `assert True`, `assert x == x`, `expect(true).toBe(true)` |
| `swallowed-test-error` | fake-green-test | `error` | `try/except: pass` or empty `catch {}` inside a test |
| `weak-assert-only` | fake-green-test | `warn` | Test only checks `is not None` / `toBeDefined()` without value assertions |
| `mock-only-test` | fake-green-test | `warn` | Test only asserts on mock calls without verifying real output/state |
| `over-mocked-test` | fake-green-test | `warn` | Test exceeds `--max-mocks` threshold (default: 3) |
| `skipped-test` | fake-green-test | `warn` | `@pytest.mark.skip`, `it.skip`, `t.Skip()`, `#[ignore]`, `@Disabled` |
| `silent-except` | code-debt | `error` | Broad `except Exception: pass`/`return None`, empty `catch {}`, empty `if err != nil {}` |
| `hardcoded-secret` | code-debt | `error` | Hardcoded AWS keys, GitHub tokens, `sk-...` keys, private keys |
| `debug-leftover` | code-debt | `error` | `breakpoint()`, `pdb.set_trace()`, `debugger;` |
| `duplicate-logic` | code-debt | `warn` | Structurally identical functions (Python, JS/TS, Go, Rust) |
| `stub-implementation` | code-debt | `warn` | `pass`, `...`, `NotImplementedError`, `todo!()`, `TODO: implement`, empty `{}` |
| `mutable-default-arg` | code-debt | `warn` | Python function with mutable default (`[]`, `{}`, `set()`) |
| `unreachable-code` | code-debt | `warn` | Statements after `return`, `raise`/`throw`, `break`, or `continue` (Python, JS/TS) |
| `unused-import` | code-debt | `warn` | Imported symbol is never referenced in the module (Python, JS/TS) |
| `god-function` | code-debt | `warn` | Overly long (>80 statements/lines) or deeply nested (>=6) function |

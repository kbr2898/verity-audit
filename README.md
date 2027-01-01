# Verity

**Catch AI-generated code debt and "fake green" tests across any language and AI coding agent before they hit `main`.**

AI coding assistants (Claude Code, Cursor, Codex, Antigravity, Windsurf, Copilot) make it fast to generate code and tests — and just as fast to introduce silent regressions:
- **Fake-green tests**: tests with zero assertions, tautological asserts (`assert True`), weak existence-only asserts (`assert res is not None`), mock-only tests, swallowed exceptions, skipped tests, or over-mocked tests.
- **AI code debt**: broad `except Exception: pass` / `return None` / empty `catch {}` / empty `if err != nil {}`, duplicate re-implementations of existing helpers, unreachable dead code, stub `NotImplementedError` / `todo!()` / empty `{}` leftovers, mutable default args, hardcoded secrets, and leftover `breakpoint()` / `debugger;`.

Zero external dependencies. Supports **Python, TypeScript/JavaScript, Go, Rust, Java, Kotlin, C#**, plus universal secret/placeholder scanning for C/C++, Ruby, PHP, Swift, Dart, Scala, and Shell.

## Quickstart

```bash
pip install git+https://github.com/kbr2898/verity.git

# Create a starter .verity.toml
verity init

# Scan a directory
verity scan .

# Scan only staged git lines (great for pre-commit)
verity scan . --staged

# Scan a PR diff against main, output SARIF for GitHub Code Scanning
verity scan . --base main --format sarif --fail-on warn
```

## Use With Any AI Coding Agent (MCP & `AGENTS.md`)

Verity includes a built-in, zero-dependency **MCP stdio server** (`verity mcp`) and an agent instruction generator:

```bash
# Print drop-in AGENTS.md / .cursorrules instructions and MCP config
verity agent-setup

# Or run the MCP server directly
verity mcp
```

## Configuration (`.verity.toml`)

```toml
[verity]
max_mocks_per_test = 3
ignore_rules = ["stub-implementation"]
exclude = ["scripts/*", "*.generated.ts"]
```

Suppress specific lines inline with `# verity: ignore` or `# verity: ignore[silent-except]` (`// verity: ignore` in JS/TS/Go/Rust/Java/C#).

## Rules

| Rule ID | Category | Severity | What it catches |
|---|---|---|---|
| `no-assertions` | fake-green-test | `error` | Test function with 0 assertions (Python, JS/TS, Go, Rust, JVM/C#) |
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
| `unreachable-code` | code-debt | `warn` | Statements after `return`, `raise`, `break`, or `continue` |

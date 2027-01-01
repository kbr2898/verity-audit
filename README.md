# Verity

**Catch AI-generated code debt and "fake green" tests before they hit `main`.**

AI coding assistants make it fast to generate code and tests — and just as fast to introduce silent regressions:
- **Fake-green tests**: tests with zero assertions, tautological asserts (`assert True`), weak existence-only asserts (`assert res is not None`), mock-only tests, swallowed exceptions, skipped tests, or over-mocked tests.
- **AI code debt**: broad `except Exception: pass` / empty `catch {}`, duplicate re-implementations of existing helpers (Python & JS/TS), unreachable dead code, stub `NotImplementedError` / empty function leftovers, and leftover `breakpoint()` / `debugger;`.

Zero external dependencies. Runs locally, as a pre-commit hook, or in CI (JSON & SARIF).

## Quickstart

```bash
# Create a starter .verity.toml
verity init

# Scan a directory
python -m verity.cli scan .

# Scan only staged git lines (great for pre-commit)
python -m verity.cli scan . --staged

# Scan a PR diff against main, output SARIF for GitHub Code Scanning
python -m verity.cli scan . --base main --format sarif --fail-on warn
```

## Configuration (`.verity.toml`)

```toml
[verity]
max_mocks_per_test = 3
ignore_rules = ["stub-implementation"]
exclude = ["scripts/*", "*.generated.ts"]
```

You can also suppress specific lines inline with `# verity: ignore` or `# verity: ignore[silent-except]`.

## Rules

| Rule ID | Category | Severity | What it catches |
|---|---|---|---|
| `no-assertions` | fake-green-test | `error` | Test function with 0 assertions |
| `tautological-assert` | fake-green-test | `error` | `assert True`, `assert x == x`, `expect(true).toBe(true)` |
| `swallowed-test-error` | fake-green-test | `error` | `try/except: pass` or empty `catch {}` inside a test |
| `weak-assert-only` | fake-green-test | `warn` | Test only checks `is not None` / `toBeDefined()` without value assertions |
| `mock-only-test` | fake-green-test | `warn` | Test only asserts on mock calls without verifying real output/state |
| `over-mocked-test` | fake-green-test | `warn` | Test exceeds `--max-mocks` threshold (default: 3) |
| `skipped-test` | fake-green-test | `warn` | `@pytest.mark.skip`, `pytest.skip()`, `it.skip`, `xit` |
| `silent-except` | code-debt | `error` | Broad `except Exception: pass` / `return None`/`[]` or empty `catch {}` |
| `mutable-default-arg` | code-debt | `warn` | Python function with mutable default (`[]`, `{}`, `set()`) |
| `debug-leftover` | code-debt | `error` | `breakpoint()`, `pdb.set_trace()`, `debugger;` |
| `duplicate-logic` | code-debt | `warn` | Structurally identical functions (Python AST & JS/TS normalized hash) |
| `stub-implementation` | code-debt | `warn` | Functions with only `pass`, `...`, `NotImplementedError`, or empty `{}` |
| `unreachable-code` | code-debt | `warn` | Statements after `return`, `raise`, `break`, or `continue` |

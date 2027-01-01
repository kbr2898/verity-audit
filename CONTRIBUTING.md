# Contributing to Verity

Thanks for helping make **Verity** better at catching AI-generated code debt and fake-green tests!

## Local Setup

Verity has **zero external runtime dependencies** (Python 3.10+ only).

```bash
git clone https://github.com/kbr2898/verity-audit.git
cd verity-audit
pip install -e .
python -m unittest discover -s tests -v
```

## Project Layout

- `verity/cli.py` — CLI argument parsing and Text/JSON/SARIF formatters
- `verity/config.py` — `.verity.toml` loader and default ignore directories
- `verity/scanner.py` — File collection, git diff hunk-line filtering, inline `# verity: ignore` suppressions
- `verity/detectors/python_ast.py` — Python AST rules and function fingerprinting
- `verity/detectors/js_ts.py` — JS/TS structural rules and function fingerprinting
- `verity/detectors/duplicates.py` — Cross-file duplicate function detection
- `tests/test_verity.py` — Unit and integration tests

## Adding a New Rule

1. **Pick a clear `rule_id`** (kebab-case, e.g., `empty-mock-assert`) and decide its `Severity` (`ERROR` or `WARN`) and `category` (`"fake-green-test"` or `"code-debt"`).
2. **Implement the detector** in `verity/detectors/python_ast.py` and/or `verity/detectors/js_ts.py` returning a `Finding` with an actionable `suggestion`.
3. **Add tests** in `tests/test_verity.py` covering both a positive match and a clean negative case (to avoid false positives).
4. **Document the rule** in `README.md`.
5. **Run all checks** before opening your PR:

```bash
python -m unittest discover -s tests -v
python -m verity.cli scan . --fail-on warn
```

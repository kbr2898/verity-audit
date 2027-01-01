from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    category: str
    severity: str
    languages: str
    summary: str


RULES: list[RuleSpec] = [
    RuleSpec("no-assertions", "fake-green-test", "error", "Python, JS/TS, Go, Rust, JVM/C#", "Test function has zero assertions."),
    RuleSpec("empty-test-file", "fake-green-test", "warn", "Python, JS/TS", "Test file contains zero test functions."),
    RuleSpec("tautological-assert", "fake-green-test", "error", "Python, JS/TS", "Assertion always evaluates to true (e.g. `assert True`, `assert x == x`)."),
    RuleSpec("swallowed-test-error", "fake-green-test", "error", "Python, JS/TS, JVM/C#", "Test catches and swallows exceptions without failing."),
    RuleSpec("weak-assert-only", "fake-green-test", "warn", "Python, JS/TS", "Test only checks existence/truthiness (`is not None`, `toBeDefined()`)."),
    RuleSpec("mock-only-test", "fake-green-test", "warn", "Python", "Test only asserts on mock calls without verifying real output/state."),
    RuleSpec("over-mocked-test", "fake-green-test", "warn", "Python, JS/TS", "Test exceeds `--max-mocks` threshold."),
    RuleSpec("skipped-test", "fake-green-test", "warn", "Python, JS/TS, Go, Rust, JVM/C#", "Test is skipped or disabled (`@pytest.mark.skip`, `it.skip`, `t.Skip()`, `#[ignore]`, `@Disabled`)."),
    RuleSpec("silent-except", "code-debt", "error", "Python, JS/TS, Go, JVM/C#", "Broad exception/error handler silently swallows errors."),
    RuleSpec("hardcoded-secret", "code-debt", "error", "All", "Hardcoded API key, token, or private key detected."),
    RuleSpec("debug-leftover", "code-debt", "error", "Python, JS/TS", "Debugger statement (`breakpoint()`, `debugger;`) left in code."),
    RuleSpec("duplicate-logic", "code-debt", "warn", "Python, JS/TS, Go, Rust", "Structurally identical function duplicated across the codebase."),
    RuleSpec("stub-implementation", "code-debt", "warn", "All", "Unfinished stub (`pass`, `...`, `NotImplementedError`, `todo!()`, `TODO: implement`, empty `{}`)."),
    RuleSpec("mutable-default-arg", "code-debt", "warn", "Python", "Function uses a mutable default argument (`[]`, `{}`, `set()`)."),
    RuleSpec("unreachable-code", "code-debt", "warn", "Python, JS/TS", "Dead statement after `return`, `raise`/`throw`, `break`, or `continue`."),
    RuleSpec("unused-import", "code-debt", "warn", "Python, JS/TS", "Imported symbol is never referenced in the module."),
    RuleSpec("god-function", "code-debt", "warn", "Python, JS/TS, Go, Rust", "Overly long (>80 statements/lines) or deeply nested (>=6) function."),
]

RULES_BY_ID: dict[str, RuleSpec] = {r.rule_id: r for r in RULES}

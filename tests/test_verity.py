from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from verity.cli import main
from verity.config import ScanConfig, load_config
from verity.detectors.js_ts import analyze_js_ts_file
from verity.detectors.python_ast import analyze_python_file
from verity.scanner import scan_files


class TestPythonDetectors(unittest.TestCase):
    def test_catches_fake_green_python_tests(self) -> None:
        code = '''
import pytest
from unittest.mock import MagicMock

def test_no_assertions():
    x = 1 + 2
    print(x)

def test_tautology():
    val = 42
    assert True
    assert val == val

def test_weak_only():
    res = {"ok": True}
    assert res is not None

def test_mock_only():
    svc = MagicMock()
    svc.run()
    svc.run.assert_called_once()

def test_swallowed_error():
    try:
        1 / 0
    except Exception:
        pass
    assert 1 == 2

@pytest.mark.skip(reason="broken")
def test_skipped():
    assert 1 == 2

def test_over_mocked():
    a = MagicMock()
    b = MagicMock()
    c = MagicMock()
    d = MagicMock()
    assert a.value == 1
'''
        findings, _ = analyze_python_file(Path("tests/test_sample.py"), code, max_mocks_per_test=3)
        rules = {f.rule_id for f in findings}
        self.assertIn("no-assertions", rules)
        self.assertIn("tautological-assert", rules)
        self.assertIn("weak-assert-only", rules)
        self.assertIn("mock-only-test", rules)
        self.assertIn("swallowed-test-error", rules)
        self.assertIn("skipped-test", rules)
        self.assertIn("over-mocked-test", rules)

    def test_clean_python_test_has_zero_findings(self) -> None:
        code = '''
def add(a, b):
    return a + b

def test_add_works():
    result = add(2, 3)
    assert result == 5
'''
        findings, _ = analyze_python_file(Path("tests/test_clean.py"), code)
        self.assertEqual(findings, [])

    def test_catches_python_code_debt(self) -> None:
        code = '''
def risky():
    try:
        do_thing()
    except Exception:
        pass

def risky_return():
    try:
        return load_items()
    except Exception:
        return []

def bad_default(items=[]):
    items.append(1)
    return items

def stubby():
    raise NotImplementedError("todo")

def dead_code(x):
    return x + 1
    y = x + 2
    return y

def debugging():
    breakpoint()
    return 1
'''
        findings, _ = analyze_python_file(Path("src/app.py"), code)
        rules = {f.rule_id for f in findings}
        silent_lines = [f.line for f in findings if f.rule_id == "silent-except"]
        self.assertEqual(len(silent_lines), 2)
        self.assertIn("mutable-default-arg", rules)
        self.assertIn("stub-implementation", rules)
        self.assertIn("unreachable-code", rules)
        self.assertIn("debug-leftover", rules)


class TestJsTsDetectors(unittest.TestCase):
    def test_catches_js_fake_green_and_debt(self) -> None:
        code = '''
it("does nothing", () => {
  const x = 1 + 1;
});

test("tautology", () => {
  expect(true).toBe(true);
});

test("weak only", () => {
  const res = getData();
  expect(res).toBeDefined();
});

it.skip("skipped", () => {
  expect(1).toBe(2);
});

function broken() {
  try {
    run();
  } catch (err) {
    // ignore
  }
  debugger;
}
'''
        findings, _ = analyze_js_ts_file(Path("src/app.test.ts"), code)
        rules = {f.rule_id for f in findings}
        self.assertIn("no-assertions", rules)
        self.assertIn("tautological-assert", rules)
        self.assertIn("weak-assert-only", rules)
        self.assertIn("skipped-test", rules)
        self.assertIn("swallowed-test-error", rules)
        self.assertIn("debug-leftover", rules)

    def test_catches_js_empty_stub_and_duplicates(self) -> None:
        ts_a = '''
export function emptyStub() {
  // nothing here
}

export function calcDiscount(price, rate) {
  const clean = Math.max(0, price);
  const fee = clean * rate;
  const total = clean - fee;
  if (total < 0) return 0;
  return total;
}
'''
        ts_b = '''
export function computeFee(amount, pct) {
  const base = Math.max(0, amount);
  const delta = base * pct;
  const finalVal = base - delta;
  if (finalVal < 0) return 0;
  return finalVal;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "a.ts"
            p2 = Path(tmp) / "b.ts"
            p1.write_text(ts_a, encoding="utf-8")
            p2.write_text(ts_b, encoding="utf-8")
            result = scan_files([p1, p2], ScanConfig())
            rules = {f.rule_id for f in result.findings}
            self.assertIn("stub-implementation", rules)
            self.assertIn("duplicate-logic", rules)


class TestConfigSuppressionAndSarif(unittest.TestCase):
    def test_inline_suppression_and_hunk_filtering(self) -> None:
        code = '''
def a():
    try:
        work()
    except Exception:  # verity: ignore[silent-except]
        pass

def b():
    try:
        other()
    except Exception:
        pass
'''
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mod.py"
            p.write_text(code, encoding="utf-8")
            # Full scan: line 5 suppressed, line 11 reported
            res_full = scan_files([p], ScanConfig())
            self.assertEqual([f.line for f in res_full.findings], [11])

            # Hunk filter excluding line 11 -> 0 findings
            res_hunk = scan_files([p], ScanConfig(), changed_lines={p.resolve(): {2, 3}})
            self.assertEqual(res_hunk.findings, [])

    def test_toml_config_and_sarif_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".verity.toml").write_text(
                '[verity]\nmax_mocks_per_test = 5\nignore_rules = ["stub-implementation"]\n',
                encoding="utf-8",
            )
            cfg = load_config(root)
            self.assertEqual(cfg.max_mocks_per_test, 5)
            self.assertIn("stub-implementation", cfg.ignore_rules)

            bad = root / "test_bad.py"
            bad.write_text("def test_empty():\n    x = 1\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = main(["scan", str(root), "--format", "sarif", "--fail-on", "error"])
            self.assertEqual(exit_code, 1)
            sarif = json.loads(buf.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "no-assertions")

    def test_skips_vendor_and_minified_files(self) -> None:
        from verity.scanner import collect_files

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "vendor" / "lib").mkdir(parents=True)
            (root / "vendor" / "lib" / "pkg.js").write_text("try{}catch(e){}", encoding="utf-8")
            (root / "app.min.js").write_text("try{}catch(e){}", encoding="utf-8")
            (root / "app.js").write_text("export const x = 1;\n", encoding="utf-8")
            collected = collect_files(root, ScanConfig())
            self.assertEqual([p.name for p in collected], ["app.js"])

    def test_init_creates_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["init", tmp])
            self.assertEqual(rc, 0)
            self.assertTrue((Path(tmp) / ".verity.toml").is_file())


class TestMultiLanguageAndMCP(unittest.TestCase):
    def test_go_rust_jvm_and_secrets(self) -> None:
        go_test = '''
package main
import "testing"

func TestEmpty(t *testing.T) {
    x := 1 + 1
    _ = x
}

func TestSkipped(t *testing.T) {
    t.Skip("later")
}
'''
        go_src = '''
package main
func Run() {
    if err != nil {
    }
    panic("not implemented")
}
'''
        rust_src = '''
#[test]
fn empty_rust_test() {
    let x = 1;
}

#[test]
#[ignore]
fn ignored_rust_test() {
    assert_eq!(1, 1);
}

pub fn unfin() {
    todo!();
}
'''
        java_test = '''
public class AppTest {
    @Disabled
    @Test
    public void testNothing() {
        int x = 1;
    }
}
'''
        py_secret = 'API_KEY = "AKIA1234567890ABCDEF"\n'

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = []
            for name, content in [
                ("main_test.go", go_test),
                ("main.go", go_src),
                ("lib.rs", rust_src),
                ("AppTest.java", java_test),
                ("config.py", py_secret),
            ]:
                p = root / name
                p.write_text(content, encoding="utf-8")
                files.append(p)

            result = scan_files(files, ScanConfig())
            rules = {f.rule_id for f in result.findings}
            self.assertIn("no-assertions", rules)
            self.assertIn("skipped-test", rules)
            self.assertIn("silent-except", rules)
            self.assertIn("stub-implementation", rules)
            self.assertIn("hardcoded-secret", rules)

    def test_mcp_server_rpc(self) -> None:
        from verity.mcp_server import handle_rpc_request

        init_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertIsNotNone(init_resp)
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "verity")

        list_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertIn("verity_scan", tool_names)
        self.assertIn("verity_list_rules", tool_names)

        rules_resp = handle_rpc_request(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "verity_list_rules", "arguments": {}}}
        )
        rules_json = json.loads(rules_resp["result"]["content"][0]["text"])
        self.assertGreaterEqual(len(rules_json), 14)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["rules", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), len(rules_json))

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test_bad.py"
            p.write_text("def test_x():\n    pass\n", encoding="utf-8")
            call_resp = handle_rpc_request(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "verity_scan", "arguments": {"path": tmp}},
                }
            )
            data = json.loads(call_resp["result"]["content"][0]["text"])
            self.assertEqual(data["summary"]["errors"], 1)

            json_buf = io.StringIO()
            with redirect_stdout(json_buf):
                main(["scan", tmp, "--format", "json", "--fail-on", "never"])
            cli_data = json.loads(json_buf.getvalue())
            self.assertEqual(cli_data["summary"]["by_category"]["fake-green-test"], 1)
            self.assertEqual(cli_data["summary"]["by_language"]["Python"], 1)

    def test_v02_languages_custom_rules_fix_and_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".verity.toml").write_text(
                '[verity]\n'
                '[[verity.custom_rules]]\n'
                'id = "no-print-prod"\n'
                'pattern = "\\\\bprint\\\\("\n'
                'severity = "warn"\n'
                'message = "Avoid print() in prod"\n'
                'file_glob = "*.py"\n',
                encoding="utf-8",
            )
            (root / "app.py").write_text("def run():\n    breakpoint()\n    print('hi')\n", encoding="utf-8")
            (root / "spec.rb").write_text("def f\n  begin\n    x\n  rescue\n  end\nend\n", encoding="utf-8")
            (root / "App.php").write_text("<?php\ntry { a(); } catch (Exception $e) {}\n", encoding="utf-8")
            (root / "App.swift").write_text('func f() { fatalError("not implemented") }\n', encoding="utf-8")
            (root / "main.dart").write_text("void f() { throw UnimplementedError(); }\n", encoding="utf-8")
            (root / "deploy.sh").write_text("#!/bin/bash\nset -x\necho ok\n", encoding="utf-8")

            # HTML report
            html_buf = io.StringIO()
            with redirect_stdout(html_buf):
                main(["scan", str(root), "--format", "html", "--fail-on", "never"])
            self.assertIn("Verity Audit Report", html_buf.getvalue())
            self.assertIn("no-print-prod", html_buf.getvalue())

            # Dry-run fix keeps breakpoint()
            dry_buf = io.StringIO()
            with redirect_stdout(dry_buf):
                main(["fix", str(root), "--dry-run"])
            self.assertIn("breakpoint()", (root / "app.py").read_text(encoding="utf-8"))

            # Real fix removes breakpoint()
            fix_buf = io.StringIO()
            with redirect_stdout(fix_buf):
                main(["fix", str(root)])
            self.assertNotIn("breakpoint()", (root / "app.py").read_text(encoding="utf-8"))

    def test_v03_baseline_severity_overrides_empty_test_and_agent_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".verity.toml").write_text(
                '[verity]\n[verity.severity_overrides]\nstub-implementation = "error"\n',
                encoding="utf-8",
            )
            (root / "test_empty_only.py").write_text("# no tests yet\nx = 1\n", encoding="utf-8")
            (root / "empty.test.ts").write_text("const helper = () => 1;\n", encoding="utf-8")
            (root / "stub.py").write_text("def todo():\n    pass\n", encoding="utf-8")

            # Severity override promotes stub-implementation to error -> exit 1
            rc = main(["scan", str(root), "--fail-on", "error"])
            self.assertEqual(rc, 1)

            # Save baseline
            b_buf = io.StringIO()
            with redirect_stdout(b_buf):
                b_rc = main(["baseline", str(root)])
            self.assertEqual(b_rc, 0)
            self.assertTrue((root / ".verity-baseline.json").is_file())

            # Scan with baseline -> 0 new findings -> exit 0
            rc_clean = main(["scan", str(root), "--baseline", ".verity-baseline.json", "--fail-on", "warn"])
            self.assertEqual(rc_clean, 0)

            # Add new debt -> caught despite baseline
            (root / "new_bad.py").write_text("def x():\n    breakpoint()\n", encoding="utf-8")
            rc_new = main(["scan", str(root), "--baseline", ".verity-baseline.json", "--fail-on", "error"])
            self.assertEqual(rc_new, 1)

            # agent-setup --write
            a_buf = io.StringIO()
            with redirect_stdout(a_buf):
                a_rc = main(["agent-setup", "--write", str(root), "--target", "all"])
            self.assertEqual(a_rc, 0)
            self.assertTrue((root / "AGENTS.md").is_file())
            self.assertTrue((root / ".cursorrules").is_file())
            self.assertTrue((root / "CLAUDE.md").is_file())

    def test_v04_unused_import_god_function_markdown_and_mcp_tools(self) -> None:
        from verity.mcp_server import handle_rpc_request

        code = '''
import os
import sys

def deep_nested(x):
    if x > 0:
        if x > 1:
            if x > 2:
                if x > 3:
                    if x > 4:
                        if x > 5:
                            return sys.version
    return "0"
'''
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / "complex.py"
            p.write_text(code, encoding="utf-8")

            md_buf = io.StringIO()
            with redirect_stdout(md_buf):
                main(["scan", str(root), "--format", "markdown", "--fail-on", "never"])
            md = md_buf.getvalue()
            self.assertIn("unused-import", md)
            self.assertIn("god-function", md)

            # MCP verity_fix & verity_baseline
            (root / "dbg.py").write_text("def d():\n    breakpoint()\n", encoding="utf-8")
            fix_resp = handle_rpc_request(
                {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "verity_fix", "arguments": {"path": str(root)}}}
            )
            fix_data = json.loads(fix_resp["result"]["content"][0]["text"])
            self.assertEqual(fix_data["fixed_count"], 1)

            base_resp = handle_rpc_request(
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "verity_baseline", "arguments": {"path": str(root)}}}
            )
            self.assertIn("Saved", base_resp["result"]["content"][0]["text"])

    def test_v05_parallel_scan_doctor_and_js_god_function(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Create 10 files to trigger ThreadPoolExecutor path
            for i in range(9):
                (root / f"mod_{i}.py").write_text(f"def fn_{i}(x):\n    return x + {i}\n", encoding="utf-8")
            long_js = "export function huge() {\n" + "".join(f"  const v{i} = {i};\n" for i in range(85)) + "  return v0;\n}\n"
            (root / "huge.ts").write_text(long_js, encoding="utf-8")

            j_buf = io.StringIO()
            with redirect_stdout(j_buf):
                rc = main(["scan", str(root), "--jobs", "4", "--format", "json", "--fail-on", "warn"])
            self.assertEqual(rc, 1)
            data = json.loads(j_buf.getvalue())
            self.assertEqual(data["files_scanned"], 10)
            self.assertEqual(data["findings"][0]["rule_id"], "god-function")

            d_buf = io.StringIO()
            with redirect_stdout(d_buf):
                d_rc = main(["doctor", str(root)])
            self.assertEqual(d_rc, 0)
            self.assertIn("Supported files: 10", d_buf.getvalue())

    def test_v06_js_ts_unused_import_and_unreachable_code(self) -> None:
        tsx_code = '''
import React from "react";
import { useState, useEffect as unusedEffect } from "react";
import unusedDefault from "./helper";

export function Widget() {
  const [count, setCount] = useState(0);
  return count;
  const dead = 123;
}
'''
        findings, _ = analyze_js_ts_file(Path("src/Widget.tsx"), tsx_code)
        rules = [f.rule_id for f in findings]
        self.assertEqual(rules.count("unused-import"), 2)  # unusedEffect & unusedDefault (React exempt)
        self.assertIn("unreachable-code", rules)

    def test_v07_treesitter_fallback_and_doctor_output(self) -> None:
        from verity.detectors.treesitter_backend import (
            HAS_TREESITTER,
            analyze_go_with_treesitter,
            analyze_js_with_treesitter,
            analyze_rust_with_treesitter,
            treesitter_status,
        )

        status = treesitter_status()
        res_js = analyze_js_with_treesitter(Path("app.ts"), "const x: number = 1;\n")
        res_go = analyze_go_with_treesitter(Path("main.go"), "package main\nfunc f() {}\n")
        res_rs = analyze_rust_with_treesitter(Path("lib.rs"), "pub fn f() { todo!(); }\n")
        if HAS_TREESITTER:
            self.assertIn("available", status)
        else:
            self.assertEqual(status, "fallback (zero-dep regex/brace)")
            self.assertIsNone(res_js)
            self.assertIsNone(res_go)
            self.assertIsNone(res_rs)


if __name__ == "__main__":
    unittest.main()

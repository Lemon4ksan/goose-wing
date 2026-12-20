#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Self-tests for scripts/check_module_isolation.py."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_module_isolation as cmi


def _write(base: Path, rel: str, text: str) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class TestModuleIsolation(unittest.TestCase):
    def _make_pkg(self, root: Path, readme: str, files: dict[str, str]) -> None:
        _write(root, "pkg/README.md", readme)
        for rel, content in files.items():
            _write(root, rel, content)

    def test_strip_comments_and_literals_preserves_lines(self) -> None:
        src = (
            "// secret_helper()\n"
            "/* block secret_helper()\n"
            "   still comment secret_helper() */\n"
            'let a = "secret_helper() // not comment";\n'
            "let b = 'x'; let c = '\\'';\n"
            "let url = \"http://secret_helper()\";\n"
            "real_call();\n"
        )
        stripped = cmi.strip_comments_and_literals(src)
        self.assertEqual(src.count("\n"), stripped.count("\n"))
        self.assertNotIn("secret_helper", stripped)
        self.assertIn("real_call()", stripped)
        self.assertEqual(stripped.splitlines()[6], "real_call();")

    def test_comment_and_string_calls_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_pkg(
                root,
                "# pkg\n\n## Public API\n\n| Function | File | Description |\n| :--- | :--- | :--- |\n| `pub_fn` | `a.goose` | Public entry |\n",
                {
                    "pkg/a.goose": (
                        "// === Diagram ===\n"
                        "// Usage: pub_fn()\n"
                        "fn pub_fn() { priv_fn(); }\n"
                        "fn priv_fn() {}\n"
                    ),
                    "pkg/b.goose": (
                        "// Module map: b\n"
                        "// Usage: use_pub()\n"
                        "fn use_pub() {\n"
                        "    // priv_fn();\n"
                        "    /* priv_fn(); */\n"
                        '    let s = "priv_fn()";\n'
                        "    pub_fn();\n"
                        "}\n"
                    ),
                },
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc = cmi.main(["--root", str(root), "--pkg", "pkg", "--require-usage"])
            self.assertEqual(rc, 0)

    def test_undeclared_cross_file_call_fails_with_exact_location(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_pkg(
                root,
                "# pkg\n\n## Public API\n\n| Function | File | Description |\n| :--- | :--- | :--- |\n| `pub_fn` | `a.goose` | Public entry mentioning `priv_fn` |\n",
                {
                    "pkg/a.goose": (
                        "// === A ===\n"
                        "// Usage: pub_fn()\n"
                        "fn pub_fn() {}\n"
                        "fn priv_fn() {}\n"
                    ),
                    "pkg/b.goose": (
                        "// === B ===\n"
                        "// Usage: run()\n"
                        "fn run() {\n"
                        "    pub_fn();\n"
                        "    priv_fn();\n"
                        "}\n"
                    ),
                },
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cmi.main(["--root", str(root), "--pkg", "pkg"])
            self.assertEqual(rc, 1)
            self.assertIn("pkg/b.goose:5 -> pkg/a.goose:priv_fn", stdout.getvalue())
            self.assertIn("[ISOLATION FAILED]", stderr.getvalue())

    def test_missing_usage_warns_by_default_and_fails_when_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_pkg(
                root,
                "# pkg\n\n## Public API\n\n| Function | File | Description |\n| :--- | :--- | :--- |\n| `pub_fn` | `a.goose` | Entry |\n",
                {
                    "pkg/a.goose": (
                        "// === A ===\n"
                        "fn pub_fn() {}\n"
                    ),
                },
            )
            out_warn = io.StringIO()
            with contextlib.redirect_stdout(out_warn):
                rc_warn = cmi.main(["--root", str(root), "--pkg", "pkg"])
            self.assertEqual(rc_warn, 0)
            self.assertIn("[WARN] Missing '// Usage:'", out_warn.getvalue())

            out_strict = io.StringIO()
            err_strict = io.StringIO()
            with contextlib.redirect_stdout(out_strict), contextlib.redirect_stderr(err_strict):
                rc_strict = cmi.main(["--root", str(root), "--pkg", "pkg", "--require-usage"])
            self.assertEqual(rc_strict, 1)
            self.assertIn("[ERROR] Missing '// Usage:'", out_strict.getvalue())

    def test_missing_diagram_always_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_pkg(
                root,
                "# pkg\n\n## Public API\n\n| Function | File |\n| :--- | :--- |\n| `pub_fn` | `a.goose` |\n",
                {
                    "pkg/a.goose": "// Usage: pub_fn()\nfn pub_fn() {}\n",
                },
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cmi.main(["--root", str(root), "--pkg", "pkg"])
            self.assertEqual(rc, 1)
            self.assertIn("Missing top-of-file diagram", stdout.getvalue())

    def test_fenced_and_exports_table_readme_and_stale_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            readme = (
                "# pkg\n\n"
                "## Public API\n\n"
                "| File | Public functions |\n"
                "| :--- | :--- |\n"
                "| `a.goose` | `alpha`, `ghost` |\n\n"
                "```goose\n"
                "fn beta(x: i64) -> i64;\n"
                "```\n"
            )
            self._make_pkg(
                root,
                readme,
                {
                    "pkg/a.goose": "// Module map: a\n// Usage: alpha()\nfn alpha() {}\nfn beta(x: i64) -> i64 { return x; }\n",
                },
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(["--root", str(root), "--pkg", "pkg", "--json"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["schema_version"], 1)
            self.assertFalse(payload["ok"])
            pkg = payload["packages"][0]
            self.assertEqual(pkg["declared_public_fns"], ["alpha", "beta", "ghost"])
            self.assertEqual(len(pkg["stale_declared_fns"]), 1)
            self.assertIn("ghost", pkg["stale_declared_fns"][0])

    def test_check_tests_distinguishes_shipping_vs_test_calls_and_json_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_pkg(
                root,
                "# pkg\n\n## Public API\n\n| Function | File | Description |\n| :--- | :--- | :--- |\n| `pub_fn` | `a.goose` | Public |\n",
                {
                    "pkg/a.goose": (
                        "// === A ===\n"
                        "// Usage: pub_fn()\n"
                        "fn pub_fn() { priv_fn(); }\n"
                        "fn priv_fn() {}\n"
                    ),
                    "tests/t.goose": (
                        'import wing_pkg from "..";\n'
                        "fn main() {\n"
                        "    pub_fn();\n"
                        "    priv_fn();\n"
                        "}\n"
                    ),
                },
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(["--root", str(root), "--pkg", "pkg", "--check-tests", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["schema_version"], 1)
            self.assertTrue(payload["ok"])
            self.assertFalse(payload["require_usage"])
            pkg = payload["packages"][0]
            self.assertEqual(pkg["shipping_violations"], [])
            self.assertEqual(pkg["test_calls"]["declared_count"], 1)
            self.assertEqual(
                pkg["test_calls"]["undeclared"],
                [{"caller": "tests/t.goose", "line": 4, "def_file": "pkg/a.goose", "fn": "priv_fn"}],
            )

    def test_standalone_files_flag_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "core/time/ok.goose", "// === OK ===\n// Usage: f()\nfn f() {}\n")
            _write(root, "core/time/nousage.goose", "// === NO ===\nfn g() {}\n")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(
                    [
                        "--root",
                        str(root),
                        "--files",
                        "core/time/ok.goose",
                        "core/time/nousage.goose",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["packages"], [])
            self.assertEqual(len(data["files"]["checked"]), 2)

            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cmi.main(
                    [
                        "--root",
                        str(root),
                        "--files",
                        "core/time/ok.goose",
                        "core/time/missing.goose",
                        "--json",
                    ]
                )
            self.assertEqual(rc2, 1)
            data2 = json.loads(buf2.getvalue())
            self.assertEqual(data2["files"]["missing_files"], ["core/time/missing.goose"])

    def test_usage_past_line_80_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            padding = "\n" * 80
            self._make_pkg(
                root,
                "# pkg\n\n## Public API\n\n| Function | File |\n| :--- | :--- |\n| `pub_fn` | `a.goose` |\n",
                {"pkg/a.goose": f"// === A ==={padding}// Usage: pub_fn()\nfn pub_fn() {{}}\n"},
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(["--root", str(root), "--pkg", "pkg", "--strict-usage", "--json"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["packages"][0]["docs"]["missing_usage"], ["pkg/a.goose"])

    def test_files_rejects_undeclared_cross_file_call_from_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(
                root,
                "core/README.md",
                (
                    "# core\n\n## Public API\n\n"
                    "```goose\n"
                    "// core/time/gcra.goose\n"
                    "fn gcra_pub() -> bool\n"
                    "```\n"
                ),
            )
            _write(
                root,
                "core/time/gcra.goose",
                (
                    "// === GCRA ===\n"
                    "// Usage: gcra_pub()\n"
                    "fn gcra_pub() -> bool { return gcra_priv(); }\n"
                    "fn gcra_priv() -> bool { return true; }\n"
                ),
            )
            # Sibling file lacks diagram/usage on purpose; --files must not fail on sibling docs.
            _write(
                root,
                "core/other/caller.goose",
                (
                    "fn run() {\n"
                    "    gcra_pub();\n"
                    "    gcra_priv();\n"
                    "}\n"
                ),
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cmi.main(
                    ["--root", str(root), "--files", "core/time/gcra.goose", "--require-usage"]
                )
            self.assertEqual(rc, 1)
            self.assertIn(
                "core/other/caller.goose:3 -> core/time/gcra.goose:gcra_priv",
                stdout.getvalue(),
            )
            self.assertNotIn("Missing top-of-file diagram", stdout.getvalue())
            self.assertIn("[ISOLATION FAILED]", stderr.getvalue())

    def test_files_accepts_declared_cross_file_calls_and_enforces_headers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(
                root,
                "core/README.md",
                (
                    "# core\n\n## Public API\n\n"
                    "```goose\n"
                    "// core/time/gcra.goose\n"
                    "fn gcra_pub() -> bool\n"
                    "// core/other/unrelated.goose\n"
                    "fn unrelated_ghost() -> bool\n"
                    "```\n"
                ),
            )
            _write(
                root,
                "core/time/gcra.goose",
                (
                    "// === GCRA ===\n"
                    "// Usage: gcra_pub()\n"
                    "fn gcra_pub() -> bool { return gcra_priv(); }\n"
                    "fn gcra_priv() -> bool { return true; }\n"
                ),
            )
            _write(root, "core/other/caller.goose", "fn run() { gcra_pub(); }\n")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(
                    [
                        "--root",
                        str(root),
                        "--files",
                        "core/time/gcra.goose",
                        "--require-usage",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["packages"], [])
            vis = payload["files"]["visibility"]
            self.assertEqual(len(vis), 1)
            self.assertEqual(vis[0]["package"], "core")
            self.assertEqual(vis[0]["shipping_cross_calls_total"], 1)
            self.assertEqual(vis[0]["shipping_violations"], [])
            self.assertEqual(vis[0]["stale_declared_fns"], [])

            # Dropping // Usage: from the checked file still fails --require-usage.
            _write(
                root,
                "core/time/gcra.goose",
                "// === GCRA ===\nfn gcra_pub() -> bool { return true; }\n",
            )
            out_hdr = io.StringIO()
            err_hdr = io.StringIO()
            with contextlib.redirect_stdout(out_hdr), contextlib.redirect_stderr(err_hdr):
                rc_hdr = cmi.main(
                    ["--root", str(root), "--files", "core/time/gcra.goose", "--require-usage"]
                )
            self.assertEqual(rc_hdr, 1)
            self.assertIn("[FILE ERROR] Missing '// Usage:'", out_hdr.getvalue())

    def test_files_flags_file_scoped_stale_entries_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(
                root,
                "core/README.md",
                (
                    "# core\n\n## Public API\n\n"
                    "| Function | File |\n"
                    "| :--- | :--- |\n"
                    "| `gcra_pub` | `gcra.goose` |\n"
                    "| `gcra_ghost` | `gcra.goose` |\n"
                    "| `other_ghost` | `other.goose` |\n\n"
                    "```goose\n"
                    "// core/time/gcra.goose\n"
                    "fn gcra_fence_ghost() -> bool\n"
                    "// core/time/other.goose\n"
                    "fn other_fence_ghost() -> bool\n"
                    "fn untagged_ghost() -> bool\n"
                    "```\n"
                ),
            )
            _write(
                root,
                "core/time/gcra.goose",
                "// === GCRA ===\n// Usage: gcra_pub()\nfn gcra_pub() {}\n",
            )
            _write(
                root,
                "core/time/other.goose",
                "// === OTHER ===\n// Usage: f()\nfn f() {}\n",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(
                    [
                        "--root",
                        str(root),
                        "--files",
                        "core/time/gcra.goose",
                        "--require-usage",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            stale = payload["files"]["visibility"][0]["stale_declared_fns"]
            self.assertEqual(len(stale), 2)
            self.assertTrue(any("gcra_fence_ghost" in s for s in stale))
            self.assertTrue(any("gcra_ghost" in s for s in stale))
            self.assertFalse(any("other_ghost" in s for s in stale))
            self.assertFalse(any("other_fence_ghost" in s for s in stale))

    def test_files_fail_when_enclosing_readme_lacks_public_api(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "core/README.md", "# core\n\nNo public API section.\n")
            _write(
                root,
                "core/time/gcra.goose",
                "// === GCRA ===\n// Usage: gcra_pub()\nfn gcra_pub() {}\n",
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cmi.main(
                    ["--root", str(root), "--files", "core/time/gcra.goose", "--require-usage"]
                )
            self.assertEqual(rc, 1)
            self.assertIn("Missing '## Public API' section in core/README.md", stdout.getvalue())

    def test_files_skips_duplicate_pkg_report_when_pkg_also_passed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_pkg(
                root,
                "# pkg\n\n## Public API\n\n| Function | File |\n| :--- | :--- |\n| `pub_fn` | `a.goose` |\n",
                {"pkg/a.goose": "// === A ===\n// Usage: pub_fn()\nfn pub_fn() {}\n"},
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(
                    [
                        "--root",
                        str(root),
                        "--pkg",
                        "pkg",
                        "--files",
                        "pkg/a.goose",
                        "--require-usage",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(len(payload["packages"]), 1)
            self.assertEqual(payload["files"]["visibility"], [])

    def test_repeatable_pkg_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(
                root,
                "p1/README.md",
                "# p1\n\n## Public API\n\n| Function | File |\n| :--- | :--- |\n| `f1` | `a.goose` |\n",
            )
            _write(root, "p1/a.goose", "// === P1 ===\n// Usage: f1()\nfn f1() {}\n")
            _write(
                root,
                "p2/README.md",
                "# p2\n\n## Public API\n\n| Function | File |\n| :--- | :--- |\n| `f2` | `b.goose` |\n",
            )
            _write(root, "p2/b.goose", "// === P2 ===\n// Usage: f2()\nfn f2() {}\n")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(
                    ["--root", str(root), "--pkg", "p1", "--pkg", "p2", "--require-usage", "--json"]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual([p["package"] for p in payload["packages"]], ["p1", "p2"])

    def test_files_ignores_same_name_fn_in_unrelated_sibling_and_cites_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(
                root,
                "core/README.md",
                "# core\n\n## Public API\n\n```goose\n// core/time/a.goose\nfn pub_a()\n```\n",
            )
            _write(
                root,
                "core/time/a.goose",
                "// === A ===\n// Usage: pub_a()\nfn pub_a() {}\nfn helper() {}\n",
            )
            _write(
                root,
                "core/other/b.goose",
                "fn helper() {}\nfn local_use() { helper(); }\n",
            )
            _write(
                root,
                "core/other/c.goose",
                "fn ext_use() { helper(); }\n",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmi.main(
                    ["--root", str(root), "--files", "core/time/a.goose", "--require-usage", "--json"]
                )
            self.assertEqual(rc, 1)
            violations = json.loads(buf.getvalue())["files"]["visibility"][0]["shipping_violations"]
            self.assertEqual(
                violations,
                [
                    {
                        "caller": "core/other/c.goose",
                        "line": 1,
                        "def_file": "core/time/a.goose",
                        "fn": "helper",
                    }
                ],
            )


if __name__ == "__main__":
    unittest.main()

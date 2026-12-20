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


if __name__ == "__main__":
    unittest.main()

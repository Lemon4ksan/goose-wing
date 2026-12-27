#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Unit tests for scripts/migrate_v07_to_v08.py."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import migrate_v07_to_v08 as mig


class TestMigrateV07ToV08(unittest.TestCase):
    def test_version_bump_and_core_rename_preserve_goose_core(self) -> None:
        src = (
            'import std;\n'
            'import goose_core from "Lemon4ksan/goose-core@v0.1.0";\n'
            'import core from "github.com/Lemon4ksan/goose-wing@v0.7.0";\n'
            "fn main() {}\n"
        )
        res = mig.migrate_source(src, Path("app.goose"))
        self.assertTrue(res.changed)
        self.assertIn('import goose_core from "Lemon4ksan/goose-core@v0.1.0";', res.updated)
        self.assertIn(
            'import wing_core from "github.com/Lemon4ksan/goose-wing@v0.8.0";', res.updated
        )
        # Idempotent on second pass.
        res2 = mig.migrate_source(res.updated, Path("app.goose"))
        self.assertFalse(res2.changed)

    def test_consolidate_multi_root_imports_onto_wing_base(self) -> None:
        src = (
            'import crypto from "SorinS/goose-crypto@v1.0.0";\n'
            'import goose_core from "Lemon4ksan/goose-core@v0.1.0";\n'
            'import url from "Lemon4ksan/goose-url@v0.1.0";\n'
            'import wing_tls from "github.com/Lemon4ksan/goose-wing@v0.7.0";\n'
            'import wing_http2 from "github.com/Lemon4ksan/goose-wing@v0.7.0";\n'
            'import wing_dns from "github.com/Lemon4ksan/goose-wing@v0.7.0";\n'
            "fn main() {}\n"
        )
        res = mig.migrate_source(src, Path("composed.goose"))
        self.assertTrue(res.changed)
        expected_block = (
            'import wing_base from "github.com/Lemon4ksan/goose-wing@v0.8.0";\n'
            "import wing_base.tls;\n"
            "import wing_base.http2;\n"
            "import wing_base.dns;\n"
        )
        self.assertIn(expected_block, res.updated)
        self.assertNotIn("import wing_tls from", res.updated)
        self.assertNotIn("import wing_http2 from", res.updated)
        self.assertNotIn("import wing_dns from", res.updated)

        # Idempotent on second pass.
        res2 = mig.migrate_source(res.updated, Path("composed.goose"))
        self.assertFalse(res2.changed)

    def test_rewrite_relocated_reqline_and_all_gcra_symbols_together(self) -> None:
        src = (
            'import wing from "Lemon4ksan/goose-wing@v0.7.0";\n'
            "namespace core = wing_core;\n"
            "namespace wire = wing_wire;\n"
            "namespace srv = wing_server;\n"
            "namespace security = wing_security;\n"
            "fn f() {\n"
            '    let ok = srv::parse_http1_request_line("GET / HTTP/1.1", r, wing_server::RequestTargetMode.OriginOnly);\n'
            "    let cfg: security::GcraConfig = security::new_gcra_config(100, 10);\n"
            "    var cell = security::GcraCell { .. };\n"
            "    let d1: security::GcraDecision = security::gcra_peek(cfg, cell, 1, 1000);\n"
            "    let d2 = security::gcra_check(cfg, cell, 1, 1000);\n"
            "    security::gcra_penalize(cfg, cell, 500, 1000);\n"
            "    security::gcra_reset(cell);\n"
            "}\n"
        )
        res = mig.migrate_source(src, Path("reloc.goose"))
        self.assertTrue(res.changed)
        self.assertIn("wire::parse_http1_request_line(", res.updated)
        self.assertIn("wing_wire::RequestTargetMode.OriginOnly", res.updated)
        self.assertIn("core::GcraConfig = core::new_gcra_config(100, 10)", res.updated)
        self.assertIn("core::GcraCell", res.updated)
        self.assertIn("core::GcraDecision = core::gcra_peek(cfg, cell, 1, 1000)", res.updated)
        self.assertIn("core::gcra_check(cfg, cell, 1, 1000)", res.updated)
        self.assertIn("core::gcra_penalize(cfg, cell, 500, 1000)", res.updated)
        self.assertIn("core::gcra_reset(cell)", res.updated)
        self.assertFalse(mig.migrate_source(res.updated, Path("reloc.goose")).changed)

    def test_reqline_atomic_consistency_without_wire_alias(self) -> None:
        src = (
            'import wing from "Lemon4ksan/goose-wing@v0.8.0";\n'
            "namespace srv = wing_server;\n"
            "fn f() {\n"
            '    let _ = srv::parse_http1_request_line("GET / HTTP/1.1", r, wing_server::RequestTargetMode.OriginOnly);\n'
            "}\n"
        )
        res = mig.migrate_source(src, Path("mixed.goose"))
        # Neither srv:: nor wing_server::RequestTargetMode may be split across distinct enum types.
        self.assertFalse(res.changed)
        self.assertIn("wing_server::RequestTargetMode.OriginOnly", res.updated)
        self.assertEqual(len(res.advisories), 1)

    def test_gcra_retains_security_api_when_wait_ns_is_used(self) -> None:
        src = (
            'import wing from "Lemon4ksan/goose-wing@v0.8.0";\n'
            "namespace core = wing_core;\n"
            "namespace security = wing_security;\n"
            "fn f() -> i64 {\n"
            "    let cfg = security::new_gcra_config(100, 10);\n"
            "    var cell = security::GcraCell { .. };\n"
            "    let d = security::gcra_check(cfg, cell, 1, 1000);\n"
            "    return d.wait_ns;\n"
            "}\n"
        )
        res = mig.migrate_source(src, Path("waitns.goose"))
        self.assertFalse(res.changed)
        self.assertIn("security::gcra_check", res.updated)
        self.assertEqual(len(res.advisories), 1)
        self.assertIn("wait_ns", res.advisories[0])

    def test_ignores_strings_comments_and_unrelated_aliases(self) -> None:
        src = (
            "namespace server = app_server;\n"
            "namespace security = app_security;\n"
            "namespace wire = wing_wire;\n"
            "namespace core = wing_core;\n"
            "// wing_server::parse_http1_request_line wing_security::GcraCell\n"
            "/* wing_server::RequestTargetMode */\n"
            "fn f() -> const u8[:] {\n"
            '    let _ = server::parse_http1_request_line("GET / HTTP/1.1", r);\n'
            "    let _ = security::new_gcra_config(10, 2);\n"
            '    return "wing_server::parse_http1_request_line wing_security::gcra_check";\n'
            "}\n"
        )
        res = mig.migrate_source(src, Path("unrelated.goose"))
        self.assertFalse(res.changed)
        self.assertEqual(res.advisories, [])

    def test_advisories_without_unsafe_rewrites(self) -> None:
        src = (
            'import wing from "Lemon4ksan/goose-wing@v0.8.0";\n'
            "namespace server = wing_server;\n"
            "namespace tls = wing_tls;\n"
            "fn f(st: tls::TlsBackendStatus) {\n"
            '    let _ = server::parse_http1_request_line("GET / HTTP/1.1", r);\n'
            "    if st == tls::TlsBackendStatus.Closed {}\n"
            "}\n"
        )
        res = mig.migrate_source(src, Path("adv.goose"))
        self.assertFalse(res.changed)
        self.assertEqual(len(res.advisories), 2)

    def test_cli_dry_run_check_and_write_with_backup_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sample = root / "sample.goose"
            sample.write_text(
                'import wing from "Lemon4ksan/goose-wing@v0.7.0";\nfn main() {}\n',
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_dry = mig.main(["--dry-run", str(root)])
            self.assertEqual(rc_dry, 0)
            self.assertIn("v0.8.0", buf.getvalue())
            # Dry-run must not modify file.
            self.assertIn("v0.7.0", sample.read_text(encoding="utf-8"))

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_chk1 = mig.main(["--check", str(root)])
            self.assertEqual(rc_chk1, 1)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_write = mig.main(["--write", "--backup-ext", ".bak", str(root)])
            self.assertEqual(rc_write, 0)
            self.assertIn("v0.8.0", sample.read_text(encoding="utf-8"))
            backup = root / "sample.goose.bak"
            self.assertTrue(backup.exists())
            self.assertIn("v0.7.0", backup.read_text(encoding="utf-8"))

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_chk2 = mig.main(["--check", str(root)])
            self.assertEqual(rc_chk2, 0)

    def test_directory_walk_skips_out_of_tree_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td_out, tempfile.TemporaryDirectory() as td_in:
            outside = Path(td_out) / "outside.goose"
            outside.write_text(
                'import wing from "Lemon4ksan/goose-wing@v0.7.0";\nfn main() {}\n',
                encoding="utf-8",
            )
            link = Path(td_in) / "linked.goose"
            try:
                os.symlink(outside, link)
            except OSError:
                self.skipTest("symlinks unavailable in this environment")

            err = io.StringIO()
            with redirect_stderr(err):
                collected = mig.collect_goose_files([Path(td_in)])
            self.assertEqual(collected, [])
            self.assertIn("skipping out-of-tree symlink", err.getvalue())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Unit tests for scripts/migrate_v07_to_v08.py."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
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

    def test_rewrite_relocated_reqline_and_gcra_when_in_scope(self) -> None:
        src = (
            'import wing from "Lemon4ksan/goose-wing@v0.7.0";\n'
            "namespace core = wing_core;\n"
            "namespace wire = wing_wire;\n"
            "namespace server = wing_server;\n"
            "namespace security = wing_security;\n"
            "fn f() {\n"
            '    let ok = server::parse_http1_request_line("GET / HTTP/1.1", r, server::RequestTargetMode.OriginOnly);\n'
            "    let cfg = security::new_gcra_config(100, 10);\n"
            "    var cell = security::GcraCell { .. };\n"
            "    let _ = security::gcra_check(cfg, cell, 1, 1000);\n"
            "    security::gcra_reset(cell);\n"
            "}\n"
        )
        res = mig.migrate_source(src, Path("reloc.goose"))
        self.assertTrue(res.changed)
        self.assertIn("wire::parse_http1_request_line(", res.updated)
        self.assertIn("wire::RequestTargetMode.OriginOnly", res.updated)
        self.assertIn("core::new_gcra_config(100, 10)", res.updated)
        self.assertIn("core::GcraCell", res.updated)
        self.assertIn("core::gcra_check(cfg, cell, 1, 1000)", res.updated)
        self.assertIn("core::gcra_reset(cell)", res.updated)
        self.assertFalse(mig.migrate_source(res.updated, Path("reloc.goose")).changed)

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

    def test_cli_dry_run_check_and_write_idempotent(self) -> None:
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
                rc_write = mig.main(["--write", str(root)])
            self.assertEqual(rc_write, 0)
            self.assertIn("v0.8.0", sample.read_text(encoding="utf-8"))

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_chk2 = mig.main(["--check", str(root)])
            self.assertEqual(rc_chk2, 0)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Unit tests for scripts/verify_hiss_rfc.py."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_hiss_rfc as vhr


def _write(base: Path, rel: str, text: str) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class TestLeanStrippingAndLexicalGate(unittest.TestCase):
    def test_strip_nested_comments_strings_and_primes(self) -> None:
        src = (
            "-- sorry admit axiom\n"
            "/- outer /- nested sorry -/ still outer axiom -/\n"
            'def s := "sorry native_decide \\"admit\\""\n'
            "def c := 'a'\n"
            "theorem foo' : True := by\n"
            "  sorry\n"
        )
        stripped = vhr.strip_lean_comments_and_strings(src)
        self.assertEqual(src.count("\n"), stripped.count("\n"))
        self.assertNotIn("admit", stripped)
        self.assertNotIn("axiom", stripped)
        self.assertNotIn("native_decide", stripped)
        lines = stripped.splitlines()
        self.assertIn("theorem foo'", lines[4])
        self.assertIn("sorry", lines[5])
        self.assertNotIn("sorry", lines[0])
        self.assertNotIn("sorry", lines[1])
        self.assertNotIn("sorry", lines[2])

    def test_lexical_rejects_forbidden_tokens_and_skip_kernel_tc(self) -> None:
        cases = (
            ("sorry", "theorem t : True := by sorry\n"),
            ("admit", "theorem t : True := by admit\n"),
            ("axiom", "axiom bad : False\n"),
            ("unsafe", "unsafe def f := 0\n"),
            ("implemented_by", "@[implemented_by g] def f := 0\n"),
            ("extern", '@[extern "c_fn"] def f := 0\n'),
            ("opaque", "opaque f : Nat\n"),
            ("partial", "partial def f : Nat := f\n"),
            ("native_decide", "theorem t : 1 = 1 := by native_decide\n"),
            ("skipKernelTC", "set_option debug.skipKernelTC true\n"),
        )
        for expected_tok, src in cases:
            with self.subTest(token=expected_tok):
                findings = vhr.scan_lean_text_for_axioms("WingVerify/Bad.lean", src)
                tokens = {f.token for f in findings}
                self.assertIn(expected_tok, tokens)

    def test_lexical_ignores_commented_and_quoted_forbidden_tokens(self) -> None:
        src = (
            "-- sorry\n"
            "/- outer /- sorry -/ admit axiom native_decide skipKernelTC -/\n"
            'def note : String := "set_option debug.skipKernelTC true"\n'
            "theorem clean : 1 + 1 = 2 := rfl\n"
        )
        findings = vhr.scan_lean_text_for_axioms("WingVerify/Clean.lean", src)
        self.assertEqual(findings, [])

    def test_scan_lean_axioms_skips_dot_lake_and_respects_exclude_prelude(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lean_dir = Path(td)
            _write(lean_dir, ".lake/pkg/Bad.lean", "axiom ignored : False\n")
            _write(lean_dir, "Hiss/Prelude.lean", "opaque helper : Nat\n")
            _write(lean_dir, "WingVerify/Ok.lean", "theorem ok : True := trivial\n")

            files, findings = vhr.scan_lean_axioms(lean_dir, exclude_prelude=False)
            self.assertEqual(len(files), 2)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, "Hiss/Prelude.lean")

            files_ex, findings_ex = vhr.scan_lean_axioms(lean_dir, exclude_prelude=True)
            self.assertEqual(len(files_ex), 1)
            self.assertEqual(findings_ex, [])

    def test_discover_lean_theorems_tracks_namespace_and_section(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lean_dir = Path(td)
            f = _write(
                lean_dir,
                "WingVerify/SparH2.lean",
                "namespace WingVerify.SparH2\n"
                "section Helpers\n"
                "private theorem internal_ok : True := trivial\n"
                "end Helpers\n"
                "@[simp] theorem data_on_open_valid : True := trivial\n"
                "end WingVerify.SparH2\n",
            )
            mod_name, thms = vhr.discover_lean_theorems(f, lean_dir)
            self.assertEqual(mod_name, "WingVerify.SparH2")
            self.assertEqual(thms, ["WingVerify.SparH2.data_on_open_valid"])


class TestAxiomOutputParser(unittest.TestCase):
    def test_allows_standard_axioms_and_no_axioms(self) -> None:
        out = (
            "'WingVerify.A.t1' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
            "'WingVerify.A.t2' does not depend on any axioms\n"
            "'WingVerify.A.t3_very_long_name' depends on axioms: [propext,\n"
            " Classical.choice,\n"
            " Quot.sound]\n"
        )
        amap, errs = vhr.parse_print_axioms_output(out)
        self.assertEqual(errs, [])
        violations, clean = vhr.evaluate_axiom_map(
            amap,
            {"WingVerify.A.t1", "WingVerify.A.t2", "WingVerify.A.t3_very_long_name"},
            verified_obligations=[
                {"id": "ob1", "hiss_status": "verified", "lean_theorem": "WingVerify.A.t1"}
            ],
        )
        self.assertEqual(violations, [])
        self.assertEqual(
            clean, {"WingVerify.A.t1", "WingVerify.A.t2", "WingVerify.A.t3_very_long_name"}
        )

    def test_rejects_sorry_ax_reduce_bool_trust_compiler_and_custom(self) -> None:
        out = (
            "'T.a' depends on axioms: [propext, sorryAx]\n"
            "'T.b' depends on axioms: [Lean.ofReduceBool]\n"
            "'T.c' depends on axioms: [Lean.trustCompiler]\n"
            "'T.d' depends on axioms: [MyCustomAxiom]\n"
        )
        amap, errs = vhr.parse_print_axioms_output(out)
        self.assertEqual(errs, [])
        violations, clean = vhr.evaluate_axiom_map(
            amap,
            {"T.a", "T.b", "T.c", "T.d", "T.missing"},
            verified_obligations=[
                {"id": "ob_bad", "hiss_status": "verified", "lean_theorem": "T.a"}
            ],
        )
        self.assertEqual(clean, set())
        joined = "\n".join(violations)
        self.assertIn("sorryAx", joined)
        self.assertIn("Lean.ofReduceBool", joined)
        self.assertIn("Lean.trustCompiler", joined)
        self.assertIn("MyCustomAxiom", joined)
        self.assertIn("T.missing", joined)
        self.assertIn("ob_bad", joined)


class TestStagingRoot(unittest.TestCase):
    def test_stage_sources_maps_core_and_excludes_wing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            staging = Path(td) / "stage"
            _write(root, "wing.goose", "namespace wing;\n")
            _write(root, "core/math/ct.goose", "fn ct_max_u64(a: u64) -> u64 { return a; }\n")
            _write(
                root,
                "core/time/gcra.goose",
                "import std;\nimport core.math.ct;\nfn gcra_ok() -> u64 { return ct_max_u64(1); }\n",
            )
            entry = _write(
                root,
                "spar/sample.goose",
                "import core.time.gcra;\nimport .helper;\nfn run() {}\n",
            )
            _write(root, "spar/helper.goose", "fn h() {}\n")

            staged = vhr.stage_sources_without_wing(root, [entry], staging)
            self.assertEqual(staged, [staging / "spar/sample.goose"])
            self.assertFalse((staging / "wing.goose").exists())
            self.assertTrue((staging / "core/math/ct.goose").is_file())
            self.assertTrue((staging / "core/time/gcra.goose").is_file())
            self.assertTrue((staging / "spar/helper.goose").is_file())


class TestObligationsAndEmit(unittest.TestCase):
    def _make_sample_repo(self, root: Path) -> Path:
        _write(
            root,
            "spar/h2.goose",
            "// Line 1\n"
            "// Invariant(RFC 9113 5.1): stream state stays valid\n"
            "fn h2_step() {\n"
            "    // RFC 9113 Section 5.1: Stream States\n"
            "    // RFC 9113 Section 6.2: DATA frame bounds\n"
            "    // line 6\n"
            "}\n",
        )
        targets = {
            "schema_version": "1.0",
            "targets": [
                {
                    "file": "spar/h2.goose",
                    "lean_module": "WingVerify.SparH2",
                    "theorems": [
                        {
                            "fn": "h2_step",
                            "kind": "state_transition",
                            "key": "Open|DATA||HalfClosedRemote",
                            "lean_theorem": "WingVerify.SparH2.data_on_open_valid",
                        },
                        {
                            "fn": "h2_step",
                            "kind": "guard",
                            "key": "REQ_MAX|len|max_frame",
                            "lean_theorem": "WingVerify.SparH2.frame_len_ok",
                        },
                    ],
                }
            ],
        }
        return _write(root, "tools/hiss_verify/targets.json", json.dumps(targets))

    def test_spec_ir_v1_0_and_v1_1_binding_and_rfc_join(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            targets_path = self._make_sample_repo(root)
            bindings = vhr._load_bindings(vhr.load_targets_registry(targets_path))

            spec_v10 = {
                "schema_version": "1.0",
                "functions": [
                    {
                        "name": "h2_step",
                        "source": "spar/h2.goose:3-7",
                        "fsm_rows": [
                            {
                                "state": "Open",
                                "event": "DATA",
                                "guard": "",
                                "next": "HalfClosedRemote",
                                "source": "spar/h2.goose:4",
                            }
                        ],
                        "requirements": [
                            {
                                "template_id": "REQ_EQ",
                                "lhs": "Open on DATA",
                                "rhs": "HalfClosedRemote",
                                "source": "spar/h2.goose:4",
                            },
                            {
                                "template_id": "REQ_MAX",
                                "lhs": "len",
                                "rhs": "max_frame",
                                "source": "spar/h2.goose:5",
                            },
                        ],
                        "unchecked_surface": [
                            {
                                "category": "UNCONSTRAINED_INPUT",
                                "item": "pad_len",
                                "domain": "u8",
                                "source": "spar/h2.goose:5",
                            }
                        ],
                        "wire_ops": [
                            {
                                "kind": "SAT_OP",
                                "value_expression": "add_sat_u64(a, b)",
                                "target": "total",
                                "source": "spar/h2.goose:6",
                            }
                        ],
                    }
                ],
            }

            obs10 = vhr.extract_obligations_from_spec_ir(
                spec_v10,
                "spar/h2.goose",
                root,
                bindings,
                verified_theorems={"WingVerify.SparH2.data_on_open_valid"},
                tools_available=True,
            )
            kinds10 = [o["kind"] for o in obs10]
            # Synthesized REQ_EQ "Open on DATA" guard must be excluded.
            self.assertEqual(kinds10, ["state_transition", "guard", "bounds", "overflow"])
            self.assertEqual(obs10[0]["rfc_ref"], "RFC 9113 Section 5.1")
            self.assertEqual(obs10[0]["logbook_tag"], "Invariant(RFC 9113 5.1)")
            self.assertEqual(obs10[0]["lean_theorem"], "WingVerify.SparH2.data_on_open_valid")
            self.assertEqual(obs10[0]["hiss_status"], "verified")
            self.assertEqual(obs10[1]["rfc_ref"], "RFC 9113 Section 6.2")
            self.assertEqual(obs10[1]["lean_theorem"], "WingVerify.SparH2.frame_len_ok")
            self.assertEqual(obs10[1]["hiss_status"], "unverified")

            # Spec-IR v1.1 adds enum_decls, start_line/end_line, else_ret, inlined_from, and line.
            spec_v11 = json.loads(json.dumps(spec_v10))
            spec_v11["schema_version"] = "1.1"
            spec_v11["enum_decls"] = [
                {
                    "name": "H2StreamState",
                    "file": "spar/h2.goose",
                    "line": 10,
                    "variants": ["Open", "HalfClosedRemote"],
                }
            ]
            spec_v11["functions"][0]["start_line"] = 30
            spec_v11["functions"][0]["end_line"] = 37
            spec_v11["functions"][0]["fsm_rows"][0]["line"] = 34
            spec_v11["functions"][0]["requirements"][1]["else_ret"] = "rfc::H2_ERR_FRAME_SIZE_ERROR"
            spec_v11["functions"][0]["requirements"][1]["inlined_from"] = "spar/h2.goose:120"
            spec_v11["functions"][0]["requirements"][1]["line"] = 35
            spec_v11["functions"][0]["wire_ops"][0]["inlined_from"] = "core/math/arithmetic.goose:42"
            spec_v11["functions"][0]["wire_ops"][0]["line"] = 36
            spec_v11["functions"][0]["unchecked_surface"][0]["line"] = 35
            # Shift source lines to prove binding ignores line numbers.
            spec_v11["functions"][0]["source"] = "spar/h2.goose:30-37"
            spec_v11["functions"][0]["fsm_rows"][0]["source"] = "spar/h2.goose:34"
            obs11 = vhr.extract_obligations_from_spec_ir(
                spec_v11,
                "spar/h2.goose",
                root,
                bindings,
                verified_theorems=None,
                tools_available=False,
            )
            kinds11 = [o["kind"] for o in obs11]
            self.assertIn("error_code", kinds11)
            self.assertEqual(obs11[0]["line"], 34)
            self.assertEqual(obs11[0]["lean_theorem"], "WingVerify.SparH2.data_on_open_valid")
            self.assertEqual(obs11[0]["hiss_status"], "skipped")
            guard_ob = next(o for o in obs11 if o["kind"] == "guard")
            self.assertEqual(guard_ob["line"], 35)
            self.assertEqual(guard_ob["inlined_from"], "spar/h2.goose:120")
            err_ob = next(o for o in obs11 if o["kind"] == "error_code")
            self.assertIn("H2_ERR_FRAME_SIZE_ERROR", err_ob["source_expr"])
            self.assertEqual(err_ob["inlined_from"], "spar/h2.goose:120")
            self.assertEqual(err_ob["hiss_status"], "skipped")
            ovf_ob = next(o for o in obs11 if o["kind"] == "overflow")
            self.assertEqual(ovf_ob["line"], 36)
            self.assertEqual(ovf_ob["inlined_from"], "core/math/arithmetic.goose:42")

    def test_emit_skipped_when_binary_absent_and_check_detects_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            targets_path = self._make_sample_repo(root)
            ob_json = root / "tools/hiss_verify/obligations.json"
            ob_tsv = root / "tools/hiss_verify/obligations.tsv"
            matrix_md = root / "docs/verification_matrix.md"

            with (
                mock.patch.object(vhr, "find_hiss", return_value=None),
                mock.patch.object(vhr, "find_lake", return_value=None),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc = vhr.run_emit(
                    root=root,
                    targets_path=targets_path,
                    obligations_json_path=ob_json,
                    obligations_tsv_path=ob_tsv,
                    matrix_path=matrix_md,
                    goose2rfc_bin=None,
                    inventory_path=None,
                    check_mode=False,
                )
            self.assertEqual(rc, 0)
            payload = json.loads(ob_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["goose2rfc_status"], "skipped")
            self.assertEqual(payload["sources"][0]["status"], "skipped")
            self.assertTrue(all(o["hiss_status"] != "verified" for o in payload["obligations"]))
            self.assertIn("skipped", matrix_md.read_text(encoding="utf-8"))

            tsv_lines = ob_tsv.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                tsv_lines[0],
                "id\tfile\tfn\tkind\trfc_ref\tlogbook_tag\thiss_status\tlean_theorem",
            )

            with (
                mock.patch.object(vhr, "find_hiss", return_value=None),
                mock.patch.object(vhr, "find_lake", return_value=None),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_ok = vhr.run_emit(
                    root=root,
                    targets_path=targets_path,
                    obligations_json_path=ob_json,
                    obligations_tsv_path=ob_tsv,
                    matrix_path=matrix_md,
                    goose2rfc_bin=None,
                    inventory_path=None,
                    check_mode=True,
                )
            self.assertEqual(rc_ok, 0)

            matrix_md.write_text("# drifted\n", encoding="utf-8")
            err_buf = io.StringIO()
            with (
                mock.patch.object(vhr, "find_hiss", return_value=None),
                mock.patch.object(vhr, "find_lake", return_value=None),
                contextlib.redirect_stderr(err_buf),
            ):
                rc_drift = vhr.run_emit(
                    root=root,
                    targets_path=targets_path,
                    obligations_json_path=ob_json,
                    obligations_tsv_path=ob_tsv,
                    matrix_path=matrix_md,
                    goose2rfc_bin=None,
                    inventory_path=None,
                    check_mode=True,
                )
            self.assertEqual(rc_drift, 1)
            self.assertIn("DRIFT", err_buf.getvalue())

    def test_parse_hiss_check_output_filters_imported_callees(self) -> None:
        sample = (
            "ok (pure) local_pure\n"
            "ok (abort) local_abort\n"
            "ok (pure) imported_helper\n"
            "skip local_skip: unsupported generic fn\n"
        )
        parsed = vhr.parse_hiss_check_output(
            sample, declared_fns={"local_pure", "local_abort", "local_skip"}
        )
        self.assertEqual(parsed["ok_pure"], ["local_pure"])
        self.assertEqual(parsed["ok_abort"], ["local_abort"])
        self.assertEqual(parsed["skips"], [("local_skip", "unsupported generic fn")])

    def test_verified_theorems_json_binding_and_unverified_vs_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lean_dir = root / "tools/hiss_verify/lean"
            _write(lean_dir, "WingVerify/SparH2.lean", "theorem data_on_open_valid : True := trivial\n")
            targets_path = _write(
                root,
                "tools/hiss_verify/targets.json",
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "targets": [
                            {
                                "source_file": "spar/h2.goose",
                                "lean_module": "WingModels.SparH2",
                                "theorems": [
                                    {
                                        "name": "WingVerify.SparH2.data_on_open_valid",
                                        "file": "spar/h2.goose",
                                        "fn": "step",
                                        "obligations": [
                                            {"kind": "guard", "key": "REQ_MIN|len|1"},
                                            {"kind": "guard", "key": "REQ_MAX|len|100"},
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
            )
            _write(root, "spar/h2.goose", "// RFC 9113 Section 6.2\nfn step(len: i64) -> bool { return true; }\n")
            vt_path = root / "tools/hiss_verify/verified_theorems.json"
            vhr.write_verified_theorems(
                out_path=vt_path,
                lean_dir=lean_dir,
                lean_version="Lean (version 4.37.1)",
                axiom_map={"WingVerify.SparH2.data_on_open_valid": ["propext"]},
                clean_theorems={"WingVerify.SparH2.data_on_open_valid"},
            )
            loaded, meta = vhr.load_verified_theorems(vt_path, lean_dir)
            self.assertEqual(loaded, {"WingVerify.SparH2.data_on_open_valid"})
            self.assertIsNotNone(meta)

            # Tampering with proof file invalidates SHA-256 cache.
            (lean_dir / "WingVerify/SparH2.lean").write_text("theorem x : True := trivial\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                rejected, _ = vhr.load_verified_theorems(vt_path, lean_dir)
            self.assertIsNone(rejected)
            (lean_dir / "WingVerify/SparH2.lean").write_text(
                "theorem data_on_open_valid : True := trivial\n", encoding="utf-8"
            )

            spec_ir = {
                "schema_version": "1.1",
                "functions": [
                    {
                        "name": "step",
                        "source": "spar/h2.goose:2-2",
                        "requirements": [
                            {"template_id": "REQ_MIN", "lhs": "len", "rhs": "1", "line": 2},
                            {"template_id": "REQ_MAX", "lhs": "len", "rhs": "100", "line": 2},
                            {"template_id": "REQ_NE", "lhs": "len", "rhs": "7", "line": 2},
                        ],
                    }
                ],
            }
            fake_bin = _write(root, "tools/bin/goose2rfc.exe", "")
            fake_res = mock.Mock(returncode=0, stdout=json.dumps(spec_ir), stderr="")
            ob_json = root / "tools/hiss_verify/obligations.json"
            ob_tsv = root / "tools/hiss_verify/obligations.tsv"
            matrix_md = root / "docs/verification_matrix.md"
            with (
                mock.patch.object(vhr.subprocess, "run", return_value=fake_res),
                mock.patch.object(vhr, "find_hiss", return_value=None),
                mock.patch.object(vhr, "find_lake", return_value=None),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = vhr.run_emit(
                    root=root,
                    targets_path=targets_path,
                    obligations_json_path=ob_json,
                    obligations_tsv_path=ob_tsv,
                    matrix_path=matrix_md,
                    goose2rfc_bin=fake_bin,
                    inventory_path=None,
                    check_mode=False,
                    verified_theorems_path=vt_path,
                )
            self.assertEqual(rc, 0)
            raw_json = ob_json.read_text(encoding="utf-8")
            self.assertLessEqual(len(raw_json.splitlines()), 15)
            obs = json.loads(raw_json)["obligations"]
            statuses = [o["hiss_status"] for o in obs]
            self.assertEqual(statuses, ["verified", "verified", "unverified"])
            md = matrix_md.read_text(encoding="utf-8")
            self.assertIn("## Verified Lean 4 bindings", md)
            self.assertIn("WingVerify.SparH2.data_on_open_valid", md)
            self.assertIn("obligations.tsv", md)
            self.assertNotIn("REQ_NE|len|7", md)


if __name__ == "__main__":
    unittest.main()

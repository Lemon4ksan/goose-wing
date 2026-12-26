-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.H1Fast

namespace WingProofs.H1FastProps

open Hiss
open WingProofs.Gen.H1Fast

theorem classify_method_known :
    classify_method #[71, 69, 84] = H1_METH_GET ∧
    classify_method #[80, 79, 83, 84] = H1_METH_POST ∧
    classify_method #[72, 69, 65, 68] = H1_METH_HEAD ∧
    classify_method #[80, 85, 84] = H1_METH_PUT ∧
    classify_method #[68, 69, 76, 69, 84, 69] = H1_METH_DELETE ∧
    classify_method #[80, 65, 84, 67, 72] = H1_METH_PATCH ∧
    classify_method #[79, 80, 84, 73, 79, 78, 83] = H1_METH_OPTIONS ∧
    classify_method #[67, 79, 78, 78, 69, 67, 84] = H1_METH_CONNECT := by
  decide

theorem classify_method_unknown_is_other (m : Array UInt8)
    (h1 : m ≠ #[71, 69, 84]) (h2 : m ≠ #[80, 79, 83, 84])
    (h3 : m ≠ #[72, 69, 65, 68]) (h4 : m ≠ #[80, 85, 84])
    (h5 : m ≠ #[68, 69, 76, 69, 84, 69]) (h6 : m ≠ #[80, 65, 84, 67, 72])
    (h7 : m ≠ #[79, 80, 84, 73, 79, 78, 83]) (h8 : m ≠ #[67, 79, 78, 78, 69, 67, 84]) :
    classify_method m = H1_METH_OTHER := by
  unfold classify_method
  simp [beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3, beq_false_of_ne h4,
    beq_false_of_ne h5, beq_false_of_ne h6, beq_false_of_ne h7, beq_false_of_ne h8,
    Id.run, pure, Pure.pure]

theorem fast_incomplete_or_431_iff (wire_len max_head : Int64) :
    (wire_len ≥ max_head → fast_incomplete_or_431 wire_len max_head = ParseStatus.HeadersTooLarge) ∧
    (¬(wire_len ≥ max_head) → fast_incomplete_or_431 wire_len max_head = ParseStatus.Incomplete) := by
  unfold fast_incomplete_or_431
  constructor <;> (intro h; simp [h, Id.run, pure, Pure.pure])

theorem fast_wants_close_conn_close_always (req : H1Req)
    (hcl : (req.flags &&& H1_FLAG_CONN_CLOSE) ≠ 0) :
    fast_wants_close req = true := by
  unfold fast_wants_close
  have hb : ((req.flags &&& H1_FLAG_CONN_CLOSE) != 0) = true := bne_iff_ne.mpr hcl
  simp [hb, Id.run, pure, Pure.pure]

theorem fast_wants_close_http11_default_keepalive (req : H1Req)
    (hncl : (req.flags &&& H1_FLAG_CONN_CLOSE) = 0)
    (hn10 : (req.flags &&& H1_FLAG_HTTP10) = 0) :
    fast_wants_close req = false := by
  unfold fast_wants_close
  have hb1 : ((req.flags &&& H1_FLAG_CONN_CLOSE) != 0) = false := by rw [hncl]; rfl
  have hb2 : ((req.flags &&& H1_FLAG_HTTP10) != 0) = false := by rw [hn10]; rfl
  simp [hb1, hb2, Id.run, pure, Pure.pure]

theorem fast_wants_close_http10_needs_ka (req : H1Req)
    (hncl : (req.flags &&& H1_FLAG_CONN_CLOSE) = 0)
    (h10 : (req.flags &&& H1_FLAG_HTTP10) ≠ 0) :
    fast_wants_close req = ((req.flags &&& H1_FLAG_CONN_KEEP_ALIVE) == 0) := by
  unfold fast_wants_close
  have hb1 : ((req.flags &&& H1_FLAG_CONN_CLOSE) != 0) = false := by rw [hncl]; rfl
  have hb2 : ((req.flags &&& H1_FLAG_HTTP10) != 0) = true := bne_iff_ne.mpr h10
  simp [hb1, hb2, Id.run, pure, Pure.pure]

theorem fast_status_line_well_formed (code : UInt16) :
    let line := fast_status_line code
    line = #[] ∨
    (line.size ≥ 15 ∧
     line.extract 0 9 = #[72, 84, 84, 80, 47, 49, 46, 49, 32] ∧
     line.extract (line.size - 2) line.size = #[13, 10]) := by
  dsimp only
  unfold fast_status_line
  simp only [Id.run, pure, Pure.pure]
  by_cases h200 : (code == 200) = true; · simp [h200]
  simp only [h200]
  by_cases h201 : (code == 201) = true; · simp [h201]
  simp only [h201]
  by_cases h204 : (code == 204) = true; · simp [h204]
  simp only [h204]
  by_cases h304 : (code == 304) = true; · simp [h304]
  simp only [h304]
  by_cases h400 : (code == 400) = true; · simp [h400]
  simp only [h400]
  by_cases h404 : (code == 404) = true; · simp [h404]
  simp only [h404]
  by_cases h405 : (code == 405) = true; · simp [h405]
  simp only [h405]
  by_cases h413 : (code == 413) = true; · simp [h413]
  simp only [h413]
  by_cases h431 : (code == 431) = true; · simp [h431]
  simp only [h431]
  by_cases h500 : (code == 500) = true; · simp [h500]
  simp only [h500]
  by_cases h501 : (code == 501) = true; · simp [h501]
  simp only [h501]
  by_cases h503 : (code == 503) = true; · simp [h503]
  simp only [h503]; left; rfl

theorem rep_fail_spec (rep : H1Reply) :
    let (ok, rep') := rep_fail rep
    ok = false ∧ rep'.pos = rep.start ∧ (rep'.flags &&& H1_REP_FAILED) = H1_REP_FAILED := by
  unfold rep_fail
  simp only [Id.run, pure, Pure.pure, true_and]
  apply UInt16.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt16.toBitVec_and, UInt16.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases rep.flags.toBitVec.getLsbD i <;> cases H1_REP_FAILED.toBitVec.getLsbD i <;> rfl

theorem rep_overflow_spec (rep : H1Reply) :
    let (ok, rep') := rep_overflow rep
    ok = false ∧ rep'.pos = rep.start ∧
    (rep'.flags &&& H1_REP_FAILED) = H1_REP_FAILED ∧
    (rep'.flags &&& H1_REP_OVERFLOW) = H1_REP_OVERFLOW := by
  unfold rep_overflow
  simp only [Id.run, pure, Pure.pure, true_and]
  constructor
  · apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp only [UInt16.toBitVec_and, UInt16.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
    cases rep.flags.toBitVec.getLsbD i <;>
    cases H1_REP_FAILED.toBitVec.getLsbD i <;>
    cases H1_REP_OVERFLOW.toBitVec.getLsbD i <;> rfl
  · apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp only [UInt16.toBitVec_and, UInt16.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
    cases rep.flags.toBitVec.getLsbD i <;>
    cases H1_REP_FAILED.toBitVec.getLsbD i <;>
    cases H1_REP_OVERFLOW.toBitVec.getLsbD i <;> rfl

theorem reset_req_reply_spec (rep : H1Reply) (tx_pos : Int64) (emit_ka : Bool) (req : H1Req) :
    let rep' := reset_req_reply rep tx_pos emit_ka req
    rep'.start = (Hiss.cast tx_pos : UInt32) ∧
    rep'.pos = (Hiss.cast tx_pos : UInt32) ∧
    rep'.status = 200 ∧
    rep'.spill = #[] ∧
    ((rep'.flags &&& H1_REP_CLOSE) != 0) = fast_wants_close req ∧
    ((rep'.flags &&& H1_REP_HEAD) != 0) = (req.method_id == H1_METH_HEAD) ∧
    ((rep'.flags &&& H1_REP_EMIT_KA) != 0) = emit_ka := by
  unfold reset_req_reply
  simp only [Id.run, pure, Pure.pure]
  cases fast_wants_close req <;> cases (req.method_id == H1_METH_HEAD) <;>
    cases emit_ka <;> simp <;> decide

theorem validate_pct_escape_oob_incomplete_or_431 (wire : Array UInt8) (i max_head : Int64)
    (hoob : ¬((i ≥ 0) ∧ (i + 1 < Hiss.len wire))) :
    validate_pct_escape wire i max_head = .ok (fast_incomplete_or_431 (Hiss.len wire) max_head) := by
  unfold validate_pct_escape
  have hc : ((i >= 0) && ((i + 1) < Hiss.len wire)) = false := by
    cases h : ((i >= 0) && ((i + 1) < Hiss.len wire))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp [hc, pure, Except.pure]

theorem fast_parse_http_ver_crlf_vectors :
    fast_parse_http_ver_crlf #[72, 84, 84, 80, 47, 49, 46, 49, 13, 10] 0 1024 {} =
      .ok (10, ParseStatus.Complete, {}) ∧
    (fast_parse_http_ver_crlf #[72, 84, 84, 80, 47, 49, 46, 48, 13, 10] 0 1024 {}).map (fun r => (r.1, r.2.1, r.2.2.flags)) =
      .ok (10, ParseStatus.Complete, H1_FLAG_HTTP10) ∧
    fast_parse_http_ver_crlf #[72, 84, 84, 80, 47, 49, 46, 49, 10, 10] 0 1024 {} =
      .ok (0, ParseStatus.BadRequest, {}) ∧
    fast_parse_http_ver_crlf #[72, 84, 84, 80, 47, 49, 46, 49, 13, 10] 0 8 {} =
      .ok (0, ParseStatus.HeadersTooLarge, {}) ∧
    fast_parse_http_ver_crlf #[72, 84, 84, 80, 47, 50, 46, 48, 13, 10] 0 1024 {} =
      .ok (0, ParseStatus.BadRequest, {}) := by
  decide

end WingProofs.H1FastProps

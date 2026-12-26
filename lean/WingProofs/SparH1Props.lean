-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.SparH1

namespace WingProofs.SparH1Props

open Hiss
open WingProofs.Gen.SparH1

private def isBadFieldByte (b : UInt8) : Bool :=
  ((b < 0x20) && (b != 9)) || (b == 0x7F)

theorem h1_reset_quill_spec (q : Quill) :
    let q' := h1_reset_quill q
    q'.entries = #[] ∧ q'.known_mask = 0 ∧ q'.bloom = 0 ∧ q'.cl_val = -1 ∧
    q'.status_code = 0 ∧ q'.msg_flags = 0 ∧ q'.method_idx = -1 ∧
    q'.path_idx = -1 ∧ q'.auth_idx = -1 ∧ q'.scheme_idx = -1 := by
  unfold h1_reset_quill
  simp [Id.run, pure, Pure.pure]

theorem h1_reset_quill_idempotent (q : Quill) :
    h1_reset_quill (h1_reset_quill q) = h1_reset_quill q := by
  unfold h1_reset_quill
  simp [Id.run, pure, Pure.pure]

theorem read_le_u64_oob_zero (data : Array UInt8) (offset : Int64)
    (hoob : ¬(offset ≥ 0 ∧ offset ≤ Hiss.len data - 8)) :
    read_le_u64 data offset = .ok 0 := by
  unfold read_le_u64
  have hc : ((offset >= 0) && (offset <= Hiss.len data - 8)) = false := by
    cases h : ((offset >= 0) && (offset <= Hiss.len data - 8))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp [hc, pure, Except.pure]

theorem h1_reason_phrase_never_contains_bad_bytes (code : Int32) :
    (h1_reason_phrase code).toList.all (fun b => !isBadFieldByte b) = true := by
  unfold h1_reason_phrase
  simp only [Id.run, pure, Pure.pure]
  split <;> decide

#guard h1_has_bad_field_val_byte #[0x00] == .ok true
#guard h1_has_bad_field_val_byte #[0x0D] == .ok true
#guard h1_has_bad_field_val_byte #[0x0A] == .ok true
#guard h1_has_bad_field_val_byte #[0x7F] == .ok true
#guard h1_has_bad_field_val_byte #[9] == .ok false
#guard h1_has_bad_field_val_byte #[0x20] == .ok false
#guard h1_has_bad_field_val_byte #[0x7E] == .ok false
#guard h1_has_bad_field_val_byte #[0x80] == .ok false
#guard h1_has_bad_field_val_byte "text/plain; charset=utf-8".toUTF8.data == .ok false
#guard h1_has_bad_field_val_byte "01234567\r\n".toUTF8.data == .ok true
#guard h1_has_bad_field_val_byte (h1_reason_phrase 200) == .ok false
#guard h1_has_bad_field_val_byte (h1_reason_phrase 431) == .ok false

theorem h1_reason_phrase_known_nonempty :
    (h1_reason_phrase 200).size > 0 ∧
    (h1_reason_phrase 204).size > 0 ∧
    (h1_reason_phrase 304).size > 0 ∧
    (h1_reason_phrase 400).size > 0 ∧
    (h1_reason_phrase 404).size > 0 ∧
    (h1_reason_phrase 431).size > 0 ∧
    (h1_reason_phrase 500).size > 0 ∧
    (h1_reason_phrase 503).size > 0 := by
  decide

theorem h1_is_valid_target_empty_false :
    h1_is_valid_target #[] = .ok false := by
  unfold h1_is_valid_target
  have hlen0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [hlen0, pure, Except.pure]

theorem h1_parse_version_http11 :
    h1_parse_version #[72, 84, 84, 80, 47, 49, 46, 49] = .ok (1, true) := by
  decide

theorem h1_parse_version_http10 :
    h1_parse_version #[72, 84, 84, 80, 47, 49, 46, 48] = .ok (0, true) := by
  decide

theorem h1_parse_version_wrong_len_false (ver : Array UInt8)
    (hne : ver.size ≠ 8) (hlen : ver.size < 2 ^ 63) :
    h1_parse_version ver = .ok (0, false) := by
  unfold h1_parse_version
  have hneq : (Hiss.len ver == 8) = false := by
    apply beq_false_of_ne
    intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt ver hlen] at h1
    have h8 : (8 : Int64).toInt = 8 := rfl
    rw [h8] at h1; omega
  simp [hneq, pure, Except.pure]

theorem h1_skip_bws_oob_clamps (s : Array UInt8) (pos : Int64)
    (hoob : ¬((pos ≥ 0) ∧ (pos ≤ Hiss.len s))) :
    h1_skip_bws s pos = .ok (Hiss.len s) := by
  unfold h1_skip_bws
  have hc : ((pos >= 0) && (pos <= Hiss.len s)) = false := by
    cases h : ((pos >= 0) && (pos <= Hiss.len s))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      exact hoob h
  simp [hc, pure, Except.pure]

theorem h1_scan_chunk_ext_quoted_oob_transactional (s : Array UInt8) (pos : Int64)
    (hoob : ¬((pos ≥ 0) ∧ (pos < Hiss.len s))) :
    h1_scan_chunk_ext_quoted s pos = .ok (false, pos) := by
  unfold h1_scan_chunk_ext_quoted
  have hc : ((pos >= 0) && (pos < Hiss.len s)) = false := by
    cases h : ((pos >= 0) && (pos < Hiss.len s))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      exact hoob h
  simp [hc, pure, Except.pure]

theorem h1_scan_chunk_ext_quoted_non_quote_transactional (s : Array UInt8) (pos : Int64)
    (hge : 0 ≤ pos.toInt) (hlt : pos.toInt < (s.size : Int)) (hlen : s.size < 2 ^ 63)
    (hneq : s[pos.toInt.toNat]'(by omega) ≠ 34) :
    h1_scan_chunk_ext_quoted s pos = .ok (false, pos) := by
  unfold h1_scan_chunk_ext_quoted
  have hge0 : pos ≥ 0 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le]
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
  have hltl : pos < Hiss.len s := by
    rw [Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt s hlen]; omega
  have hget : Hiss.get s pos = .ok (s[pos.toInt.toNat]'(by omega)) :=
    Hiss.get_of_bounds s pos hge (by omega)
  have hne34 : (s[pos.toInt.toNat]'(by omega) != 34) = true := bne_iff_ne.mpr hneq
  simp only [hge0, hltl, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false,
    hget, Hiss.bind_ok, hne34, ite_true, pure, Except.pure]

theorem h1_is_valid_chunk_ext_empty_false :
    h1_is_valid_chunk_ext #[] = .ok false := by
  unfold h1_is_valid_chunk_ext
  have h0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [h0, pure, Except.pure]

#guard h1_parse_version #[72, 84, 84, 80, 47, 50, 46, 48] == .ok (0, false)
#guard h1_is_valid_target #[47, 105, 110, 100, 101, 120] == .ok true
#guard h1_is_valid_target #[47, 97, 32, 98] == .ok false
#guard h1_is_valid_target #[47, 97, 13, 10] == .ok false
#guard h1_is_valid_chunk_ext #[101, 120, 116] == .ok true
#guard h1_is_valid_chunk_ext #[101, 61, 34, 97, 92, 34, 98, 34] == .ok true
#guard h1_is_valid_chunk_ext #[101, 61] == .ok false
#guard h1_is_valid_chunk_ext #[101, 61, 34, 10, 34] == .ok false

end WingProofs.SparH1Props

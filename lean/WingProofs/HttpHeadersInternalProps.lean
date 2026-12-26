-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.HttpHeadersInternal

namespace WingProofs.HttpHeadersInternalProps

open WingProofs.Gen.HttpHeadersInternal

private def isSanitizeByte (b : UInt8) : Bool :=
  ((b == 13) || (b == 10)) || (b == 0)

private theorem forIn_list_sanitize (xs : List UInt8) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if ((b == 13) || (b == 10)) || (b == 0) then pure (ForInStep.done (some true, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any isSanitizeByte then some true else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    unfold isSanitizeByte
    cases h : (((x == 13) || (x == 10)) || (x == 0))
    · simp only [List.forIn_cons, List.any_cons, h, Bool.false_eq_true, ite_false, Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, h, ite_true, Bool.true_or]; rfl

theorem rotl64_zero (r : UInt32) :
    rotl64 0 r = 0 := by
  unfold rotl64
  simp only [Id.run, pure, Pure.pure]
  have h1 : Hiss.shl (0 : UInt64) (Hiss.cast (r &&& 63) : UInt64) = 0 := by
    unfold Hiss.shl; simp [Hiss.GooseInt.ofIntWrap]
  have h2 : Hiss.shr (0 : UInt64) (Hiss.cast ((0 - r) &&& 63) : UInt64) = 0 := by
    unfold Hiss.shr; simp [Hiss.GooseInt.ofIntWrap]
  rw [h1, h2]; rfl

#guard (siphash_round { v0 := 1, v1 := 2, v2 := 3, v3 := 4, tail := 0xDEADBEEF }).tail == 0xDEADBEEF

theorem needs_header_byte_sanitization_iff (s : Array UInt8) :
    needs_header_byte_sanitization s = true ↔ s.toList.any isSanitizeByte = true := by
  unfold needs_header_byte_sanitization
  rw [← Array.forIn_toList, forIn_list_sanitize]
  cases s.toList.any isSanitizeByte <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem needs_header_byte_sanitization_catches_crlf_nul :
    needs_header_byte_sanitization #[13] = true ∧
    needs_header_byte_sanitization #[10] = true ∧
    needs_header_byte_sanitization #[0] = true ∧
    needs_header_byte_sanitization #[65, 66, 32, 9] = false := by
  decide

theorem should_update_header_304_blocked_flags_false (flags : UInt8) (name : Array UInt8)
    (hblk : (flags &&& (((HEADER_FLAG_COOKIE_STATE ||| HEADER_FLAG_CHALLENGE) |||
      HEADER_FLAG_SECURITY_STATE) ||| HEADER_FLAG_NON_CACHEABLE)) ≠ 0) :
    should_update_header_304 flags name = .ok false := by
  unfold should_update_header_304
  dsimp only
  have hb : ((flags &&& (((HEADER_FLAG_COOKIE_STATE ||| HEADER_FLAG_CHALLENGE) |||
      HEADER_FLAG_SECURITY_STATE) ||| HEADER_FLAG_NON_CACHEABLE)) != 0) = true :=
    bne_iff_ne.mpr hblk
  simp only [hb, ite_true, pure, Except.pure]

private theorem eq_ascii_fold_diff_len (a b : Array UInt8) (hne : Hiss.len a ≠ Hiss.len b) :
    eq_ascii_fold a b = .ok false := by
  unfold eq_ascii_fold
  simp only [beq_false_of_ne hne, Bool.not_false, ite_true, pure, Except.pure]

private theorem eq_ascii_fold_refl (a : Array UInt8) :
    eq_ascii_fold a a = .ok true := by
  unfold eq_ascii_fold
  simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ite_false, Bool.or_true,
    ite_true, pure, Except.pure]

theorem should_update_header_304_short_unblocked_true (flags : UInt8) (name : Array UInt8)
    (hunblk : (flags &&& (((HEADER_FLAG_COOKIE_STATE ||| HEADER_FLAG_CHALLENGE) |||
      HEADER_FLAG_SECURITY_STATE) ||| HEADER_FLAG_NON_CACHEABLE)) = 0)
    (hshort : name.size < 11) :
    should_update_header_304 flags name = .ok true := by
  unfold should_update_header_304
  dsimp only
  have hb : ((flags &&& (((HEADER_FLAG_COOKIE_STATE ||| HEADER_FLAG_CHALLENGE) |||
      HEADER_FLAG_SECURITY_STATE) ||| HEADER_FLAG_NON_CACHEABLE)) != 0) = false := by
    rw [hunblk]; rfl
  have hne : ∀ (a : Array UInt8), 11 ≤ a.size → a.size < 2 ^ 63 → eq_ascii_fold name a = .ok false := by
    intro a ha1 ha2
    apply eq_ascii_fold_diff_len
    intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt name (by omega), Hiss.int64_len_toInt a ha2] at h1; omega
  have h1 := hne #[99, 111, 110, 116, 101, 110, 116, 45, 114, 97, 110, 103, 101] (by decide) (by decide)
  have h2 := hne #[99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] (by decide) (by decide)
  have h3 := hne #[99, 111, 110, 116, 101, 110, 116, 45, 101, 110, 99, 111, 100, 105, 110, 103] (by decide) (by decide)
  have h4 := hne #[99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101] (by decide) (by decide)
  have h5 := hne #[99, 111, 110, 116, 101, 110, 116, 45, 109, 100, 53] (by decide) (by decide)
  have h6 := hne #[99, 111, 110, 116, 101, 110, 116, 45, 108, 97, 110, 103, 117, 97, 103, 101] (by decide) (by decide)
  have h7 := hne #[99, 111, 110, 116, 101, 110, 116, 45, 108, 111, 99, 97, 116, 105, 111, 110] (by decide) (by decide)
  simp only [hb, Bool.false_eq_true, ite_false, h1, h2, h3, h4, h5, h6, h7, Hiss.bind_ok, pure,
    Except.pure]

theorem should_update_header_304_content_range_false (flags : UInt8) :
    should_update_header_304 flags #[99, 111, 110, 116, 101, 110, 116, 45, 114, 97, 110, 103, 101] = .ok false := by
  unfold should_update_header_304
  dsimp only
  by_cases hb : (flags &&& (((HEADER_FLAG_COOKIE_STATE ||| HEADER_FLAG_CHALLENGE) |||
      HEADER_FLAG_SECURITY_STATE) ||| HEADER_FLAG_NON_CACHEABLE)) != 0
  · simp only [hb, ite_true, pure, Except.pure]
  · simp only [hb, Bool.false_eq_true, ite_false, eq_ascii_fold_refl, ite_true, Hiss.bind_ok,
      pure, Except.pure]

theorem consume_empty_header_terminator_oob_zero (buf : Array UInt8) (cursor : Int64)
    (hoob : ¬((cursor ≥ 0) ∧ (cursor < Hiss.len buf))) :
    consume_empty_header_terminator buf cursor = .ok (0, cursor) := by
  unfold consume_empty_header_terminator
  have hc : ((cursor >= 0) && (cursor < Hiss.len buf)) = false := by
    cases h : ((cursor >= 0) && (cursor < Hiss.len buf))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp [hc, pure, Except.pure]

theorem consume_empty_header_terminator_bare_lf_rejected (buf : Array UInt8) (cursor : Int64)
    (hge : 0 ≤ cursor.toInt) (hlt : cursor.toInt < (buf.size : Int)) (hlen : buf.size < 2 ^ 63)
    (hlf : buf[cursor.toInt.toNat]'(by omega) = 10) :
    consume_empty_header_terminator buf cursor = .ok (-1, cursor) := by
  unfold consume_empty_header_terminator
  have hge0 : cursor ≥ 0 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le]
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
  have hltl : cursor < Hiss.len buf := by
    rw [Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt buf hlen]; omega
  have hget : Hiss.get buf cursor = .ok 10 := by
    rw [Hiss.get_of_bounds buf cursor hge (by omega)]
    exact congrArg Except.ok hlf
  simp only [hge0, hltl, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false,
    hget, Hiss.bind_ok, show ((10 : UInt8) == 13) = false from rfl, beq_self_eq_true, ite_true,
    pure, Except.pure]

theorem consume_empty_header_terminator_crlf_advances_two (buf : Array UInt8) (cursor : Int64)
    (hge : 0 ≤ cursor.toInt) (hlt : cursor.toInt + 1 < (buf.size : Int)) (hlen : buf.size < 2 ^ 62)
    (hcr : buf[cursor.toInt.toNat]'(by omega) = 13)
    (hlf : buf[(cursor.toInt + 1).toNat]'(by omega) = 10) :
    consume_empty_header_terminator buf cursor = .ok (1, cursor + 2) := by
  unfold consume_empty_header_terminator
  have hge0 : cursor ≥ 0 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le]
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
  have hltl : cursor < Hiss.len buf := by
    rw [Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt buf (by omega)]; omega
  have hc1_toInt : (cursor + 1).toInt = cursor.toInt + 1 := by
    rw [Int64.toInt_add]
    have h1 : (1 : Int64).toInt = 1 := rfl
    rw [h1]; exact Int.bmod_eq_of_le (by omega) (by omega)
  have hge1 : cursor + 1 ≥ 0 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, hc1_toInt]
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
  have hlt1 : cursor + 1 < Hiss.len buf := by
    rw [Int64.lt_iff_toInt_lt, hc1_toInt, Hiss.int64_len_toInt buf (by omega)]; omega
  have hget0 : Hiss.get buf cursor = .ok 13 := by
    rw [Hiss.get_of_bounds buf cursor hge (by omega)]
    exact congrArg Except.ok hcr
  have hget1 : Hiss.get buf (cursor + 1) = .ok 10 := by
    rw [Hiss.get_of_bounds buf (cursor + 1) (by omega) (by omega)]
    have hidx : (cursor + 1).toInt.toNat = (cursor.toInt + 1).toNat := by rw [hc1_toInt]
    congr 1; simp only [hidx]; exact hlf
  simp only [hge0, hltl, hge1, hlt1, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true,
    ite_false, hget0, hget1, Hiss.bind_ok, beq_self_eq_true, ite_true, pure, Except.pure]

set_option maxRecDepth 4096 in
theorem is_valid_header_value_byte_rfc9110 (b : UInt8) :
    is_valid_header_value_byte b = .ok (decide (b = 9 ∨ (0x20 ≤ b ∧ b ≠ 0x7F))) := by
  have hall : ∀ x : UInt8,
      is_valid_header_value_byte x = .ok (decide (x = 9 ∨ (0x20 ≤ x ∧ x ≠ 0x7F))) := by
    decide
  exact hall b

theorem is_valid_reason_phrase_empty_true :
    is_valid_reason_phrase #[] = .ok true := by
  decide

theorem hash_header_name_ascii_case_insensitive_vectors :
    hash_header_name #[67, 111, 110, 116, 101, 110, 116, 45, 84, 121, 112, 101] =
      hash_header_name #[99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101] ∧
    hash_header_name #[72, 79, 83, 84] = hash_header_name #[104, 111, 115, 116] := by
  decide

theorem calc_entry_match_bytes_non_stack_neg1 (raw : Array UInt8) (e : HeaderEntry) (name : Array UInt8)
    (hns : e.reserved ≠ HEADER_SRC_STACK) :
    calc_entry_match_bytes raw e name = .ok (-1) := by
  unfold calc_entry_match_bytes
  simp only [beq_false_of_ne hns, Bool.false_and, Bool.not_false, ite_true, pure, Except.pure]

#guard should_update_header_304 0 #[99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] == .ok false
#guard should_update_header_304 0 #[101, 116, 97, 103] == .ok true
#guard should_update_header_304 HEADER_FLAG_COOKIE_STATE #[101, 116, 97, 103] == .ok false
#guard parse_http_status_line #[72, 84, 84, 80, 47, 49, 46, 49, 32, 50, 48, 48, 32, 79, 75]
  0 0 0 H1ResponseParseMode.Strict == .ok (HeaderParseError.None, 1, 1, 200)
#guard parse_http_status_line #[72, 84, 84, 80, 47, 49, 46, 49, 32, 57, 57, 57, 32, 88]
  0 0 0 H1ResponseParseMode.Strict == .ok (HeaderParseError.MalformedStatusLine, 0, 0, 0)
#guard parse_http_status_line #[72, 84, 84, 80] 0 0 0 H1ResponseParseMode.Strict ==
  .ok (HeaderParseError.MalformedStatusLine, 0, 0, 0)

end WingProofs.HttpHeadersInternalProps

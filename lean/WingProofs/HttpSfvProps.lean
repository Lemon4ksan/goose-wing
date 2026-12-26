-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.HttpSfv`
-- (translated from goose-wing/http/sfv_sig_internal.goose, RFC 9651 Structured Field Values).
import Hiss
import WingProofs.Gen.HttpSfv

namespace WingProofs.HttpSfvProps

open Hiss
open WingProofs.Gen.HttpSfv

/-- Formal counterexample witness for Bug #1 (reported on board #20):
`sf_check_escape` checks `p >= 0 && p + 1 < src.len` without guarding `p < I64_MAX`.
At `p = 0x7FFFFFFFFFFFFFFF` (`I64_MAX`), `p + 1` wraps to `I64_MIN < 0 = #[].len`,
bypassing the guard and performing an out-of-bounds read on an empty slice. -/
theorem sf_check_escape_i64_max_overflow_bug :
    sf_check_escape #[] 0x7FFFFFFFFFFFFFFF = .error .outOfBounds := by
  decide

/-- Under safe index bounds (`p < I64_MAX`), `sf_check_escape` never aborts. -/
theorem sf_check_escape_safe_non_abort (src : Array UInt8) (p : Int64)
    (hsz : src.size < 2 ^ 62) (hp : p.toInt < 2 ^ 62) :
    ∃ r, sf_check_escape src p = .ok r := by
  unfold sf_check_escape
  have hlen : (Hiss.len src).toInt = (src.size : Int) := int64_len_toInt src (by omega)
  by_cases hneg : p.toInt < 0
  · have hnot : ¬(p ≥ 0) := fun h => by
      have := Int64.le_iff_toInt_le.mp h
      have h0 : (0 : Int64).toInt = 0 := rfl; omega
    exact ⟨false, by simp [hnot, pure, Except.pure]⟩
  · have hp1 : (p + 1).toInt = p.toInt + 1 := by
      rw [Int64.toInt_add]
      have h1 : (1 : Int64).toInt = 1 := rfl
      rw [h1]; exact Int.bmod_eq_of_le (by omega) (by omega)
    by_cases hlt : p.toInt + 1 < (src.size : Int)
    · have hcond : ((p >= 0) && ((p + 1) < Hiss.len src)) = true := by
        simp only [Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, Int64.le_iff_toInt_le,
          Int64.lt_iff_toInt_lt, hp1, hlen]
        have h0 : (0 : Int64).toInt = 0 := rfl; omega
      have hg := Hiss.get_of_bounds src (p + 1) (by omega) (by omega)
      simp only [hcond, Bool.not_true, hg, bind_ok]
      exact ⟨_, rfl⟩
    · have hnot : ¬((p + 1) < Hiss.len src) := fun h => by
        have := Int64.lt_iff_toInt_lt.mp h; omega
      exact ⟨false, by simp [hnot, pure, Except.pure]⟩

private theorem cast_u8_i32_toInt (x : UInt8) :
    (Hiss.cast x : Int32).toInt = (x.toNat : Int) := by
  have hx : x.toNat < 256 := x.toBitVec.isLt
  rw [Hiss.cast_u8_i32_eq, Int32.toInt, Int32.toBitVec_ofBitVec, BitVec.toInt_eq_toNat_bmod,
    BitVec.toNat_setWidth]
  have hxn : x.toBitVec.toNat = x.toNat := rfl
  rw [hxn, Nat.mod_eq_of_lt (by omega), Int.bmod_eq_of_le (by omega) (by omega)]

set_option maxRecDepth 2000 in
/-- RFC 9651 §4.2.10: `sf_decode_pct_hex` never aborts for any byte pair,
rejects uppercase `A-F`, and returns either `-1` or an exact byte in `[0, 255]`. -/
theorem sf_decode_pct_hex_non_abort_and_bounds (hi lo : UInt8) :
    ∃ v, sf_decode_pct_hex hi lo = .ok v ∧
      (v = -1 ∨ (0 ≤ v.toInt ∧ v.toInt ≤ 255)) := by
  unfold sf_decode_pct_hex
  have hsz : SF_LC_HEX_LUT.size = 256 := rfl
  have hc1 : (Hiss.cast hi : Int64).toInt = (hi.toNat : Int) := cast_u8_i64_toInt hi
  have hc2 : (Hiss.cast lo : Int64).toInt = (lo.toNat : Int) := cast_u8_i64_toInt lo
  have hhi : hi.toNat < 256 := hi.toBitVec.isLt
  have hlo : lo.toNat < 256 := lo.toBitVec.isLt
  have hg1 := Hiss.get_of_bounds SF_LC_HEX_LUT (Hiss.cast hi : Int64) (by omega) (by omega)
  have hg2 := Hiss.get_of_bounds SF_LC_HEX_LUT (Hiss.cast lo : Int64) (by omega) (by omega)
  rw [hg1, hg2]
  simp only [bind_ok]
  let v1 := SF_LC_HEX_LUT[(Hiss.cast hi : Int64).toInt.toNat]'(by omega)
  let v2 := SF_LC_HEX_LUT[(Hiss.cast lo : Int64).toInt.toNat]'(by omega)
  by_cases hbad : (v1 == 255) || (v2 == 255)
  · simp only [v1, v2] at hbad
    simp only [hbad, ite_true]
    exact ⟨-1, rfl, Or.inl rfl⟩
  · simp only [v1, v2] at hbad
    simp only [hbad]
    refine ⟨_, rfl, Or.inr ?_⟩
    have hrlt : (Hiss.shl v1 4 ||| v2).toNat < 256 := (Hiss.shl v1 4 ||| v2).toBitVec.isLt
    have hcast := cast_u8_i32_toInt (Hiss.shl v1 4 ||| v2)
    dsimp only [v1, v2] at hrlt hcast
    exact ⟨by omega, by omega⟩

set_option maxRecDepth 2000 in
theorem sf_decode_pct_hex_rejects_uppercase :
    sf_decode_pct_hex 65 48 = .ok (-1) ∧
    sf_decode_pct_hex 48 70 = .ok (-1) ∧
    sf_decode_pct_hex 97 102 = .ok 0xAF ∧
    sf_decode_pct_hex 48 48 = .ok 0 := by
  decide

set_option maxRecDepth 2000 in
/-- `sf_step_utf8_dfa` NEVER aborts for any byte `b` and any `Int64` DFA state. -/
theorem sf_step_utf8_dfa_non_abort (b : UInt8) (state : Int64) :
    ∃ ok s', sf_step_utf8_dfa b state = .ok (ok, s') := by
  unfold sf_step_utf8_dfa
  have hsz1 : UTF8_DFA_CLASS.size = 256 := rfl
  have hsz2 : UTF8_DFA_TRANS.size = 108 := rfl
  have hcb : (Hiss.cast b : Int64).toInt = (b.toNat : Int) := cast_u8_i64_toInt b
  have hblt : b.toNat < 256 := b.toBitVec.isLt
  have hg1 := Hiss.get_of_bounds UTF8_DFA_CLASS (Hiss.cast b : Int64) (by omega) (by omega)
  rw [hg1]; simp only [bind_ok]
  let idx := state + UTF8_DFA_CLASS[(Hiss.cast b : Int64).toInt.toNat]'(by omega)
  by_cases hok : !((idx >= 0) && (idx < 108))
  · simp only [idx] at hok
    simp only [hok, ite_true]
    exact ⟨false, state, rfl⟩
  · have hge : 0 ≤ idx.toInt := by
      cases hc : decide (idx ≥ 0)
      · simp [hc] at hok
      · have := Int64.le_iff_toInt_le.mp (of_decide_eq_true hc)
        have h0 : (0 : Int64).toInt = 0 := rfl; omega
    have hlt : idx.toInt < 108 := by
      cases hc : decide (idx < 108)
      · simp [hc] at hok
      · have := Int64.lt_iff_toInt_lt.mp (of_decide_eq_true hc)
        have h108 : (108 : Int64).toInt = 108 := rfl; omega
    have hg2 := Hiss.get_of_bounds UTF8_DFA_TRANS idx hge (by omega)
    simp only [idx] at hok hg2
    simp only [hok, hg2, bind_ok]
    exact ⟨_, _, rfl⟩

theorem is_sf_key_char_rejects_uppercase_and_ctl (b : UInt8) :
    is_sf_key_char b = true →
      (b.toNat ≥ 97 ∧ b.toNat ≤ 122) ∨ (b.toNat ≥ 48 ∧ b.toNat ≤ 57) ∨
      b = 95 ∨ b = 45 ∨ b = 46 ∨ b = 42 := by
  unfold is_sf_key_char is_ascii_digit
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq,
    beq_iff_eq, ge_iff_le, UInt8.le_iff_toNat_le]
  intro h
  rcases h with (((((h1 | h2) | h3) | h4) | h5) | h6)
  · exact Or.inl h1
  · exact Or.inr (Or.inl h2)
  · exact Or.inr (Or.inr (Or.inl h3))
  · exact Or.inr (Or.inr (Or.inr (Or.inl h4)))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h5))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h6))))

theorem is_valid_sf_base64_vectors :
    is_valid_sf_base64 "".toUTF8.data = true ∧
    is_valid_sf_base64 "YQ==".toUTF8.data = true ∧
    is_valid_sf_base64 "YWI=".toUTF8.data = true ∧
    is_valid_sf_base64 "YWJj".toUTF8.data = true ∧
    is_valid_sf_base64 "====".toUTF8.data = false ∧
    is_valid_sf_base64 "Y===".toUTF8.data = false ∧
    is_valid_sf_base64 "Y=ab".toUTF8.data = false ∧
    is_valid_sf_base64 "YWJ".toUTF8.data = false := by
  decide

end WingProofs.HttpSfvProps

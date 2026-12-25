-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsAsn1` (translated from goose-wing/tls/asn1.goose).
-- Covers X.690 §8.3 minimal DER integers, RFC 5280 §4.1.2.2 serial numbers, BE readers, and Span16 bounds.
--
-- `hiss 0.4.1` emitter bugs preventing the remaining `tls/asn1.goose` functions from elaborating:
-- 1. `validate_asn1_bit_string` (`tls/asn1.goose:146`): `val[^1..]` is emitted verbatim as
--    `Hiss.slice val ^1 (Hiss.len val)` (invalid Lean syntax).
-- 2. `days_in_month` (`core/time/calendar.goose:130`): tail `match` expression without `return`
--    emits empty `if`/`else if`/`else` branches, breaking `validate_time_fields`,
--    `civil_to_epoch_seconds`, `parse_asn1_date_tail`, `parse_utc_time`, `parse_generalized_time`,
--    and `parse_asn1_time`.
-- 3. `is_leap_year` lives in `core/time/calendar.goose` and is omitted by `hiss --fn` on `tls/asn1.goose`.
import WingProofs.Gen.TlsAsn1

namespace WingProofs.TlsAsn1Props

open Hiss
open WingProofs.Gen.TlsAsn1

-- ---- Concrete X.690 §8.3 & Span16 ground-truth checks ----

#guard asn1_read_be_u16 #[0x01, 0x02] == .ok 0x0102
#guard asn1_read_be_u16 #[0x01] == .ok 0
#guard asn1_read_be_u24 #[0x01, 0x02, 0x03] == .ok 0x010203
#guard asn1_read_be_u24 #[0x01, 0x02] == .ok 0
#guard asn1_read_be_u32 #[0x01, 0x02, 0x03, 0x04] == .ok 0x01020304
#guard asn1_read_be_u32 #[0x01, 0x02, 0x03] == .ok 0
#guard validate_asn1_integer #[] false == .ok false
#guard validate_asn1_integer #[0x00] false == .ok true
#guard validate_asn1_integer #[0x00] true == .ok false
#guard validate_asn1_integer #[0x00, 0x7F] false == .ok false
#guard validate_asn1_integer #[0x00, 0x80] false == .ok true
#guard validate_asn1_integer #[0x00, 0x80] true == .ok true
#guard validate_asn1_integer #[0xFF, 0x80] false == .ok false
#guard validate_asn1_integer #[0xFF, 0x7F] false == .ok true
#guard validate_asn1_integer #[0x80] true == .ok false
#guard validate_asn1_integer (Array.replicate 20 0x7F) true == .ok true
#guard validate_asn1_integer (Array.replicate 21 0x7F) true == .ok false
#guard validate_asn1_integer (#[0x00] ++ Array.replicate 20 0x80) true == .ok true
#guard validate_asn1_integer (#[0x00] ++ Array.replicate 21 0x80) true == .ok false
#guard span_slice #[10, 20, 30, 40] { offset := 1, length := 2 } == .ok #[20, 30]
#guard span_slice #[10, 20, 30, 40] { offset := 3, length := 2 } == .ok #[]
#guard span_slice #[10, 20, 30, 40] { offset := 5, length := 0 } == .ok #[]
#guard span_from_end 10 3 4 == { offset := 3, length := 4 }
#guard span_from_end 10 3 0 == { offset := 0, length := 0 }
#guard span_from_end 10 11 1 == { offset := 0, length := 0 }
#guard span_from_end 70000 0 1 == { offset := 0, length := 0 }

-- ---- Local cast helper (reusing `Hiss.Prelude` lemmas) ----

private theorem cast_i64_u16_le_toNat (x : Int64)
    (hlo : 0 ≤ x.toInt) (hhi : x.toInt ≤ 65535) :
    (Hiss.cast x : UInt16).toNat = x.toInt.toNat :=
  Hiss.cast_i64_u16_toNat x hlo (by omega)

-- ---- Big-endian readers ----

theorem asn1_read_be_u16_short (buf : Array UInt8) (h : buf.size < 2) :
    asn1_read_be_u16 buf = .ok 0 := by
  have hlen := Hiss.int64_len_toInt buf (by omega)
  have h2 : (2 : Int64).toInt = 2 := by decide
  have hlt : Hiss.len buf < 2 := Int64.lt_iff_toInt_lt.mpr (by omega)
  simp [asn1_read_be_u16, hlt, pure, Except.pure]

theorem asn1_read_be_u16_spec (buf : Array UInt8) (h : 2 ≤ buf.size) (hsz : buf.size < 2 ^ 63) :
    asn1_read_be_u16 buf = .ok (Hiss.shl (Hiss.cast buf[0] : UInt16) 8 ||| (Hiss.cast buf[1] : UInt16)) := by
  have hlen := Hiss.int64_len_toInt buf hsz
  have h2 : (2 : Int64).toInt = 2 := by decide
  have hnot_lt : ¬ (Hiss.len buf < 2) := by
    intro hh; have := Int64.lt_iff_toInt_lt.mp hh; omega
  have h0 : (0 : Int64).toInt = 0 := by decide
  have h1 : (1 : Int64).toInt = 1 := by decide
  unfold asn1_read_be_u16
  rw [ite_eq_right hnot_lt, Hiss.get_of_bounds buf 0 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [Hiss.get_of_bounds buf 1 (by omega) (by omega)]
  rfl

theorem asn1_read_be_u24_short (buf : Array UInt8) (h : buf.size < 3) :
    asn1_read_be_u24 buf = .ok 0 := by
  have hlen := Hiss.int64_len_toInt buf (by omega)
  have h3 : (3 : Int64).toInt = 3 := by decide
  have hlt : Hiss.len buf < 3 := Int64.lt_iff_toInt_lt.mpr (by omega)
  simp [asn1_read_be_u24, hlt, pure, Except.pure]

theorem asn1_read_be_u32_short (buf : Array UInt8) (h : buf.size < 4) :
    asn1_read_be_u32 buf = .ok 0 := by
  have hlen := Hiss.int64_len_toInt buf (by omega)
  have h4 : (4 : Int64).toInt = 4 := by decide
  have hlt : Hiss.len buf < 4 := Int64.lt_iff_toInt_lt.mpr (by omega)
  simp [asn1_read_be_u32, hlt, pure, Except.pure]

theorem asn1_read_be_u24_le_max (buf : Array UInt8) (hsz : buf.size < 2 ^ 63) :
    ∃ v, asn1_read_be_u24 buf = .ok v ∧ v ≤ 0xFFFFFF := by
  by_cases h : buf.size < 3
  · exact ⟨0, asn1_read_be_u24_short buf h, by decide⟩
  · have hlen := Hiss.int64_len_toInt buf hsz
    have h3 : (3 : Int64).toInt = 3 := by decide
    have hnot_lt : ¬ (Hiss.len buf < 3) := by
      intro hh; have := Int64.lt_iff_toInt_lt.mp hh; omega
    have h2 : (2 : Int64).toInt = 2 := by decide
    unfold asn1_read_be_u24
    rw [ite_eq_right hnot_lt, asn1_read_be_u16_spec buf (by omega) hsz]
    dsimp only [bind, Except.bind, pure, Except.pure]
    rw [Hiss.get_of_bounds buf 2 (by omega) (by omega)]
    dsimp only [bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    simp only [cast_u8_u16_eq, cast_u16_u32_eq, cast_u8_u32_eq, shl_u16_nat_eq, shl_u32_nat_eq]
    have hc8_16 : UInt16.ofNat (8 % 16) = 8 := by decide
    have hc8_32 : UInt32.ofNat (8 % 32) = 8 := by decide
    rw [hc8_16, hc8_32, show buf[(2 : Int64).toInt.toNat] = buf[2] from rfl]
    apply UInt32.le_iff_toNat_le.mpr
    rw [UInt32.toNat_or, UInt32.toNat_shiftLeft]
    have hhi16 : (UInt16.ofBitVec (buf[0].toBitVec.setWidth 16) <<< 8 |||
        UInt16.ofBitVec (buf[1].toBitVec.setWidth 16)).toNat < 2 ^ 16 :=
      (UInt16.ofBitVec (buf[0].toBitVec.setWidth 16) <<< 8 |||
        UInt16.ofBitVec (buf[1].toBitVec.setWidth 16)).toBitVec.isLt
    have hhi32 : (UInt32.ofBitVec ((UInt16.ofBitVec (buf[0].toBitVec.setWidth 16) <<< 8 |||
        UInt16.ofBitVec (buf[1].toBitVec.setWidth 16)).toBitVec.setWidth 32)).toNat < 2 ^ 16 := by
      change (((UInt16.ofBitVec (buf[0].toBitVec.setWidth 16) <<< 8 |||
        UInt16.ofBitVec (buf[1].toBitVec.setWidth 16)).toBitVec.setWidth 32)).toNat < 2 ^ 16
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
      exact hhi16
    have hb2 : (UInt32.ofBitVec (buf[2].toBitVec.setWidth 32)).toNat < 2 ^ 8 := by
      change (buf[2].toBitVec.setWidth 32).toNat < 2 ^ 8
      have h2lt : buf[2].toNat < 2 ^ 8 := buf[2].toBitVec.isLt
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
      exact h2lt
    have hsh : ((UInt32.ofBitVec ((UInt16.ofBitVec (buf[0].toBitVec.setWidth 16) <<< 8 |||
        UInt16.ofBitVec (buf[1].toBitVec.setWidth 16)).toBitVec.setWidth 32)).toNat <<<
        ((8 : UInt32).toNat % 32)) % 2 ^ 32 < 2 ^ 24 := by
      rw [show (8 : UInt32).toNat % 32 = 8 from rfl, Nat.shiftLeft_eq,
        Nat.mod_eq_of_lt (by omega)]
      omega
    have hor_lt : (((UInt32.ofBitVec ((UInt16.ofBitVec (buf[0].toBitVec.setWidth 16) <<< 8 |||
        UInt16.ofBitVec (buf[1].toBitVec.setWidth 16)).toBitVec.setWidth 32)).toNat <<<
        ((8 : UInt32).toNat % 32)) % 2 ^ 32 |||
        (UInt32.ofBitVec (buf[2].toBitVec.setWidth 32)).toNat) < 2 ^ 24 := by
      have hmod : ((((UInt32.ofBitVec ((UInt16.ofBitVec (buf[0].toBitVec.setWidth 16) <<< 8 |||
          UInt16.ofBitVec (buf[1].toBitVec.setWidth 16)).toBitVec.setWidth 32)).toNat <<<
          ((8 : UInt32).toNat % 32)) % 2 ^ 32 |||
          (UInt32.ofBitVec (buf[2].toBitVec.setWidth 32)).toNat) % 2 ^ 24) =
          ((((UInt32.ofBitVec ((UInt16.ofBitVec (buf[0].toBitVec.setWidth 16) <<< 8 |||
          UInt16.ofBitVec (buf[1].toBitVec.setWidth 16)).toBitVec.setWidth 32)).toNat <<<
          ((8 : UInt32).toNat % 32)) % 2 ^ 32 |||
          (UInt32.ofBitVec (buf[2].toBitVec.setWidth 32)).toNat)) := by
        apply Nat.eq_of_testBit_eq; intro i
        rw [Nat.testBit_mod_two_pow]
        by_cases hi : i < 24
        · simp [hi]
        · have hle : 24 ≤ i := by omega
          rw [Nat.testBit_or,
            Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hsh (Nat.pow_le_pow_right (by omega) hle)),
            Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (by omega : _ < 2 ^ 24) (Nat.pow_le_pow_right (by omega) hle))]
          simp [hi]
      rw [← hmod]; exact Nat.mod_lt _ (by decide)
    have hmax : (0xFFFFFF : UInt32).toNat = 2 ^ 24 - 1 := by decide
    omega

-- ---- Minimal DER INTEGER rules (X.690 §8.3 & RFC 5280 §4.1.2.2) ----

theorem validate_asn1_integer_empty (is_serial : Bool) :
    validate_asn1_integer #[] is_serial = .ok false := by
  simp [validate_asn1_integer, Hiss.len, pure, Except.pure]

theorem validate_asn1_integer_single_non_serial (b : UInt8) :
    validate_asn1_integer #[b] false = .ok true := by
  simp [validate_asn1_integer, Hiss.len, Hiss.get, pure, Except.pure, bind, Except.bind]

theorem validate_asn1_integer_redundant_zero (val : Array UInt8) (is_serial : Bool)
    (h1 : 1 < val.size) (hsz : val.size < 2 ^ 63)
    (hb0 : val[0] = 0x00) (hb1 : val[1] &&& 0x80 = 0) :
    validate_asn1_integer val is_serial = .ok false := by
  have hlen := Hiss.int64_len_toInt val hsz
  have h1_to : (1 : Int64).toInt = 1 := by decide
  have hge1 : Hiss.len val >= 1 := Int64.le_iff_toInt_le.mpr (by omega)
  have hgt1 : Hiss.len val > 1 := Int64.lt_iff_toInt_lt.mpr (by omega)
  have hz : (0 : Int64).toInt = 0 := by decide
  have ho : (1 : Int64).toInt = 1 := by decide
  unfold validate_asn1_integer
  simp only [hge1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [Hiss.get_of_bounds val 0 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  simp only [show val[(0 : Int64).toInt.toNat] = val[0] from rfl,
             hb0, beq_self_eq_true, hgt1, decide_true, Bool.and_self, ↓reduceIte]
  rw [Hiss.get_of_bounds val 1 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  simp only [show val[(1 : Int64).toInt.toNat] = val[1] from rfl, hb1, beq_self_eq_true, ↓reduceIte]

theorem validate_asn1_integer_redundant_ff (val : Array UInt8) (is_serial : Bool)
    (h1 : 1 < val.size) (hsz : val.size < 2 ^ 63)
    (hb0 : val[0] = 0xFF) (hb1 : val[1] &&& 0x80 ≠ 0) :
    validate_asn1_integer val is_serial = .ok false := by
  have hlen := Hiss.int64_len_toInt val hsz
  have h1_to : (1 : Int64).toInt = 1 := by decide
  have hge1 : Hiss.len val >= 1 := Int64.le_iff_toInt_le.mpr (by omega)
  have hgt1 : Hiss.len val > 1 := Int64.lt_iff_toInt_lt.mpr (by omega)
  have hz : (0 : Int64).toInt = 0 := by decide
  have ho : (1 : Int64).toInt = 1 := by decide
  unfold validate_asn1_integer
  simp only [hge1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [Hiss.get_of_bounds val 0 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  simp only [show val[(0 : Int64).toInt.toNat] = val[0] from rfl,
             hb0, show ((0xFF : UInt8) == 0x00) = false by decide, Bool.false_and,
             Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, hgt1, decide_true, Bool.and_self]
  rw [Hiss.get_of_bounds val 1 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  simp only [show val[(1 : Int64).toInt.toNat] = val[1] from rfl,
             bne_iff_ne, ne_eq, hb1, not_false_eq_true, ↓reduceIte]

theorem validate_asn1_integer_minimal_zero_ok (val : Array UInt8)
    (h1 : 1 < val.size) (hsz : val.size < 2 ^ 63)
    (hb0 : val[0] = 0x00) (hb1 : val[1] &&& 0x80 ≠ 0) :
    validate_asn1_integer val false = .ok true := by
  have hlen := Hiss.int64_len_toInt val hsz
  have h1_to : (1 : Int64).toInt = 1 := by decide
  have hge1 : Hiss.len val >= 1 := Int64.le_iff_toInt_le.mpr (by omega)
  have hgt1 : Hiss.len val > 1 := Int64.lt_iff_toInt_lt.mpr (by omega)
  have hz : (0 : Int64).toInt = 0 := by decide
  have ho : (1 : Int64).toInt = 1 := by decide
  unfold validate_asn1_integer
  simp only [hge1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [Hiss.get_of_bounds val 0 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  simp only [show val[(0 : Int64).toInt.toNat] = val[0] from rfl,
             hb0, beq_self_eq_true, hgt1, decide_true, Bool.and_self, ↓reduceIte]
  rw [Hiss.get_of_bounds val 1 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  simp only [show val[(1 : Int64).toInt.toNat] = val[1] from rfl,
             beq_iff_eq, hb1, ↓reduceIte, Bool.false_eq_true]

theorem validate_asn1_integer_minimal_ff_ok (val : Array UInt8)
    (h1 : 1 < val.size) (hsz : val.size < 2 ^ 63)
    (hb0 : val[0] = 0xFF) (hb1 : val[1] &&& 0x80 = 0) :
    validate_asn1_integer val false = .ok true := by
  have hlen := Hiss.int64_len_toInt val hsz
  have h1_to : (1 : Int64).toInt = 1 := by decide
  have hge1 : Hiss.len val >= 1 := Int64.le_iff_toInt_le.mpr (by omega)
  have hgt1 : Hiss.len val > 1 := Int64.lt_iff_toInt_lt.mpr (by omega)
  have hz : (0 : Int64).toInt = 0 := by decide
  have ho : (1 : Int64).toInt = 1 := by decide
  unfold validate_asn1_integer
  simp only [hge1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [Hiss.get_of_bounds val 0 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  simp only [show val[(0 : Int64).toInt.toNat] = val[0] from rfl,
             hb0, show ((0xFF : UInt8) == 0x00) = false by decide, Bool.false_and,
             Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, hgt1, decide_true, Bool.and_self]
  rw [Hiss.get_of_bounds val 1 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  simp only [show val[(1 : Int64).toInt.toNat] = val[1] from rfl,
             bne_iff_ne, ne_eq, hb1, not_true_eq_false, ↓reduceIte, Bool.false_eq_true]

/-- Soundness of accepted DER integers: never empty, no redundant leading `0x00`/`0xFF`,
and X.509 serial numbers are strictly positive and at most 20 content octets (21 with leading `0x00`). -/
theorem validate_asn1_integer_ok_sound (val : Array UInt8) (is_serial : Bool)
    (hsz : val.size < 2 ^ 63) (hok : validate_asn1_integer val is_serial = .ok true) :
    ∃ h0 : 0 < val.size,
      (∀ h1 : 1 < val.size, val[0]'h0 = 0x00 → val[1]'h1 &&& 0x80 ≠ 0) ∧
      (∀ h1 : 1 < val.size, val[0]'h0 = 0xFF → val[1]'h1 &&& 0x80 = 0) ∧
      (is_serial = true →
        val[0]'h0 &&& 0x80 = 0 ∧
        (val.size = 1 → val[0]'h0 ≠ 0x00) ∧
        val.size ≤ if val[0]'h0 = 0x00 then 21 else 20) := by
  have hlen := Hiss.int64_len_toInt val hsz
  have h0_pos : 0 < val.size := by
    apply Classical.byContradiction
    intro hemp
    have : val = #[] := Array.eq_empty_of_size_eq_zero (by omega)
    rw [this, validate_asn1_integer_empty] at hok
    cases hok
  have h1_to : (1 : Int64).toInt = 1 := by decide
  have hge1 : Hiss.len val >= 1 := Int64.le_iff_toInt_le.mpr (by omega)
  have hz : (0 : Int64).toInt = 0 := by decide
  have ho : (1 : Int64).toInt = 1 := by decide
  refine ⟨h0_pos, ?_, ?_, ?_⟩
  · intro h1 hb0
    apply Classical.byContradiction
    intro hb1
    rw [validate_asn1_integer_redundant_zero val is_serial h1 hsz hb0 (Classical.not_not.mp hb1)] at hok
    cases hok
  · intro h1 hb0
    apply Classical.byContradiction
    intro hb1
    rw [validate_asn1_integer_redundant_ff val is_serial h1 hsz hb0 hb1] at hok
    cases hok
  · intro hser
    subst hser
    have hg0 : Hiss.get val 0 = .ok (val[0]'h0_pos) := Hiss.get_of_bounds val 0 (by omega) (by omega)
    have hpos : (val[0]'h0_pos) &&& 0x80 = 0 := by
      cases hc : (((val[0]'h0_pos) &&& 0x80) == 0)
      · have hne0 : (val[0]'h0_pos) ≠ 0x00 := by
          intro hb0; simp [hb0] at hc
        have hc1 : (((val[0]'h0_pos) == 0x00) && (Hiss.len val > 1)) = false := by
          simp [hne0]
        unfold validate_asn1_integer at hok
        simp only [hge1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
                   hg0, hc1, bind, Except.bind, pure, Except.pure] at hok
        by_cases c2 : (((val[0]'h0_pos) == 0xFF) && (Hiss.len val > 1)) = true
        · have h1lt : 1 < val.size := by
            have hgt : Hiss.len val > 1 := of_decide_eq_true (Bool.and_eq_true _ _ |>.mp c2).2
            have := Int64.lt_iff_toInt_lt.mp hgt
            omega
          have hg1 : Hiss.get val 1 = .ok (val[1]'h1lt) := Hiss.get_of_bounds val 1 (by omega) (by omega)
          simp only [c2, ↓reduceIte, hg1, bind, Except.bind, pure, Except.pure] at hok
          cases hcd : (((val[1]'h1lt) &&& 0x80) != 0)
          · simp only [hcd, Bool.false_eq_true, ↓reduceIte, hc, Bool.not_false] at hok
            cases hok
          · simp only [hcd, ↓reduceIte] at hok
            cases hok
        · simp only [c2, Bool.false_eq_true, ↓reduceIte, hc, Bool.not_false] at hok
          cases hok
      · exact beq_iff_eq.mp hc
    have hpos_b : (((val[0]'h0_pos) &&& 0x80) == 0) = true := beq_iff_eq.mpr hpos
    have hne_zero : val.size = 1 → (val[0]'h0_pos) ≠ 0x00 := by
      intro hsz1 hb0
      have hv : val = #[0x00] := by
        apply Array.ext (by simp [hsz1])
        intro i hi1 hi2
        have : i = 0 := by omega
        subst this
        simpa using hb0
      rw [hv] at hok
      exact absurd hok (by decide)
    have hmax_le : val.size ≤ if (val[0]'h0_pos) = 0x00 then 21 else 20 := by
      apply Classical.byContradiction
      intro hgt
      have hgt1 : 1 < val.size := by
        split at hgt <;> omega
      have hlen_ne1 : (Hiss.len val != 1) = true := by
        simp only [bne_iff_ne, ne_eq]
        intro heq
        have := congrArg Int64.toInt heq
        omega
      have hlen_gt_max : ¬ (Hiss.len val <= (if (val[0]'h0_pos) == 0x00 then (21 : Int64) else 20)) := by
        intro hle
        have hle' := Int64.le_iff_toInt_le.mp hle
        by_cases hb0 : (val[0]'h0_pos) = 0x00
        · simp only [hb0, beq_self_eq_true, ↓reduceIte] at hle' hgt
          have h21 : (21 : Int64).toInt = 21 := by decide
          rw [h21] at hle'
          omega
        · have hb0f : ((val[0]'h0_pos) == 0x00) = false := beq_eq_false_iff_ne.mpr hb0
          rw [if_neg hb0] at hgt
          simp only [hb0f, Bool.false_eq_true, ↓reduceIte] at hle'
          have h20 : (20 : Int64).toInt = 20 := by decide
          rw [h20] at hle'
          omega
      have hg1 : Hiss.get val 1 = .ok (val[1]'hgt1) := Hiss.get_of_bounds val 1 (by omega) hgt1
      unfold validate_asn1_integer at hok
      simp only [hge1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
                 hg0, bind, Except.bind, pure, Except.pure] at hok
      by_cases c1 : (((val[0]'h0_pos) == 0x00) && (Hiss.len val > 1)) = true
      · simp only [c1, ↓reduceIte, hg1, bind, Except.bind, pure, Except.pure] at hok
        cases hcd : (((val[1]'hgt1) &&& 0x80) == 0)
        · simp only [hcd, Bool.false_eq_true, ↓reduceIte, hpos_b, Bool.not_true,
                     hlen_ne1, decide_eq_false hlen_gt_max] at hok
          cases hok
        · simp only [hcd, ↓reduceIte] at hok; cases hok
      · simp only [c1, Bool.false_eq_true, ↓reduceIte] at hok
        by_cases c2 : (((val[0]'h0_pos) == 0xFF) && (Hiss.len val > 1)) = true
        · simp only [c2, ↓reduceIte, hg1, bind, Except.bind, pure, Except.pure] at hok
          cases hcd : (((val[1]'hgt1) &&& 0x80) != 0)
          · simp only [hcd, Bool.false_eq_true, ↓reduceIte, hpos_b, Bool.not_true,
                       hlen_ne1, decide_eq_false hlen_gt_max] at hok
            cases hok
          · simp only [hcd, ↓reduceIte] at hok; cases hok
        · simp only [c2, Bool.false_eq_true, ↓reduceIte, hpos_b, Bool.not_true,
                     hlen_ne1, decide_eq_false hlen_gt_max] at hok
          cases hok
    exact ⟨hpos, hne_zero, hmax_le⟩

-- ---- `span_slice` bounds safety ----

theorem span_slice_in_bounds (raw : Array UInt8) (span : Span16)
    (hsz : raw.size < 2 ^ 63)
    (hfit : span.offset.toNat + span.length.toNat ≤ raw.size) :
    span_slice raw span = .ok (raw.extract span.offset.toNat (span.offset.toNat + span.length.toNat)) := by
  have hlen := Hiss.int64_len_toInt raw hsz
  have hoff := cast_u16_i64_toInt span.offset
  have hsp_len := cast_u16_i64_toInt span.length
  have hz0 : (0 : Int64).toInt = 0 := by decide
  have hge0 : (Hiss.cast span.offset : Int64) >= 0 :=
    Int64.le_iff_toInt_le.mpr (by omega)
  have hle_raw : (Hiss.cast span.offset : Int64) <= Hiss.len raw :=
    Int64.le_iff_toInt_le.mpr (by omega)
  unfold span_slice
  simp only [hge0, hle_raw, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [Hiss.slice_of_bounds raw (Hiss.cast span.offset) (Hiss.len raw) (by omega) (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [show (Hiss.cast span.offset : Int64).toInt.toNat = span.offset.toNat by omega,
      show (Hiss.len raw).toInt.toNat = raw.size by omega]
  let tail := raw.extract span.offset.toNat raw.size
  change (if !((Hiss.cast span.length : Int64) >= 0 && (Hiss.cast span.length : Int64) <= Hiss.len tail)
          then Hiss.slice raw 0 0 else Hiss.slice tail 0 (Hiss.cast span.length)) =
    .ok (raw.extract span.offset.toNat (span.offset.toNat + span.length.toNat))
  have htail_sz : tail.size = raw.size - span.offset.toNat := by
    simp only [tail, Array.size_extract]; omega
  have htail_len := Hiss.int64_len_toInt tail (by omega)
  have hlg0 : (Hiss.cast span.length : Int64) >= 0 :=
    Int64.le_iff_toInt_le.mpr (by omega)
  have hlle : (Hiss.cast span.length : Int64) <= Hiss.len tail :=
    Int64.le_iff_toInt_le.mpr (by omega)
  simp only [hlg0, hlle, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [Hiss.slice_of_bounds tail (0 : Int64) (Hiss.cast span.length) (by omega) (by omega) (by omega)]
  congr 1
  simp only [tail, Array.extract_extract]
  rw [show (0 : Int64).toInt.toNat = 0 by decide, Nat.add_zero,
      show (Hiss.cast span.length : Int64).toInt.toNat = span.length.toNat by omega,
      Nat.min_eq_left (by omega)]

theorem span_slice_oob (raw : Array UInt8) (span : Span16)
    (hsz : raw.size < 2 ^ 63)
    (hoob : raw.size < span.offset.toNat + span.length.toNat) :
    span_slice raw span = .ok #[] := by
  have hlen := Hiss.int64_len_toInt raw hsz
  have hoff := cast_u16_i64_toInt span.offset
  have hsp_len := cast_u16_i64_toInt span.length
  have hz0 : (0 : Int64).toInt = 0 := by decide
  have hempty : Hiss.slice raw 0 0 = .ok #[] := by
    rw [Hiss.slice_of_bounds raw 0 0 (by omega) (by omega) (by omega)]
    simp
  unfold span_slice
  by_cases hstart : span.offset.toNat ≤ raw.size
  · have hge0 : (Hiss.cast span.offset : Int64) >= 0 := Int64.le_iff_toInt_le.mpr (by omega)
    have hle_raw : (Hiss.cast span.offset : Int64) <= Hiss.len raw := Int64.le_iff_toInt_le.mpr (by omega)
    simp only [hge0, hle_raw, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [Hiss.slice_of_bounds raw (Hiss.cast span.offset) (Hiss.len raw) (by omega) (by omega) (by omega)]
    dsimp only [bind, Except.bind, pure, Except.pure]
    rw [show (Hiss.cast span.offset : Int64).toInt.toNat = span.offset.toNat by omega,
        show (Hiss.len raw).toInt.toNat = raw.size by omega]
    let tail := raw.extract span.offset.toNat raw.size
    change (if !((Hiss.cast span.length : Int64) >= 0 && (Hiss.cast span.length : Int64) <= Hiss.len tail)
            then Hiss.slice raw 0 0 else Hiss.slice tail 0 (Hiss.cast span.length)) = .ok #[]
    have htail_sz : tail.size = raw.size - span.offset.toNat := by
      simp only [tail, Array.size_extract]; omega
    have htail_len := Hiss.int64_len_toInt tail (by omega)
    have hnot_le : ¬ ((Hiss.cast span.length : Int64) <= Hiss.len tail) := by
      intro hh; have := Int64.le_iff_toInt_le.mp hh; omega
    simp only [hnot_le, decide_false, Bool.and_false, Bool.not_false, ↓reduceIte]
    exact hempty
  · have hnot_le : ¬ ((Hiss.cast span.offset : Int64) <= Hiss.len raw) := by
      intro hh; have := Int64.le_iff_toInt_le.mp hh; omega
    simp only [hnot_le, decide_false, Bool.and_false, Bool.not_false, ↓reduceIte]
    exact hempty

/-- `span_slice` never aborts and always returns a slice no longer than `span.length` or `raw.size`. -/
theorem span_slice_safe (raw : Array UInt8) (span : Span16) (hsz : raw.size < 2 ^ 63) :
    ∃ s, span_slice raw span = .ok s ∧ s.size ≤ span.length.toNat ∧ s.size ≤ raw.size := by
  by_cases hfit : span.offset.toNat + span.length.toNat ≤ raw.size
  · refine ⟨_, span_slice_in_bounds raw span hsz hfit, ?_, ?_⟩
    · simp only [Array.size_extract]; omega
    · simp only [Array.size_extract]; omega
  · exact ⟨#[], span_slice_oob raw span hsz (by omega), by simp, by simp⟩

-- ---- `sub_sat_i64` & `span_from_end` bounds safety ----

private theorem u64_msb_eq (x : UInt64) :
    x.toBitVec.getLsbD 63 = decide (0x8000000000000000 ≤ x) := by
  rw [BitVec.getLsbD_eq_getElem (by omega), BitVec.getElem_eq_testBit_toNat,
      Nat.testBit_eq_decide_div_mod_eq]
  apply Bool.eq_iff_iff.mpr
  simp only [decide_eq_true_eq, UInt64.le_iff_toNat_le]
  have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hc : (0x8000000000000000 : UInt64).toNat = 2 ^ 63 := by decide
  change x.toNat / 2 ^ 63 % 2 = 1 ↔ (0x8000000000000000 : UInt64).toNat ≤ x.toNat
  rw [hc]
  omega

private theorem sub_sat_u64_no_ovf (ua ub : UInt64)
    (h1 : ¬ (ua < 0x8000000000000000 ∧ 0x8000000000000000 ≤ ub ∧ 0x8000000000000000 ≤ ua - ub))
    (h2 : ¬ (0x8000000000000000 ≤ ua ∧ ub < 0x8000000000000000 ∧ ua - ub < 0x8000000000000000)) :
    ct_select_u64 (sat_mask_u64 (Hiss.shr ((ua ^^^ ub) &&& (ua ^^^ (ua - ub))) 63 &&& 1))
      (ct_select_u64 (sat_mask_u64 (Hiss.shr ua 63 &&& 1))
        (Hiss.cast I64_MIN : UInt64) (Hiss.cast I64_MAX : UInt64))
      (ua - ub) = ua - ub := by
  have hbit : (((ua ^^^ ub) &&& (ua ^^^ (ua - ub)))).toBitVec.getLsbD 63 = false := by
    change ((ua.toBitVec ^^^ ub.toBitVec) &&& (ua.toBitVec ^^^ (ua - ub).toBitVec)).getLsbD 63 = false
    rw [BitVec.getLsbD_and, BitVec.getLsbD_xor, BitVec.getLsbD_xor,
        u64_msb_eq ua, u64_msb_eq ub, u64_msb_eq (ua - ub)]
    by_cases ha : 0x8000000000000000 ≤ ua <;>
    by_cases hb : 0x8000000000000000 ≤ ub <;>
    by_cases hd : 0x8000000000000000 ≤ ua - ub <;>
    simp [ha, hb, hd]
    · exact absurd ⟨ha, UInt64.not_le.mp hb, UInt64.not_le.mp hd⟩ h2
    · exact absurd ⟨UInt64.not_le.mp ha, hb, hd⟩ h1
  have hlt : ((ua ^^^ ub) &&& (ua ^^^ (ua - ub))).toNat < 2 ^ 63 := by
    rw [u64_msb_eq] at hbit
    exact UInt64.lt_iff_toNat_lt.mp (UInt64.not_le.mp (of_decide_eq_false hbit))
  have hovf : Hiss.shr ((ua ^^^ ub) &&& (ua ^^^ (ua - ub))) 63 &&& 1 = 0 := by
    let ms := (ua ^^^ ub) &&& (ua ^^^ (ua - ub))
    have hsh : (Hiss.shr ms 63).toNat = ms.toNat / 2 ^ 63 := by
      unfold Hiss.shr
      simp only [goose_int_toInt_u64, shift_count_nat]
      change (BitVec.ofInt 64 (Int.fdiv (ms.toNat : Int) ((2 ^ ((63 : Int).emod (64 : Int)).toNat : Nat) : Int))).toNat = _
      rw [show ((63 : Int).emod (64 : Int)).toNat = 63 by decide,
          Int.fdiv_eq_ediv_of_nonneg (ms.toNat : Int) (Int.natCast_nonneg (2 ^ 63)),
          ← Int.natCast_ediv, BitVec.ofInt_natCast, BitVec.toNat_ofNat]
      exact Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) ms.toBitVec.isLt)
    have h0 : Hiss.shr ms 63 = 0 :=
      UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by
        change (Hiss.shr ms 63).toNat = 0
        rw [hsh]
        exact Nat.div_eq_of_lt hlt))
    change Hiss.shr ms 63 &&& 1 = 0
    rw [h0]; decide
  rw [hovf]
  unfold ct_select_u64 sat_mask_u64
  simp only [Id.run, pure, Pure.pure]
  have hmask : (0 - ((0 : UInt64) &&& 1)) = 0 := by decide
  rw [hmask]
  apply UInt64.eq_of_toBitVec_eq
  change ((ua - ub).toBitVec &&& ~~~(0 : UInt64).toBitVec) |||
    ((ct_select_u64 (sat_mask_u64 (Hiss.shr ua 63 &&& 1))
      (Hiss.cast I64_MIN : UInt64) (Hiss.cast I64_MAX : UInt64)).toBitVec &&& (0 : UInt64).toBitVec) =
    (ua - ub).toBitVec
  rw [show (0 : UInt64).toBitVec = 0#64 from rfl, BitVec.and_zero, BitVec.or_zero,
      BitVec.not_zero, BitVec.and_allOnes]

private theorem int64_neg_iff_u64 (x : Int64) :
    x.toInt < 0 ↔ (0x8000000000000000 : UInt64) ≤ (Hiss.cast x : UInt64) := by
  have hx : x.toBitVec.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hcast : (Hiss.cast x : UInt64).toNat = x.toBitVec.toNat := by
    rw [cast_i64_u64_eq]; rfl
  have hc : (0x8000000000000000 : UInt64).toNat = 2 ^ 63 := by decide
  rw [UInt64.le_iff_toNat_le, hcast, hc, Int64.toInt, BitVec.toInt_eq_toNat_bmod]
  unfold Int.bmod
  dsimp only
  have hmod : (x.toBitVec.toNat : Int) % ((2 ^ 64 : Nat) : Int) = (x.toBitVec.toNat : Int) :=
    Int.emod_eq_of_lt (by omega) (by omega)
  rw [hmod]
  split <;> omega

private theorem sub_sat_i64_exact (a b : Int64)
    (hlo : -(2 ^ 63 : Int) ≤ a.toInt - b.toInt) (hhi : a.toInt - b.toInt < 2 ^ 63) :
    (sub_sat_i64 a b).toInt = a.toInt - b.toInt := by
  have hdiff : (a - b).toInt = a.toInt - b.toInt := by
    rw [Int64.toInt_sub]
    unfold Int.bmod
    have hsz64 : (Int64.size : Int) = 18446744073709551616 := by decide
    have hhalf : ((18446744073709551616 : Int) + 1) / 2 = 9223372036854775808 := by decide
    by_cases hnn : 0 ≤ a.toInt - b.toInt
    · have hmod : (a.toInt - b.toInt) % (Int64.size : Int) = a.toInt - b.toInt :=
        Int.emod_eq_of_lt hnn (by rw [hsz64]; omega)
      dsimp only
      rw [hmod, hsz64, hhalf]
      split <;> omega
    · have hpos : 0 ≤ a.toInt - b.toInt + (Int64.size : Int) := by
        rw [hsz64]; omega
      have hmod : (a.toInt - b.toInt) % (Int64.size : Int) = a.toInt - b.toInt + (Int64.size : Int) := by
        rw [← Int.add_emod_right]
        exact Int.emod_eq_of_lt hpos (by rw [hsz64]; omega)
      dsimp only
      rw [hmod, hsz64, hhalf]
      split <;> omega
  have hsa := int64_neg_iff_u64 a
  have hsb := int64_neg_iff_u64 b
  have hsd := int64_neg_iff_u64 (a - b)
  have hsub_eq : (Hiss.cast a : UInt64) - (Hiss.cast b : UInt64) = (Hiss.cast (a - b) : UInt64) := by
    simp only [cast_i64_u64_eq]; rfl
  have heq : sub_sat_i64 a b = a - b := by
    unfold sub_sat_i64
    simp only [Id.run, pure, Pure.pure]
    have h1 : ¬ ((Hiss.cast a : UInt64) < 0x8000000000000000 ∧
                 0x8000000000000000 ≤ (Hiss.cast b : UInt64) ∧
                 0x8000000000000000 ≤ (Hiss.cast a : UInt64) - (Hiss.cast b : UInt64)) := by
      intro ⟨ha, hb, hd⟩
      rw [hsub_eq] at hd
      have ha_nn : ¬ (a.toInt < 0) := fun hn => absurd (hsa.mp hn) (UInt64.not_le.mpr ha)
      have hb_neg : b.toInt < 0 := hsb.mpr hb
      have hd_neg : (a - b).toInt < 0 := hsd.mpr hd
      omega
    have h2 : ¬ (0x8000000000000000 ≤ (Hiss.cast a : UInt64) ∧
                 (Hiss.cast b : UInt64) < 0x8000000000000000 ∧
                 (Hiss.cast a : UInt64) - (Hiss.cast b : UInt64) < 0x8000000000000000) := by
      intro ⟨ha, hb, hd⟩
      rw [hsub_eq] at hd
      have ha_neg : a.toInt < 0 := hsa.mpr ha
      have hb_nn : ¬ (b.toInt < 0) := fun hn => absurd (hsb.mp hn) (UInt64.not_le.mpr hb)
      have hd_nn : ¬ ((a - b).toInt < 0) := fun hn => absurd (hsd.mp hn) (UInt64.not_le.mpr hd)
      omega
    rw [sub_sat_u64_no_ovf _ _ h1 h2, hsub_eq]
    apply Int64.toBitVec_inj.mp
    simp only [cast_i64_u64_eq, cast_u64_i64_eq]
    rfl
  rw [heq, hdiff]

theorem span_from_end_invalid (container_end rem_after elem_len : Int64)
    (h : ¬ (0 < elem_len.toInt ∧ elem_len.toInt ≤ 65535 ∧
            0 ≤ rem_after.toInt ∧ rem_after.toInt ≤ container_end.toInt)) :
    span_from_end container_end rem_after elem_len = { offset := 0, length := 0 } := by
  have hz : (0 : Int64).toInt = 0 := by decide
  have h65 : (65535 : Int64).toInt = 65535 := by decide
  have hc : ((((elem_len > 0) && (elem_len <= 65535)) && (rem_after >= 0)) && (container_end >= rem_after)) = false := by
    simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
    apply Classical.byContradiction
    intro hneg
    simp only [not_or, Decidable.not_not] at hneg
    have h1 := Int64.lt_iff_toInt_lt.mp hneg.1.1.1
    have h2 := Int64.le_iff_toInt_le.mp hneg.1.1.2
    have h3 := Int64.le_iff_toInt_le.mp hneg.1.2
    have h4 := Int64.le_iff_toInt_le.mp hneg.2
    exact h ⟨by omega, by omega, by omega, by omega⟩
  simp [span_from_end, hc, Id.run, pure, Pure.pure]

theorem span_from_end_ok_bounds (container_end rem_after elem_len : Int64)
    (hne : (span_from_end container_end rem_after elem_len).length ≠ 0) :
    let sp := span_from_end container_end rem_after elem_len
    0 < elem_len.toInt ∧
    elem_len.toInt ≤ 65535 ∧
    sp.length.toNat = elem_len.toInt.toNat ∧
    sp.offset.toNat + sp.length.toNat ≤ 65536 := by
  simp only [span_from_end, Id.run, pure, Pure.pure] at hne ⊢
  split at hne
  · simp at hne
  · rename_i hcond
    split at hne
    · simp at hne
    · rename_i hend
      split at hne
      · simp at hne
      · rename_i hst
        simp only [hcond, hend, hst, ↓reduceIte]
        simp only [Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not, not_or,
                   Decidable.not_not] at hcond hend hst
        have hz : (0 : Int64).toInt = 0 := by decide
        have h65 : (65535 : Int64).toInt = 65535 := by decide
        have h66 : (65536 : Int64).toInt = 65536 := by decide
        have hlen_pos : 0 < elem_len.toInt := by have := Int64.lt_iff_toInt_lt.mp hcond.1.1.1; omega
        have hlen_le : elem_len.toInt ≤ 65535 := by have := Int64.le_iff_toInt_le.mp hcond.1.1.2; omega
        have hend_ge : elem_len.toInt ≤ (sub_sat_i64 container_end rem_after).toInt :=
          Int64.le_iff_toInt_le.mp hend.1
        have hend_le : (sub_sat_i64 container_end rem_after).toInt ≤ 65536 := by
          have := Int64.le_iff_toInt_le.mp hend.2; omega
        have hstart_eq :
            (sub_sat_i64 (sub_sat_i64 container_end rem_after) elem_len).toInt =
              (sub_sat_i64 container_end rem_after).toInt - elem_len.toInt :=
          sub_sat_i64_exact _ _ (by omega) (by omega)
        have hst_le : (sub_sat_i64 (sub_sat_i64 container_end rem_after) elem_len).toInt ≤ 65535 := by
          have := Int64.le_iff_toInt_le.mp hst; omega
        have hoff_nat := cast_i64_u16_le_toNat (sub_sat_i64 (sub_sat_i64 container_end rem_after) elem_len) (by omega) hst_le
        have hlen_nat := cast_i64_u16_le_toNat elem_len (by omega) hlen_le
        refine ⟨hlen_pos, hlen_le, hlen_nat, ?_⟩
        change (Hiss.cast (sub_sat_i64 (sub_sat_i64 container_end rem_after) elem_len) : UInt16).toNat +
               (Hiss.cast elem_len : UInt16).toNat ≤ 65536
        rw [hoff_nat, hlen_nat]
        omega

end WingProofs.TlsAsn1Props

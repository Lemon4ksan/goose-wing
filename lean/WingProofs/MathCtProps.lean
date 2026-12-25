-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.MathCt` (translated from goose-wing/core/math/ct.goose).
import WingProofs.Gen.MathCt

namespace WingProofs.MathCtProps

open Hiss
open WingProofs.Gen.MathCt

private theorem shr_u32_31 (x : UInt32) : Hiss.shr x 31 = x >>> 31 := by
  rw [shr_u32_nat_eq]; rfl

private theorem shr_u64_63 (x : UInt64) : Hiss.shr x 63 = x >>> 63 := by
  rw [shr_u64_nat_eq]; rfl

private theorem shr_i64_63 (x : Int64) :
    Hiss.shr x 63 = Int64.ofBitVec (x.toBitVec.sshiftRight 63) := by
  simpa using shr_i64_nat_eq x 63

-- Concrete ground-truth checks.
#guard ct_is_zero_u32 0 == 1
#guard ct_is_zero_u32 1 == 0
#guard ct_is_zero_u32 0xFFFFFFFF == 0
#guard ct_is_zero_u64 0 == 1
#guard ct_is_zero_u64 0x8000000000000000 == 0
#guard ct_eq_u32 42 42 == 1
#guard ct_eq_u32 42 43 == 0
#guard ct_lt_u32 0 1 == 1
#guard ct_lt_u32 0xFFFFFFFF 0 == 0
#guard ct_lt_u64 0 0xFFFFFFFFFFFFFFFF == 1
#guard ct_lt_u64 0x8000000000000000 0x7FFFFFFFFFFFFFFF == 0
#guard ct_mask_u32 0 == 0
#guard ct_mask_u32 1 == 0xFFFFFFFF
#guard ct_mask_u64 1 == 0xFFFFFFFFFFFFFFFF
#guard ct_min_i64 (-9223372036854775808) 9223372036854775807 == (-9223372036854775808)
#guard ct_max_i64 (-9223372036854775808) 9223372036854775807 == 9223372036854775807
#guard ct_abs_i64 (-9223372036854775808) == (-9223372036854775808)
#guard ct_abs_i64 (-42) == 42
#guard clamp_i64 5 10 20 == 10
#guard clamp_i64 25 10 20 == 20
#guard clamp_i64 15 10 20 == 15

private theorem bv_top_bit_eq {w : Nat} (hw : 0 < w) (x : BitVec w) :
    (x >>> (w - 1)) &&& 1 = if x.msb then 1 else 0 := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  rw [BitVec.getLsbD_and, BitVec.getLsbD_ushiftRight]
  cases i with
  | zero =>
    have h1 : (1 : BitVec w).getLsbD 0 = true := by
      rw [show (1 : BitVec w) = BitVec.ofNat w 1 from rfl, BitVec.getLsbD_ofNat]
      simp [Nat.testBit_zero]; exact hw
    have hms : x.getLsbD (w - 1) = x.msb := (BitVec.msb_eq_getLsbD_last x).symm
    rw [show w - 1 + 0 = w - 1 by omega, h1, hms]
    cases x.msb <;> simp [hw]
  | succ k =>
    have h1 : (1 : BitVec w).getLsbD (k + 1) = false := by
      rw [show (1 : BitVec w) = BitVec.ofNat w 1 from rfl, BitVec.getLsbD_ofNat]
      simp [Nat.testBit_succ]
    rw [h1]
    cases x.msb <;> simp [hw]

private theorem bv_ct_is_zero_eq {w : Nat} (hw : 0 < w) (x : BitVec w) :
    (1 : BitVec w) ^^^ (((x ||| (0 - x)) >>> (w - 1)) &&& 1) = if x = 0 then 1 else 0 := by
  rw [bv_top_bit_eq hw]
  by_cases hx : x = 0
  · subst hx
    have h0 : ((0 : BitVec w) ||| ((0 : BitVec w) - (0 : BitVec w))).msb = false := by simp
    rw [h0]; simp
  · have hx_pos : 0 < x.toNat := Nat.pos_of_ne_zero (fun h => hx (BitVec.eq_of_toNat_eq h))
    have hx_lt : x.toNat < 2 ^ w := x.isLt
    have hpow : 2 ^ w = 2 * 2 ^ (w - 1) := by
      calc 2 ^ w = 2 ^ ((w - 1) + 1) := by congr 1; omega
        _ = 2 * 2 ^ (w - 1) := Nat.pow_succ' ..
    have hmsb : (x ||| (0 - x)).msb = true := by
      rw [BitVec.msb_or, BitVec.msb_eq_decide, BitVec.msb_eq_decide]
      have hneg : (0 - x).toNat = 2 ^ w - x.toNat := by
        change (2 ^ w - x.toNat + 0) % 2 ^ w = _
        rw [Nat.add_zero, Nat.mod_eq_of_lt (by omega)]
      rw [hneg]
      by_cases h1 : x.toNat ≥ 2 ^ (w - 1) <;> simp <;> omega
    rw [if_pos hmsb, if_neg hx]
    simp

private theorem bv_ct_lt_eq {w : Nat} (hw : 0 < w) (a b : BitVec w) :
    ((((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))) >>> (w - 1)) &&& 1 =
      if a < b then 1 else 0 := by
  rw [bv_top_bit_eq hw]
  have hms : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).msb = decide (a.toNat < b.toNat) := by
    have ha : a.toNat < 2 ^ w := a.isLt
    have hb : b.toNat < 2 ^ w := b.isLt
    have hp : 2 ^ w = 2 * 2 ^ (w - 1) := by
      calc 2 ^ w = 2 ^ ((w - 1) + 1) := by congr 1; omega
        _ = 2 * 2 ^ (w - 1) := Nat.pow_succ' ..
    have ha' : a.toNat < 2 * 2 ^ (w - 1) := by omega
    have hb' : b.toNat < 2 * 2 ^ (w - 1) := by omega
    have hmsb_def : ∀ z : BitVec w, z.msb = decide (z.toNat ≥ 2 ^ (w - 1)) := fun z => by
      rw [BitVec.msb_eq_decide]
    simp only [BitVec.msb_or, BitVec.msb_and, BitVec.msb_xor, BitVec.msb_not]
    simp only [hmsb_def]
    have hsub : (a - b).toNat = (2 ^ w - b.toNat + a.toNat) % 2 ^ w := rfl
    have hd : (a - b).toNat =
        if a.toNat < b.toNat then 2 ^ w + a.toNat - b.toNat else a.toNat - b.toNat := by
      rw [hsub]
      split
      · rw [Nat.mod_eq_of_lt (by omega)]; omega
      · rw [show 2 ^ w - b.toNat + a.toNat = (a.toNat - b.toNat) + 2 ^ w by omega,
          Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
    by_cases h1 : a.toNat ≥ 2 ^ (w - 1) <;> by_cases h2 : b.toNat ≥ 2 ^ (w - 1)
    · by_cases hlt : a.toNat < b.toNat
      · rw [ite_eq_left hlt] at hd; simp [h1, h2, hlt]; rw [← hsub, hd]; omega
      · rw [ite_eq_right hlt] at hd; simp [h1, h2, hlt]; omega
    · have hlt : ¬(a.toNat < b.toNat) := by omega
      rw [ite_eq_right hlt] at hd; simp [h1, h2, hlt]
    · have hlt : a.toNat < b.toNat := by omega
      simp [h1, h2, hlt]; exact Or.inl hw
    · by_cases hlt : a.toNat < b.toNat
      · rw [ite_eq_left hlt] at hd; simp [h1, h2, hlt]; exact ⟨hw, by rw [← hsub, hd]; omega⟩
      · rw [ite_eq_right hlt] at hd; simp [h1, h2, hlt]; omega
  rw [hms]
  by_cases hlt : a < b
  · have : a.toNat < b.toNat := hlt
    simp [hlt, this]
  · have : ¬(a.toNat < b.toNat) := hlt
    simp [hlt, this]

private theorem bv_xor_eq_zero_iff {w : Nat} (a b : BitVec w) : a ^^^ b = 0 ↔ a = b := by
  constructor
  · intro h; apply BitVec.eq_of_getLsbD_eq; intro i hi
    have := congrArg (fun v => v.getLsbD i) h
    simp only [BitVec.getLsbD_xor, BitVec.getLsbD_zero] at this
    cases ha : a.getLsbD i <;> cases hb : b.getLsbD i <;> simp [ha, hb] at this ⊢
  · intro h; subst h; simp

private theorem bv64_sshiftRight_63 (z : BitVec 64) :
    z.sshiftRight 63 = if z.msb then BitVec.allOnes 64 else 0 := by
  apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [BitVec.getLsbD_sshiftRight]
  have hbit : (if 63 + i < 64 then z.getLsbD (63 + i) else z.msb) = z.msb := by
    cases i with
    | zero =>
      simp only [Nat.add_zero, show (63 < 64) by omega, ↓reduceIte]
      exact (BitVec.msb_eq_getLsbD_last z).symm
    | succ k =>
      simp [show ¬ (63 + (k + 1) < 64) by omega]
  rw [hbit]
  cases z.msb
  · simp
  · rw [ite_eq_left rfl, BitVec.getLsbD_allOnes, decide_eq_true hi,
      decide_eq_false (by omega : ¬(64 ≤ i))]
    rfl

private theorem int_bmod_64 (x : Int) (hlo : -(2 ^ 64 : Int) ≤ x) (hhi : x < 2 ^ 64) :
    Int.bmod x (2 ^ 64 : Nat) =
      if x < -(2 ^ 63 : Int) then x + 2 ^ 64
      else if x ≥ 2 ^ 63 then x - 2 ^ 64
      else x := by
  unfold Int.bmod; dsimp only
  have hm : (↑(2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  simp only [hm]
  by_cases c1 : x < -(2 ^ 63 : Int)
  · have he : x % 18446744073709551616 = x + 18446744073709551616 := by
      rw [← Int.add_emod_right x 18446744073709551616, Int.emod_eq_of_lt (by omega) (by omega)]
    rw [ite_eq_left c1, he, ite_eq_left (by omega)]; omega
  · by_cases c2 : x ≥ 2 ^ 63
    · have he : x % 18446744073709551616 = x := Int.emod_eq_of_lt (by omega) (by omega)
      rw [ite_eq_right c1, ite_eq_left c2, he, ite_eq_right (by omega)]; omega
    · by_cases c3 : x < 0
      · have he : x % 18446744073709551616 = x + 18446744073709551616 := by
          rw [← Int.add_emod_right x 18446744073709551616, Int.emod_eq_of_lt (by omega) (by omega)]
        rw [ite_eq_right c1, ite_eq_right c2, he, ite_eq_right (by omega)]; omega
      · have he : x % 18446744073709551616 = x := Int.emod_eq_of_lt (by omega) (by omega)
        rw [ite_eq_right c1, ite_eq_right c2, he, ite_eq_left (by omega)]

private theorem bv64_signed_lt_msb (a b : BitVec 64) :
    ((a - b) ^^^ ((a ^^^ b) &&& ((a - b) ^^^ a))).msb = decide (a.toInt < b.toInt) := by
  have ha_lo := a.le_toInt; have ha_hi := a.toInt_lt
  have hb_lo := b.le_toInt; have hb_hi := b.toInt_lt
  have hms : ∀ z : BitVec 64, z.msb = decide (z.toInt < 0) := fun z => BitVec.msb_eq_toInt
  simp only [BitVec.msb_xor, BitVec.msb_and]
  simp only [hms]
  rw [BitVec.toInt_sub, int_bmod_64 (a.toInt - b.toInt) (by omega) (by omega)]
  split
  · have hlt : a.toInt - b.toInt < -(2 ^ 63 : Int) := by assumption
    simp [show a.toInt < 0 by omega, show ¬(b.toInt < 0) by omega,
      show ¬(a.toInt - b.toInt + 2 ^ 64 < 0) by omega, show a.toInt < b.toInt by omega]
  · split
    · have hge : a.toInt - b.toInt ≥ (2 ^ 63 : Int) := by assumption
      simp [show ¬(a.toInt < 0) by omega, show b.toInt < 0 by omega,
        show a.toInt - b.toInt - 2 ^ 64 < 0 by omega, show ¬(a.toInt < b.toInt) by omega]
    · by_cases h1 : a.toInt < 0 <;> by_cases h2 : b.toInt < 0 <;>
        by_cases h3 : a.toInt - b.toInt < 0 <;>
        simp [h1, h2, h3, show (a.toInt < b.toInt) ↔ (a.toInt - b.toInt < 0) by omega] <;> omega

theorem ct_is_zero_u32_spec (x : UInt32) :
    ct_is_zero_u32 x = if x == 0 then 1 else 0 := by
  apply UInt32.eq_of_toBitVec_eq
  simp only [ct_is_zero_u32, shr_u32_31, Id.run, pure, Pure.pure,
    UInt32.toBitVec_xor, UInt32.toBitVec_and, UInt32.toBitVec_shiftRight,
    UInt32.toBitVec_or, UInt32.toBitVec_sub]
  rw [show (31 : UInt32).toBitVec = 31#32 from rfl, BitVec.ushiftRight_eq',
    show (31#32 % 32).toNat = 31 from by decide,
    show (0 : UInt32).toBitVec = 0 from rfl, show (1 : UInt32).toBitVec = 1 from rfl,
    show (31 : Nat) = 32 - 1 from rfl, bv_ct_is_zero_eq (w := 32) (by omega)]
  by_cases hx : x = 0
  · subst hx; simp
  · have hbv : x.toBitVec ≠ 0 := fun h => hx (UInt32.eq_of_toBitVec_eq h)
    rw [ite_eq_right hbv, beq_false_of_ne hx]; rfl

theorem ct_is_zero_u64_spec (x : UInt64) :
    ct_is_zero_u64 x = if x == 0 then 1 else 0 := by
  apply UInt64.eq_of_toBitVec_eq
  simp only [ct_is_zero_u64, shr_u64_63, Id.run, pure, Pure.pure,
    UInt64.toBitVec_xor, UInt64.toBitVec_and, UInt64.toBitVec_shiftRight,
    UInt64.toBitVec_or, UInt64.toBitVec_sub]
  rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
    show (63#64 % 64).toNat = 63 from by decide,
    show (0 : UInt64).toBitVec = 0 from rfl, show (1 : UInt64).toBitVec = 1 from rfl,
    show (63 : Nat) = 64 - 1 from rfl, bv_ct_is_zero_eq (w := 64) (by omega)]
  by_cases hx : x = 0
  · subst hx; simp
  · have hbv : x.toBitVec ≠ 0 := fun h => hx (UInt64.eq_of_toBitVec_eq h)
    rw [ite_eq_right hbv, beq_false_of_ne hx]; rfl

theorem ct_eq_u32_spec (a b : UInt32) :
    ct_eq_u32 a b = if a == b then 1 else 0 := by
  apply UInt32.eq_of_toBitVec_eq
  simp only [ct_eq_u32, shr_u32_31, Id.run, pure, Pure.pure,
    UInt32.toBitVec_xor, UInt32.toBitVec_and, UInt32.toBitVec_shiftRight,
    UInt32.toBitVec_or, UInt32.toBitVec_sub]
  rw [show (31 : UInt32).toBitVec = 31#32 from rfl, BitVec.ushiftRight_eq',
    show (31#32 % 32).toNat = 31 from by decide,
    show (0 : UInt32).toBitVec = 0 from rfl, show (1 : UInt32).toBitVec = 1 from rfl,
    show (31 : Nat) = 32 - 1 from rfl, bv_ct_is_zero_eq (w := 32) (by omega)]
  simp only [bv_xor_eq_zero_iff]
  by_cases hab : a = b
  · subst hab; simp
  · have hbv : a.toBitVec ≠ b.toBitVec := fun h => hab (UInt32.eq_of_toBitVec_eq h)
    rw [ite_eq_right hbv, beq_false_of_ne hab]; rfl

theorem ct_lt_u32_spec (a b : UInt32) :
    ct_lt_u32 a b = if a < b then 1 else 0 := by
  apply UInt32.eq_of_toBitVec_eq
  simp only [ct_lt_u32, shr_u32_31, Id.run, pure, Pure.pure,
    UInt32.toBitVec_and, UInt32.toBitVec_shiftRight, UInt32.toBitVec_or,
    UInt32.toBitVec_not, UInt32.toBitVec_xor, UInt32.toBitVec_sub]
  rw [show (31 : UInt32).toBitVec = 31#32 from rfl, BitVec.ushiftRight_eq',
    show (31#32 % 32).toNat = 31 from by decide,
    show (1 : UInt32).toBitVec = 1 from rfl,
    show (31 : Nat) = 32 - 1 from rfl, bv_ct_lt_eq (w := 32) (by omega)]
  by_cases h : a < b
  · have hbv : a.toBitVec < b.toBitVec := UInt32.lt_iff_toBitVec_lt.mp h
    simp [h, hbv]
  · have hbv : ¬ (a.toBitVec < b.toBitVec) := fun hl => h (UInt32.lt_iff_toBitVec_lt.mpr hl)
    simp [h, hbv]

theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a < b then 1 else 0 := by
  apply UInt64.eq_of_toBitVec_eq
  simp only [ct_lt_u64, shr_u64_63, Id.run, pure, Pure.pure,
    UInt64.toBitVec_and, UInt64.toBitVec_shiftRight, UInt64.toBitVec_or,
    UInt64.toBitVec_not, UInt64.toBitVec_xor, UInt64.toBitVec_sub]
  rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
    show (63#64 % 64).toNat = 63 from by decide,
    show (1 : UInt64).toBitVec = 1 from rfl,
    show (63 : Nat) = 64 - 1 from rfl, bv_ct_lt_eq (w := 64) (by omega)]
  by_cases h : a < b
  · have hbv : a.toBitVec < b.toBitVec := UInt64.lt_iff_toBitVec_lt.mp h
    simp [h, hbv]
  · have hbv : ¬ (a.toBitVec < b.toBitVec) := fun hl => h (UInt64.lt_iff_toBitVec_lt.mpr hl)
    simp [h, hbv]

theorem ct_mask_u32_spec (bit : UInt32) :
    ct_mask_u32 bit = if (bit &&& 1) == 1 then 0xFFFFFFFF else 0 := by
  simp only [ct_mask_u32, id, Id.run, pure, Pure.pure]
  have hmod : (bit &&& 1).toNat = bit.toNat % 2 := by
    rw [UInt32.toNat_and, show (1 : UInt32).toNat = 1 from rfl]
    exact Nat.and_two_pow_sub_one_eq_mod bit.toNat 1
  have hcases : (bit &&& 1) = 0 ∨ (bit &&& 1) = 1 := by
    by_cases h : bit.toNat % 2 = 0
    · left; exact UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (bit &&& 1).toNat = 0; omega))
    · right; exact UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (bit &&& 1).toNat = 1; omega))
  rcases hcases with h | h <;> rw [h] <;> decide

theorem ct_mask_u64_spec (bit : UInt64) :
    ct_mask_u64 bit = if (bit &&& 1) == 1 then 0xFFFFFFFFFFFFFFFF else 0 := by
  simp only [ct_mask_u64, id, Id.run, pure, Pure.pure]
  have hmod : (bit &&& 1).toNat = bit.toNat % 2 := by
    rw [UInt64.toNat_and, show (1 : UInt64).toNat = 1 from rfl]
    exact Nat.and_two_pow_sub_one_eq_mod bit.toNat 1
  have hcases : (bit &&& 1) = 0 ∨ (bit &&& 1) = 1 := by
    by_cases h : bit.toNat % 2 = 0
    · left; exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (bit &&& 1).toNat = 0; omega))
    · right; exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change (bit &&& 1).toNat = 1; omega))
  rcases hcases with h | h <;> rw [h] <;> decide

theorem ct_select_u32_all_ones (t f : UInt32) :
    ct_select_u32 0xFFFFFFFF t f = t := by
  apply UInt32.eq_of_toBitVec_eq
  simp only [ct_select_u32, Id.run, pure, Pure.pure,
    UInt32.toBitVec_or, UInt32.toBitVec_and, UInt32.toBitVec_not]
  rw [show (0xFFFFFFFF : UInt32).toBitVec = BitVec.allOnes 32 from by decide,
    BitVec.not_allOnes, BitVec.and_zero, BitVec.and_allOnes, BitVec.zero_or]

theorem ct_select_u32_zero (t f : UInt32) :
    ct_select_u32 0 t f = f := by
  apply UInt32.eq_of_toBitVec_eq
  simp only [ct_select_u32, Id.run, pure, Pure.pure,
    UInt32.toBitVec_or, UInt32.toBitVec_and, UInt32.toBitVec_not]
  rw [show (0 : UInt32).toBitVec = 0#32 from rfl,
    BitVec.not_zero, BitVec.and_allOnes, BitVec.and_zero, BitVec.or_zero]

theorem ct_select_u64_all_ones (t f : UInt64) :
    ct_select_u64 0xFFFFFFFFFFFFFFFF t f = t := by
  apply UInt64.eq_of_toBitVec_eq
  simp only [ct_select_u64, Id.run, pure, Pure.pure,
    UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_not]
  rw [show (0xFFFFFFFFFFFFFFFF : UInt64).toBitVec = BitVec.allOnes 64 from by decide,
    BitVec.not_allOnes, BitVec.and_zero, BitVec.and_allOnes, BitVec.zero_or]

theorem ct_select_u64_zero (t f : UInt64) :
    ct_select_u64 0 t f = f := by
  apply UInt64.eq_of_toBitVec_eq
  simp only [ct_select_u64, Id.run, pure, Pure.pure,
    UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_not]
  rw [show (0 : UInt64).toBitVec = 0#64 from rfl,
    BitVec.not_zero, BitVec.and_allOnes, BitVec.and_zero, BitVec.or_zero]

theorem ct_min_u64_spec (a b : UInt64) :
    ct_min_u64 a b = if a < b then a else b := by
  simp only [ct_min_u64, ct_mask_u64_spec, ct_lt_u64_spec, Id.run, pure, Pure.pure]
  by_cases h : a < b
  · simp [h, ct_select_u64_all_ones]
  · simp [h, ct_select_u64_zero]

theorem ct_max_u64_spec (a b : UInt64) :
    ct_max_u64 a b = if b < a then a else b := by
  simp only [ct_max_u64, ct_mask_u64_spec, ct_lt_u64_spec, Id.run, pure, Pure.pure]
  by_cases h : b < a
  · simp [h, ct_select_u64_all_ones]
  · simp [h, ct_select_u64_zero]

theorem ct_min_i64_spec (a b : Int64) :
    ct_min_i64 a b = if a < b then a else b := by
  unfold ct_min_i64
  dsimp only [Id.run, pure, Pure.pure]
  have hs : (Hiss.cast ((Hiss.shr ((Hiss.cast ((Hiss.cast a : UInt64) - (Hiss.cast b : UInt64)) : Int64) ^^^
      ((a ^^^ b) &&& ((Hiss.cast ((Hiss.cast a : UInt64) - (Hiss.cast b : UInt64)) : Int64) ^^^ a))) 63) &&& 1) : UInt64) =
      if a < b then 1 else 0 := by
    apply UInt64.eq_of_toBitVec_eq
    simp only [shr_i64_63, cast_i64_u64_eq, cast_u64_i64_eq,
      Int64.toBitVec_and, Int64.toBitVec_xor, Int64.toBitVec_ofBitVec, UInt64.toBitVec_sub]
    change (((a.toBitVec - b.toBitVec) ^^^ ((a.toBitVec ^^^ b.toBitVec) &&&
        ((a.toBitVec - b.toBitVec) ^^^ a.toBitVec))).sshiftRight 63 &&& (1 : Int64).toBitVec) =
      (if a < b then (1 : UInt64) else 0).toBitVec
    rw [bv64_sshiftRight_63, bv64_signed_lt_msb]
    by_cases h : a < b
    · have hlt : a.toBitVec.toInt < b.toBitVec.toInt := Int64.lt_iff_toInt_lt.mp h
      rw [ite_eq_left h, decide_eq_true hlt]; decide
    · have hge : ¬ (a.toBitVec.toInt < b.toBitVec.toInt) := fun hl => h (Int64.lt_iff_toInt_lt.mpr hl)
      rw [ite_eq_right h, decide_eq_false hge]; decide
  rw [hs, ct_mask_u64_spec]
  by_cases h : a < b
  · simp only [h, ↓reduceIte, show ((1 : UInt64) &&& 1 == 1) = true by decide,
      ct_select_u64_all_ones, cast_i64_u64_eq, cast_u64_i64_eq]
    exact Int64.toBitVec_inj.mp rfl
  · simp only [h, ↓reduceIte, show ((0 : UInt64) &&& 1 == 1) = false by decide,
      Bool.false_eq_true, ct_select_u64_zero, cast_i64_u64_eq, cast_u64_i64_eq]
    exact Int64.toBitVec_inj.mp rfl

theorem ct_max_i64_spec (a b : Int64) :
    ct_max_i64 a b = if b < a then a else b := by
  unfold ct_max_i64
  dsimp only [Id.run, pure, Pure.pure]
  have hs : (Hiss.cast ((Hiss.shr ((Hiss.cast ((Hiss.cast b : UInt64) - (Hiss.cast a : UInt64)) : Int64) ^^^
      ((a ^^^ b) &&& ((Hiss.cast ((Hiss.cast b : UInt64) - (Hiss.cast a : UInt64)) : Int64) ^^^ b))) 63) &&& 1) : UInt64) =
      if b < a then 1 else 0 := by
    apply UInt64.eq_of_toBitVec_eq
    simp only [shr_i64_63, cast_i64_u64_eq, cast_u64_i64_eq,
      Int64.toBitVec_and, Int64.toBitVec_xor, Int64.toBitVec_ofBitVec, UInt64.toBitVec_sub]
    change (((b.toBitVec - a.toBitVec) ^^^ ((a.toBitVec ^^^ b.toBitVec) &&&
        ((b.toBitVec - a.toBitVec) ^^^ b.toBitVec))).sshiftRight 63 &&& (1 : Int64).toBitVec) =
      (if b < a then (1 : UInt64) else 0).toBitVec
    rw [BitVec.xor_comm a.toBitVec b.toBitVec, bv64_sshiftRight_63, bv64_signed_lt_msb]
    by_cases h : b < a
    · have hlt : b.toBitVec.toInt < a.toBitVec.toInt := Int64.lt_iff_toInt_lt.mp h
      rw [ite_eq_left h, decide_eq_true hlt]; decide
    · have hge : ¬ (b.toBitVec.toInt < a.toBitVec.toInt) := fun hl => h (Int64.lt_iff_toInt_lt.mpr hl)
      rw [ite_eq_right h, decide_eq_false hge]; decide
  rw [hs, ct_mask_u64_spec]
  by_cases h : b < a
  · simp only [h, ↓reduceIte, show ((1 : UInt64) &&& 1 == 1) = true by decide,
      ct_select_u64_all_ones, cast_i64_u64_eq, cast_u64_i64_eq]
    exact Int64.toBitVec_inj.mp rfl
  · simp only [h, ↓reduceIte, show ((0 : UInt64) &&& 1 == 1) = false by decide,
      Bool.false_eq_true, ct_select_u64_zero, cast_i64_u64_eq, cast_u64_i64_eq]
    exact Int64.toBitVec_inj.mp rfl

theorem ct_abs_i64_spec (x : Int64) :
    ct_abs_i64 x = if x < 0 then -x else x := by
  apply Int64.toBitVec_inj.mp
  simp only [ct_abs_i64, shr_i64_63, cast_i64_u64_eq, cast_u64_i64_eq, Id.run, pure, Pure.pure]
  change (x.toBitVec ^^^ x.toBitVec.sshiftRight 63) - x.toBitVec.sshiftRight 63 =
    (if x < 0 then -x else x).toBitVec
  rw [bv64_sshiftRight_63]
  by_cases h : x < 0
  · have hlt : x.toBitVec.toInt < 0 := by
      have := Int64.lt_iff_toInt_lt.mp h; rwa [show (0 : Int64).toInt = 0 by decide] at this
    have hmsb : x.toBitVec.msb = true := by rw [BitVec.msb_eq_toInt]; exact decide_eq_true hlt
    simp only [h, hmsb, ↓reduceIte, BitVec.xor_allOnes, Int64.toBitVec_neg]
    rw [show BitVec.allOnes 64 = -(1#64) from by decide, BitVec.sub_neg, BitVec.neg_eq_not_add]
  · have hge : ¬ (x.toBitVec.toInt < 0) := fun hl => h (Int64.lt_iff_toInt_lt.mpr (by
      rwa [show (0 : Int64).toInt = 0 by decide]))
    have hmsb : x.toBitVec.msb = false := by rw [BitVec.msb_eq_toInt]; exact decide_eq_false hge
    simp [h, hmsb]

theorem clamp_i64_bounds (val low high : Int64) (h : low ≤ high) :
    low ≤ clamp_i64 val low high ∧ clamp_i64 val low high ≤ high := by
  simp only [clamp_i64, ct_min_i64_spec, ct_max_i64_spec, Id.run, pure, Pure.pure]
  have hle : low.toInt ≤ high.toInt := Int64.le_iff_toInt_le.mp h
  constructor <;> repeat' split
  all_goals
    simp only [Int64.le_iff_toInt_le, Int64.lt_iff_toInt_lt] at *
    omega

theorem clamp_i64_spec (val low high : Int64) :
    clamp_i64 val low high =
      if (if low < val then val else low) < high
      then (if low < val then val else low)
      else high := by
  simp only [clamp_i64, ct_min_i64_spec, ct_max_i64_spec, Id.run, pure, Pure.pure]

end WingProofs.MathCtProps

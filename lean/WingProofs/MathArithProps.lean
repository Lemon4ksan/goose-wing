-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.MathArith` (translated from goose-wing/core/math/arithmetic.goose).
import WingProofs.Gen.MathArith

namespace WingProofs.MathArithProps

open Hiss
open WingProofs.Gen.MathArith

private theorem shr_u32_31 (x : UInt32) : Hiss.shr x 31 = x >>> 31 := by
  rw [shr_u32_nat_eq]; rfl

private theorem shr_u64_32 (x : UInt64) : Hiss.shr x 32 = x >>> 32 := by
  rw [shr_u64_nat_eq]; rfl

private theorem shr_u64_63 (x : UInt64) : Hiss.shr x 63 = x >>> 63 := by
  rw [shr_u64_nat_eq]; rfl

private theorem mul_wide_u64_eq_hiss (a b : UInt64) :
    Gen.MathArith.mul_wide_u64 a b = Hiss.mul_wide_u64 a b := by
  unfold Gen.MathArith.mul_wide_u64 Hiss.mul_wide_u64 Hiss.mulhi_u64
  simp only [Id.run, pure, Pure.pure]
  apply Prod.ext
  · apply UInt64.toNat_inj.mp
    simp [UInt64.toNat_mul, UInt64.toNat_ofNat']
  · rfl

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

private theorem bv_and_one_idem {w : Nat} (x : BitVec w) : (x &&& 1) &&& 1 = x &&& 1 := by
  apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [BitVec.getLsbD_and]
  cases ((1 : BitVec w).getLsbD i) <;> simp

private theorem bv_sat_mask_eq {w : Nat} (p : Bool) :
    (0 : BitVec w) - (if p then 1 else 0) = if p then BitVec.allOnes w else 0 := by
  cases p
  · simp
  · simp only [↓reduceIte]
    apply BitVec.eq_of_toNat_eq
    change (2 ^ w - 1 % 2 ^ w) % 2 ^ w = 2 ^ w - 1
    by_cases hw : w = 0
    · subst hw; decide
    · have hp : 1 < 2 ^ w := Nat.one_lt_two_pow hw
      rw [Nat.mod_eq_of_lt hp, Nat.mod_eq_of_lt (by omega)]

private theorem bv_select_eq {w : Nat} (p : Bool) (t f : BitVec w) :
    let m := if p then BitVec.allOnes w else 0
    (f &&& (~~~m)) ||| (t &&& m) = if p then t else f := by
  cases p
  · simp [BitVec.not_zero, BitVec.and_zero, BitVec.or_zero]
  · simp [BitVec.not_allOnes, BitVec.and_zero, BitVec.zero_or]

private theorem ct_lt_u32_spec (a b : UInt32) :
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

private theorem ct_lt_u64_spec (a b : UInt64) :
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

private theorem ct_is_zero_u32_spec (x : UInt32) :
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

private theorem ct_is_zero_u64_spec (x : UInt64) :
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

private theorem int_tdiv_nat_eq (a b : Nat) :
    Int.tdiv (a : Int) (b : Int) = ((a / b : Nat) : Int) := by
  rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg a)]
  exact (Int.natCast_ediv a b).symm

-- Concrete ground-truth checks.
#guard add_sat_u32 0xFFFFFFFF 1 == 0xFFFFFFFF
#guard add_sat_u64 0xFFFFFFFFFFFFFFFF 5 == 0xFFFFFFFFFFFFFFFF
#guard sub_sat_u32 3 10 == 0
#guard sub_sat_u64 3 10 == 0
#guard mul_sat_u32 0x10000 0x10000 == 0xFFFFFFFF
#guard mul_sat_u64 0x100000000 0x100000000 == 0xFFFFFFFFFFFFFFFF
#guard shl_sat_u64 1 63 == 0x8000000000000000
#guard shl_sat_u64 1 64 == 0xFFFFFFFFFFFFFFFF
#guard shl_sat_u64 3 63 == 0xFFFFFFFFFFFFFFFF
#guard shl_sat_u64 0 100 == 0
#guard add_sat_i64 I64_MAX 1 == I64_MAX
#guard add_sat_i64 I64_MIN (-1) == I64_MIN
#guard sub_sat_i64 I64_MIN 1 == I64_MIN
#guard sub_sat_i64 I64_MAX (-1) == I64_MAX
#guard mul_checked_i64 I64_MIN (-1) == { value := 0, overflow := true }
#guard mul_checked_i64 I64_MIN 1 == { value := I64_MIN, overflow := false }
#guard mul_sat_i64 I64_MIN (-1) == I64_MAX
#guard mul_sat_i64 I64_MIN 2 == I64_MIN
#guard div_rem_u64 7 0 == .ok (0, 7)
#guard div_rem_u64 17 5 == .ok (3, 2)
#guard rem_euclid_i64 (-7) 3 == .ok 2
#guard rem_euclid_i64 (-7) (-3) == .ok 2
#guard rem_euclid_i64 I64_MIN (-1) == .ok 0
#guard div_euclid_i64 (-7) 3 == .ok (-3)
#guard div_euclid_i64 (-7) (-3) == .ok 3
#guard div_euclid_i64 7 0 == .ok 0
#guard div_euclid_i64 I64_MIN (-1) == .ok I64_MAX

theorem mul_wide_u64_spec (a b : UInt64) :
    (Gen.MathArith.mul_wide_u64 a b).1.toNat +
    (Gen.MathArith.mul_wide_u64 a b).2.toNat * 2 ^ 64 = a.toNat * b.toNat := by
  rw [mul_wide_u64_eq_hiss]
  exact Hiss.mul_wide_u64_spec a b

theorem add_sat_u32_toNat (a b : UInt32) :
    (add_sat_u32 a b).toNat = Nat.min (a.toNat + b.toNat) (2 ^ 32 - 1) := by
  have h : add_sat_u32 a b = if (a + b) < a then 0xFFFFFFFF else a + b := by
    simp only [add_sat_u32, sat_mask_u32, ct_lt_u32_spec, Id.run, pure, Pure.pure]
    by_cases hlt : a + b < a
    · simp only [hlt, ↓reduceIte]
      apply UInt32.eq_of_toBitVec_eq
      rw [UInt32.toBitVec_or, show ((0 : UInt32) - ((1 : UInt32) &&& 1)).toBitVec = BitVec.allOnes 32 from by decide,
        BitVec.or_allOnes]; rfl
    · simp only [hlt, ↓reduceIte, show (0 : UInt32) - ((0 : UInt32) &&& 1) = 0 from by decide, UInt32.or_zero]
  rw [h]
  have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
  by_cases hov : 2 ^ 32 ≤ a.toNat + b.toNat
  · have hlt : (a + b) < a := UInt32.lt_iff_toNat_lt.mpr (by rw [UInt32.toNat_add]; omega)
    rw [if_pos hlt, show (0xFFFFFFFF : UInt32).toNat = 2 ^ 32 - 1 by decide]
    simp only [Nat.min_def]; split <;> omega
  · have hge : ¬ ((a + b) < a) := fun hl => by
      have := UInt32.lt_iff_toNat_lt.mp hl; rw [UInt32.toNat_add] at this; omega
    rw [if_neg hge, UInt32.toNat_add]
    simp only [Nat.min_def]; split <;> omega

theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = Nat.min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  have h : add_sat_u64 a b = if (a + b) < a then 0xFFFFFFFFFFFFFFFF else a + b := by
    simp only [add_sat_u64, sat_mask_u64, ct_lt_u64_spec, Id.run, pure, Pure.pure]
    by_cases hlt : a + b < a
    · simp only [hlt, ↓reduceIte]
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or, show ((0 : UInt64) - ((1 : UInt64) &&& 1)).toBitVec = BitVec.allOnes 64 from by decide,
        BitVec.or_allOnes]; rfl
    · simp only [hlt, ↓reduceIte, show (0 : UInt64) - ((0 : UInt64) &&& 1) = 0 from by decide, UInt64.or_zero]
  rw [h]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  by_cases hov : 2 ^ 64 ≤ a.toNat + b.toNat
  · have hlt : (a + b) < a := UInt64.lt_iff_toNat_lt.mpr (by rw [UInt64.toNat_add]; omega)
    rw [if_pos hlt, show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 by decide]
    simp only [Nat.min_def]; split <;> omega
  · have hge : ¬ ((a + b) < a) := fun hl => by
      have := UInt64.lt_iff_toNat_lt.mp hl; rw [UInt64.toNat_add] at this; omega
    rw [if_neg hge, UInt64.toNat_add]
    simp only [Nat.min_def]; split <;> omega

theorem sub_sat_u32_toNat (a b : UInt32) :
    (sub_sat_u32 a b).toNat = a.toNat - b.toNat := by
  have h : sub_sat_u32 a b = if a < b then 0 else a - b := by
    simp only [sub_sat_u32, sat_mask_u32, ct_lt_u32_spec, Id.run, pure, Pure.pure]
    by_cases hlt : a < b
    · simp only [hlt, ↓reduceIte]
      apply UInt32.eq_of_toBitVec_eq
      rw [UInt32.toBitVec_and, show (~~~((0 : UInt32) - ((1 : UInt32) &&& 1))).toBitVec = 0#32 from by decide,
        BitVec.and_zero]; rfl
    · simp only [hlt, ↓reduceIte]
      apply UInt32.eq_of_toBitVec_eq
      rw [UInt32.toBitVec_and, show (~~~((0 : UInt32) - ((0 : UInt32) &&& 1))).toBitVec = BitVec.allOnes 32 from by decide,
        BitVec.and_allOnes]
  rw [h]
  have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
  by_cases hlt : a.toNat < b.toNat
  · rw [if_pos (UInt32.lt_iff_toNat_lt.mpr hlt), UInt32.toNat_zero]; omega
  · have hge : ¬ (a < b) := fun hl => hlt (UInt32.lt_iff_toNat_lt.mp hl)
    rw [if_neg hge]
    change (a.toBitVec - b.toBitVec).toNat = a.toNat - b.toNat
    have ha' : a.toBitVec.toNat = a.toNat := rfl
    have hb' : b.toBitVec.toNat = b.toNat := rfl
    rw [BitVec.toNat_sub, ha', hb']; omega

theorem sub_sat_u64_toNat (a b : UInt64) :
    (sub_sat_u64 a b).toNat = a.toNat - b.toNat := by
  have h : sub_sat_u64 a b = if a < b then 0 else a - b := by
    simp only [sub_sat_u64, sat_mask_u64, ct_lt_u64_spec, Id.run, pure, Pure.pure]
    by_cases hlt : a < b
    · simp only [hlt, ↓reduceIte]
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_and, show (~~~((0 : UInt64) - ((1 : UInt64) &&& 1))).toBitVec = 0#64 from by decide,
        BitVec.and_zero]; rfl
    · simp only [hlt, ↓reduceIte]
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_and, show (~~~((0 : UInt64) - ((0 : UInt64) &&& 1))).toBitVec = BitVec.allOnes 64 from by decide,
        BitVec.and_allOnes]
  rw [h]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  by_cases hlt : a.toNat < b.toNat
  · rw [if_pos (UInt64.lt_iff_toNat_lt.mpr hlt), UInt64.toNat_zero]; omega
  · have hge : ¬ (a < b) := fun hl => hlt (UInt64.lt_iff_toNat_lt.mp hl)
    rw [if_neg hge]
    change (a.toBitVec - b.toBitVec).toNat = a.toNat - b.toNat
    have ha' : a.toBitVec.toNat = a.toNat := rfl
    have hb' : b.toBitVec.toNat = b.toNat := rfl
    rw [BitVec.toNat_sub, ha', hb']; omega

theorem mul_sat_u32_toNat (a b : UInt32) :
    (mul_sat_u32 a b).toNat = Nat.min (a.toNat * b.toNat) (2 ^ 32 - 1) := by
  simp only [mul_sat_u32, sat_mask_u32, ct_is_zero_u32_spec,
    cast_u32_u64_eq, cast_u64_u32_eq, shr_u64_32, Id.run, pure, Pure.pure]
  have hprod : (UInt64.ofBitVec (a.toBitVec.setWidth 64) *
      UInt64.ofBitVec (b.toBitVec.setWidth 64)).toNat = a.toNat * b.toNat := by
    have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
    have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
    rw [UInt64.toNat_mul]
    have h1 : (UInt64.ofBitVec (a.toBitVec.setWidth 64)).toNat = a.toNat := by
      simp [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega : a.toNat < 2 ^ 64)]
    have h2 : (UInt64.ofBitVec (b.toBitVec.setWidth 64)).toNat = b.toNat := by
      simp [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega : b.toNat < 2 ^ 64)]
    rw [h1, h2]
    have hm : a.toNat * b.toNat < 2 ^ 32 * 2 ^ 32 := Nat.mul_lt_mul_of_lt_of_lt ha hb
    exact Nat.mod_eq_of_lt (by rw [show 2 ^ 32 * 2 ^ 32 = 2 ^ 64 by decide] at hm; exact hm)
  generalize hpdef : UInt64.ofBitVec (a.toBitVec.setWidth 64) *
      UInt64.ofBitVec (b.toBitVec.setWidth 64) = p at hprod ⊢
  have hhi : (UInt32.ofBitVec ((p >>> 32).toBitVec.setWidth 32)).toNat = p.toNat / 2 ^ 32 := by
    have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
    have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
    have hlt : p.toNat / 2 ^ 32 < 2 ^ 32 := by
      apply Nat.div_lt_of_lt_mul
      have hm : a.toNat * b.toNat < 2 ^ 32 * 2 ^ 32 := Nat.mul_lt_mul_of_lt_of_lt ha hb
      rw [hprod]; exact hm
    have hsh : (p >>> 32).toNat = p.toNat / 2 ^ 32 := by
      rw [UInt64.toNat_shiftRight]
      have h32 : (32 : UInt64).toNat % 64 = 32 := by decide
      rw [h32, Nat.shiftRight_eq_div_pow]
    change ((p >>> 32).toBitVec.setWidth 32).toNat = _
    rw [BitVec.toNat_setWidth]
    have hp_eq : (p >>> 32).toBitVec.toNat = (p >>> 32).toNat := rfl
    rw [hp_eq, hsh, Nat.mod_eq_of_lt hlt]
  have hlo : (UInt32.ofBitVec ((p &&& 0xFFFFFFFF).toBitVec.setWidth 32)).toNat = p.toNat % 2 ^ 32 := by
    change ((p &&& 0xFFFFFFFF).toBitVec.setWidth 32).toNat = _
    rw [BitVec.toNat_setWidth]
    have hpe : (p &&& 0xFFFFFFFF).toBitVec.toNat = (p &&& 0xFFFFFFFF).toNat := rfl
    rw [hpe, UInt64.toNat_and, show (0xFFFFFFFF : UInt64).toNat = 2 ^ 32 - 1 by decide,
      Nat.and_two_pow_sub_one_eq_mod, Nat.mod_mod]
  have hbv : ∀ (lo hi : UInt32),
      (lo ||| (0 - ((1 ^^^ (if hi == 0 then 1 else 0)) &&& 1))) =
      if hi == 0 then lo else 0xFFFFFFFF := by
    intro lo hi
    by_cases hz : (hi == 0) = true
    · simp only [hz, ↓reduceIte, show (0 : UInt32) - ((1 ^^^ 1) &&& 1) = 0 from by decide, UInt32.or_zero]
    · have hzf : (hi == 0) = false := Bool.eq_false_iff.mpr hz
      simp only [hzf, Bool.false_eq_true, ↓reduceIte]
      apply UInt32.eq_of_toBitVec_eq
      rw [UInt32.toBitVec_or, show ((0 : UInt32) - ((1 ^^^ 0) &&& 1)).toBitVec = BitVec.allOnes 32 from by decide,
        BitVec.or_allOnes]; rfl
  rw [hbv]
  split
  · rename_i hzero
    have hhz : p.toNat / 2 ^ 32 = 0 := by
      rw [← hhi]
      have := congrArg UInt32.toNat (beq_iff_eq.mp hzero)
      simpa using this
    rw [hlo, ← hprod]
    simp only [Nat.min_def]; split <;> omega
  · rename_i hnz
    have hge : 2 ^ 32 ≤ a.toNat * b.toNat := by
      apply Classical.byContradiction; intro hlt
      apply hnz
      apply beq_iff_eq.mpr
      apply UInt32.toNat_inj.mp
      rw [hhi, hprod]
      change (a.toNat * b.toNat) / 2 ^ 32 = 0
      omega
    rw [show (0xFFFFFFFF : UInt32).toNat = 2 ^ 32 - 1 by decide]
    simp only [Nat.min_def]; split <;> omega

theorem mul_sat_u64_toNat (a b : UInt64) :
    (mul_sat_u64 a b).toNat = Nat.min (a.toNat * b.toNat) (2 ^ 64 - 1) := by
  have hbv : ∀ (lo hi : UInt64),
      (lo ||| (0 - ((1 ^^^ (if hi == 0 then 1 else 0)) &&& 1))) =
      if hi == 0 then lo else 0xFFFFFFFFFFFFFFFF := by
    intro lo hi
    by_cases hz : (hi == 0) = true
    · simp only [hz, ↓reduceIte, show (0 : UInt64) - ((1 ^^^ 1) &&& 1) = 0 from by decide, UInt64.or_zero]
    · have hzf : (hi == 0) = false := Bool.eq_false_iff.mpr hz
      simp only [hzf, Bool.false_eq_true, ↓reduceIte]
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or, show ((0 : UInt64) - ((1 ^^^ 0) &&& 1)).toBitVec = BitVec.allOnes 64 from by decide,
        BitVec.or_allOnes]; rfl
  have hspec := mul_wide_u64_spec a b
  simp only [mul_sat_u64, sat_mask_u64, ct_is_zero_u64_spec, Id.run, pure, Pure.pure]
  rw [hbv]
  split
  · rename_i hzero
    have hhz : (Gen.MathArith.mul_wide_u64 a b).2.toNat = 0 := by
      have := congrArg UInt64.toNat (beq_iff_eq.mp hzero)
      simpa using this
    rw [hhz, Nat.zero_mul, Nat.add_zero] at hspec
    have hlo_lt : (Gen.MathArith.mul_wide_u64 a b).1.toNat < 2 ^ 64 :=
      (Gen.MathArith.mul_wide_u64 a b).1.toBitVec.isLt
    simp only [Nat.min_def]; split <;> omega
  · rename_i hnz
    have hge : 1 ≤ (Gen.MathArith.mul_wide_u64 a b).2.toNat := by
      apply Classical.byContradiction; intro h
      apply hnz
      apply beq_iff_eq.mpr
      apply UInt64.toNat_inj.mp
      change (Gen.MathArith.mul_wide_u64 a b).2.toNat = 0
      omega
    have hmul_ge : 2 ^ 64 ≤ a.toNat * b.toNat := by
      have h1 : 1 * 2 ^ 64 ≤ (Gen.MathArith.mul_wide_u64 a b).2.toNat * 2 ^ 64 :=
        Nat.mul_le_mul_right (2 ^ 64) hge
      omega
    rw [show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 by decide]
    simp only [Nat.min_def]; split <;> omega

theorem shl_sat_u64_toNat (base : UInt64) (shift : UInt32) :
    (shl_sat_u64 base shift).toNat = Nat.min (base.toNat * 2 ^ shift.toNat) (2 ^ 64 - 1) := by
  unfold shl_sat_u64
  simp only [Id.run, pure, Pure.pure]
  by_cases h0 : (base == 0) = true
  · have hb : base.toNat = 0 := by
      have := congrArg UInt64.toNat (beq_iff_eq.mp h0); simpa using this
    simp [h0, hb]
  · simp only [h0, ↓reduceIte]
    have hbpos : 0 < base.toNat := by
      apply Classical.byContradiction; intro h; apply h0; apply beq_iff_eq.mpr; apply UInt64.toNat_inj.mp; change base.toNat = 0; omega
    by_cases h64 : (shift >= 64)
    · rw [if_pos h64]
      have hs : 64 ≤ shift.toNat := by
        have := UInt32.le_iff_toNat_le.mp h64
        rw [show (64 : UInt32).toNat = 64 by decide] at this; exact this
      have hpow : 2 ^ 64 ≤ 2 ^ shift.toNat := Nat.pow_le_pow_right (by omega) hs
      have hge : 2 ^ 64 ≤ base.toNat * 2 ^ shift.toNat := by
        calc 2 ^ 64 = 1 * 2 ^ 64 := by omega
          _ ≤ base.toNat * 2 ^ shift.toNat := Nat.mul_le_mul hbpos hpow
      change U64_MAX.toNat = _
      rw [show U64_MAX.toNat = 2 ^ 64 - 1 by decide]
      simp only [Nat.min_def]; split <;> omega
    · rw [if_neg h64]
      have hs : shift.toNat < 64 := by
        have hnot : ¬ (64 ≤ shift.toNat) := fun hle =>
          h64 (UInt32.le_iff_toNat_le.mpr (by rw [show (64 : UInt32).toNat = 64 by decide]; exact hle))
        omega
      have hmod : shift.toNat % 64 = shift.toNat := Nat.mod_eq_of_lt hs
      have hshl : (Hiss.shl base shift).toNat = (base.toNat * 2 ^ shift.toNat) % 2 ^ 64 := by
        rw [shl_u64_u32_eq, hmod, UInt64.toNat_shiftLeft, UInt64.toNat_ofNat',
          Nat.mod_eq_of_lt (by omega : shift.toNat < 2 ^ 64), hmod, Nat.shiftLeft_eq]
      have hshr : (Hiss.shr (Hiss.shl base shift) shift).toNat =
          ((base.toNat * 2 ^ shift.toNat) % 2 ^ 64) / 2 ^ shift.toNat := by
        have hs1 : Hiss.shr (Hiss.shl base shift) shift =
            (Hiss.shl base shift) >>> (UInt64.ofNat (shift.toNat % 64)) := by
          simpa [Hiss.shr, ShiftCount.toIntCount] using shr_u64_nat_eq (Hiss.shl base shift) shift.toNat
        rw [hs1, hmod, UInt64.toNat_shiftRight, UInt64.toNat_ofNat',
          Nat.mod_eq_of_lt (by omega : shift.toNat < 2 ^ 64), hmod,
          hshl, Nat.shiftRight_eq_div_pow]
      by_cases hov : Hiss.shr (Hiss.shl base shift) shift ≠ base
      · change (if ((Hiss.shr (Hiss.shl base shift) shift) != base) = true then U64_MAX else Hiss.shl base shift).toNat = _
        rw [if_pos (bne_iff_ne.mpr hov)]
        have hne : ((base.toNat * 2 ^ shift.toNat) % 2 ^ 64) / 2 ^ shift.toNat ≠ base.toNat := by
          intro heq
          exact hov (UInt64.toNat_inj.mp (by rw [hshr, heq]))
        have hge : 2 ^ 64 ≤ base.toNat * 2 ^ shift.toNat := by
          apply Classical.byContradiction; intro hlt
          have hlt' : base.toNat * 2 ^ shift.toNat < 2 ^ 64 := by omega
          rw [Nat.mod_eq_of_lt hlt', Nat.mul_div_cancel _ (Nat.two_pow_pos _)] at hne
          exact hne rfl
        rw [show U64_MAX.toNat = 2 ^ 64 - 1 by decide]
        simp only [Nat.min_def]; split <;> omega
      · have hbeq : Hiss.shr (Hiss.shl base shift) shift = base :=
          Classical.byContradiction hov
        change (if ((Hiss.shr (Hiss.shl base shift) shift) != base) = true then U64_MAX else Hiss.shl base shift).toNat = _
        rw [if_neg (fun h => hov (bne_iff_ne.mp h))]
        have heq : ((base.toNat * 2 ^ shift.toNat) % 2 ^ 64) / 2 ^ shift.toNat = base.toNat := by
          rw [← hshr, hbeq]
        have hlt : base.toNat * 2 ^ shift.toNat < 2 ^ 64 := by
          apply Classical.byContradiction; intro hge
          have hge' : 2 ^ 64 ≤ base.toNat * 2 ^ shift.toNat := by omega
          have hlt_pow : base.toNat * 2 ^ shift.toNat % 2 ^ 64 < 2 ^ shift.toNat * base.toNat :=
            calc base.toNat * 2 ^ shift.toNat % 2 ^ 64
                < 2 ^ 64 := Nat.mod_lt _ (Nat.two_pow_pos 64)
              _ ≤ base.toNat * 2 ^ shift.toNat := hge'
              _ = 2 ^ shift.toNat * base.toNat := Nat.mul_comm _ _
          have hdiv_lt : (base.toNat * 2 ^ shift.toNat % 2 ^ 64) / 2 ^ shift.toNat < base.toNat :=
            Nat.div_lt_of_lt_mul hlt_pow
          omega
        rw [hshl, Nat.mod_eq_of_lt hlt]
        simp only [Nat.min_def]; split <;> omega

private theorem int_clamp_i64_eq (x : Int) :
    Max.max (-(2 ^ 63 : Int)) (Min.min (2 ^ 63 - 1 : Int) x) =
    if 2 ^ 63 - 1 < x then 2 ^ 63 - 1 else if x < -(2 ^ 63) then -(2 ^ 63) else x := by
  change (if -(2 ^ 63 : Int) ≤ (if (2 ^ 63 - 1 : Int) ≤ x then (2 ^ 63 - 1 : Int) else x)
          then (if (2 ^ 63 - 1 : Int) ≤ x then (2 ^ 63 - 1 : Int) else x)
          else -(2 ^ 63 : Int)) = _
  repeat' split <;> omega

private theorem int_bmod_2_64_eq (x : Int) (hlo : -(2 ^ 64 : Int) ≤ x) (hhi : x < 2 ^ 64) :
    x.bmod (2 ^ 64) =
      if 2 ^ 63 - 1 < x then x - 2 ^ 64
      else if x < -(2 ^ 63) then x + 2 ^ 64
      else x := by
  unfold Int.bmod
  dsimp only
  split <;> (try split) <;> omega

private theorem sadd_ovf_msb (a b : BitVec 64) :
    (((a ^^^ (a + b)) &&& (b ^^^ (a + b))).msb) = a.saddOverflow b := by
  simp only [BitVec.msb_and, BitVec.msb_xor, BitVec.saddOverflow]
  have ha_lo := a.le_toInt; have ha_hi := a.toInt_lt
  have hb_lo := b.le_toInt; have hb_hi := b.toInt_lt
  have hms : ∀ z : BitVec 64, z.msb = decide (z.toInt < 0) := fun z => BitVec.msb_eq_toInt
  rw [hms a, hms b, hms (a + b), BitVec.toInt_add,
    int_bmod_2_64_eq (a.toInt + b.toInt) (by omega) (by omega)]
  apply Bool.eq_iff_iff.mpr
  have hxor : ∀ p q : Bool, (p ^^ q) = true ↔ p ≠ q := by decide
  simp only [Bool.and_eq_true, Bool.or_eq_true, hxor, ne_eq, decide_eq_decide]
  split
  · have hgt : 2 ^ 63 - 1 < a.toInt + b.toInt := by assumption
    simp [show ¬(a.toInt < 0) by omega, show ¬(b.toInt < 0) by omega]; omega
  · split
    · have hlt : a.toInt + b.toInt < -(2 ^ 63 : Int) := by assumption
      simp [show a.toInt < 0 by omega, show b.toInt < 0 by omega]; omega
    · by_cases h1 : a.toInt < 0 <;> by_cases h2 : b.toInt < 0 <;>
        by_cases h3 : a.toInt + b.toInt < 0 <;>
        simp [h1, h2, h3] <;> omega

private theorem ssub_ovf_msb (a b : BitVec 64) :
    (((a ^^^ b) &&& (a ^^^ (a - b))).msb) = a.ssubOverflow b := by
  simp only [BitVec.msb_and, BitVec.msb_xor, BitVec.ssubOverflow]
  have ha_lo := a.le_toInt; have ha_hi := a.toInt_lt
  have hb_lo := b.le_toInt; have hb_hi := b.toInt_lt
  have hms : ∀ z : BitVec 64, z.msb = decide (z.toInt < 0) := fun z => BitVec.msb_eq_toInt
  rw [hms a, hms b, hms (a - b), BitVec.toInt_sub,
    int_bmod_2_64_eq (a.toInt - b.toInt) (by omega) (by omega)]
  apply Bool.eq_iff_iff.mpr
  have hxor : ∀ p q : Bool, (p ^^ q) = true ↔ p ≠ q := by decide
  simp only [Bool.and_eq_true, Bool.or_eq_true, hxor, ne_eq, decide_eq_decide]
  split
  · have hgt : 2 ^ 63 - 1 < a.toInt - b.toInt := by assumption
    simp [show ¬(a.toInt < 0) by omega, show b.toInt < 0 by omega]; omega
  · split
    · have hlt : a.toInt - b.toInt < -(2 ^ 63 : Int) := by assumption
      simp [show a.toInt < 0 by omega, show ¬(b.toInt < 0) by omega]; omega
    · by_cases h1 : a.toInt < 0 <;> by_cases h2 : b.toInt < 0 <;>
        by_cases h3 : a.toInt - b.toInt < 0 <;>
        simp [h1, h2, h3] <;> omega

theorem add_sat_i64_toInt (a b : Int64) :
    (add_sat_i64 a b).toInt =
      Max.max (-(2 ^ 63 : Int)) (Min.min (2 ^ 63 - 1 : Int) (a.toInt + b.toInt)) := by
  have hbv : (add_sat_i64 a b).toBitVec =
      if a.toBitVec.saddOverflow b.toBitVec then
        if a.toBitVec.msb then I64_MIN.toBitVec else I64_MAX.toBitVec
      else
        a.toBitVec + b.toBitVec := by
    have htop64 : ∀ x : BitVec 64, (x >>> 63) &&& 1 = if x.msb then 1 else 0 :=
      bv_top_bit_eq (w := 64) (by omega)
    unfold add_sat_i64 ct_select_u64 sat_mask_u64 I64_MIN I64_MAX
    dsimp only [Id.run, pure, Pure.pure]
    simp only [cast_i64_u64_eq, cast_u64_i64_eq, shr_u64_63,
      UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_not, UInt64.toBitVec_sub,
      UInt64.toBitVec_xor, UInt64.toBitVec_add, UInt64.toBitVec_shiftRight]
    rw [show (63 : UInt64).toBitVec = 63#64 from rfl]
    simp only [BitVec.ushiftRight_eq', show (63#64 % 64).toNat = 63 from by decide]
    rw [show (0 : UInt64).toBitVec = 0 from rfl, show (1 : UInt64).toBitVec = 1 from rfl,
      bv_and_one_idem, bv_and_one_idem, htop64, htop64,
      sadd_ovf_msb, bv_sat_mask_eq (w := 64) (a.toBitVec.saddOverflow b.toBitVec),
      bv_sat_mask_eq (w := 64) a.toBitVec.msb, bv_select_eq, bv_select_eq]
    rfl
  rw [int_clamp_i64_eq]
  change (add_sat_i64 a b).toBitVec.toInt = _
  rw [hbv]
  have halo := Hiss.int64_ge_neg a
  have hahi := Hiss.int64_toInt_lt a
  have hblo := Hiss.int64_ge_neg b
  have hbhi := Hiss.int64_toInt_lt b
  have hmax : I64_MAX.toBitVec.toInt = 2 ^ 63 - 1 := by decide
  have hmin : I64_MIN.toBitVec.toInt = -(2 ^ 63) := by decide
  have hovf : a.toBitVec.saddOverflow b.toBitVec =
      decide (a.toInt + b.toInt < -(2 ^ 63 : Int) ∨ 2 ^ 63 - 1 < a.toInt + b.toInt) := by
    unfold BitVec.saddOverflow
    apply Bool.eq_iff_iff.mpr
    simp only [Bool.or_eq_true, decide_eq_true_eq]
    have ha : a.toBitVec.toInt = a.toInt := rfl
    have hb : b.toBitVec.toInt = b.toInt := rfl
    rw [ha, hb]; omega
  have hmsb : a.toBitVec.msb = decide (a.toInt < 0) := BitVec.msb_eq_toInt
  have ha_eq : a.toBitVec.toInt = a.toInt := rfl
  have hb_eq : b.toBitVec.toInt = b.toInt := rfl
  rw [hovf, hmsb]
  by_cases hgt : 2 ^ 63 - 1 < a.toInt + b.toInt
  · rw [ite_eq_left hgt, decide_eq_true (Or.inr hgt), ite_eq_left rfl,
      decide_eq_false (by omega : ¬(a.toInt < 0)), ite_eq_right Bool.false_ne_true, hmax]
  · by_cases hlt : a.toInt + b.toInt < -(2 ^ 63)
    · rw [ite_eq_right hgt, ite_eq_left hlt, decide_eq_true (Or.inl hlt), ite_eq_left rfl,
        decide_eq_true (by omega : a.toInt < 0), ite_eq_left rfl, hmin]
    · rw [ite_eq_right hgt, ite_eq_right hlt,
        decide_eq_false (by omega : ¬(a.toInt + b.toInt < -(2 ^ 63 : Int) ∨ 2 ^ 63 - 1 < a.toInt + b.toInt)),
        ite_eq_right Bool.false_ne_true, BitVec.toInt_add, ha_eq, hb_eq,
        int_bmod_2_64_eq _ (by omega) (by omega), ite_eq_right hgt, ite_eq_right hlt]

theorem sub_sat_i64_toInt (a b : Int64) :
    (sub_sat_i64 a b).toInt =
      Max.max (-(2 ^ 63 : Int)) (Min.min (2 ^ 63 - 1 : Int) (a.toInt - b.toInt)) := by
  have hbv : (sub_sat_i64 a b).toBitVec =
      if a.toBitVec.ssubOverflow b.toBitVec then
        if a.toBitVec.msb then I64_MIN.toBitVec else I64_MAX.toBitVec
      else
        a.toBitVec - b.toBitVec := by
    have htop64 : ∀ x : BitVec 64, (x >>> 63) &&& 1 = if x.msb then 1 else 0 :=
      bv_top_bit_eq (w := 64) (by omega)
    unfold sub_sat_i64 ct_select_u64 sat_mask_u64 I64_MIN I64_MAX
    dsimp only [Id.run, pure, Pure.pure]
    simp only [cast_i64_u64_eq, cast_u64_i64_eq, shr_u64_63,
      UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_not, UInt64.toBitVec_sub,
      UInt64.toBitVec_xor, UInt64.toBitVec_shiftRight]
    rw [show (63 : UInt64).toBitVec = 63#64 from rfl]
    simp only [BitVec.ushiftRight_eq', show (63#64 % 64).toNat = 63 from by decide]
    rw [show (0 : UInt64).toBitVec = 0 from rfl, show (1 : UInt64).toBitVec = 1 from rfl,
      bv_and_one_idem, bv_and_one_idem, htop64, htop64,
      ssub_ovf_msb, bv_sat_mask_eq (w := 64) (a.toBitVec.ssubOverflow b.toBitVec),
      bv_sat_mask_eq (w := 64) a.toBitVec.msb, bv_select_eq, bv_select_eq]
    rfl
  rw [int_clamp_i64_eq]
  change (sub_sat_i64 a b).toBitVec.toInt = _
  rw [hbv]
  have halo := Hiss.int64_ge_neg a
  have hahi := Hiss.int64_toInt_lt a
  have hblo := Hiss.int64_ge_neg b
  have hbhi := Hiss.int64_toInt_lt b
  have hmax : I64_MAX.toBitVec.toInt = 2 ^ 63 - 1 := by decide
  have hmin : I64_MIN.toBitVec.toInt = -(2 ^ 63) := by decide
  have hovf : a.toBitVec.ssubOverflow b.toBitVec =
      decide (a.toInt - b.toInt < -(2 ^ 63 : Int) ∨ 2 ^ 63 - 1 < a.toInt - b.toInt) := by
    unfold BitVec.ssubOverflow
    apply Bool.eq_iff_iff.mpr
    simp only [Bool.or_eq_true, decide_eq_true_eq]
    have ha : a.toBitVec.toInt = a.toInt := rfl
    have hb : b.toBitVec.toInt = b.toInt := rfl
    rw [ha, hb]; omega
  have hmsb : a.toBitVec.msb = decide (a.toInt < 0) := BitVec.msb_eq_toInt
  have ha_eq : a.toBitVec.toInt = a.toInt := rfl
  have hb_eq : b.toBitVec.toInt = b.toInt := rfl
  rw [hovf, hmsb]
  by_cases hgt : 2 ^ 63 - 1 < a.toInt - b.toInt
  · rw [ite_eq_left hgt, decide_eq_true (Or.inr hgt), ite_eq_left rfl,
      decide_eq_false (by omega : ¬(a.toInt < 0)), ite_eq_right Bool.false_ne_true, hmax]
  · by_cases hlt : a.toInt - b.toInt < -(2 ^ 63)
    · rw [ite_eq_right hgt, ite_eq_left hlt, decide_eq_true (Or.inl hlt), ite_eq_left rfl,
        decide_eq_true (by omega : a.toInt < 0), ite_eq_left rfl, hmin]
    · rw [ite_eq_right hgt, ite_eq_right hlt,
        decide_eq_false (by omega : ¬(a.toInt - b.toInt < -(2 ^ 63 : Int) ∨ 2 ^ 63 - 1 < a.toInt - b.toInt)),
        ite_eq_right Bool.false_ne_true, BitVec.toInt_sub, ha_eq, hb_eq,
        int_bmod_2_64_eq _ (by omega) (by omega), ite_eq_right hgt, ite_eq_right hlt]

theorem add_checked_u64_spec (a b : UInt64) :
    (add_checked_u64 a b).value = a + b ∧
    (add_checked_u64 a b).overflow = decide (2 ^ 64 ≤ a.toNat + b.toNat) := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  simp only [add_checked_u64, ct_lt_u64_spec, Id.run, pure, Pure.pure]
  constructor
  · trivial
  · simp only [UInt64.lt_iff_toNat_lt, UInt64.toNat_add]
    by_cases h : 2 ^ 64 ≤ a.toNat + b.toNat
    · have hlt : (a.toNat + b.toNat) % 2 ^ 64 < a.toNat := by
        rw [Nat.mod_eq_sub_mod h, Nat.mod_eq_of_lt (by omega)]
        omega
      simp [hlt, h]
    · have hge : ¬ ((a.toNat + b.toNat) % 2 ^ 64 < a.toNat) := by
        rw [Nat.mod_eq_of_lt (by omega)]
        omega
      simp [hge, h]

theorem div_rem_u64_zero (n : UInt64) :
    div_rem_u64 n 0 = .ok (0, n) := by
  simp [div_rem_u64, pure, Except.pure]

theorem div_rem_u64_pos (n d : UInt64) (hd : 0 < d.toNat) :
    ∃ q r, div_rem_u64 n d = .ok (q, r) ∧
      q.toNat = n.toNat / d.toNat ∧ r.toNat = n.toNat % d.toNat := by
  have hpos : (0 : UInt64) < d := UInt64.lt_iff_toNat_lt.mpr hd
  have hdne : (d.toNat : Int) ≠ 0 := by omega
  have hdiv : Hiss.div n d = .ok (UInt64.ofNat (n.toNat / d.toNat)) := by
    unfold Hiss.div
    simp only [GooseInt.toInt, GooseInt.signed, GooseInt.ofIntWrap, hdne, beq_iff_eq,
      Bool.false_and, ↓reduceIte]
    apply congrArg Except.ok
    have heq : (BitVec.ofInt 64 (Int.tdiv (n.toNat : Int) (d.toNat : Int))).toNat =
        (UInt64.ofNat (n.toNat / d.toNat)).toNat := by
      rw [int_tdiv_nat_eq, BitVec.ofInt_natCast]
      simp [BitVec.toNat_ofNat]
    rw [← UInt64.toNat_inj]
    exact heq
  have hmod : Hiss.emod n d = .ok (UInt64.ofNat (n.toNat % d.toNat)) := by
    unfold Hiss.emod
    simp only [GooseInt.toInt, GooseInt.ofIntWrap, hdne, beq_iff_eq, ↓reduceIte]
    apply congrArg Except.ok
    have heq : (BitVec.ofInt 64 (Int.emod (n.toNat : Int) (d.toNat : Int))).toNat =
        (UInt64.ofNat (n.toNat % d.toNat)).toNat := by
      rw [show (n.toNat : Int).emod (d.toNat : Int) = ((n.toNat % d.toNat : Nat) : Int) from
        (Int.natCast_emod n.toNat d.toNat).symm, BitVec.ofInt_natCast]
      simp [BitVec.toNat_ofNat]
    rw [← UInt64.toNat_inj]
    exact heq
  refine ⟨UInt64.ofNat (n.toNat / d.toNat), UInt64.ofNat (n.toNat % d.toNat), ?_, ?_, ?_⟩
  · simp [div_rem_u64, hpos, hdiv, hmod, bind, Except.bind, pure, Except.pure]
  · have := Nat.lt_of_le_of_lt (Nat.div_le_self n.toNat d.toNat) n.toBitVec.isLt
    simp [UInt64.toNat_ofNat', Nat.mod_eq_of_lt this]
  · have := Nat.lt_trans (Nat.mod_lt n.toNat hd) d.toBitVec.isLt
    simp [UInt64.toNat_ofNat', Nat.mod_eq_of_lt this]

private theorem sub_sat_i64_0_1 : sub_sat_i64 0 1 = -1 := by decide

theorem safe_euclid_divisor_safe (lhs rhs : Int64) :
    safe_euclid_divisor lhs rhs ≠ 0 ∧
    ¬ (lhs = I64_MIN ∧ safe_euclid_divisor lhs rhs = -1) := by
  unfold safe_euclid_divisor
  simp only [sub_sat_i64_0_1, Id.run, pure, Pure.pure]
  by_cases h0 : rhs = 0
  · rw [if_pos (beq_iff_eq.mpr h0)]; exact ⟨by decide, fun ⟨_, h⟩ => absurd h (by decide)⟩
  · rw [if_neg (fun h => h0 (beq_iff_eq.mp h))]
    by_cases hm : lhs = I64_MIN ∧ rhs = -1
    · rw [if_pos (by simp [hm])]; exact ⟨by decide, fun ⟨_, h⟩ => absurd h (by decide)⟩
    · rw [if_neg (fun h => hm (by simpa [Bool.and_eq_true, beq_iff_eq] using h))]
      exact ⟨h0, hm⟩

private theorem int_emod_one (x : Int) : x.emod 1 = 0 := by
  have hlo : 0 ≤ x.emod 1 := Int.emod_nonneg x (by decide : (1 : Int) ≠ 0)
  have hhi : x.emod 1 < 1 := by
    have h := Int.emod_lt x (by decide : (1 : Int) ≠ 0)
    rw [show (1 : Int).natAbs = 1 by decide] at h
    exact h
  omega

theorem rem_euclid_i64_zero (lhs : Int64) :
    rem_euclid_i64 lhs 0 = .ok 0 := by
  simp [rem_euclid_i64, safe_euclid_divisor, Hiss.emod, GooseInt.toInt, GooseInt.ofIntWrap,
    Id.run, bind, Except.bind, pure, Pure.pure, Except.pure]
  rw [int_emod_one]
  rfl

theorem rem_euclid_i64_bounds (lhs rhs : Int64) (hr : rhs ≠ 0) :
    ∃ r, rem_euclid_i64 lhs rhs = .ok r ∧
      0 ≤ r.toInt ∧ r.toInt < rhs.toInt.natAbs := by
  have hrne : rhs.toInt ≠ 0 := fun hz =>
    hr (Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq
      (show rhs.toBitVec.toInt = (0 : Int64).toBitVec.toInt by
        rw [show rhs.toBitVec.toInt = rhs.toInt from rfl, hz]; decide)))
  by_cases hmin : (lhs == I64_MIN && rhs == (-1 : Int64)) = true
  · have hdiv1 : safe_euclid_divisor lhs rhs = 1 := by
      unfold safe_euclid_divisor
      simp only [sub_sat_i64_0_1, Id.run, pure, Pure.pure]
      rw [if_neg (by
        intro h0
        have hm1 : rhs = -1 := beq_iff_eq.mp ((Bool.and_eq_true _ _).mp hmin).2
        have hz0 : rhs = 0 := beq_iff_eq.mp h0
        exact absurd (hz0.symm.trans hm1) (by decide))]
      rw [if_pos hmin]
    refine ⟨0, ?_, by decide, by rw [show (0 : Int64).toInt = 0 by decide]; omega⟩
    simp [rem_euclid_i64, hdiv1, Hiss.emod, GooseInt.toInt, GooseInt.ofIntWrap,
      Id.run, bind, Except.bind, pure, Pure.pure, Except.pure]
    rw [int_emod_one]
    rfl
  · have hdiv : safe_euclid_divisor lhs rhs = rhs := by
      unfold safe_euclid_divisor
      simp only [sub_sat_i64_0_1, Id.run, pure, Pure.pure]
      rw [if_neg (fun h0 => hr (beq_iff_eq.mp h0)), if_neg hmin]
    have hlo : 0 ≤ lhs.toInt.emod rhs.toInt := Int.emod_nonneg lhs.toInt hrne
    have hhi : lhs.toInt.emod rhs.toInt < rhs.toInt.natAbs := Int.emod_lt lhs.toInt hrne
    have hrhslo := Hiss.int64_ge_neg rhs
    have hrhshi := Hiss.int64_toInt_lt rhs
    have hcast : (Int64.ofBitVec (BitVec.ofInt 64 (lhs.toInt.emod rhs.toInt))).toInt =
        lhs.toInt.emod rhs.toInt := by
      change (BitVec.ofInt 64 (lhs.toInt.emod rhs.toInt)).toInt = _
      rw [BitVec.toInt_ofInt, int_bmod_2_64_eq _ (by omega) (by omega)]
      rw [if_neg (by omega), if_neg (by omega)]
    refine ⟨Int64.ofBitVec (BitVec.ofInt 64 (lhs.toInt.emod rhs.toInt)), ?_, ?_, ?_⟩
    · simp [rem_euclid_i64, hdiv, Hiss.emod, GooseInt.toInt, GooseInt.ofIntWrap, hrne,
        Id.run, bind, Except.bind, pure, Pure.pure, Except.pure]
    · rw [hcast]; exact hlo
    · rw [hcast]; exact hhi

theorem div_euclid_i64_zero (lhs : Int64) :
    div_euclid_i64 lhs 0 = .ok 0 := by
  simp [div_euclid_i64, pure, Except.pure]

theorem div_euclid_i64_min_neg_one :
    div_euclid_i64 I64_MIN (-1) = .ok I64_MAX := by
  decide

theorem mul_checked_i64_zero_left (b : Int64) :
    mul_checked_i64 0 b = { value := 0, overflow := false } := by
  simp [mul_checked_i64, Id.run, pure, Pure.pure]

theorem mul_checked_i64_zero_right (a : Int64) :
    mul_checked_i64 a 0 = { value := 0, overflow := false } := by
  simp [mul_checked_i64, Id.run, pure, Pure.pure]

theorem mul_sat_i64_zero_left (b : Int64) :
    mul_sat_i64 0 b = 0 := by
  simp [mul_sat_i64, mul_checked_i64, Id.run, pure, Pure.pure]

end WingProofs.MathArithProps

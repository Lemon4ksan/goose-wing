-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.CoreArithmetic` (generated from core/math/arithmetic.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingModels.CoreArithmetic

namespace WingVerify.CoreArithmetic

open Hiss
open WingModels.CoreArithmetic

#guard add_sat_u32 0xFFFFFFFF 1 == 0xFFFFFFFF
#guard sub_sat_u32 0 1 == 0
#guard add_sat_u64 0xFFFFFFFFFFFFFFFF 10 == 0xFFFFFFFFFFFFFFFF
#guard sub_sat_u64 3 10 == 0
#guard add_sat_i64 I64_MAX 1 == I64_MAX
#guard add_sat_i64 I64_MIN (-1) == I64_MIN
#guard sub_sat_i64 I64_MIN 1 == I64_MIN
#guard sub_sat_i64 I64_MAX (-1) == I64_MAX
#guard div_rem_u64 10 0 == .ok (0, 10)
#guard rem_euclid_i64 (-7) 3 == .ok 2
#guard div_euclid_i64 (-7) 3 == .ok (-3)
#guard div_euclid_i64 I64_MIN (-1) == .ok I64_MAX

private theorem hc31_32 : UInt32.ofNat (31 % 32) = 31 := rfl
private theorem hc32_64 : UInt64.ofNat (32 % 64) = 32 := rfl
private theorem hc63_64 : UInt64.ofNat (63 % 64) = 63 := rfl

private theorem bv_and_zero_all {w : Nat} (x : BitVec w) : x &&& 0 = 0 := by
  apply BitVec.eq_of_getLsbD_eq; intro i _; simp

private theorem bv_and_allOnes_all {w : Nat} (x : BitVec w) : x &&& BitVec.allOnes w = x := by
  apply BitVec.eq_of_getLsbD_eq; intro i hi; simp [hi]

private theorem bv_or_zero_all {w : Nat} (x : BitVec w) : x ||| 0 = x := by
  apply BitVec.eq_of_getLsbD_eq; intro i _; simp

private theorem bv_or_allOnes_all {w : Nat} (x : BitVec w) : x ||| BitVec.allOnes w = BitVec.allOnes w := by
  apply BitVec.eq_of_getLsbD_eq; intro i hi; simp [hi]

private theorem bv_and_one_idem {w : Nat} (x : BitVec w) : (x &&& 1) &&& 1 = x &&& 1 := by
  apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [BitVec.getLsbD_and]
  cases ((1 : BitVec w).getLsbD i) <;> simp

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

private theorem bv_uadd_ovf_iff_lt {w : Nat} (a b : BitVec w) :
    (a + b < a) ↔ a.toNat + b.toNat ≥ 2 ^ w := by
  have ha := a.isLt; have hb := b.isLt
  have hadd : (a + b).toNat = (a.toNat + b.toNat) % 2 ^ w := BitVec.toNat_add a b
  change (a + b).toNat < a.toNat ↔ _
  rw [hadd]
  by_cases hov : a.toNat + b.toNat ≥ 2 ^ w
  · rw [show a.toNat + b.toNat = (a.toNat + b.toNat - 2 ^ w) + 2 ^ w by omega,
      Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
    constructor <;> intro _ <;> omega
  · rw [Nat.mod_eq_of_lt (by omega)]
    omega

private theorem uadd_ovf_iff {w : Nat} (a b : BitVec w) :
    a.uaddOverflow b = true ↔ a.toNat + b.toNat ≥ 2 ^ w := by
  unfold BitVec.uaddOverflow
  simp

theorem add_sat_u32_spec (a b : UInt32) :
    (add_sat_u32 a b).toBitVec =
      if a.toBitVec.uaddOverflow b.toBitVec then BitVec.allOnes 32 else a.toBitVec + b.toBitVec := by
  unfold add_sat_u32 sat_mask_u32 ct_lt_u32
  dsimp only [Id.run, pure, Pure.pure]
  simp only [shr_u32_nat_eq, hc31_32, UInt32.toBitVec_or, UInt32.toBitVec_sub,
    UInt32.toBitVec_and, UInt32.toBitVec_not, UInt32.toBitVec_xor, UInt32.toBitVec_add,
    UInt32.toBitVec_shiftRight]
  rw [show (31 : UInt32).toBitVec = 31#32 from rfl, BitVec.ushiftRight_eq',
    show (31#32 % 32).toNat = 31 from by decide]
  rw [show (0 : UInt32).toBitVec = 0 from rfl, show (1 : UInt32).toBitVec = 1 from rfl,
    bv_and_one_idem]
  rw [show (31 : Nat) = 32 - 1 from rfl, bv_ct_lt_eq (w := 32) (by omega)]
  have hiff : (a.toBitVec + b.toBitVec < a.toBitVec) ↔ a.toBitVec.uaddOverflow b.toBitVec = true := by
    rw [bv_uadd_ovf_iff_lt, uadd_ovf_iff]
  by_cases hlt : a.toBitVec + b.toBitVec < a.toBitVec
  · simp only [hlt, hiff.mp hlt, ↓reduceIte]
    rw [show (0 : BitVec 32) - 1 = BitVec.allOnes 32 from by decide]
    exact BitVec.or_allOnes
  · have hno : a.toBitVec.uaddOverflow b.toBitVec = false :=
      Bool.eq_false_iff.mpr (fun h => hlt (hiff.mpr h))
    simp [hlt, hno]

theorem add_sat_u64_spec (a b : UInt64) :
    (add_sat_u64 a b).toBitVec =
      if a.toBitVec.uaddOverflow b.toBitVec then BitVec.allOnes 64 else a.toBitVec + b.toBitVec := by
  unfold add_sat_u64 sat_mask_u64 ct_lt_u64
  dsimp only [Id.run, pure, Pure.pure]
  simp only [shr_u64_nat_eq, hc63_64, UInt64.toBitVec_or, UInt64.toBitVec_sub,
    UInt64.toBitVec_and, UInt64.toBitVec_not, UInt64.toBitVec_xor, UInt64.toBitVec_add,
    UInt64.toBitVec_shiftRight]
  rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
    show (63#64 % 64).toNat = 63 from by decide]
  rw [show (0 : UInt64).toBitVec = 0 from rfl, show (1 : UInt64).toBitVec = 1 from rfl,
    bv_and_one_idem]
  rw [show (63 : Nat) = 64 - 1 from rfl, bv_ct_lt_eq (w := 64) (by omega)]
  have hiff : (a.toBitVec + b.toBitVec < a.toBitVec) ↔ a.toBitVec.uaddOverflow b.toBitVec = true := by
    rw [bv_uadd_ovf_iff_lt, uadd_ovf_iff]
  by_cases hlt : a.toBitVec + b.toBitVec < a.toBitVec
  · simp only [hlt, hiff.mp hlt, ↓reduceIte]
    rw [show (0 : BitVec 64) - 1 = BitVec.allOnes 64 from by decide]
    exact BitVec.or_allOnes
  · have hno : a.toBitVec.uaddOverflow b.toBitVec = false :=
      Bool.eq_false_iff.mpr (fun h => hlt (hiff.mpr h))
    simp [hlt, hno]

theorem add_sat_u64_ge_left (a b : UInt64) : a ≤ add_sat_u64 a b := by
  rw [UInt64.le_iff_toBitVec_le, add_sat_u64_spec]
  have ha := a.toBitVec.isLt; have hb := b.toBitVec.isLt
  split
  · change a.toBitVec.toNat ≤ 2 ^ 64 - 1; omega
  · rename_i hno
    have hlt : a.toBitVec.toNat + b.toBitVec.toNat < 2 ^ 64 := by
      have : ¬(a.toBitVec.toNat + b.toBitVec.toNat ≥ 2 ^ 64) :=
        fun h => hno ((uadd_ovf_iff a.toBitVec b.toBitVec).mpr h)
      omega
    change a.toBitVec.toNat ≤ (a.toBitVec + b.toBitVec).toNat
    rw [BitVec.toNat_add, Nat.mod_eq_of_lt hlt]; omega

theorem add_sat_u64_ge_right (a b : UInt64) : b ≤ add_sat_u64 a b := by
  rw [UInt64.le_iff_toBitVec_le, add_sat_u64_spec]
  have ha := a.toBitVec.isLt; have hb := b.toBitVec.isLt
  split
  · change b.toBitVec.toNat ≤ 2 ^ 64 - 1; omega
  · rename_i hno
    have hlt : a.toBitVec.toNat + b.toBitVec.toNat < 2 ^ 64 := by
      have : ¬(a.toBitVec.toNat + b.toBitVec.toNat ≥ 2 ^ 64) :=
        fun h => hno ((uadd_ovf_iff a.toBitVec b.toBitVec).mpr h)
      omega
    change b.toBitVec.toNat ≤ (a.toBitVec + b.toBitVec).toNat
    rw [BitVec.toNat_add, Nat.mod_eq_of_lt hlt]; omega

theorem sub_sat_u32_spec (a b : UInt32) :
    (sub_sat_u32 a b).toBitVec =
      if a.toBitVec < b.toBitVec then 0 else a.toBitVec - b.toBitVec := by
  unfold sub_sat_u32 sat_mask_u32 ct_lt_u32
  dsimp only [Id.run, pure, Pure.pure]
  simp only [shr_u32_nat_eq, hc31_32, UInt32.toBitVec_and, UInt32.toBitVec_not,
    UInt32.toBitVec_sub, UInt32.toBitVec_or, UInt32.toBitVec_xor,
    UInt32.toBitVec_shiftRight]
  rw [show (31 : UInt32).toBitVec = 31#32 from rfl, BitVec.ushiftRight_eq',
    show (31#32 % 32).toNat = 31 from by decide]
  rw [show (0 : UInt32).toBitVec = 0 from rfl, show (1 : UInt32).toBitVec = 1 from rfl,
    bv_and_one_idem]
  rw [show (31 : Nat) = 32 - 1 from rfl, bv_ct_lt_eq (w := 32) (by omega)]
  by_cases hlt : a.toBitVec < b.toBitVec
  · simp [hlt]
  · simp only [hlt, ↓reduceIte, show (0 : BitVec 32) - 0 = 0 from rfl,
      show ~~~(0 : BitVec 32) = BitVec.allOnes 32 from BitVec.not_zero]
    exact BitVec.and_allOnes

theorem sub_sat_u64_spec (a b : UInt64) :
    (sub_sat_u64 a b).toBitVec =
      if a.toBitVec < b.toBitVec then 0 else a.toBitVec - b.toBitVec := by
  unfold sub_sat_u64 sat_mask_u64 ct_lt_u64
  dsimp only [Id.run, pure, Pure.pure]
  simp only [shr_u64_nat_eq, hc63_64, UInt64.toBitVec_and, UInt64.toBitVec_not,
    UInt64.toBitVec_sub, UInt64.toBitVec_or, UInt64.toBitVec_xor,
    UInt64.toBitVec_shiftRight]
  rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
    show (63#64 % 64).toNat = 63 from by decide]
  rw [show (0 : UInt64).toBitVec = 0 from rfl, show (1 : UInt64).toBitVec = 1 from rfl,
    bv_and_one_idem]
  rw [show (63 : Nat) = 64 - 1 from rfl, bv_ct_lt_eq (w := 64) (by omega)]
  by_cases hlt : a.toBitVec < b.toBitVec
  · simp [hlt]
  · simp only [hlt, ↓reduceIte, show (0 : BitVec 64) - 0 = 0 from rfl,
      show ~~~(0 : BitVec 64) = BitVec.allOnes 64 from BitVec.not_zero]
    exact BitVec.and_allOnes

theorem sub_sat_u64_le_left (a b : UInt64) : sub_sat_u64 a b ≤ a := by
  rw [UInt64.le_iff_toBitVec_le, sub_sat_u64_spec]
  split
  · change 0 ≤ a.toBitVec.toNat; omega
  · rename_i hnot
    have hle : b.toBitVec.toNat ≤ a.toBitVec.toNat := by
      change ¬(a.toBitVec.toNat < b.toBitVec.toNat) at hnot; omega
    have ha := a.toBitVec.isLt
    change (2 ^ 64 - b.toBitVec.toNat + a.toBitVec.toNat) % 2 ^ 64 ≤ a.toBitVec.toNat
    rw [show 2 ^ 64 - b.toBitVec.toNat + a.toBitVec.toNat =
        (a.toBitVec.toNat - b.toBitVec.toNat) + 2 ^ 64 by omega,
      Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
    omega

theorem mul_sat_u32_spec (a b : UInt32) :
    (mul_sat_u32 a b).toBitVec =
      if (a.toBitVec.setWidth 64 * b.toBitVec.setWidth 64) >>> 32 != 0 then
        BitVec.allOnes 32
      else
        a.toBitVec * b.toBitVec := by
  unfold mul_sat_u32 sat_mask_u32 ct_is_zero_u32
  dsimp only [Id.run, pure, Pure.pure]
  simp only [cast_u32_u64_eq, cast_u64_u32_eq, shr_u64_nat_eq, shr_u32_nat_eq, hc32_64, hc31_32,
    UInt32.toBitVec_or, UInt32.toBitVec_sub, UInt32.toBitVec_and, UInt32.toBitVec_xor,
    UInt32.toBitVec_shiftRight]
  rw [show (31 : UInt32).toBitVec = 31#32 from rfl, BitVec.ushiftRight_eq',
    show (31#32 % 32).toNat = 31 from by decide]
  rw [show (0 : UInt32).toBitVec = 0 from rfl, show (1 : UInt32).toBitVec = 1 from rfl]
  have hct_zero : ∀ x : BitVec 32,
      ((1 : BitVec 32) ^^^ ((x ||| (0 - x)) >>> 31 &&& 1)) = if x = 0 then 1 else 0 := by
    intro x
    rw [show (31 : Nat) = 32 - 1 from rfl, bv_top_bit_eq (w := 32) (by omega)]
    by_cases hx : x = 0
    · subst hx; decide
    · have hx_pos : 0 < x.toNat := Nat.pos_of_ne_zero (fun h => hx (BitVec.eq_of_toNat_eq h))
      have hx_lt : x.toNat < 2 ^ 32 := x.isLt
      have hmsb : (x ||| (0 - x)).msb = true := by
        rw [BitVec.msb_or, BitVec.msb_eq_decide, BitVec.msb_eq_decide]
        have hneg : (0 - x).toNat = 2 ^ 32 - x.toNat := by
          change (2 ^ 32 - x.toNat + 0) % 2 ^ 32 = _
          rw [Nat.add_zero, Nat.mod_eq_of_lt (by omega)]
        rw [hneg]
        by_cases h1 : 2 * x.toNat ≥ 2 ^ 32
        · simp; omega
        · have h2 : 2 * (2 ^ 32 - x.toNat) ≥ 2 ^ 32 := by omega
          simp; omega
      rw [ite_eq_left hmsb, ite_eq_right hx]; decide
  let prod := a.toBitVec.setWidth 64 * b.toBitVec.setWidth 64
  have hlo : (UInt64.ofBitVec prod &&& 0xFFFFFFFF).toBitVec.setWidth 32 = a.toBitVec * b.toBitVec := by
    apply BitVec.eq_of_toNat_eq
    have ha := a.toBitVec.isLt; have hb := b.toBitVec.isLt
    rw [BitVec.toNat_setWidth, UInt64.toBitVec_and, BitVec.toNat_and,
      show (0xFFFFFFFF : UInt64).toBitVec.toNat = 2 ^ 32 - 1 from by decide,
      Nat.and_two_pow_sub_one_eq_mod _ 32, Nat.mod_mod, BitVec.toNat_mul]
    change ((a.toBitVec.setWidth 64).toNat * (b.toBitVec.setWidth 64).toNat) % 2 ^ 64 % 2 ^ 32 =
      (a.toBitVec.toNat * b.toBitVec.toNat) % 2 ^ 32
    rw [BitVec.toNat_setWidth, BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt (by omega : a.toBitVec.toNat < 2 ^ 64),
      Nat.mod_eq_of_lt (by omega : b.toBitVec.toNat < 2 ^ 64),
      Nat.mod_eq_of_lt (Nat.mul_lt_mul_of_lt_of_lt ha hb)]
  have hhi : ((prod >>> 32).setWidth 32 = 0) ↔ (prod >>> 32 = 0) := by
    have hsh_lt : (prod >>> 32).toNat < 2 ^ 32 := by
      rw [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
      have := prod.isLt; omega
    constructor
    · intro h0
      apply BitVec.eq_of_toNat_eq
      have := congrArg BitVec.toNat h0
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt hsh_lt] at this
      exact this
    · intro h0
      apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_setWidth, h0]; decide
  rw [show ((UInt64.ofBitVec (a.toBitVec.setWidth 64) *
      UInt64.ofBitVec (b.toBitVec.setWidth 64)) >>> 32).toBitVec =
      (a.toBitVec.setWidth 64 * b.toBitVec.setWidth 64) >>> 32 from rfl]
  rw [show (UInt64.ofBitVec (a.toBitVec.setWidth 64) *
      UInt64.ofBitVec (b.toBitVec.setWidth 64) &&& 0xFFFFFFFF).toBitVec.setWidth 32 =
      a.toBitVec * b.toBitVec from hlo]
  rw [show a.toBitVec.setWidth 64 * b.toBitVec.setWidth 64 = prod from rfl]
  rw [hct_zero ((prod >>> 32).setWidth 32)]
  by_cases hh : (prod >>> 32).setWidth 32 = 0
  · have hpr : prod >>> 32 = 0 := hhi.mp hh
    rw [ite_eq_left hh, show (prod >>> 32 != 0) = false by rw [hpr]; decide]
    simp
  · have hpr : prod >>> 32 ≠ 0 := fun h => hh (hhi.mpr h)
    rw [ite_eq_right hh, show (prod >>> 32 != 0) = true from bne_iff_ne.mpr hpr]
    simp only [↓reduceIte, show (1 : BitVec 32) ^^^ 0 = 1 from by decide,
      show (1 : BitVec 32) &&& 1 = 1 from by decide,
      show (0 : BitVec 32) - 1 = BitVec.allOnes 32 from by decide]
    exact BitVec.or_allOnes

private theorem int_bmod_64 (x : Int) (hlo : -(2 ^ 64 : Int) ≤ x) (hhi : x < 2 ^ 64) :
    Int.bmod x (2 ^ 64 : Nat) =
      if x < -(2 ^ 63 : Int) then x + 2 ^ 64
      else if x ≥ 2 ^ 63 then x - 2 ^ 64
      else x := by
  unfold Int.bmod; dsimp only
  have hm : (↑(2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  have hp : (2 ^ 64 : Int) = 18446744073709551616 := rfl
  have hh : (2 ^ 63 : Int) = 9223372036854775808 := rfl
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

private theorem sadd_ovf_msb (a b : BitVec 64) :
    (((a ^^^ (a + b)) &&& (b ^^^ (a + b))).msb) = a.saddOverflow b := by
  simp only [BitVec.msb_and, BitVec.msb_xor, BitVec.saddOverflow]
  have ha_lo := a.le_toInt; have ha_hi := a.toInt_lt
  have hb_lo := b.le_toInt; have hb_hi := b.toInt_lt
  have hms : ∀ z : BitVec 64, z.msb = decide (z.toInt < 0) := fun z => BitVec.msb_eq_toInt
  rw [hms a, hms b, hms (a + b), BitVec.toInt_add,
    int_bmod_64 (a.toInt + b.toInt) (by omega) (by omega)]
  apply Bool.eq_iff_iff.mpr
  have hxor : ∀ p q : Bool, (p ^^ q) = true ↔ p ≠ q := by decide
  simp only [Bool.and_eq_true, Bool.or_eq_true, hxor, ne_eq, decide_eq_decide]
  split
  · have hlt : a.toInt + b.toInt < -(2 ^ 63 : Int) := by assumption
    simp [show a.toInt < 0 by omega, show b.toInt < 0 by omega]; omega
  · split
    · have hge : a.toInt + b.toInt ≥ (2 ^ 63 : Int) := by assumption
      simp [show ¬(a.toInt < 0) by omega, show ¬(b.toInt < 0) by omega]; omega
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
    int_bmod_64 (a.toInt - b.toInt) (by omega) (by omega)]
  apply Bool.eq_iff_iff.mpr
  have hxor : ∀ p q : Bool, (p ^^ q) = true ↔ p ≠ q := by decide
  simp only [Bool.and_eq_true, Bool.or_eq_true, hxor, ne_eq, decide_eq_decide]
  split
  · have hlt : a.toInt - b.toInt < -(2 ^ 63 : Int) := by assumption
    simp [show a.toInt < 0 by omega, show ¬(b.toInt < 0) by omega]; omega
  · split
    · have hge : a.toInt - b.toInt ≥ (2 ^ 63 : Int) := by assumption
      simp [show ¬(a.toInt < 0) by omega, show b.toInt < 0 by omega]; omega
    · by_cases h1 : a.toInt < 0 <;> by_cases h2 : b.toInt < 0 <;>
        by_cases h3 : a.toInt - b.toInt < 0 <;>
        simp [h1, h2, h3] <;> omega

theorem add_sat_i64_no_overflow (a b : Int64) :
    (add_sat_i64 a b).toBitVec =
      if a.toBitVec.saddOverflow b.toBitVec then
        if a.toBitVec.msb then I64_MIN.toBitVec else I64_MAX.toBitVec
      else
        a.toBitVec + b.toBitVec := by
  have htop64 : ∀ x : BitVec 64, (x >>> 63) &&& 1 = if x.msb then 1 else 0 :=
    bv_top_bit_eq (w := 64) (by omega)
  unfold add_sat_i64 ct_select_u64 sat_mask_u64 I64_MIN I64_MAX
  dsimp only [Id.run, pure, Pure.pure]
  simp only [cast_i64_u64_eq, cast_u64_i64_eq, shr_u64_nat_eq, hc63_64,
    UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_not, UInt64.toBitVec_sub,
    UInt64.toBitVec_xor, UInt64.toBitVec_add, UInt64.toBitVec_shiftRight]
  rw [show (63 : UInt64).toBitVec = 63#64 from rfl]
  simp only [BitVec.ushiftRight_eq', show (63#64 % 64).toNat = 63 from by decide]
  rw [show (0 : UInt64).toBitVec = 0 from rfl, show (1 : UInt64).toBitVec = 1 from rfl,
    bv_and_one_idem, bv_and_one_idem, htop64, htop64,
    sadd_ovf_msb, bv_sat_mask_eq (w := 64) (a.toBitVec.saddOverflow b.toBitVec),
    bv_sat_mask_eq (w := 64) a.toBitVec.msb, bv_select_eq, bv_select_eq]
  rfl

theorem sub_sat_i64_no_overflow (a b : Int64) :
    (sub_sat_i64 a b).toBitVec =
      if a.toBitVec.ssubOverflow b.toBitVec then
        if a.toBitVec.msb then I64_MIN.toBitVec else I64_MAX.toBitVec
      else
        a.toBitVec - b.toBitVec := by
  have htop64 : ∀ x : BitVec 64, (x >>> 63) &&& 1 = if x.msb then 1 else 0 :=
    bv_top_bit_eq (w := 64) (by omega)
  unfold sub_sat_i64 ct_select_u64 sat_mask_u64 I64_MIN I64_MAX
  dsimp only [Id.run, pure, Pure.pure]
  simp only [cast_i64_u64_eq, cast_u64_i64_eq, shr_u64_nat_eq, hc63_64,
    UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_not, UInt64.toBitVec_sub,
    UInt64.toBitVec_xor, UInt64.toBitVec_shiftRight]
  rw [show (63 : UInt64).toBitVec = 63#64 from rfl]
  simp only [BitVec.ushiftRight_eq', show (63#64 % 64).toNat = 63 from by decide]
  rw [show (0 : UInt64).toBitVec = 0 from rfl, show (1 : UInt64).toBitVec = 1 from rfl,
    bv_and_one_idem, bv_and_one_idem, htop64, htop64,
    ssub_ovf_msb, bv_sat_mask_eq (w := 64) (a.toBitVec.ssubOverflow b.toBitVec),
    bv_sat_mask_eq (w := 64) a.toBitVec.msb, bv_select_eq, bv_select_eq]
  rfl

theorem add_checked_u64_spec (a b : UInt64) :
    (add_checked_u64 a b).value = a + b ∧
    (add_checked_u64 a b).overflow = a.toBitVec.uaddOverflow b.toBitVec := by
  unfold add_checked_u64 ct_lt_u64
  dsimp only [Id.run, pure, Pure.pure]
  simp only [shr_u64_nat_eq, hc63_64]
  constructor
  · trivial
  · have hval : ((Hiss.shr (~~~(a + b) &&& a ||| (~~~(a + b) ^^^ a) &&& (a + b - a)) 63) &&& 1).toBitVec =
        if a.toBitVec + b.toBitVec < a.toBitVec then 1#64 else 0#64 := by
      simp only [shr_u64_nat_eq, hc63_64, UInt64.toBitVec_and, UInt64.toBitVec_shiftRight,
        UInt64.toBitVec_or, UInt64.toBitVec_not, UInt64.toBitVec_xor,
        UInt64.toBitVec_sub, UInt64.toBitVec_add]
      rw [show (63 : UInt64).toBitVec = 63#64 from rfl, BitVec.ushiftRight_eq',
        show (63#64 % 64).toNat = 63 from by decide,
        show (1 : UInt64).toBitVec = 1 from rfl,
        show (63 : Nat) = 64 - 1 from rfl]
      exact bv_ct_lt_eq (w := 64) (by omega) (a.toBitVec + b.toBitVec) a.toBitVec
    have heq := congrArg UInt64.ofBitVec hval
    have hiff := bv_uadd_ovf_iff_lt a.toBitVec b.toBitVec
    by_cases hlt : a.toBitVec + b.toBitVec < a.toBitVec
    · have hov : a.toBitVec.uaddOverflow b.toBitVec = true := (uadd_ovf_iff _ _).mpr (hiff.mp hlt)
      have hb : ((((~~~(a + b) &&& a ||| (~~~(a + b) ^^^ a) &&& (a + b - a)) >>> 63) &&& 1) == 1) = true := by
        rw [beq_iff_eq]; apply UInt64.eq_of_toBitVec_eq
        simpa [shr_u64_nat_eq, hc63_64, hlt] using hval
      rw [hov]
      simpa [shr_u64_nat_eq, hc63_64] using hb
    · have hno : a.toBitVec.uaddOverflow b.toBitVec = false := by
        cases hc : a.toBitVec.uaddOverflow b.toBitVec
        · rfl
        · exact absurd (hiff.mpr ((uadd_ovf_iff _ _).mp hc)) hlt
      have hb : ((((~~~(a + b) &&& a ||| (~~~(a + b) ^^^ a) &&& (a + b - a)) >>> 63) &&& 1) == 1) = false := by
        rw [beq_eq_false_iff_ne]; intro he
        have := congrArg UInt64.toBitVec he
        simp only [shr_u64_nat_eq, hc63_64, hlt] at hval
        rw [show (1 : UInt64).toBitVec = 1#64 from rfl] at this
        have hbad : (0#64 : BitVec 64) = 1#64 := hval.symm.trans this
        exact absurd hbad (by decide)
      rw [hno]
      simpa [shr_u64_nat_eq, hc63_64] using hb

theorem shl_sat_u64_zero_base (shift : UInt32) : shl_sat_u64 0 shift = 0 := by
  rfl

theorem shl_sat_u64_large_shift (base : UInt64) (shift : UInt32)
    (hb : base ≠ 0) (hs : shift ≥ 64) : shl_sat_u64 base shift = U64_MAX := by
  unfold shl_sat_u64
  dsimp only [Id.run, pure, Pure.pure]
  have hb' : (base == 0) = false := beq_false_of_ne hb
  simp [hb', hs]

theorem div_rem_u64_zero (n : UInt64) : div_rem_u64 n 0 = .ok (0, n) := by
  rfl

theorem div_rem_u64_total (n d : UInt64) :
    ∃ q r, div_rem_u64 n d = .ok (q, r) ∧
      (d ≠ 0 → r.toNat < d.toNat) := by
  by_cases hd : d = 0
  · subst hd; exact ⟨0, n, rfl, fun h => absurd rfl h⟩
  · have hpos : d > 0 := UInt64.pos_iff_ne_zero.mpr hd
    have hdto : d.toNat ≠ 0 := fun h => hd (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
    have hq : Hiss.div n d =
        .ok (UInt64.ofBitVec (BitVec.ofInt 64 (Int.tdiv n.toNat d.toNat))) := by
      simp [Hiss.div, hdto]; rfl
    have hr : Hiss.emod n d =
        .ok (UInt64.ofBitVec (BitVec.ofInt 64 (Int.emod n.toNat d.toNat))) := by
      simp [Hiss.emod, hdto]; rfl
    let q := UInt64.ofBitVec (BitVec.ofInt 64 (Int.tdiv n.toNat d.toNat))
    let r := UInt64.ofBitVec (BitVec.ofInt 64 (Int.emod n.toNat d.toNat))
    refine ⟨q, r, ?_, ?_⟩
    · simp [div_rem_u64, hpos, hq, hr, bind, Except.bind, pure, Except.pure]; exact ⟨rfl, rfl⟩
    · intro _
      change ((BitVec.ofInt 64 ((n.toNat : Int).emod (d.toNat : Int))).toNat) < d.toNat
      rw [show (n.toNat : Int).emod (d.toNat : Int) = ((n.toNat % d.toNat : Nat) : Int) by rfl,
        BitVec.ofInt_natCast, BitVec.toNat_ofNat]
      have hlt : n.toNat % d.toNat < d.toNat := Nat.mod_lt _ (Nat.pos_of_ne_zero hdto)
      rw [Nat.mod_eq_of_lt (Nat.lt_trans hlt d.toBitVec.isLt)]
      exact hlt

theorem safe_euclid_divisor_safe (lhs rhs : Int64) :
    safe_euclid_divisor lhs rhs ≠ 0 ∧
    ¬(lhs = I64_MIN ∧ safe_euclid_divisor lhs rhs = -1) := by
  have hsub : sub_sat_i64 0 1 = -1 := by decide
  unfold safe_euclid_divisor
  dsimp only [Id.run, pure, Pure.pure]
  rw [hsub]
  by_cases hz : rhs = 0
  · simp [hz]
  · by_cases hm : lhs = I64_MIN ∧ rhs = -1
    · simp [hm]
    · simp only [beq_iff_eq, hz, ↓reduceIte, Bool.and_eq_true]
      split
      · exact ⟨by decide, by rintro ⟨_, h⟩; exact absurd h (by decide)⟩
      · rename_i hnot
        exact ⟨hz, hnot⟩

theorem rem_euclid_i64_total_and_bounds (lhs rhs : Int64) :
    ∃ r, rem_euclid_i64 lhs rhs = .ok r ∧ 0 ≤ r.toInt := by
  obtain ⟨hne, _⟩ := safe_euclid_divisor_safe lhs rhs
  let d := safe_euclid_divisor lhs rhs
  have hdto : d.toInt ≠ 0 := fun h => hne (Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq h))
  refine ⟨Int64.ofBitVec (BitVec.ofInt 64 (Int.emod lhs.toInt d.toInt)), ?_, ?_⟩
  · unfold rem_euclid_i64 Hiss.emod
    simp only [goose_int_toInt_i64]
    change (if d.toInt == 0 then _ else _) = _
    have hbeq : (d.toInt == 0) = false := beq_false_of_ne hdto
    rw [hbeq]
    rfl
  · change 0 ≤ (BitVec.ofInt 64 (Int.emod lhs.toInt d.toInt)).toInt
    rw [BitVec.toInt_ofInt]
    have hnn : 0 ≤ Int.emod lhs.toInt d.toInt := Int.emod_nonneg lhs.toInt hdto
    have hlt_abs : Int.emod lhs.toInt d.toInt < (d.toInt.natAbs : Int) :=
      Int.emod_lt lhs.toInt hdto
    have hd_lo : -(2 ^ 63 : Int) ≤ d.toInt := d.toBitVec.le_toInt
    have hd_hi : d.toInt < (2 ^ 63 : Int) := d.toBitVec.toInt_lt
    have hl_lo : -(2 ^ 63 : Int) ≤ lhs.toInt := lhs.toBitVec.le_toInt
    have hl_hi : lhs.toInt < (2 ^ 63 : Int) := lhs.toBitVec.toInt_lt
    have hlt_pow : Int.emod lhs.toInt d.toInt < (2 ^ 63 : Int) := by
      by_cases hdm : d.toInt = -(2 ^ 63 : Int)
      · rw [hdm]
        change lhs.toInt % (-(2 ^ 63 : Int)) < (2 ^ 63 : Int)
        by_cases hln : lhs.toInt < 0
        · have hshift : (lhs.toInt + (2 ^ 63 : Int)) % (-(2 ^ 63 : Int)) =
              lhs.toInt % (-(2 ^ 63 : Int)) := by
            have := Int.sub_emod_right lhs.toInt (-(2 ^ 63 : Int))
            simp
          rw [← hshift, Int.emod_neg, Int.emod_eq_of_lt (by omega) (by omega)]
          omega
        · rw [Int.emod_neg, Int.emod_eq_of_lt (by omega) (by omega)]
          omega
      · have habs : (d.toInt.natAbs : Int) < (2 ^ 63 : Int) := by omega
        omega
    unfold Int.bmod
    dsimp only
    have hmod : Int.emod lhs.toInt d.toInt % (2 ^ 64 : Nat) = Int.emod lhs.toInt d.toInt :=
      Int.emod_eq_of_lt hnn (by omega)
    rw [hmod]
    split <;> omega

theorem div_euclid_i64_zero (lhs : Int64) : div_euclid_i64 lhs 0 = .ok 0 := by
  rfl

theorem div_euclid_i64_min_neg1 : div_euclid_i64 I64_MIN (-1) = .ok I64_MAX := by
  decide

theorem div_euclid_i64_total (lhs rhs : Int64) :
    ∃ q, div_euclid_i64 lhs rhs = .ok q := by
  by_cases hz : rhs = 0
  · subst hz; exact ⟨0, rfl⟩
  · have hsub : sub_sat_i64 0 1 = -1 := by decide
    by_cases hm : lhs = I64_MIN ∧ rhs = -1
    · rcases hm with ⟨rfl, rfl⟩
      exact ⟨I64_MAX, by decide⟩
    · obtain ⟨hne, hnot_min⟩ := safe_euclid_divisor_safe lhs rhs
      let d := safe_euclid_divisor lhs rhs
      have hdto : d.toInt ≠ 0 := fun h => hne (Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq h))
      have hno_ovf : ¬(lhs.toInt = -(2 ^ 63 : Int) ∧ d.toInt = -1) := by
        intro ⟨h1, h2⟩
        apply hnot_min
        refine ⟨?_, ?_⟩
        · apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
          have : I64_MIN.toInt = -(2 ^ 63 : Int) := by decide
          exact h1.trans this.symm
        · apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
          have : (-1 : Int64).toInt = -1 := by decide
          exact h2.trans this.symm
      have hdiv_ok : ∃ q0, Hiss.div lhs d = .ok q0 := by
        unfold Hiss.div
        simp only [goose_int_toInt_i64, show GooseInt.signed Int64 = true from rfl,
          show GooseInt.width Int64 = 64 from rfl, hdto, ↓reduceIte, Bool.and_eq_true,
          beq_iff_eq]
        split
        · rename_i hov
          exact absurd ⟨hov.1.2, hov.2⟩ hno_ovf
        · exact ⟨_, rfl⟩
      obtain ⟨q0, hq0⟩ := hdiv_ok
      obtain ⟨r, hr, _⟩ := rem_euclid_i64_total_and_bounds lhs rhs
      have hrhs_ne : (rhs != 0) = true := bne_iff_ne.mpr hz
      have hnot_hm : ((lhs == I64_MIN) && (rhs == sub_sat_i64 0 1)) = false := by
        rw [hsub]
        simp only [Bool.and_eq_false_iff, beq_eq_false_iff_ne]
        by_cases hl : lhs = I64_MIN
        · right; intro hr'; exact hm ⟨hl, hr'⟩
        · left; exact hl
      unfold div_euclid_i64
      simp only [hrhs_ne, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnot_hm,
        bind, Except.bind]
      have hq0' : Hiss.div lhs (safe_euclid_divisor lhs rhs) = .ok q0 := hq0
      rw [hq0']
      by_cases hneg : lhs < 0
      · simp only [hneg, hr, pure, Except.pure, ↓reduceIte]
        by_cases hrc : (r != 0) = true <;> simp [hrc]
      · simp only [hneg, pure, Except.pure, ↓reduceIte]
        exact ⟨_, rfl⟩

end WingVerify.CoreArithmetic

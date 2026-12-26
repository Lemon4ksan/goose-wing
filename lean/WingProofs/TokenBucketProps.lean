-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TokenBucket` (translated from goose-wing/core/time/token_bucket.goose).
import WingProofs.Gen.TokenBucket

namespace WingProofs.TokenBucketProps

open Hiss
open WingProofs.Gen.TokenBucket

private theorem shr_u64_63 (x : UInt64) : Hiss.shr x 63 = x >>> 63 := by
  rw [shr_u64_nat_eq]; rfl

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
    rw [ite_eq_left hmsb, ite_eq_right hx]
    simp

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

private theorem tb_u64_and_mask32 (x : UInt64) :
    (x &&& 0xFFFFFFFF).toNat = x.toNat % 2 ^ 32 := by
  rw [UInt64.toNat_and, show (0xFFFFFFFF : UInt64).toNat = 2 ^ 32 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod]

private theorem tb_u64_shr32 (x : UInt64) :
    (Hiss.shr x 32).toNat = x.toNat / 2 ^ 32 := by
  rw [shr_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
    UInt64.toNat_shiftRight, show (32 : UInt64).toNat % 64 = 32 from rfl,
    Nat.shiftRight_eq_div_pow]

private theorem tb_u64_shl32 (x : UInt64) :
    (Hiss.shl x 32).toNat = (x.toNat % 2 ^ 32) * 2 ^ 32 := by
  rw [shl_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
    UInt64.toNat_shiftLeft, show (32 : UInt64).toNat % 64 = 32 from rfl, Nat.shiftLeft_eq]
  have h1 : (x.toNat * 2 ^ 32) % (2 ^ 32 * 2 ^ 32) = (x.toNat % 2 ^ 32) * 2 ^ 32 := by
    rw [Nat.mul_mod_mul_right]
  simpa [show (2 ^ 64 : Nat) = 2 ^ 32 * 2 ^ 32 by decide] using h1

private theorem tb_nat_or_disjoint_32 (a b : Nat) (ha : a < 2 ^ 32) :
    a ||| (b * 2 ^ 32) = a + b * 2 ^ 32 := by
  have hdisj : a &&& (b * 2 ^ 32) = 0 := by
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_and, Nat.zero_testBit, Nat.testBit_mul_two_pow]
    by_cases hi : i < 32
    · simp [show ¬(32 ≤ i) by omega]
    · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le ha (Nat.pow_le_pow_right (by decide) (by omega))),
        Bool.false_and]
  have hor_add : ∀ x y : Nat, x &&& y = 0 → x ||| y = x + y := by
    intro x
    induction x using Nat.strongRecOn with
    | ind x ih =>
      intro y h
      by_cases hx : x = 0
      · subst hx; simp
      · have hhalf : (x / 2) &&& (y / 2) = 0 := by
          apply Nat.eq_of_testBit_eq; intro j
          have := congrArg (fun z => z.testBit (j + 1)) h
          rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.zero_testBit] at this
          rw [Nat.testBit_and, Nat.zero_testBit]; exact this
        have hbit0 : ¬(x % 2 = 1 ∧ y % 2 = 1) := by
          intro ⟨hx1, hy1⟩
          have := congrArg (fun z => z.testBit 0) h
          rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.zero_testBit, hx1, hy1] at this
          exact Bool.noConfusion this
        have hrec := ih (x / 2) (by omega) (y / 2) hhalf
        apply Nat.eq_of_testBit_eq; intro i
        cases i with
        | zero =>
          rw [Nat.testBit_or, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
          have : x % 2 = 0 ∨ x % 2 = 1 := by omega
          have : y % 2 = 0 ∨ y % 2 = 1 := by omega
          rcases ‹x % 2 = 0 ∨ x % 2 = 1› with hA | hA <;>
            rcases ‹y % 2 = 0 ∨ y % 2 = 1› with hB | hB <;>
            simp_all [Nat.add_mod]
        | succ k =>
          rw [Nat.testBit_or, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
          have hdiv : (x + y) / 2 = x / 2 + y / 2 := by omega
          rw [hdiv, ← hrec, Nat.testBit_or]
  exact hor_add a (b * 2 ^ 32) hdisj

private theorem mul_wide_u64_eq_hiss (a b : UInt64) :
    Gen.TokenBucket.mul_wide_u64 a b = Hiss.mul_wide_u64 a b := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  let a0 := a.toNat % 2 ^ 32
  let a1 := a.toNat / 2 ^ 32
  let b0 := b.toNat % 2 ^ 32
  let b1 := b.toNat / 2 ^ 32
  have ha0 : a0 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hb0 : b0 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have ha1 : a1 < 2 ^ 32 := by dsimp only [a1]; omega
  have hb1 : b1 < 2 ^ 32 := by dsimp only [b1]; omega
  have hmul_lt : ∀ x y : Nat, x < 2 ^ 32 → y < 2 ^ 32 → x * y < 2 ^ 64 := fun x y hx hy => by
    have hle : x * y ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
      Nat.mul_le_mul (Nat.le_sub_one_of_lt hx) (Nat.le_sub_one_of_lt hy)
    have hmax : (2 ^ 32 - 1) * (2 ^ 32 - 1) < 2 ^ 64 := by decide
    omega
  have hp0 : ((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF)).toNat = a0 * b0 := by
    rw [UInt64.toNat_mul, tb_u64_and_mask32, tb_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a0 b0 ha0 hb0)]
  have hp1 : ((a &&& 0xFFFFFFFF) * Hiss.shr b 32).toNat = a0 * b1 := by
    rw [UInt64.toNat_mul, tb_u64_and_mask32, tb_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a0 b1 ha0 hb1)]
  have hp2 : (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)).toNat = a1 * b0 := by
    rw [UInt64.toNat_mul, tb_u64_shr32, tb_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a1 b0 ha1 hb0)]
  have hp3 : (Hiss.shr a 32 * Hiss.shr b 32).toNat = a1 * b1 := by
    rw [UInt64.toNat_mul, tb_u64_shr32, tb_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a1 b1 ha1 hb1)]
  have hp0_le : a0 * b0 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha0) (Nat.le_sub_one_of_lt hb0)
  have hp1_le : a0 * b1 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha0) (Nat.le_sub_one_of_lt hb1)
  have hp2_le : a1 * b0 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha1) (Nat.le_sub_one_of_lt hb0)
  have hp3_le : a1 * b1 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha1) (Nat.le_sub_one_of_lt hb1)
  have hp0_hi : a0 * b0 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  have hp1_lo : a0 * b1 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hp2_lo : a1 * b0 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hp1_hi : a0 * b1 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  have hp2_hi : a1 * b0 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  let mid_u : UInt64 :=
    ((Hiss.shr ((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF)) 32) +
      (((a &&& 0xFFFFFFFF) * Hiss.shr b 32) &&& 0xFFFFFFFF)) +
    ((Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) &&& 0xFFFFFFFF)
  have hmid : mid_u.toNat = a0 * b0 / 2 ^ 32 + a0 * b1 % 2 ^ 32 + a1 * b0 % 2 ^ 32 := by
    dsimp only [mid_u]
    rw [UInt64.toNat_add, UInt64.toNat_add, tb_u64_shr32, tb_u64_and_mask32, tb_u64_and_mask32,
      hp0, hp1, hp2, Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  have hmid_hi : mid_u.toNat / 2 ^ 32 ≤ 2 := by rw [hmid]; omega
  have hlo : (((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF) &&& 0xFFFFFFFF) ||| Hiss.shl mid_u 32).toNat =
      a0 * b0 % 2 ^ 32 + (mid_u.toNat % 2 ^ 32) * 2 ^ 32 := by
    rw [UInt64.toNat_or, tb_u64_and_mask32, hp0, tb_u64_shl32]
    exact tb_nat_or_disjoint_32 _ _ (Nat.mod_lt _ (by decide))
  have hhi_sum_lt : a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 + mid_u.toNat / 2 ^ 32 < 2 ^ 64 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) + (2 ^ 32 - 2) + (2 ^ 32 - 2) + 2 < 2 ^ 64 := by decide
    omega
  have hhi :
      ((((Hiss.shr a 32 * Hiss.shr b 32) +
          Hiss.shr ((a &&& 0xFFFFFFFF) * Hiss.shr b 32) 32) +
        Hiss.shr (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) 32) +
       Hiss.shr mid_u 32).toNat =
      a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 + mid_u.toNat / 2 ^ 32 := by
    rw [UInt64.toNat_add, UInt64.toNat_add, UInt64.toNat_add,
      hp3, tb_u64_shr32, hp1, tb_u64_shr32, hp2, tb_u64_shr32]
    rw [Nat.mod_eq_of_lt (by omega : a1 * b1 + a0 * b1 / 2 ^ 32 < 2 ^ 64)]
    rw [Nat.mod_eq_of_lt (by omega : a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 < 2 ^ 64)]
    rw [Nat.mod_eq_of_lt hhi_sum_lt]
  have hprod :
      (a0 * b0 % 2 ^ 32 + (mid_u.toNat % 2 ^ 32) * 2 ^ 32) +
      (a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 + mid_u.toNat / 2 ^ 32) * 2 ^ 64 =
      a.toNat * b.toNat := by
    have ha_eq : a.toNat = a0 + a1 * 2 ^ 32 := by dsimp only [a0, a1]; omega
    have hb_eq : b.toNat = b0 + b1 * 2 ^ 32 := by dsimp only [b0, b1]; omega
    have hmul_exp : (a0 + a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32) =
        a0 * b0 + (a0 * b1 + a1 * b0) * 2 ^ 32 + a1 * b1 * 2 ^ 64 := by
      calc (a0 + a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32)
          = a0 * (b0 + b1 * 2 ^ 32) + (a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32) := Nat.add_mul _ _ _
        _ = (a0 * b0 + a0 * (b1 * 2 ^ 32)) + ((a1 * 2 ^ 32) * b0 + (a1 * 2 ^ 32) * (b1 * 2 ^ 32)) := by
              rw [Nat.mul_add, Nat.mul_add]
        _ = a0 * b0 + ((a0 * b1) * 2 ^ 32 + (a1 * b0) * 2 ^ 32) + (a1 * b1) * (2 ^ 32 * 2 ^ 32) := by
              have h1 : a0 * (b1 * 2 ^ 32) = (a0 * b1) * 2 ^ 32 := (Nat.mul_assoc _ _ _).symm
              have h2 : (a1 * 2 ^ 32) * b0 = (a1 * b0) * 2 ^ 32 := Nat.mul_right_comm _ _ _
              have h3 : (a1 * 2 ^ 32) * (b1 * 2 ^ 32) = (a1 * b1) * (2 ^ 32 * 2 ^ 32) := by
                rw [Nat.mul_assoc a1 (2 ^ 32), Nat.mul_left_comm (2 ^ 32) b1 (2 ^ 32), ← Nat.mul_assoc]
              rw [h1, h2, h3]; omega
        _ = a0 * b0 + (a0 * b1 + a1 * b0) * 2 ^ 32 + a1 * b1 * 2 ^ 64 := by
              rw [← Nat.add_mul, show (2 ^ 32 * 2 ^ 32 : Nat) = 2 ^ 64 by decide]
    rw [ha_eq, hb_eq, hmul_exp]
    have h0 : a0 * b0 = a0 * b0 % 2 ^ 32 + (a0 * b0 / 2 ^ 32) * 2 ^ 32 := by omega
    have h1 : a0 * b1 = a0 * b1 % 2 ^ 32 + (a0 * b1 / 2 ^ 32) * 2 ^ 32 := by omega
    have h2 : a1 * b0 = a1 * b0 % 2 ^ 32 + (a1 * b0 / 2 ^ 32) * 2 ^ 32 := by omega
    have hm : mid_u.toNat = mid_u.toNat % 2 ^ 32 + (mid_u.toNat / 2 ^ 32) * 2 ^ 32 := by omega
    omega
  have hlo_lt : a0 * b0 % 2 ^ 32 + (mid_u.toNat % 2 ^ 32) * 2 ^ 32 < 2 ^ 64 := by
    have : a0 * b0 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
    have : mid_u.toNat % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
    omega
  unfold Gen.TokenBucket.mul_wide_u64 Hiss.mul_wide_u64
  simp only [Id.run, pure, Pure.pure]
  apply Prod.ext
  · apply UInt64.toNat_inj.mp
    rw [UInt64.toNat_ofNat']
    change (((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF) &&& 0xFFFFFFFF) ||| Hiss.shl mid_u 32).toNat = _
    rw [hlo, ← hprod, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hlo_lt]
  · apply UInt64.toNat_inj.mp
    rw [UInt64.toNat_ofNat']
    change ((((Hiss.shr a 32 * Hiss.shr b 32) +
          Hiss.shr ((a &&& 0xFFFFFFFF) * Hiss.shr b 32) 32) +
        Hiss.shr (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) 32) +
       Hiss.shr mid_u 32).toNat = _
    rw [hhi, ← hprod, Nat.add_mul_div_right _ _ (by decide : 0 < 2 ^ 64),
      Nat.div_eq_of_lt hlo_lt, Nat.zero_add, Nat.mod_eq_of_lt hhi_sum_lt]

private theorem add_sat_u64_toNat (a b : UInt64) :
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
    rw [ite_eq_left hlt, show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 by decide]
    simp only [Nat.min_def]; split <;> omega
  · have hge : ¬ ((a + b) < a) := fun hl => by
      have := UInt64.lt_iff_toNat_lt.mp hl; rw [UInt64.toNat_add] at this; omega
    rw [ite_eq_right hge, UInt64.toNat_add]
    simp only [Nat.min_def]; split <;> omega

private theorem sub_sat_u64_toNat (a b : UInt64) :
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
  · rw [ite_eq_left (UInt64.lt_iff_toNat_lt.mpr hlt), UInt64.toNat_zero]; omega
  · have hge : ¬ (a < b) := fun hl => hlt (UInt64.lt_iff_toNat_lt.mp hl)
    rw [ite_eq_right hge]
    change (a.toBitVec - b.toBitVec).toNat = a.toNat - b.toNat
    have ha' : a.toBitVec.toNat = a.toNat := rfl
    have hb' : b.toBitVec.toNat = b.toNat := rfl
    rw [BitVec.toNat_sub, ha', hb']; omega

private theorem mul_sat_u64_toNat (a b : UInt64) :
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
  have hspec := Hiss.mul_wide_u64_spec a b
  rw [← mul_wide_u64_eq_hiss] at hspec
  simp only [mul_sat_u64, sat_mask_u64, ct_is_zero_u64_spec, Id.run, pure, Pure.pure]
  rw [hbv]
  split
  · rename_i hzero
    have hhz : (Gen.TokenBucket.mul_wide_u64 a b).2.toNat = 0 := by
      have := congrArg UInt64.toNat (beq_iff_eq.mp hzero); simpa using this
    rw [hhz, Nat.zero_mul, Nat.add_zero] at hspec
    have hlo_lt : (Gen.TokenBucket.mul_wide_u64 a b).1.toNat < 2 ^ 64 :=
      (Gen.TokenBucket.mul_wide_u64 a b).1.toBitVec.isLt
    simp only [Nat.min_def]; split <;> omega
  · rename_i hnz
    have hge : 1 ≤ (Gen.TokenBucket.mul_wide_u64 a b).2.toNat := by
      have hne0 : (Gen.TokenBucket.mul_wide_u64 a b).2.toNat ≠ 0 := fun hz =>
        hnz (beq_iff_eq.mpr (by rw [← UInt64.toNat_inj]; simpa using hz))
      omega
    rw [show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 by decide]
    have hmul_ge : 2 ^ 64 ≤ a.toNat * b.toNat := by
      have h1 : 1 * 2 ^ 64 ≤ (Gen.TokenBucket.mul_wide_u64 a b).2.toNat * 2 ^ 64 :=
        Nat.mul_le_mul_right (2 ^ 64) hge
      omega
    simp only [Nat.min_def]; split <;> omega

private theorem int_tdiv_nat_eq (a b : Nat) :
    Int.tdiv (a : Int) (b : Int) = ((a / b : Nat) : Int) := by
  rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg a)]
  exact (Int.natCast_ediv a b).symm

private theorem div_rem_u64_pos (n d : UInt64) (hd : 0 < d.toNat) :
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

-- Concrete ground-truth checks.
#guard token_bucket_refill { tokens := 0, burst := 10, rate_per_sec := 5, last_refill_ms := 0 } 1000
  == .ok { tokens := 5, burst := 10, rate_per_sec := 5, last_refill_ms := 1000 }
#guard token_bucket_refill { tokens := 8, burst := 10, rate_per_sec := 5, last_refill_ms := 0 } 1000
  == .ok { tokens := 10, burst := 10, rate_per_sec := 5, last_refill_ms := 1000 }
#guard token_bucket_consume { tokens := 2, burst := 10, rate_per_sec := 1, last_refill_ms := 0 } 500 3
  == .ok (false, { tokens := 2, burst := 10, rate_per_sec := 1, last_refill_ms := 0 })
#guard token_bucket_consume { tokens := 2, burst := 10, rate_per_sec := 1, last_refill_ms := 0 } 1000 3
  == .ok (true, { tokens := 0, burst := 10, rate_per_sec := 1, last_refill_ms := 1000 })
#guard token_bucket_refill { tokens := 0, burst := 10, rate_per_sec := 0, last_refill_ms := 0 } 5000
  == .ok { tokens := 0, burst := 10, rate_per_sec := 0, last_refill_ms := 0 }

-- Core 128-bit exactness identity: 2^64 = 18446744073709551 * 1000 + 616.
theorem div_128_by_1000_exact (lo hi : Nat) (hlo : lo < 2 ^ 64) (hhi : hi < 1000) :
    let q_lo := lo / 1000
    let r_lo := lo % 1000
    let carry_q := (hi * 616 + r_lo) / 1000
    let rem := (hi * 616 + r_lo) % 1000
    let q := hi * 18446744073709551 + q_lo + carry_q
    q = (lo + hi * 2 ^ 64) / 1000 ∧
    rem = (lo + hi * 2 ^ 64) % 1000 ∧
    q < 2 ^ 64 := by
  have h264 : (2 ^ 64 : Nat) = 18446744073709551 * 1000 + 616 := by decide
  have hlo_dm : lo = 1000 * (lo / 1000) + lo % 1000 := (Nat.div_add_mod lo 1000).symm
  have hr_dm : hi * 616 + lo % 1000 = 1000 * ((hi * 616 + lo % 1000) / 1000) + (hi * 616 + lo % 1000) % 1000 :=
    (Nat.div_add_mod (hi * 616 + lo % 1000) 1000).symm
  have hrem_lt : (hi * 616 + lo % 1000) % 1000 < 1000 := Nat.mod_lt _ (by decide)
  have hident : lo + hi * 2 ^ 64 =
      1000 * (hi * 18446744073709551 + lo / 1000 + (hi * 616 + lo % 1000) / 1000) +
      (hi * 616 + lo % 1000) % 1000 := by
    rw [h264]
    omega
  refine ⟨?_, ?_, ?_⟩
  · have hq := congrArg (· / 1000) hident
    rw [Nat.mul_add_div (by decide : 0 < 1000), Nat.div_eq_of_lt hrem_lt, Nat.add_zero] at hq
    exact hq.symm
  · have hr := congrArg (· % 1000) hident
    rw [Nat.mul_add_mod, Nat.mod_eq_of_lt hrem_lt] at hr
    exact hr.symm
  · omega

-- Refill is a no-op when clock has not advanced or rate_per_sec == 0.
theorem token_bucket_refill_noop (tb : TokenBucket) (now_ms : UInt64)
    (h : ¬ (now_ms > tb.last_refill_ms && tb.rate_per_sec > 0) = true) :
    token_bucket_refill tb now_ms = .ok tb := by
  simp [token_bucket_refill, h, pure, Except.pure]

private def refill_post (tb : TokenBucket) (now_ms : UInt64) (r : Res TokenBucket) : Prop :=
  ∃ tb' : TokenBucket, r = .ok tb' ∧
    tb'.burst = tb.burst ∧
    tb'.rate_per_sec = tb.rate_per_sec ∧
    tb'.tokens ≤ tb'.burst ∧
    (tb.last_refill_ms < now_ms →
      tb.last_refill_ms ≤ tb'.last_refill_ms ∧ tb'.last_refill_ms ≤ now_ms)

private theorem add_sat_u64_ge_left (a b : UInt64) : a ≤ add_sat_u64 a b := by
  rw [UInt64.le_iff_toNat_le, add_sat_u64_toNat]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  exact Nat.le_min.mpr ⟨Nat.le_add_right _ _, by omega⟩

private theorem hiss_min_bounds (a b c : UInt64) (ha : c ≤ a) (hb : c ≤ b) :
    c ≤ Hiss.min a b ∧ Hiss.min a b ≤ a := by
  unfold Hiss.min
  by_cases h : b < a
  · rw [ite_eq_left h]; exact ⟨hb, UInt64.le_of_lt h⟩
  · rw [ite_eq_right h]; exact ⟨ha, UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)⟩

private theorem u64_le_of_not_ge (a b : UInt64) (h : ¬ (a >= b)) : a ≤ b := by
  have hnotle : ¬ (b.toNat ≤ a.toNat) := fun hle => h (UInt64.le_iff_toNat_le.mpr hle)
  exact UInt64.le_iff_toNat_le.mpr (by omega)

private theorem refill_tail_ok (tb : TokenBucket) (now_ms elapsed_ms added rem_1000 : UInt64)
    (htb : tb.tokens ≤ tb.burst) (hlt_ms : tb.last_refill_ms < now_ms)
    (hrate : 0 < tb.rate_per_sec.toNat) :
    refill_post tb now_ms (do
      let mut tb := tb
      if added > 0 then
        let next_tokens := add_sat_u64 tb.tokens added
        if next_tokens >= tb.burst then
          tb := { tb with tokens := tb.burst }
          tb := { tb with last_refill_ms := now_ms }
        else
          tb := { tb with tokens := next_tokens }
          let (leftover_ms, _) := (← div_rem_u64 rem_1000 tb.rate_per_sec)
          let step_ms := sub_sat_u64 elapsed_ms leftover_ms
          tb := { tb with last_refill_ms := Hiss.min now_ms (add_sat_u64 tb.last_refill_ms step_ms) }
      return tb) := by
  by_cases hadd : added > 0
  · rw [ite_eq_left hadd]
    by_cases hcap : add_sat_u64 tb.tokens added >= tb.burst
    · rw [ite_eq_left hcap]
      exact ⟨_, rfl, rfl, rfl, UInt64.le_iff_toNat_le.mpr (Nat.le_refl _),
        fun _ => ⟨UInt64.le_of_lt hlt_ms, UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)⟩⟩
    · rw [ite_eq_right hcap]
      obtain ⟨lm, lr, hdiv, _, _⟩ := div_rem_u64_pos rem_1000 tb.rate_per_sec hrate
      simp only [hdiv, bind, Except.bind, pure, Except.pure]
      exact ⟨_, rfl, rfl, rfl, u64_le_of_not_ge _ _ hcap,
        fun _ => hiss_min_bounds _ _ _ (UInt64.le_of_lt hlt_ms) (add_sat_u64_ge_left _ _)⟩
  · rw [ite_eq_right hadd]
    exact ⟨tb, rfl, rfl, rfl, htb,
      fun _ => ⟨UInt64.le_iff_toNat_le.mpr (Nat.le_refl _), UInt64.le_of_lt hlt_ms⟩⟩

private theorem div_rem_u64_bind_ok {β : Type} (n d : UInt64) (hd : 0 < d.toNat)
    (f : UInt64 × UInt64 → Res β) (P : Res β → Prop)
    (hf : ∀ q r, div_rem_u64 n d = .ok (q, r) → P (f (q, r))) :
    P (div_rem_u64 n d >>= f) := by
  obtain ⟨q, r, h, _, _⟩ := div_rem_u64_pos n d hd
  rw [h]
  exact hf q r h

private theorem refill_after_hi (tb : TokenBucket) (now_ms elapsed_ms prod_lo prod_hi : UInt64)
    (htb : tb.tokens ≤ tb.burst) (hlt_ms : tb.last_refill_ms < now_ms)
    (hrate : 0 < tb.rate_per_sec.toNat) :
    refill_post tb now_ms (do
      let mut tb := tb
      if prod_hi >= 1000 then
        tb := { tb with tokens := tb.burst }
        tb := { tb with last_refill_ms := now_ms }
        return tb
      let (q_lo, r_lo) := (← div_rem_u64 prod_lo 1000)
      let (carry_q, rem_1000) := (← div_rem_u64 (add_sat_u64 (mul_sat_u64 prod_hi 616) r_lo) 1000)
      let added := add_sat_u64 (add_sat_u64 (mul_sat_u64 prod_hi 18446744073709551) q_lo) carry_q
      if added > 0 then
        let next_tokens := add_sat_u64 tb.tokens added
        if next_tokens >= tb.burst then
          tb := { tb with tokens := tb.burst }
          tb := { tb with last_refill_ms := now_ms }
        else
          tb := { tb with tokens := next_tokens }
          let (leftover_ms, _) := (← div_rem_u64 rem_1000 tb.rate_per_sec)
          let step_ms := sub_sat_u64 elapsed_ms leftover_ms
          tb := { tb with last_refill_ms := Hiss.min now_ms (add_sat_u64 tb.last_refill_ms step_ms) }
      return tb) := by
  by_cases hhi : prod_hi >= 1000
  · rw [ite_eq_left hhi]
    exact ⟨_, rfl, rfl, rfl, UInt64.le_iff_toNat_le.mpr (Nat.le_refl _),
      fun _ => ⟨UInt64.le_of_lt hlt_ms, UInt64.le_iff_toNat_le.mpr (Nat.le_refl _)⟩⟩
  · rw [ite_eq_right hhi]
    have h1000 : 0 < (1000 : UInt64).toNat := by
      rw [show (1000 : UInt64).toNat = 1000 by decide]; exact Nat.zero_lt_succ 999
    apply div_rem_u64_bind_ok _ 1000 h1000 _ (refill_post tb now_ms)
    intro q_lo r_lo _
    apply div_rem_u64_bind_ok _ 1000 h1000 _ (refill_post tb now_ms)
    intro carry_q rem_1000 _
    exact refill_tail_ok tb now_ms elapsed_ms
      (add_sat_u64 (add_sat_u64 (mul_sat_u64 prod_hi 18446744073709551) q_lo) carry_q)
      rem_1000 htb hlt_ms hrate

-- Refill never aborts, preserves burst & rate, keeps tokens <= burst,
-- and advances last_refill_ms within [tb.last_refill_ms, now_ms] when now_ms > tb.last_refill_ms.
theorem token_bucket_refill_invariant (tb : TokenBucket) (now_ms : UInt64)
    (htb : tb.tokens ≤ tb.burst) :
    ∃ tb', token_bucket_refill tb now_ms = .ok tb' ∧
      tb'.burst = tb.burst ∧
      tb'.rate_per_sec = tb.rate_per_sec ∧
      tb'.tokens ≤ tb'.burst ∧
      (tb.last_refill_ms < now_ms → tb.last_refill_ms ≤ tb'.last_refill_ms ∧ tb'.last_refill_ms ≤ now_ms) := by
  change refill_post tb now_ms (token_bucket_refill tb now_ms)
  unfold token_bucket_refill
  by_cases hcond : (!((now_ms > tb.last_refill_ms) && (tb.rate_per_sec > 0))) = true
  · rw [ite_eq_left hcond]
    exact ⟨tb, rfl, rfl, rfl, htb,
      fun hlt => ⟨UInt64.le_iff_toNat_le.mpr (Nat.le_refl _), UInt64.le_of_lt hlt⟩⟩
  · rw [ite_eq_right hcond]
    have htrue : ((now_ms > tb.last_refill_ms) && (tb.rate_per_sec > 0)) = true := by
      cases hc : ((now_ms > tb.last_refill_ms) && (tb.rate_per_sec > 0))
      · exact absurd (by simp [hc]) hcond
      · rfl
    have hparts := (Bool.and_eq_true _ _).mp htrue
    have hlt_ms : tb.last_refill_ms < now_ms := by simpa using hparts.1
    have hrate : 0 < tb.rate_per_sec.toNat := by
      have hgt : (0 : UInt64) < tb.rate_per_sec := by simpa using hparts.2
      exact UInt64.lt_iff_toNat_lt.mp hgt
    dsimp only [bind, Except.bind, pure, Except.pure]
    exact refill_after_hi tb now_ms _ _ _ htb hlt_ms hrate

-- Exactness of token_bucket_refill's computed `added` and `rem_1000` whenever prod_hi < 1000.
theorem token_bucket_refill_added_exact (elapsed_ms rate_per_sec : UInt64)
    (hhi : (Gen.TokenBucket.mul_wide_u64 elapsed_ms rate_per_sec).2.toNat < 1000) :
    let prod := Gen.TokenBucket.mul_wide_u64 elapsed_ms rate_per_sec
    let prod_lo := prod.1
    let prod_hi := prod.2
    let q_lo := prod_lo.toNat / 1000
    let r_lo := prod_lo.toNat % 1000
    let cnum := add_sat_u64 (mul_sat_u64 prod_hi 616) (UInt64.ofNat r_lo)
    let carry_q := cnum.toNat / 1000
    let rem_1000 := cnum.toNat % 1000
    let added := add_sat_u64 (add_sat_u64 (mul_sat_u64 prod_hi 18446744073709551) (UInt64.ofNat q_lo))
      (UInt64.ofNat carry_q)
    added.toNat = (elapsed_ms.toNat * rate_per_sec.toNat) / 1000 ∧
    rem_1000 = (elapsed_ms.toNat * rate_per_sec.toNat) % 1000 := by
  intro prod prod_lo prod_hi q_lo r_lo cnum carry_q rem_1000 added
  have hspec := Hiss.mul_wide_u64_spec elapsed_ms rate_per_sec
  rw [← mul_wide_u64_eq_hiss] at hspec
  have hlo_lt : prod_lo.toNat < 2 ^ 64 := prod_lo.toBitVec.isLt
  have h128 := div_128_by_1000_exact prod_lo.toNat prod_hi.toNat hlo_lt hhi
  have hr_lt : r_lo < 1000 := Nat.mod_lt _ (by decide)
  have hq_lt : q_lo < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hlo_lt
  have hm1 : (mul_sat_u64 prod_hi 616).toNat = prod_hi.toNat * 616 := by
    rw [mul_sat_u64_toNat, show (616 : UInt64).toNat = 616 by decide]
    exact Nat.min_eq_left (by omega)
  have hcnum_eq : cnum.toNat = prod_hi.toNat * 616 + r_lo := by
    rw [show cnum = add_sat_u64 (mul_sat_u64 prod_hi 616) (UInt64.ofNat r_lo) from rfl,
      add_sat_u64_toNat, hm1, UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega : r_lo < 2 ^ 64)]
    exact Nat.min_eq_left (by omega)
  have hcarry_eq : carry_q = (prod_hi.toNat * 616 + r_lo) / 1000 := by
    simp [carry_q, hcnum_eq]
  have hc_lt : carry_q < 2 ^ 64 := by rw [hcarry_eq]; omega
  have hsum_lt : prod_hi.toNat * 18446744073709551 + q_lo + carry_q < 2 ^ 64 := by
    rw [hcarry_eq]; exact h128.2.2
  have hm2 : (mul_sat_u64 prod_hi 18446744073709551).toNat = prod_hi.toNat * 18446744073709551 := by
    rw [mul_sat_u64_toNat, show (18446744073709551 : UInt64).toNat = 18446744073709551 by decide]
    exact Nat.min_eq_left (by omega)
  have hadd1 : (add_sat_u64 (mul_sat_u64 prod_hi 18446744073709551) (UInt64.ofNat q_lo)).toNat =
      prod_hi.toNat * 18446744073709551 + q_lo := by
    rw [add_sat_u64_toNat, hm2, UInt64.toNat_ofNat', Nat.mod_eq_of_lt hq_lt]
    exact Nat.min_eq_left (by omega)
  have hadded_eq : added.toNat = prod_hi.toNat * 18446744073709551 + q_lo + carry_q := by
    rw [show added = add_sat_u64 (add_sat_u64 (mul_sat_u64 prod_hi 18446744073709551) (UInt64.ofNat q_lo)) (UInt64.ofNat carry_q) from rfl,
      add_sat_u64_toNat, hadd1, UInt64.toNat_ofNat', Nat.mod_eq_of_lt hc_lt]
    exact Nat.min_eq_left (by omega)
  rw [hadded_eq, show rem_1000 = (prod_hi.toNat * 616 + r_lo) % 1000 by simp [rem_1000, hcnum_eq],
    hcarry_eq, ← hspec]
  exact ⟨h128.1, h128.2.1⟩

-- No double-credit on fractional remainder: leftover_ms * rate_per_sec <= rem_1000.
theorem token_bucket_no_double_credit (rem_1000 rate_per_sec : Nat) :
    (rem_1000 / rate_per_sec) * rate_per_sec ≤ rem_1000 :=
  Nat.div_mul_le_self rem_1000 rate_per_sec

-- Transactional atomicity: a rejected consume leaves tb completely unchanged.
theorem token_bucket_consume_atomic_on_fail (tb tb' : TokenBucket) (now_ms count : UInt64)
    (h : token_bucket_consume tb now_ms count = .ok (false, tb')) :
    tb' = tb := by
  unfold token_bucket_consume at h
  cases href : token_bucket_refill tb now_ms with
  | error e => simp [href, bind, Except.bind] at h
  | ok next =>
    simp only [href, bind, Except.bind] at h
    split at h
    · simp [pure, Except.pure] at h; exact h.symm
    · simp [pure, Except.pure] at h

-- Successful consume preserves tb.tokens <= tb.burst and returns burst/rate intact.
theorem token_bucket_consume_ok_invariant (tb tb' : TokenBucket) (now_ms count : UInt64)
    (htb : tb.tokens ≤ tb.burst)
    (h : token_bucket_consume tb now_ms count = .ok (true, tb')) :
    tb'.burst = tb.burst ∧ tb'.rate_per_sec = tb.rate_per_sec ∧ tb'.tokens ≤ tb'.burst := by
  obtain ⟨next, href, hb, hr, hle, _⟩ := token_bucket_refill_invariant tb now_ms htb
  unfold token_bucket_consume at h
  simp only [href, bind, Except.bind] at h
  split at h
  · simp [pure, Except.pure] at h
  · simp [pure, Except.pure] at h
    subst h
    refine ⟨hb, hr, UInt64.le_iff_toNat_le.mpr ?_⟩
    rw [sub_sat_u64_toNat]
    have hle' := UInt64.le_iff_toNat_le.mp hle
    exact Nat.le_trans (Nat.sub_le _ _) hle'

end WingProofs.TokenBucketProps

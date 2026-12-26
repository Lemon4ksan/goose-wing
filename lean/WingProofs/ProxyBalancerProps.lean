-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.ProxyBalancer

namespace WingProofs.ProxyBalancerProps

open WingProofs.Gen.ProxyBalancer

private theorem u64_msb_iff (x : UInt64) :
    x.toBitVec.getLsbD 63 = decide (2 ^ 63 ≤ x.toNat) := by
  rw [BitVec.getLsbD_eq_getElem?_getD]
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  simp only [BitVec.getElem?_eq_getElem (by omega : 63 < 64), Option.getD_some,
    BitVec.getElem_eq_testBit_toNat, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hnat : x.toBitVec.toNat = x.toNat := rfl
  rw [hnat]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_shr63_and1 (x : UInt64) :
    (Hiss.shr x 63) &&& 1 = if x.toBitVec.getLsbD 63 then 1 else 0 := by
  rw [Hiss.shr_u64_nat_eq]
  apply UInt64.toNat_inj.mp
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hsh : (x >>> (UInt64.ofNat (63 % 64))).toNat = x.toNat / 2 ^ 63 := by
    rw [UInt64.toNat_shiftRight]
    have h63 : (UInt64.ofNat (63 % 64)).toNat % 64 = 63 := by decide
    rw [h63, Nat.shiftRight_eq_div_pow]
  rw [UInt64.toNat_and, hsh, show (1 : UInt64).toNat = 1 by decide, Nat.and_one_is_mod, u64_msb_iff]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem ct_is_zero_u64_zero : ct_is_zero_u64 0 = 1 := by decide

private theorem ct_is_zero_u64_nonzero (x : UInt64) (hx : x ≠ 0) : ct_is_zero_u64 x = 0 := by
  unfold ct_is_zero_u64
  simp only [Id.run, pure, Pure.pure]
  rw [u64_shr63_and1]
  have hpos : 0 < x.toNat := by
    have hne : x.toNat ≠ 0 := by
      intro hz
      apply hx
      apply UInt64.eq_of_toBitVec_eq
      apply BitVec.eq_of_toNat_eq
      exact hz
    omega
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hneg : (0 - x).toNat = 2 ^ 64 - x.toNat := by
    change ((0 : UInt64).toBitVec - x.toBitVec).toNat = _
    rw [BitVec.toNat_sub]
    have h0 : (0 : UInt64).toBitVec.toNat = 0 := rfl
    have hnx : x.toBitVec.toNat = x.toNat := rfl
    rw [h0, hnx]
    omega
  have hbit63 : (x ||| (0 - x)).toBitVec.getLsbD 63 = true := by
    rw [UInt64.toBitVec_or, BitVec.getLsbD_or, u64_msb_iff x, u64_msb_iff (0 - x), hneg]
    by_cases hx1 : 2 ^ 63 ≤ x.toNat
    · simp [hx1]
    · have hge : 2 ^ 63 ≤ 2 ^ 64 - x.toNat := by omega
      simp [hx1, hge]
  rw [hbit63]
  decide

private theorem sat_mask_u64_zero : sat_mask_u64 0 = 0 := by decide
private theorem sat_mask_u64_one : sat_mask_u64 1 = 0xFFFFFFFFFFFFFFFF := by decide

private theorem pb_u64_and_mask32 (x : UInt64) :
    (x &&& 0xFFFFFFFF).toNat = x.toNat % 2 ^ 32 := by
  rw [UInt64.toNat_and, show (0xFFFFFFFF : UInt64).toNat = 2 ^ 32 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod]

private theorem pb_u64_shr32 (x : UInt64) :
    (Hiss.shr x 32).toNat = x.toNat / 2 ^ 32 := by
  rw [Hiss.shr_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
    UInt64.toNat_shiftRight, show (32 : UInt64).toNat % 64 = 32 from rfl,
    Nat.shiftRight_eq_div_pow]

private theorem pb_u64_shl32 (x : UInt64) :
    (Hiss.shl x 32).toNat = (x.toNat % 2 ^ 32) * 2 ^ 32 := by
  rw [Hiss.shl_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
    UInt64.toNat_shiftLeft, show (32 : UInt64).toNat % 64 = 32 from rfl, Nat.shiftLeft_eq]
  have h1 : (x.toNat * 2 ^ 32) % (2 ^ 32 * 2 ^ 32) = (x.toNat % 2 ^ 32) * 2 ^ 32 := by
    rw [Nat.mul_mod_mul_right]
  simpa [show (2 ^ 64 : Nat) = 2 ^ 32 * 2 ^ 32 by decide] using h1

private theorem pb_nat_or_disjoint_32 (a b : Nat) (ha : a < 2 ^ 32) :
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

private theorem pb_mul_wide_eq_hiss (a b : UInt64) :
    mul_wide_u64 a b = (a * b, UInt64.ofNat ((a.toNat * b.toNat) / 2 ^ 64)) := by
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
    rw [UInt64.toNat_mul, pb_u64_and_mask32, pb_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a0 b0 ha0 hb0)]
  have hp1 : ((a &&& 0xFFFFFFFF) * Hiss.shr b 32).toNat = a0 * b1 := by
    rw [UInt64.toNat_mul, pb_u64_and_mask32, pb_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a0 b1 ha0 hb1)]
  have hp2 : (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)).toNat = a1 * b0 := by
    rw [UInt64.toNat_mul, pb_u64_shr32, pb_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a1 b0 ha1 hb0)]
  have hp3 : (Hiss.shr a 32 * Hiss.shr b 32).toNat = a1 * b1 := by
    rw [UInt64.toNat_mul, pb_u64_shr32, pb_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a1 b1 ha1 hb1)]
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
    rw [UInt64.toNat_add, UInt64.toNat_add, pb_u64_shr32, pb_u64_and_mask32, pb_u64_and_mask32,
      hp0, hp1, hp2, Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  have hmid_hi : mid_u.toNat / 2 ^ 32 ≤ 2 := by rw [hmid]; omega
  have hlo : (((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF) &&& 0xFFFFFFFF) ||| Hiss.shl mid_u 32).toNat =
      a0 * b0 % 2 ^ 32 + (mid_u.toNat % 2 ^ 32) * 2 ^ 32 := by
    rw [UInt64.toNat_or, pb_u64_and_mask32, hp0, pb_u64_shl32]
    exact pb_nat_or_disjoint_32 _ _ (Nat.mod_lt _ (by decide))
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
      hp3, pb_u64_shr32, hp1, pb_u64_shr32, hp2, pb_u64_shr32]
    rw [Nat.mod_eq_of_lt (by omega : a1 * b1 + a0 * b1 / 2 ^ 32 < 2 ^ 64)]
    rw [Nat.mod_eq_of_lt (by omega : a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 < 2 ^ 64)]
    rw [Nat.mod_eq_of_lt hhi_sum_lt]
  have hlo_lt : a0 * b0 % 2 ^ 32 + (mid_u.toNat % 2 ^ 32) * 2 ^ 32 < 2 ^ 64 := by
    have : a0 * b0 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
    have : mid_u.toNat % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
    omega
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
  unfold mul_wide_u64
  simp only [Id.run, pure, Pure.pure]
  apply Prod.ext
  · apply UInt64.toNat_inj.mp
    rw [UInt64.toNat_mul]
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

theorem mul_sat_u64_spec (a b : UInt64) :
    (mul_sat_u64 a b).toNat = min (a.toNat * b.toNat) (2 ^ 64 - 1) := by
  unfold mul_sat_u64
  simp only [Id.run, pure, Pure.pure, pb_mul_wide_eq_hiss]
  have hhi_lt : (a.toNat * b.toNat) / 2 ^ 64 < 2 ^ 64 := by
    have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
    have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
    exact Nat.div_lt_of_lt_mul (Nat.mul_lt_mul_of_lt_of_lt ha hb)
  have hhi_nat : (UInt64.ofNat ((a.toNat * b.toNat) / 2 ^ 64)).toNat = (a.toNat * b.toNat) / 2 ^ 64 := by
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hhi_lt]
  have hlo : (a * b).toNat = (a.toNat * b.toNat) % 2 ^ 64 := UInt64.toNat_mul a b
  by_cases hzero : UInt64.ofNat ((a.toNat * b.toNat) / 2 ^ 64) = 0
  · rw [hzero, ct_is_zero_u64_zero]
    have hxor : (1 : UInt64) ^^^ 1 = 0 := by decide
    rw [hxor, sat_mask_u64_zero]
    have hor : (a * b) ||| (0 : UInt64) = a * b := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or]
      exact BitVec.or_zero
    rw [hor]
    have hhi0 : (a.toNat * b.toNat) / 2 ^ 64 = 0 := by
      rw [← hhi_nat, hzero]; rfl
    have hprod_lt : a.toNat * b.toNat < 2 ^ 64 := by omega
    rw [hlo, Nat.mod_eq_of_lt hprod_lt, Nat.min_def]
    split <;> omega
  · rw [ct_is_zero_u64_nonzero _ hzero]
    have hxor : (1 : UInt64) ^^^ 0 = 1 := by decide
    rw [hxor, sat_mask_u64_one]
    have hor : (a * b) ||| (0xFFFFFFFFFFFFFFFF : UInt64) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or]
      exact BitVec.or_allOnes
    rw [hor]
    have hhi_pos : (a.toNat * b.toNat) / 2 ^ 64 ≥ 1 := by
      have hne : (a.toNat * b.toNat) / 2 ^ 64 ≠ 0 := by
        intro hz
        apply hzero
        apply UInt64.eq_of_toBitVec_eq
        apply BitVec.eq_of_toNat_eq
        change (UInt64.ofNat ((a.toNat * b.toNat) / 2 ^ 64)).toNat = 0
        rw [hhi_nat]; exact hz
      omega
    have hprod_ge : a.toNat * b.toNat ≥ 2 ^ 64 := by omega
    change 18446744073709551615 = min (a.toNat * b.toNat) (2 ^ 64 - 1)
    rw [Nat.min_def]; split <;> omega

theorem next_prng_ret_eq_state (s : UInt64) :
    (next_prng s).1 = (next_prng s).2 := by
  unfold next_prng
  simp only [Id.run, pure, Pure.pure, pb_mul_wide_eq_hiss]

theorem next_prng_injective (a b : UInt64) (h : (next_prng a).1 = (next_prng b).1) :
    a = b := by
  unfold next_prng at h
  simp only [Id.run, pure, Pure.pure, pb_mul_wide_eq_hiss] at h
  have hmul : a * (6364136223846793005 : UInt64) = b * (6364136223846793005 : UInt64) := by
    have h1 := congrArg (fun x => x ^^^ (1442695040888963407 : UInt64)) h
    apply UInt64.eq_of_toBitVec_eq
    have h2 := congrArg UInt64.toBitVec h1
    simp only [UInt64.toBitVec_xor, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero] at h2
    exact h2
  have hinv : (6364136223846793005 : UInt64) * (13877824140714322085 : UInt64) = 1 := by decide
  have h3 := congrArg (fun x => x * (13877824140714322085 : UInt64)) hmul
  apply UInt64.eq_of_toBitVec_eq
  have h4 := congrArg UInt64.toBitVec h3
  have hinv_bv : (6364136223846793005 : UInt64).toBitVec *
      (13877824140714322085 : UInt64).toBitVec = (1 : UInt64).toBitVec :=
    congrArg UInt64.toBitVec hinv
  simp only [UInt64.toBitVec_mul, BitVec.mul_assoc, hinv_bv] at h4
  simpa only [UInt64.toBitVec_ofNat, BitVec.mul_one] using h4

theorem evaluate_two_choice_in_pair (t1 : UpstreamTarget) (r1 : Int32)
    (t2 : UpstreamTarget) (r2 : Int32) :
    evaluate_two_choice t1 r1 t2 r2 = r1 ∨ evaluate_two_choice t1 r1 t2 r2 = r2 := by
  unfold evaluate_two_choice
  simp only [Id.run, pure, Pure.pure]
  split
  · exact Or.inl rfl
  · exact Or.inr rfl

theorem evaluate_two_choice_tiebreaks_first (t : UpstreamTarget) (r1 r2 : Int32) :
    evaluate_two_choice t r1 t r2 = r1 := by
  unfold evaluate_two_choice
  simp only [Id.run, pure, Pure.pure]
  have hle : mul_sat_u64 (Hiss.cast (Hiss.max t.active_conns 0) : UInt64) (Hiss.max (Hiss.cast t.weight : UInt64) 1) ≤
      mul_sat_u64 (Hiss.cast (Hiss.max t.active_conns 0) : UInt64) (Hiss.max (Hiss.cast t.weight : UInt64) 1) :=
    UInt64.le_refl _
  simp only [hle, ite_true]

theorem evaluate_two_choice_zero_weight_eq_one (t1 t2 : UpstreamTarget) (r1 r2 : Int32)
    (hw1 : t1.weight = 0) :
    evaluate_two_choice t1 r1 t2 r2 = evaluate_two_choice { t1 with weight := 1 } r1 t2 r2 := by
  unfold evaluate_two_choice
  simp only [Id.run, pure, Pure.pure, hw1]
  have hmax : Hiss.max (Hiss.cast (0 : UInt16) : UInt64) 1 =
      Hiss.max (Hiss.cast (1 : UInt16) : UInt64) 1 := by decide
  rw [hmax]

private theorem max_i32_zero_of_nonneg (x : Int32) (hx : 0 ≤ x.toInt) :
    Hiss.max x 0 = x := by
  unfold Hiss.max
  have hnotlt : ¬(x < 0) := by
    intro hlt
    have := Int32.lt_iff_toInt_lt.mp hlt
    have h0 : (0 : Int32).toInt = 0 := rfl
    omega
  simp only [hnotlt, ite_false]

private theorem cast_i32_to_u64_nonneg (x : Int32) (hx : 0 ≤ x.toInt) :
    (Hiss.cast x : UInt64).toNat = x.toInt.toNat := by
  change (UInt64.ofBitVec (BitVec.ofInt 64 x.toInt)).toNat = x.toInt.toNat
  have hlt : x.toInt < 2 ^ 31 := x.toInt_lt
  rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt]
  omega

private theorem weight_max_toNat (w : UInt16) :
    (Hiss.max (Hiss.cast w : UInt64) 1).toNat = max w.toNat 1 := by
  unfold Hiss.max
  have hcast : (Hiss.cast w : UInt64).toNat = w.toNat := by
    rw [Hiss.cast_u16_u64_eq]
    have hw : w.toNat < 2 ^ 16 := w.toBitVec.isLt
    simp only [UInt64.toNat_ofBitVec, BitVec.toNat_setWidth]
    have hwn : w.toBitVec.toNat = w.toNat := rfl
    rw [hwn]
    omega
  by_cases h : (Hiss.cast w : UInt64) < 1
  · have hlt : w.toNat < 1 := by
      have := UInt64.lt_iff_toNat_lt.mp h
      rw [hcast] at this; exact this
    simp only [h, ite_true]
    change 1 = max w.toNat 1
    rw [Nat.max_def]; split <;> omega
  · have hge : 1 ≤ w.toNat := by
      have := mt UInt64.lt_iff_toNat_lt.mpr h
      rw [hcast] at this; change ¬(w.toNat < 1) at this; omega
    simp only [h, ite_false, hcast]
    rw [Nat.max_def]; split <;> omega

theorem evaluate_two_choice_picks_lighter (t1 t2 : UpstreamTarget) (r1 r2 : Int32)
    (h1 : 0 ≤ t1.active_conns.toInt) (h2 : 0 ≤ t2.active_conns.toInt)
    (hload : t1.active_conns.toInt.toNat * max t2.weight.toNat 1 ≤
             t2.active_conns.toInt.toNat * max t1.weight.toNat 1) :
    evaluate_two_choice t1 r1 t2 r2 = r1 := by
  unfold evaluate_two_choice
  simp only [Id.run, pure, Pure.pure, max_i32_zero_of_nonneg t1.active_conns h1,
    max_i32_zero_of_nonneg t2.active_conns h2]
  have hc1 : (Hiss.cast t1.active_conns : UInt64).toNat = t1.active_conns.toInt.toNat :=
    cast_i32_to_u64_nonneg t1.active_conns h1
  have hc2 : (Hiss.cast t2.active_conns : UInt64).toNat = t2.active_conns.toInt.toNat :=
    cast_i32_to_u64_nonneg t2.active_conns h2
  have hw1 : (Hiss.max (Hiss.cast t1.weight : UInt64) 1).toNat = max t1.weight.toNat 1 :=
    weight_max_toNat t1.weight
  have hw2 : (Hiss.max (Hiss.cast t2.weight : UInt64) 1).toNat = max t2.weight.toNat 1 :=
    weight_max_toNat t2.weight
  have hle : mul_sat_u64 (Hiss.cast t1.active_conns : UInt64) (Hiss.max (Hiss.cast t2.weight : UInt64) 1) ≤
      mul_sat_u64 (Hiss.cast t2.active_conns : UInt64) (Hiss.max (Hiss.cast t1.weight : UInt64) 1) := by
    rw [UInt64.le_iff_toNat_le, mul_sat_u64_spec, mul_sat_u64_spec, hc1, hc2, hw1, hw2,
      Nat.min_def, Nat.min_def]
    split <;> split <;> omega
  simp only [hle, ite_true]

theorem evaluate_two_choice_picks_second_strict (t1 t2 : UpstreamTarget) (r1 r2 : Int32)
    (h1 : 0 ≤ t1.active_conns.toInt) (h2 : 0 ≤ t2.active_conns.toInt)
    (hload : t2.active_conns.toInt.toNat * max t1.weight.toNat 1 <
             t1.active_conns.toInt.toNat * max t2.weight.toNat 1) :
    evaluate_two_choice t1 r1 t2 r2 = r2 := by
  unfold evaluate_two_choice
  simp only [Id.run, pure, Pure.pure, max_i32_zero_of_nonneg t1.active_conns h1,
    max_i32_zero_of_nonneg t2.active_conns h2]
  have hc1 : (Hiss.cast t1.active_conns : UInt64).toNat = t1.active_conns.toInt.toNat :=
    cast_i32_to_u64_nonneg t1.active_conns h1
  have hc2 : (Hiss.cast t2.active_conns : UInt64).toNat = t2.active_conns.toInt.toNat :=
    cast_i32_to_u64_nonneg t2.active_conns h2
  have hw1 : (Hiss.max (Hiss.cast t1.weight : UInt64) 1).toNat = max t1.weight.toNat 1 :=
    weight_max_toNat t1.weight
  have hw2 : (Hiss.max (Hiss.cast t2.weight : UInt64) 1).toNat = max t2.weight.toNat 1 :=
    weight_max_toNat t2.weight
  have h1lt : t1.active_conns.toInt.toNat < 2 ^ 31 := by
    have := t1.active_conns.toInt_lt; omega
  have h2lt : t2.active_conns.toInt.toNat < 2 ^ 31 := by
    have := t2.active_conns.toInt_lt; omega
  have hw1lt : max t1.weight.toNat 1 < 2 ^ 16 := by
    have : t1.weight.toNat < 2 ^ 16 := t1.weight.toBitVec.isLt
    rw [Nat.max_def]; split <;> omega
  have hw2lt : max t2.weight.toNat 1 < 2 ^ 16 := by
    have : t2.weight.toNat < 2 ^ 16 := t2.weight.toBitVec.isLt
    rw [Nat.max_def]; split <;> omega
  have hprod1 : t1.active_conns.toInt.toNat * max t2.weight.toNat 1 < 2 ^ 64 - 1 := by
    have := Nat.mul_lt_mul_of_lt_of_lt h1lt hw2lt
    omega
  have hprod2 : t2.active_conns.toInt.toNat * max t1.weight.toNat 1 < 2 ^ 64 - 1 := by
    have := Nat.mul_lt_mul_of_lt_of_lt h2lt hw1lt
    omega
  have hnotle : ¬(mul_sat_u64 (Hiss.cast t1.active_conns : UInt64) (Hiss.max (Hiss.cast t2.weight : UInt64) 1) ≤
      mul_sat_u64 (Hiss.cast t2.active_conns : UInt64) (Hiss.max (Hiss.cast t1.weight : UInt64) 1)) := by
    rw [UInt64.le_iff_toNat_le, mul_sat_u64_spec, mul_sat_u64_spec, hc1, hc2, hw1, hw2,
      Nat.min_def, Nat.min_def]
    split <;> split <;> omega
  simp only [hnotle, ite_false]

end WingProofs.ProxyBalancerProps

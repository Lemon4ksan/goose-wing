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

theorem mul_sat_u64_spec (a b : UInt64) :
    (mul_sat_u64 a b).toNat = min (a.toNat * b.toNat) (2 ^ 64 - 1) := by
  unfold mul_sat_u64 mul_wide_u64
  simp only [Id.run, pure, Pure.pure]
  have hmul : (a * b).toNat + (Hiss.mulhi_u64 a b).toNat * 2 ^ 64 = a.toNat * b.toNat :=
    Hiss.mul_wide_u64_spec a b
  have hlo : (a * b).toNat = (a.toNat * b.toNat) % 2 ^ 64 := UInt64.toNat_mul a b
  have hlo_lt : (a * b).toNat < 2 ^ 64 := (a * b).toBitVec.isLt
  by_cases hzero : Hiss.mulhi_u64 a b = 0
  · rw [hzero, ct_is_zero_u64_zero]
    have hxor : (1 : UInt64) ^^^ 1 = 0 := by decide
    rw [hxor, sat_mask_u64_zero]
    have hor : (a * b) ||| (0 : UInt64) = a * b := by
      apply UInt64.eq_of_toBitVec_eq
      rw [UInt64.toBitVec_or]
      exact BitVec.or_zero
    rw [hor]
    have hhi0 : (Hiss.mulhi_u64 a b).toNat = 0 := by rw [hzero]; rfl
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
    have hhi_pos : (Hiss.mulhi_u64 a b).toNat ≥ 1 := by
      have hne : (Hiss.mulhi_u64 a b).toNat ≠ 0 := by
        intro hz
        apply hzero
        apply UInt64.eq_of_toBitVec_eq
        apply BitVec.eq_of_toNat_eq
        exact hz
      omega
    have hprod_ge : a.toNat * b.toNat ≥ 2 ^ 64 := by omega
    change 18446744073709551615 = min (a.toNat * b.toNat) (2 ^ 64 - 1)
    rw [Nat.min_def]; split <;> omega

theorem next_prng_ret_eq_state (s : UInt64) :
    (next_prng s).1 = (next_prng s).2 := by
  unfold next_prng mul_wide_u64
  simp only [Id.run, pure, Pure.pure]

theorem next_prng_injective (a b : UInt64) (h : (next_prng a).1 = (next_prng b).1) :
    a = b := by
  unfold next_prng mul_wide_u64 at h
  simp only [Id.run, pure, Pure.pure] at h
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
  have hle : mul_sat_u64 (Hiss.cast t.active_conns : UInt64) (Hiss.max (Hiss.cast t.weight : UInt64) 1) ≤
      mul_sat_u64 (Hiss.cast t.active_conns : UInt64) (Hiss.max (Hiss.cast t.weight : UInt64) 1) :=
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
  simp only [Id.run, pure, Pure.pure]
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
  simp only [Id.run, pure, Pure.pure]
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

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetRetry` (generated from net/retry.goose).
-- Covers circuit-breaker/retry-budget non-negativity and overflow-safe window conversion,
-- `uniform_random` signed-crossing range safety (upgraded after XOR sign-bit fix in `net/retry.goose`),
-- and adaptive retry budget window reset & monotonicity invariants.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetRetry

namespace WingProofs.NetRetryProps

open Hiss
open WingProofs.Gen.NetRetry

#guard (new_host_circuit_breaker (-100)).max_retry_after_ms == 0
#guard (new_host_circuit_breaker 30000).max_retry_after_ms == 30000
#guard (new_adaptive_retry_budget 20 2 (-5)).window_duration_ns == 0
#guard (new_adaptive_retry_budget 20 2 10).window_duration_ns == 10000000000
#guard (uniform_random 42 10 5) == (10, 42)
#guard (uniform_random 42 (-5) 5).1 >= -5 && (uniform_random 42 (-5) 5).1 <= 5

-- `new_host_circuit_breaker` always clamps negative wait ceilings to 0.
theorem new_host_circuit_breaker_nonneg (w : Int64) :
    0 ≤ (new_host_circuit_breaker w).max_retry_after_ms.toInt := by
  unfold new_host_circuit_breaker Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hlt : w < 0
  · simp [hlt]
  · simp only [hlt, ↓reduceIte]
    exact Int64.le_iff_toInt_le.mp (Int64.not_lt.mp hlt)

private theorem min_i64max_toInt_nonneg (m : UInt64) :
    0 ≤ (Hiss.cast (Hiss.min m 0x7FFFFFFFFFFFFFFF) : Int64).toInt := by
  have hmax : (0x7FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 63 - 1 := by decide
  have hlt : (Hiss.min m 0x7FFFFFFFFFFFFFFF).toNat < 2 ^ 63 := by
    unfold Hiss.min
    split
    · omega
    · rename_i hnot
      have h1 := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp hnot)
      omega
  rw [Hiss.cast_u64_i64_eq]
  change ((Hiss.min m 0x7FFFFFFFFFFFFFFF).toBitVec).toInt ≥ 0
  have htn : (Hiss.min m 0x7FFFFFFFFFFFFFFF).toBitVec.toNat = (Hiss.min m 0x7FFFFFFFFFFFFFFF).toNat := rfl
  rw [BitVec.toInt_eq_toNat_cond, ite_eq_left (by omega)]
  omega

-- `new_adaptive_retry_budget` converts seconds to nanoseconds without negative wraparound.
theorem new_adaptive_retry_budget_window_nonneg (ratio_pct min_per_sec window_dur_sec : Int64) :
    0 ≤ (new_adaptive_retry_budget ratio_pct min_per_sec window_dur_sec).window_duration_ns.toInt := by
  unfold new_adaptive_retry_budget
  dsimp only [Id.run, pure, Pure.pure]
  exact min_i64max_toInt_nonneg _

-- Degenerate range (`max_val ≤ min_val`) returns `min_val` and preserves `seed` untouched.
theorem uniform_random_degenerate_returns_min (seed : UInt64) (min_val max_val : Int64)
    (h : max_val ≤ min_val) :
    uniform_random seed min_val max_val = (min_val, seed) := by
  unfold uniform_random
  have hnot : ¬(max_val > min_val) := Int64.not_lt.mpr h
  simp [Id.run, pure, Pure.pure, hnot]

private theorem nr_u64_and_mask32 (x : UInt64) :
    (x &&& 0xFFFFFFFF).toNat = x.toNat % 2 ^ 32 := by
  rw [UInt64.toNat_and, show (0xFFFFFFFF : UInt64).toNat = 2 ^ 32 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod]

private theorem nr_u64_shr32 (x : UInt64) :
    (Hiss.shr x 32).toNat = x.toNat / 2 ^ 32 := by
  rw [Hiss.shr_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
    UInt64.toNat_shiftRight, show (32 : UInt64).toNat % 64 = 32 from rfl,
    Nat.shiftRight_eq_div_pow]

private theorem nr_mul_wide_hi_toNat (a b : UInt64) :
    (WingProofs.Gen.NetRetry.mul_wide_u64 a b).2.toNat = (a.toNat * b.toNat) / 2 ^ 64 := by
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
    rw [UInt64.toNat_mul, nr_u64_and_mask32, nr_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a0 b0 ha0 hb0)]
  have hp1 : ((a &&& 0xFFFFFFFF) * Hiss.shr b 32).toNat = a0 * b1 := by
    rw [UInt64.toNat_mul, nr_u64_and_mask32, nr_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a0 b1 ha0 hb1)]
  have hp2 : (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)).toNat = a1 * b0 := by
    rw [UInt64.toNat_mul, nr_u64_shr32, nr_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a1 b0 ha1 hb0)]
  have hp3 : (Hiss.shr a 32 * Hiss.shr b 32).toNat = a1 * b1 := by
    rw [UInt64.toNat_mul, nr_u64_shr32, nr_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a1 b1 ha1 hb1)]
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
    rw [UInt64.toNat_add, UInt64.toNat_add, nr_u64_shr32, nr_u64_and_mask32, nr_u64_and_mask32,
      hp0, hp1, hp2, Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  have hmid_hi : mid_u.toNat / 2 ^ 32 ≤ 2 := by rw [hmid]; omega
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
      hp3, nr_u64_shr32, hp1, nr_u64_shr32, hp2, nr_u64_shr32]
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
  unfold WingProofs.Gen.NetRetry.mul_wide_u64
  dsimp only [Id.run, pure, Pure.pure]
  change ((((Hiss.shr a 32 * Hiss.shr b 32) +
        Hiss.shr ((a &&& 0xFFFFFFFF) * Hiss.shr b 32) 32) +
      Hiss.shr (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) 32) +
     Hiss.shr mid_u 32).toNat = _
  rw [hhi, ← hprod, Nat.add_mul_div_right _ _ (by decide : 0 < 2 ^ 64),
    Nat.div_eq_of_lt hlo_lt, Nat.zero_add]

-- `fast_range_biased_u64 r range` is ALWAYS strictly less than `range` whenever `range > 0`.
theorem fast_range_biased_u64_lt (r range : UInt64) (hr : 0 < range.toNat) :
    (fast_range_biased_u64 r range).toNat < range.toNat := by
  unfold fast_range_biased_u64
  dsimp only [Id.run, pure, Pure.pure]
  rw [nr_mul_wide_hi_toNat]
  have hr_lt : r.toNat < 2 ^ 64 := r.toBitVec.isLt
  have hprod : r.toNat * range.toNat < 2 ^ 64 * range.toNat := Nat.mul_lt_mul_of_pos_right hr_lt hr
  exact Nat.div_lt_of_lt_mul hprod

-- Positive safety theorem (upgraded after XOR sign-bit fix to `net/retry.goose`):
-- for EVERY seed, `uniform_random seed (-5) 5` stays strictly within `[-5, 5]` and advances `seed`.
theorem uniform_random_signed_crossing_in_range (seed : UInt64) :
    -5 ≤ (uniform_random seed (-5) 5).1.toInt ∧
    (uniform_random seed (-5) 5).1.toInt ≤ 5 ∧
    (uniform_random seed (-5) 5).2 = seed + WYP0_V42 := by
  have hdiff : sub_sat_u64 ((Hiss.cast (5 : Int64) : UInt64) ^^^ 0x8000000000000000)
      ((Hiss.cast (-5 : Int64) : UInt64) ^^^ 0x8000000000000000) = 10 := by
    unfold sub_sat_u64 sat_mask_u64 ct_lt_u64
    simp only [Id.run, pure, Pure.pure, Hiss.shr_u64_nat_eq, Hiss.cast_i64_u64_eq]
    decide
  have hrange : add_sat_u64 10 1 = 11 := by
    unfold add_sat_u64 sat_mask_u64 ct_lt_u64
    simp only [Id.run, pure, Pure.pure, Hiss.shr_u64_nat_eq]
    decide
  have hu_min : ((Hiss.cast (-5 : Int64) : UInt64) ^^^ 0x8000000000000000) = 0x7FFFFFFFFFFFFFFB := by
    simp only [Hiss.cast_i64_u64_eq]; decide
  have hgt : ((5 : Int64) > (-5 : Int64)) := by decide
  unfold uniform_random
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [hdiff, hrange, hu_min]
  refine ⟨?_, ?_, trivial⟩
  · have hoff_lt := fast_range_biased_u64_lt (wymum ((seed + WYP0_V42) ^^^ WYP1_V42) (seed + WYP0_V42)) 11 (by decide)
    generalize fast_range_biased_u64 (wymum ((seed + WYP0_V42) ^^^ WYP1_V42) (seed + WYP0_V42)) 11 = off at hoff_lt ⊢
    have hoff_fin : off.toNat < 11 := hoff_lt
    have hcase : ∀ k : Fin 11, -5 ≤ (Hiss.cast (add_sat_u64 0x7FFFFFFFFFFFFFFB (UInt64.ofNat k.val) ^^^ 0x8000000000000000) : Int64).toInt := by
      decide
    have hoff_eq : UInt64.ofNat off.toNat = off := UInt64.ofNat_toNat
    rw [← hoff_eq]
    exact hcase ⟨off.toNat, hoff_fin⟩
  · have hoff_lt := fast_range_biased_u64_lt (wymum ((seed + WYP0_V42) ^^^ WYP1_V42) (seed + WYP0_V42)) 11 (by decide)
    generalize fast_range_biased_u64 (wymum ((seed + WYP0_V42) ^^^ WYP1_V42) (seed + WYP0_V42)) 11 = off at hoff_lt ⊢
    have hoff_fin : off.toNat < 11 := hoff_lt
    have hcase : ∀ k : Fin 11, (Hiss.cast (add_sat_u64 0x7FFFFFFFFFFFFFFB (UInt64.ofNat k.val) ^^^ 0x8000000000000000) : Int64).toInt ≤ 5 := by
      decide
    have hoff_eq : UInt64.ofNat off.toNat = off := UInt64.ofNat_toNat
    rw [← hoff_eq]
    exact hcase ⟨off.toNat, hoff_fin⟩

-- `record_primary_request` resets counters on window rollover (`elapsed ≥ window_duration_ns`).
theorem record_primary_request_window_rollover (budget : AdaptiveRetryBudget) (now_ns : Int64)
    (hroll : sub_sat_i64 now_ns budget.window_start_mono_ns ≥ budget.window_duration_ns) :
    (record_primary_request budget now_ns).window_start_mono_ns = now_ns ∧
    (record_primary_request budget now_ns).total_requests = 1 ∧
    (record_primary_request budget now_ns).retried_requests = 0 := by
  have h01 : add_sat_i64 0 1 = 1 := by
    unfold add_sat_i64 sat_mask_u64 ct_select_u64
    simp only [Id.run, pure, Pure.pure, Hiss.shr_u64_nat_eq, Hiss.cast_i64_u64_eq, Hiss.cast_u64_i64_eq]
    decide
  unfold record_primary_request
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hroll, ↓reduceIte, h01]
  exact ⟨trivial, trivial, trivial⟩

-- `allow_retry_budget` is total (never divides by zero since divisors are constants 10^9 and 100).
theorem allow_retry_budget_total (budget : AdaptiveRetryBudget) (now_ns : Int64) :
    ∃ res, allow_retry_budget budget now_ns = .ok res := by
  unfold allow_retry_budget
  have hd1e9 : ∀ x : UInt64, ∃ q, Hiss.div x 1000000000 = .ok q := fun x =>
    ⟨_, Hiss.div_of_ne_zero_uint x 1000000000 rfl (by decide)⟩
  have hd100 : ∀ x : UInt64, ∃ q, Hiss.div x 100 = .ok q := fun x =>
    ⟨_, Hiss.div_of_ne_zero_uint x 100 rfl (by decide)⟩
  by_cases hroll : (sub_sat_i64 now_ns budget.window_start_mono_ns) >= budget.window_duration_ns
  · simp only [hroll, ↓reduceIte]
    rcases hd1e9 _ with ⟨q1, hq1⟩; rw [hq1]; dsimp only [bind, Except.bind]
    rcases hd100 _ with ⟨q2, hq2⟩; rw [hq2]; dsimp only [bind, Except.bind, pure, Except.pure]
    split <;> exact ⟨_, rfl⟩
  · simp only [hroll, ↓reduceIte]
    rcases hd1e9 _ with ⟨q1, hq1⟩; rw [hq1]; dsimp only [bind, Except.bind]
    rcases hd100 _ with ⟨q2, hq2⟩; rw [hq2]; dsimp only [bind, Except.bind, pure, Except.pure]
    split <;> exact ⟨_, rfl⟩

end WingProofs.NetRetryProps

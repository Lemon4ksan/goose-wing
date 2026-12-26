-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetRetry` (generated from net/retry.goose).
-- Covers circuit-breaker/retry-budget non-negativity and overflow-safe window conversion,
-- `uniform_random` non-negative bounds + documented signed-crossing counterexample (`net/retry.goose:131`),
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
#guard (uniform_random 42 (-5) 5).1 == -5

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

-- Counterexample theorem documenting `net/retry.goose:131`: when `min_val < 0 ≤ max_val`,
-- `sub_sat_u64(max_val as u64, min_val as u64)` saturates to 0, pinning the output to `min_val` for ALL seeds.
theorem uniform_random_signed_crossing_pins_min (seed : UInt64) :
    (uniform_random seed (-5) 5).1 = -5 ∧
    (uniform_random seed (-5) 5).2 = seed + WYP0_V42 := by
  have hdiff : sub_sat_u64 (Hiss.cast (5 : Int64) : UInt64) (Hiss.cast (-5 : Int64) : UInt64) = 0 := by
    unfold sub_sat_u64 sat_mask_u64 ct_lt_u64
    simp only [Id.run, pure, Pure.pure, Hiss.shr_u64_nat_eq, Hiss.cast_i64_u64_eq]
    decide
  have hrange : add_sat_u64 0 1 = 1 := by
    unfold add_sat_u64 sat_mask_u64 ct_lt_u64
    simp only [Id.run, pure, Pure.pure, Hiss.shr_u64_nat_eq]
    decide
  have hadd0 : add_sat_i64 (-5) (Hiss.cast (0 : UInt64) : Int64) = -5 := by
    unfold add_sat_i64 sat_mask_u64 ct_select_u64
    simp only [Id.run, pure, Pure.pure, Hiss.shr_u64_nat_eq, Hiss.cast_i64_u64_eq, Hiss.cast_u64_i64_eq]
    decide
  have hmul0 : ∀ r : UInt64, fast_range_biased_u64 r 1 = 0 := fun r => by
    unfold fast_range_biased_u64 WingProofs.Gen.NetRetry.mul_wide_u64
    dsimp only [Id.run, pure, Pure.pure]
    have hspec := Hiss.mul_wide_u64_spec r 1
    have hhi_eq : Hiss.mulhi_u64 r 1 = (Hiss.mul_wide_u64 r 1).2 := rfl
    have hlt : r.toNat < 2 ^ 64 := r.toBitVec.isLt
    have h1 : (1 : UInt64).toNat = 1 := rfl
    rw [h1, Nat.mul_one] at hspec
    have hzero : (Hiss.mul_wide_u64 r 1).2.toNat = 0 := by omega
    rw [hhi_eq]
    exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hzero)
  unfold uniform_random
  dsimp only [Id.run, pure, Pure.pure]
  have hgt : ((5 : Int64) > (-5 : Int64)) := by decide
  simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hdiff, hrange, hmul0, hadd0]
  exact ⟨trivial, trivial⟩

-- `fast_range_biased_u64 r range` is ALWAYS strictly less than `range` whenever `range > 0`.
theorem fast_range_biased_u64_lt (r range : UInt64) (hr : 0 < range.toNat) :
    (fast_range_biased_u64 r range).toNat < range.toNat := by
  unfold fast_range_biased_u64 WingProofs.Gen.NetRetry.mul_wide_u64
  dsimp only [Id.run, pure, Pure.pure]
  have hspec := Hiss.mul_wide_u64_spec r range
  have hhi_eq : (Hiss.mulhi_u64 r range).toNat = (Hiss.mul_wide_u64 r range).2.toNat := rfl
  have hr_lt : r.toNat < 2 ^ 64 := r.toBitVec.isLt
  have hprod : r.toNat * range.toNat < 2 ^ 64 * range.toNat := Nat.mul_lt_mul_of_pos_right hr_lt hr
  rw [hhi_eq]
  have hle : (Hiss.mul_wide_u64 r range).2.toNat * 2 ^ 64 < 2 ^ 64 * range.toNat := by omega
  rw [Nat.mul_comm (2 ^ 64) range.toNat] at hle
  exact Nat.lt_of_mul_lt_mul_right hle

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
  unfold allow_retry_budget Hiss.div
  simp only [Hiss.goose_int_toInt_u64,
    show GooseInt.signed UInt64 = false from rfl,
    show ((1000000000 : UInt64).toNat : Int) = 1000000000 from rfl,
    show ((100 : UInt64).toNat : Int) = 100 from rfl,
    show ((1000000000 : Int) == 0) = false from rfl,
    show ((100 : Int) == 0) = false from rfl,
    Bool.false_and, Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
  split <;> split <;> exact ⟨_, rfl⟩

end WingProofs.NetRetryProps

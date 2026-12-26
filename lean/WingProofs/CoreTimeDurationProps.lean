-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreTimeDuration` (generated from core/time/duration.goose).
-- Covers nanosecond roundtrip, overflow-safe `abs` (including `DURATION_MIN_NANOS` saturation),
-- total-order laws for `compare`, totality of unit conversions, and `round` nonpos-step identity.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreTimeDuration

namespace WingProofs.CoreTimeDurationProps

open Hiss
open WingProofs.Gen.CoreTimeDuration

#guard as_nanos__Duration (nanos 12345) == 12345
#guard (abs (nanos DURATION_MIN_NANOS)).nanos == DURATION_MAX_NANOS
#guard (abs (nanos (-42))).nanos == 42
#guard compare__Duration__Duration (nanos (-5)) (nanos 5) == -1
#guard compare__Duration__Duration (nanos 5) (nanos 5) == 0
#guard compare__Duration__Duration (nanos 5) (nanos (-5)) == 1
#guard round (nanos 1500) (nanos 1000) == .ok (nanos 2000)
#guard round (nanos 1500) (nanos 0) == .ok (nanos 1500)

theorem nanos_as_nanos_roundtrip (n : Int64) (d : Duration) :
    as_nanos__Duration (nanos n) = n ∧ nanos (as_nanos__Duration d) = d := by
  cases d
  exact ⟨rfl, rfl⟩

-- Overflow-safe `abs`: ALWAYS non-negative, saturating `DURATION_MIN_NANOS` (-2^63) to `2^63 - 1`.
theorem abs_nonneg_and_min_saturates (d : Duration) :
    0 ≤ (abs d).nanos.toInt ∧
    (abs (nanos DURATION_MIN_NANOS)).nanos = DURATION_MAX_NANOS := by
  refine ⟨?_, by decide⟩
  have hlo := Hiss.int64_ge_neg d.nanos
  have hhi := Hiss.int64_toInt_lt d.nanos
  have hmin : DURATION_MIN_NANOS.toInt = -(2 ^ 63 : Int) := by decide
  have hmax : DURATION_MAX_NANOS.toInt = 2 ^ 63 - 1 := by decide
  unfold abs
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hm : d.nanos = DURATION_MIN_NANOS
  · simp [hm, hmax]
  · simp only [beq_false_of_ne hm, Bool.false_eq_true, ↓reduceIte]
    have hgt_min : -(2 ^ 63 : Int) < d.nanos.toInt := by
      have hne : d.nanos.toInt ≠ -(2 ^ 63 : Int) := fun he => hm (by
        apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
        change d.nanos.toInt = DURATION_MIN_NANOS.toInt; omega)
      omega
    by_cases hneg : d.nanos < 0
    · simp only [hneg, ↓reduceIte]
      have hneg_i : d.nanos.toInt < 0 := Int64.lt_iff_toInt_lt.mp hneg
      rw [Int64.toInt_neg]
      unfold Int.bmod; dsimp only
      have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
      rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      omega
    · simp only [hneg, ↓reduceIte]
      have hge0 : (0 : Int) ≤ d.nanos.toInt := Int64.le_iff_toInt_le.mp (Int64.not_lt.mp hneg)
      exact hge0

theorem abs_idempotent (d : Duration) :
    abs (abs d) = abs d := by
  have hnn := (abs_nonneg_and_min_saturates d).1
  have hmin : DURATION_MIN_NANOS.toInt = -(2 ^ 63 : Int) := by decide
  have hne_min : (abs d).nanos ≠ DURATION_MIN_NANOS := fun he => by
    have := congrArg Int64.toInt he; omega
  have hnot_neg : ¬((abs d).nanos < 0) := fun hlt => by
    have := Int64.lt_iff_toInt_lt.mp hlt
    have h0 : (0 : Int64).toInt = 0 := rfl; omega
  generalize abs d = x at hne_min hnot_neg ⊢
  cases x with
  | mk nanos =>
    unfold abs
    simp only [Id.run, pure, Pure.pure, beq_false_of_ne hne_min, Bool.false_eq_true,
      ↓reduceIte, hnot_neg]

theorem is_zero_and_is_negative_disjoint (d : Duration) :
    ¬(is_zero__Duration d = true ∧ is_negative d = true) := by
  unfold is_zero__Duration is_negative
  dsimp only [Id.run, pure, Pure.pure]
  simp only [beq_iff_eq, decide_eq_true_eq]
  rintro ⟨hz, hneg⟩
  rw [hz] at hneg
  exact absurd hneg (by decide)

-- Strict total order laws for `compare__Duration__Duration`.
theorem compare_trichotomy (a b : Duration) :
    (compare__Duration__Duration a b = -1 ↔ a.nanos < b.nanos) ∧
    (compare__Duration__Duration a b = 0 ↔ a.nanos = b.nanos) ∧
    (compare__Duration__Duration a b = 1 ↔ b.nanos < a.nanos) := by
  unfold WingProofs.Gen.CoreTimeDuration.compare__Duration__Duration
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hlt : a.nanos < b.nanos
  · have hnotgt : ¬(a.nanos > b.nanos) := Int64.not_lt.mpr (Int64.le_of_lt hlt)
    have hne : a.nanos ≠ b.nanos := fun h => by rw [h] at hlt; exact Int64.lt_irrefl hlt
    simp [hlt, hnotgt, hne]
  · by_cases hgt : a.nanos > b.nanos
    · have hne : a.nanos ≠ b.nanos := fun h => by rw [h] at hgt; exact Int64.lt_irrefl hgt
      simp [hlt, hgt, hne]
    · have heq : a.nanos = b.nanos :=
        Int64.le_antisymm (Int64.not_lt.mp hgt) (Int64.not_lt.mp hlt)
      simp [heq]

theorem compare_refl (d : Duration) : compare__Duration__Duration d d = 0 :=
  (compare_trichotomy d d).2.1.mpr rfl

theorem compare_antisymm (a b : Duration) :
    compare__Duration__Duration a b = -(compare__Duration__Duration b a) := by
  by_cases hlt : a.nanos < b.nanos
  · rw [(compare_trichotomy a b).1.mpr hlt, (compare_trichotomy b a).2.2.mpr hlt]
  · by_cases hgt : b.nanos < a.nanos
    · rw [(compare_trichotomy a b).2.2.mpr hgt, (compare_trichotomy b a).1.mpr hgt]; decide
    · have heq : a.nanos = b.nanos :=
        Int64.le_antisymm (Int64.not_lt.mp hgt) (Int64.not_lt.mp hlt)
      rw [(compare_trichotomy a b).2.1.mpr heq, (compare_trichotomy b a).2.1.mpr heq.symm]; decide

-- Unit projections are total (never divide by zero or overflow `INT64_MIN / -1`).
theorem unit_projections_total (d : Duration) :
    (∃ v, as_micros d = .ok v) ∧
    (∃ v, as_millis d = .ok v) ∧
    (∃ v, as_secs d = .ok v) := by
  refine ⟨?_, ?_, ?_⟩
  · unfold as_micros Hiss.div; simp [MICROSECOND, NANOSECOND]
  · unfold as_millis Hiss.div; simp [MILLISECOND, MICROSECOND, NANOSECOND]
  · unfold as_secs Hiss.div; simp [SECOND, MILLISECOND, MICROSECOND, NANOSECOND]

theorem round_nonpos_step_noop (d step : Duration) (h : step.nanos ≤ 0) :
    round d step = .ok d := by
  unfold round
  simp [h, pure, Except.pure]

end WingProofs.CoreTimeDurationProps

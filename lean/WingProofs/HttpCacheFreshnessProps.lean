-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.HttpCacheFreshness`
-- (translated from goose-wing/http/cache/freshness.goose, RFC 9111 §4.2.3).
import Hiss
import WingProofs.Gen.HttpCacheFreshness

namespace WingProofs.HttpCacheFreshnessProps

open Hiss
open WingProofs.Gen.HttpCacheFreshness

theorem new_cache_timestamps_sets_fields (req resp now : Int64) :
    let ts := new_cache_timestamps req resp now
    ts.request_sec = req ∧ ts.response_sec = resp ∧ ts.now_sec = now ∧
    ts.clock_available = true ∧ ts.has_monotonic = false := by
  unfold new_cache_timestamps
  simp [Id.run, pure, Pure.pure]

theorem with_monotonic_enables_flag (ts : CacheTimestamps) (req resp now : UInt64) :
    let ts' := with_monotonic ts req resp now
    ts'.has_monotonic = true ∧
    ts'.request_mono_ns = req ∧
    ts'.response_mono_ns = resp ∧
    ts'.now_mono_ns = now := by
  unfold with_monotonic
  simp [Id.run, pure, Pure.pure]

private theorem max_zero_i64_nonneg (a : Int64) :
    0 ≤ (Hiss.max 0 a).toInt := by
  unfold Hiss.max
  by_cases h : (0 : Int64) < a
  · simp only [h, ite_true]
    have := Int64.lt_iff_toInt_lt.mp h
    have h0 : (0 : Int64).toInt = 0 := rfl; omega
  · simp only [h, ite_false]; decide

/-- RFC 9111 §4.2.3: `apparent_age = max(0, response_time - date_value)` is ALWAYS non-negative. -/
theorem compute_apparent_age_nonneg (resp_sec date_sec : Int64) :
    0 ≤ (compute_apparent_age resp_sec date_sec).toInt := by
  unfold compute_apparent_age
  simp only [Id.run, pure, Pure.pure]
  exact max_zero_i64_nonneg _

theorem compute_apparent_age_vectors :
    compute_apparent_age 1000 900 = 100 ∧
    compute_apparent_age 900 1000 = 0 ∧
    compute_apparent_age 1000 1000 = 0 := by
  decide

/-- RFC 9111 §4.2.3: `corrected_initial_age = max(apparent_age, corrected_age_value)` is ALWAYS
`>= apparent_age` and `>= add_sat_i64 age_hdr response_delay`. -/
theorem compute_corrected_initial_age_ge_both (apparent age_hdr delay : Int64) :
    apparent.toInt ≤ (compute_corrected_initial_age apparent age_hdr delay).toInt ∧
    (add_sat_i64 age_hdr delay).toInt ≤ (compute_corrected_initial_age apparent age_hdr delay).toInt := by
  unfold compute_corrected_initial_age Hiss.max
  simp only [Id.run, pure, Pure.pure]
  by_cases h : apparent < add_sat_i64 age_hdr delay
  · have hlt := Int64.lt_iff_toInt_lt.mp h
    simp only [h, ite_true]; omega
  · have hge := mt Int64.lt_iff_toInt_lt.mpr h
    simp only [h, ite_false]; omega

theorem compute_corrected_initial_age_nonneg (apparent age_hdr delay : Int64)
    (happ : 0 ≤ apparent.toInt) :
    0 ≤ (compute_corrected_initial_age apparent age_hdr delay).toInt := by
  have hge := (compute_corrected_initial_age_ge_both apparent age_hdr delay).1
  omega

end WingProofs.HttpCacheFreshnessProps

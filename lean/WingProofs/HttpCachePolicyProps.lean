-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.HttpCachePolicy`
-- (translated from goose-wing/http/cache/internal.goose, RFC 9110 §14.1.2, RFC 9111 §5.2, RFC 5861).
import Hiss
import WingProofs.Gen.HttpCachePolicy

namespace WingProofs.HttpCachePolicyProps

open Hiss
open WingProofs.Gen.HttpCachePolicy

theorem is_valid_cache_host_header_empty_false :
    is_valid_cache_host_header #[] = false := by
  decide

theorem is_valid_cache_host_header_vectors :
    is_valid_cache_host_header "example.com:443".toUTF8.data = true ∧
    is_valid_cache_host_header "bad/host".toUTF8.data = false ∧
    is_valid_cache_host_header "user@host".toUTF8.data = false ∧
    is_valid_cache_host_header "host\r\n".toUTF8.data = false := by
  decide

/-- RFC 9110 §14.1.2: suffix byte-range evaluation returns only `{200, 206, 416}`,
and returns `416` whenever `total_len <= 0` on a valid suffix length. -/
theorem evaluate_suffix_byte_range_status_domain (end_str : Array UInt8) (total_len : Int64) :
    let (st, _, _) := evaluate_suffix_byte_range end_str total_len
    st = 200 ∨ st = 206 ∨ st = 416 := by
  unfold evaluate_suffix_byte_range
  simp only [Id.run, pure, Pure.pure]
  split
  · exact Or.inl rfl
  · split
    · exact Or.inr (Or.inr rfl)
    · exact Or.inr (Or.inl rfl)

theorem evaluate_suffix_byte_range_vectors :
    evaluate_suffix_byte_range "500".toUTF8.data 1000 = (206, 500, 999) ∧
    evaluate_suffix_byte_range "2000".toUTF8.data 1000 = (206, 0, 999) ∧
    evaluate_suffix_byte_range "0".toUTF8.data 1000 = (416, 0, 0) ∧
    evaluate_suffix_byte_range "500".toUTF8.data 0 = (416, 0, 0) ∧
    evaluate_suffix_byte_range "abc".toUTF8.data 1000 = (200, 0, 0) := by
  decide

/-- RFC 9111 §5.2.2: `must-revalidate`, shared `proxy-revalidate`, shared `s-maxage`,
and `security_zeroed` ALL block stale serving (`max-stale`, `stale-while-revalidate`, `stale-if-error`). -/
theorem is_max_stale_blocked_iff (resp_cc : CacheControl) (policy : FreshnessPolicy) :
    is_max_stale_blocked resp_cc policy = true ↔
      is_must_revalidate resp_cc = true ∨
      (policy.shared = true ∧ is_proxy_revalidate resp_cc = true) ∨
      (policy.shared = true ∧ has_s_maxage resp_cc = true) ∨
      policy.security_zeroed = true := by
  unfold is_max_stale_blocked
  simp only [Id.run, pure, Pure.pure]
  cases hmr : is_must_revalidate resp_cc <;>
  cases hsh : policy.shared <;>
  cases hpr : is_proxy_revalidate resp_cc <;>
  cases hsm : has_s_maxage resp_cc <;>
  cases hsz : policy.security_zeroed <;>
  simp

theorem evaluate_stale_allowance_blocked_always_false
    (resp_cc req_cc : CacheControl) (age life : Int64) (pol : FreshnessPolicy) (swr0 : Bool)
    (hblk : is_max_stale_blocked resp_cc pol = true) :
    evaluate_stale_allowance resp_cc req_cc age life pol swr0 = (false, false) := by
  unfold evaluate_stale_allowance
  simp [Id.run, pure, Pure.pure, hblk]

theorem evaluate_stale_allowance_fresh_returns_false
    (resp_cc req_cc : CacheControl) (age life : Int64) (pol : FreshnessPolicy) (swr0 : Bool)
    (hfresh : age < life) :
    evaluate_stale_allowance resp_cc req_cc age life pol swr0 = (false, false) := by
  unfold evaluate_stale_allowance
  have hnotge : ¬(age ≥ life) := fun h => by
    have := Int64.le_iff_toInt_le.mp h
    have := Int64.lt_iff_toInt_lt.mp hfresh; omega
  simp only [Id.run, pure, Pure.pure]
  split
  · rfl
  · simp [hnotge]

theorem evaluate_stale_allowance_swr_implies_allowed
    (resp_cc req_cc : CacheControl) (age life : Int64) (pol : FreshnessPolicy) (swr0 : Bool) :
    (evaluate_stale_allowance resp_cc req_cc age life pol swr0).2 = true →
    (evaluate_stale_allowance resp_cc req_cc age life pol swr0).1 = true := by
  unfold evaluate_stale_allowance
  simp only [Id.run, pure, Pure.pure]
  split
  · intro h; cases h
  · split
    · intro h; cases h
    · split
      · split
        · intro h; cases h
        · split
          · split
            · intro _; rfl
            · intro h; cases h
          · intro h; cases h
      · split
        · split
          · intro _; rfl
          · intro h; cases h
        · intro h; cases h

theorem evaluate_stale_if_error_blocked_always_false
    (resp_cc req_cc : CacheControl) (age life : Int64) (pol : FreshnessPolicy)
    (hblk : is_max_stale_blocked resp_cc pol = true) :
    evaluate_stale_if_error resp_cc req_cc age life pol = false := by
  unfold evaluate_stale_if_error
  simp [Id.run, pure, Pure.pure, hblk]

theorem evaluate_stale_if_error_fresh_always_false
    (resp_cc req_cc : CacheControl) (age life : Int64) (pol : FreshnessPolicy)
    (hfresh : age < life) :
    evaluate_stale_if_error resp_cc req_cc age life pol = false := by
  unfold evaluate_stale_if_error
  have hnotge : ¬(age ≥ life) := fun h => by
    have := Int64.le_iff_toInt_le.mp h
    have := Int64.lt_iff_toInt_lt.mp hfresh; omega
  simp only [Id.run, pure, Pure.pure]
  split
  · rfl
  · simp [hnotge]

end WingProofs.HttpCachePolicyProps

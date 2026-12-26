-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.ProxyStreamRelay

namespace WingProofs.ProxyStreamRelayProps

open WingProofs.Gen.ProxyStreamRelay

theorem is_lws_iff (b : UInt8) :
    is_lws b = true ↔ b = 32 ∨ b = 9 := by
  unfold is_lws
  simp [Id.run, pure, Pure.pure]

theorem ascii_to_lower_upper (b : UInt8) (hlo : 65 ≤ b.toNat) (hhi : b.toNat ≤ 90) :
    (ascii_to_lower b).toNat = b.toNat + 32 := by
  unfold ascii_to_lower
  simp only [Id.run, pure, Pure.pure]
  have h65 : (65 : UInt8).toNat = 65 := rfl
  have h90 : (90 : UInt8).toNat = 90 := rfl
  have h32 : (32 : UInt8).toNat = 32 := rfl
  have h1 : b ≥ 65 := by rw [ge_iff_le, UInt8.le_iff_toNat_le, h65]; exact hlo
  have h2 : b ≤ 90 := by rw [UInt8.le_iff_toNat_le, h90]; exact hhi
  simp only [h1, h2, decide_true, Bool.and_self, ite_true]
  have hadd : (b + 32).toNat = (b.toNat + (32 : UInt8).toNat) % 256 := UInt8.toNat_add b 32
  rw [h32] at hadd
  omega

theorem ascii_to_lower_non_upper (b : UInt8) (h : b.toNat < 65 ∨ 90 < b.toNat) :
    ascii_to_lower b = b := by
  unfold ascii_to_lower
  simp only [Id.run, pure, Pure.pure]
  have h65 : (65 : UInt8).toNat = 65 := rfl
  have h90 : (90 : UInt8).toNat = 90 := rfl
  have hcond : ((b ≥ 65) && (b ≤ 90)) = false := by
    cases h with
    | inl hlt =>
      have : ¬(b ≥ 65) := by rw [ge_iff_le, UInt8.le_iff_toNat_le, h65]; omega
      simp [this]
    | inr hgt =>
      have : ¬(b ≤ 90) := by rw [UInt8.le_iff_toNat_le, h90]; omega
      simp [this]
  simp only [hcond, Bool.false_eq_true, ite_false]

theorem ascii_to_lower_idempotent (b : UInt8) :
    ascii_to_lower (ascii_to_lower b) = ascii_to_lower b := by
  by_cases h : 65 ≤ b.toNat ∧ b.toNat ≤ 90
  · have hval := ascii_to_lower_upper b h.1 h.2
    exact ascii_to_lower_non_upper (ascii_to_lower b) (Or.inr (by omega))
  · have hdisj : b.toNat < 65 ∨ 90 < b.toNat := by omega
    rw [ascii_to_lower_non_upper b hdisj]
    exact ascii_to_lower_non_upper b hdisj

theorem is_interim_1xx_status_iff (sc : Int32) :
    is_interim_1xx_status sc = true ↔
      (100 ≤ sc.toInt ∧ sc.toInt < 200 ∧ sc ≠ STATUS_SWITCHING_PROTOCOLS) := by
  unfold is_interim_1xx_status STATUS_CONTINUE STATUS_OK STATUS_SWITCHING_PROTOCOLS
  simp only [Id.run, pure, Pure.pure, Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne,
    ge_iff_le, Int32.le_iff_toInt_le, Int32.lt_iff_toInt_lt]
  have h100 : (100 : Int32).toInt = 100 := rfl
  have h200 : (200 : Int32).toInt = 200 := rfl
  rw [h100, h200]
  exact ⟨fun ⟨⟨a, b⟩, c⟩ => ⟨a, b, c⟩, fun ⟨a, b, c⟩ => ⟨⟨a, b⟩, c⟩⟩

theorem is_interim_1xx_excludes_101 :
    is_interim_1xx_status 101 = false := by
  decide

theorem is_interim_1xx_accepts_100_102_103 :
    is_interim_1xx_status 100 = true ∧
    is_interim_1xx_status 102 = true ∧
    is_interim_1xx_status 103 = true := by
  decide

theorem is_interim_1xx_rejects_200_and_below_100 (sc : Int32)
    (h : sc.toInt < 100 ∨ 200 ≤ sc.toInt) :
    is_interim_1xx_status sc = false := by
  cases hres : is_interim_1xx_status sc
  · rfl
  · exfalso
    have hspec := (is_interim_1xx_status_iff sc).mp hres
    omega

theorem trim_lws_start_empty :
    trim_lws_start #[] = .ok #[] := by
  decide

theorem read_le_u64_neg_offset_zero (data : Array UInt8) (offset : Int64) (hneg : offset.toInt < 0) :
    read_le_u64 data offset = .ok 0 := by
  unfold read_le_u64
  have hnot : ¬(offset ≥ 0) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le]
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [h0]; omega
  simp [hnot, pure, Except.pure]

private theorem u64_div_10_ok (a : UInt64) :
    ∃ q, Hiss.div a 10 = .ok q := by
  refine ⟨_, Hiss.div_of_ne_zero_uint a 10 rfl (by decide)⟩

private theorem u64_div_1e9_ok (a : UInt64) :
    ∃ q, Hiss.div a 1000000000 = .ok q := by
  refine ⟨_, Hiss.div_of_ne_zero_uint a 1000000000 rfl (by decide)⟩

private theorem u64_emod_1e9_ok (a : UInt64) :
    ∃ r, Hiss.emod a 1000000000 = .ok r := by
  refine ⟨_, Hiss.emod_of_ne_zero_uint a 1000000000 (by decide)⟩

theorem calc_rate_limited_cap_unlimited (total_sent elapsed_ns : UInt64) (slice_len : Int64) :
    calc_rate_limited_cap_for_elapsed total_sent 0 elapsed_ns slice_len = .ok slice_len := by
  unfold calc_rate_limited_cap_for_elapsed
  simp [pure, Except.pure]

theorem calc_rate_limited_cap_never_errors
    (total_sent limit_rate_bps elapsed_ns : UInt64) (slice_len : Int64) :
    ∃ cap, calc_rate_limited_cap_for_elapsed total_sent limit_rate_bps elapsed_ns slice_len = .ok cap := by
  unfold calc_rate_limited_cap_for_elapsed
  by_cases hrate : limit_rate_bps > 0
  · simp only [hrate, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
    rcases u64_div_10_ok limit_rate_bps with ⟨q1, hq1⟩; rw [hq1]; dsimp only [bind, Except.bind]
    rcases u64_div_1e9_ok (Hiss.max elapsed_ns 1) with ⟨q2, hq2⟩; rw [hq2]; dsimp only [bind, Except.bind]
    rcases u64_emod_1e9_ok (Hiss.max elapsed_ns 1) with ⟨r2, hr2⟩; rw [hr2]; dsimp only [bind, Except.bind]
    rcases u64_div_1e9_ok limit_rate_bps with ⟨q3, hq3⟩; rw [hq3]; dsimp only [bind, Except.bind]
    rcases u64_emod_1e9_ok limit_rate_bps with ⟨r3, hr3⟩; rw [hr3]; dsimp only [bind, Except.bind]
    rcases u64_div_1e9_ok (mul_sat_u64 r2 r3) with ⟨q4, hq4⟩; rw [hq4]; dsimp only [bind, Except.bind, pure, Except.pure]
    split
    · exact ⟨0, rfl⟩
    · exact ⟨_, rfl⟩
  · simp only [hrate, decide_false, Bool.not_false, ite_true, pure, Except.pure]
    exact ⟨slice_len, rfl⟩

private theorem cast_u64_small_to_i64_toInt (x : UInt64) (hx : x.toNat ≤ 0x7FFFFFFF) :
    (Hiss.cast x : Int64).toInt = (x.toNat : Int) := by
  rw [Hiss.cast_u64_i64_eq, Int64.toInt, BitVec.toInt_eq_toNat_bmod]
  change Int.bmod (x.toNat : Int) (2 ^ 64) = (x.toNat : Int)
  rw [Int.bmod_eq_of_le (by omega) (by omega)]

private theorem min_i64_bounds (a b : Int64) (ha : 0 ≤ a.toInt) (hb0 : 0 ≤ b.toInt)
    (hb1 : b.toInt ≤ 0x7FFFFFFF) :
    0 ≤ (Hiss.min a b).toInt ∧ (Hiss.min a b).toInt ≤ a.toInt ∧ (Hiss.min a b).toInt ≤ 0x7FFFFFFF := by
  unfold Hiss.min
  by_cases hlt : b < a
  · simp only [hlt, ite_true]
    have := Int64.lt_iff_toInt_lt.mp hlt
    omega
  · simp only [hlt, ite_false]
    have := mt Int64.lt_iff_toInt_lt.mpr hlt
    omega

private theorem min_budget_cast_bounds (budget : UInt64) (slice_len : Int64)
    (hsl : 0 ≤ slice_len.toInt) :
    let cap := Hiss.min slice_len (Hiss.cast (Hiss.min budget 0x7FFFFFFF) : Int64)
    0 ≤ cap.toInt ∧ cap.toInt ≤ slice_len.toInt ∧ cap.toInt ≤ 0x7FFFFFFF := by
  have hmin_le : (Hiss.min budget 0x7FFFFFFF).toNat ≤ 0x7FFFFFFF := by
    unfold Hiss.min
    by_cases hlt : (0x7FFFFFFF : UInt64) < budget
    · simp only [hlt, ite_true]; decide
    · simp only [hlt, ite_false]
      have := mt UInt64.lt_iff_toNat_lt.mpr hlt
      change ¬(2147483647 < budget.toNat) at this
      omega
  have hcast : (Hiss.cast (Hiss.min budget 0x7FFFFFFF) : Int64).toInt =
      ((Hiss.min budget 0x7FFFFFFF).toNat : Int) :=
    cast_u64_small_to_i64_toInt _ hmin_le
  exact min_i64_bounds slice_len _ hsl (by omega) (by omega)

theorem calc_rate_limited_cap_bounds
    (total_sent limit_rate_bps elapsed_ns : UInt64) (slice_len : Int64)
    (hrate : limit_rate_bps > 0) (hsl : 0 ≤ slice_len.toInt) :
    ∃ cap, calc_rate_limited_cap_for_elapsed total_sent limit_rate_bps elapsed_ns slice_len = .ok cap ∧
      0 ≤ cap.toInt ∧ cap.toInt ≤ slice_len.toInt ∧ cap.toInt ≤ 0x7FFFFFFF := by
  unfold calc_rate_limited_cap_for_elapsed
  simp only [hrate, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
  rcases u64_div_10_ok limit_rate_bps with ⟨q1, hq1⟩; rw [hq1]; dsimp only [bind, Except.bind]
  rcases u64_div_1e9_ok (Hiss.max elapsed_ns 1) with ⟨q2, hq2⟩; rw [hq2]; dsimp only [bind, Except.bind]
  rcases u64_emod_1e9_ok (Hiss.max elapsed_ns 1) with ⟨r2, hr2⟩; rw [hr2]; dsimp only [bind, Except.bind]
  rcases u64_div_1e9_ok limit_rate_bps with ⟨q3, hq3⟩; rw [hq3]; dsimp only [bind, Except.bind]
  rcases u64_emod_1e9_ok limit_rate_bps with ⟨r3, hr3⟩; rw [hr3]; dsimp only [bind, Except.bind]
  rcases u64_div_1e9_ok (mul_sat_u64 r2 r3) with ⟨q4, hq4⟩; rw [hq4]; dsimp only [bind, Except.bind, pure, Except.pure]
  split
  · refine ⟨0, rfl, ?_, hsl, ?_⟩
    · decide
    · decide
  · refine ⟨_, rfl, ?_⟩
    exact min_budget_cast_bounds _ slice_len hsl

theorem calc_rate_limited_cap_max_sent_zero
    (limit_rate_bps elapsed_ns : UInt64) (slice_len : Int64)
    (hrate : limit_rate_bps > 0) :
    calc_rate_limited_cap_for_elapsed 0xFFFFFFFFFFFFFFFF limit_rate_bps elapsed_ns slice_len = .ok 0 := by
  unfold calc_rate_limited_cap_for_elapsed
  simp only [hrate, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
  rcases u64_div_10_ok limit_rate_bps with ⟨q1, hq1⟩; rw [hq1]; dsimp only [bind, Except.bind]
  rcases u64_div_1e9_ok (Hiss.max elapsed_ns 1) with ⟨q2, hq2⟩; rw [hq2]; dsimp only [bind, Except.bind]
  rcases u64_emod_1e9_ok (Hiss.max elapsed_ns 1) with ⟨r2, hr2⟩; rw [hr2]; dsimp only [bind, Except.bind]
  rcases u64_div_1e9_ok limit_rate_bps with ⟨q3, hq3⟩; rw [hq3]; dsimp only [bind, Except.bind]
  rcases u64_emod_1e9_ok limit_rate_bps with ⟨r3, hr3⟩; rw [hr3]; dsimp only [bind, Except.bind]
  rcases u64_div_1e9_ok (mul_sat_u64 r2 r3) with ⟨q4, hq4⟩; rw [hq4]; dsimp only [bind, Except.bind, pure, Except.pure]
  have hnotlt : ∀ allowed : UInt64, ¬((0xFFFFFFFFFFFFFFFF : UInt64) < allowed) := by
    intro allowed
    rw [UInt64.lt_iff_toNat_lt]
    have hlt : allowed.toNat < 2 ^ 64 := allowed.toBitVec.isLt
    change ¬(18446744073709551615 < allowed.toNat)
    omega
  simp only [hnotlt, decide_false, Bool.not_false, ite_true]

end WingProofs.ProxyStreamRelayProps

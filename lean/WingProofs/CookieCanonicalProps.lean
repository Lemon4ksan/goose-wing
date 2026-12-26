-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.CookieCanonical

namespace WingProofs.CookieCanonicalProps

open WingProofs.Gen.CookieCanonical

theorem is_expired_session_cookie_never_expires (c : CanonicalCookie) (now_us : Int64)
    (hsess : c.persistent = false) :
    is_expired c now_us = false := by
  unfold is_expired
  simp [hsess, Id.run, pure, Pure.pure]

theorem is_expired_iff (c : CanonicalCookie) (now_us : Int64) :
    is_expired c now_us = true ↔
      c.persistent = true ∧ (c.expires_utc ≤ 0 ∨ c.expires_utc ≤ now_us) := by
  unfold is_expired
  cases c.persistent
  · simp [Id.run, pure, Pure.pure]
  · simp only [Id.run, pure, Pure.pure, Bool.not_true, Bool.false_eq_true, ite_false, true_and]
    by_cases h0 : c.expires_utc ≤ 0
    · simp [h0]
    · simp [h0]

theorem is_expired_monotonic_in_time (c : CanonicalCookie) (t1 t2 : Int64)
    (hle : t1 ≤ t2) (hexp : is_expired c t1 = true) :
    is_expired c t2 = true := by
  rw [is_expired_iff] at hexp ⊢
  refine ⟨hexp.1, ?_⟩
  rcases hexp.2 with h0 | h1
  · exact Or.inl h0
  · right
    rw [Int64.le_iff_toInt_le] at h1 hle ⊢
    omega

theorem payload_size_empty_zero (c : CanonicalCookie)
    (hn : c.name = #[]) (hv : c.value = #[]) :
    payload_size c = 0 := by
  unfold payload_size
  rw [hn, hv]
  decide

theorem path_match_rfc6265_vectors :
    path_match #[47, 97] #[47, 97] = .ok true ∧
    path_match #[47, 97, 47, 98] #[47, 97] = .ok true ∧
    path_match #[47, 97, 98] #[47, 97] = .ok false ∧
    path_match #[47, 97, 47, 98] #[47, 97, 47] = .ok true ∧
    path_match #[47, 120] #[47] = .ok true ∧
    path_match #[] #[] = .ok true ∧
    path_match #[47, 98] #[47, 97] = .ok false := by
  decide

private theorem equal_short_slash_refl : equal_short #[47] #[47] = .ok true := by decide
private theorem ends_with_slash_refl : ends_with #[47] #[47] = .ok true := by decide

theorem path_match_root_matches_slash_prefixed (req : Array UInt8)
    (hpos : 0 < req.size) (hlen : req.size < 2 ^ 63) (h0 : req[0] = 47) :
    path_match req #[47] = .ok true := by
  unfold path_match strip_prefix starts_with
  have hne0 : (Hiss.len req == 0) = false := by
    apply beq_false_of_ne; intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt req hlen] at h1
    have hc0 : (0 : Int64).toInt = 0 := rfl; rw [hc0] at h1; omega
  have hge1 : Hiss.len req ≥ 1 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt req hlen]
    have hc1 : (1 : Int64).toInt = 1 := rfl; rw [hc1]; omega
  have hslice1 : Hiss.slice req 0 1 = .ok #[47] := by
    rw [Hiss.slice_of_bounds req 0 1 (by decide) (by decide) (by change 1 ≤ req.size; omega)]
    congr 1
    apply Array.ext
    · simp only [Array.size_extract]; change min 1 req.size - 0 = 1; omega
    · intro i hi1 hi2
      have hi0 : i = 0 := by simp at hi2; omega
      subst hi0; simp [h0]
  have hslicerest : Hiss.slice req 1 (Hiss.len req) = .ok (req.extract 1 req.size) := by
    unfold Hiss.slice
    have hc1 : (1 : Int64).toInt = 1 := rfl
    have hli : (Hiss.len req).toInt = (req.size : Int) := Hiss.int64_len_toInt req hlen
    have h1le : (1 : Int) ≤ (req.size : Int) := by omega
    simp [hc1, hli, h1le]
  have hlen47 : Hiss.len (#[47] : Array UInt8) = 1 := rfl
  have h1le32 : (1 : Int64) ≤ 32 := by decide
  have h1ge0 : (1 : Int64) ≥ 0 := by decide
  simp only [hne0, Bool.false_eq_true, ite_false, hlen47,
    show ((1 : Int64) == 0) = false from rfl, hge1, decide_true, Bool.not_true, h1le32, ite_true,
    hslice1, equal_short_slash_refl, Hiss.bind_ok, h1ge0, Bool.and_self, hslicerest, pure,
    Except.pure]
  cases (Hiss.len (req.extract 1 req.size) == 0)
  · simp only [Bool.false_eq_true, ite_false, ends_with_slash_refl, Hiss.bind_ok, ite_true]
  · simp only [ite_true]

theorem matches_path_eq_path_match (c : CanonicalCookie) (req : Array UInt8)
    (hlen : c.path.size < 2 ^ 63) :
    matches_path c req = path_match req c.path := by
  unfold matches_path
  have hslice : Hiss.slice c.path 0 (Hiss.len c.path) = .ok c.path := by
    unfold Hiss.slice
    have h0i : (0 : Int64).toInt = 0 := rfl
    have hli : (Hiss.len c.path).toInt = (c.path.size : Int) := Hiss.int64_len_toInt c.path hlen
    simp [h0i, hli]
  simp [hslice, Hiss.bind_ok]

end WingProofs.CookieCanonicalProps

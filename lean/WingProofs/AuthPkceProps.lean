-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.AuthPkce

/-!
Pure-kernel formal proofs for `auth/pkce.goose` (`WingProofs.Gen.AuthPkce`).

Proves RFC 7636 §4.1 PKCE `code_verifier` validation invariants:
- `is_uri_unreserved` is total across all 256 `UInt8` bytes and matches the exact RFC 3986 §2.3
  unreserved alphabet `[A-Za-z0-9._~-]` (66 characters).
- `is_uri_unreserved_bytes` is total and holds iff every byte in the slice is unreserved.
- `is_valid_code_verifier` is total and holds iff `43 ≤ len ≤ 128` AND every byte is unreserved.
-/

namespace WingProofs.AuthPkceProps

open Hiss
open WingProofs.Gen.AuthPkce

private def isUnreservedSpec (b : UInt8) : Bool :=
  ((97 ≤ b.toNat) && (b.toNat ≤ 122)) ||
  ((65 ≤ b.toNat) && (b.toNat ≤ 90)) ||
  ((48 ≤ b.toNat) && (b.toNat ≤ 57)) ||
  (b == 45) || (b == 46) || (b == 95) || (b == 126)

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- `is_uri_unreserved` never traps and equals the exact RFC 3986 §2.3 unreserved byte set
-- `[A-Za-z0-9._~-]` across all 256 byte values.
set_option maxRecDepth 2048 in
theorem is_uri_unreserved_exact (b : UInt8) :
    is_uri_unreserved b = .ok (isUnreservedSpec b) := by
  have h := u8_forall_fin (fun x => decide (is_uri_unreserved x = .ok (isUnreservedSpec x))) (by decide) b
  exact decide_eq_true_eq.mp h

private theorem is_uri_unreserved_list_exact (l : List UInt8) :
    (do
      for b in l do
        if !((← is_uri_unreserved b)) then
          return false
      return true : Res Bool) =
    .ok (decide (∀ b ∈ l, isUnreservedSpec b = true)) := by
  induction l with
  | nil => simp [List.forIn_nil, bind, Except.bind, pure, Except.pure]
  | cons x xs ih =>
    cases hx : isUnreservedSpec x
    · have hnot : ¬(∀ b ∈ x :: xs, isUnreservedSpec b = true) := by
        intro hall; have := hall x (List.mem_cons_self ..); rw [hx] at this; exact Bool.noConfusion this
      simp only [List.forIn_cons, is_uri_unreserved_exact x, hx, Bool.not_false, ↓reduceIte,
        bind, Except.bind, pure, Except.pure, decide_eq_false hnot]
    · have heq : (∀ b ∈ x :: xs, isUnreservedSpec b = true) ↔ (∀ b ∈ xs, isUnreservedSpec b = true) := by
        constructor
        · intro hall b hb; exact hall b (List.mem_cons_of_mem x hb)
        · intro hall b hb; rcases List.mem_cons.mp hb with rfl | hmem
          · exact hx
          · exact hall b hmem
      have hstep :
          (do
            for b in x :: xs do
              if !((← is_uri_unreserved b)) then
                return false
            return true : Res Bool) =
          (do
            for b in xs do
              if !((← is_uri_unreserved b)) then
                return false
            return true : Res Bool) := by
        simp only [List.forIn_cons, is_uri_unreserved_exact x, hx, Bool.not_true,
          Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
      rw [hstep, ih]
      congr 1
      by_cases hxs : ∀ b ∈ xs, isUnreservedSpec b = true
      · exact (decide_eq_true hxs).trans (decide_eq_true (heq.mpr hxs)).symm
      · exact (decide_eq_false hxs).trans (decide_eq_false (fun h => hxs (heq.mp h))).symm

-- `is_uri_unreserved_bytes` is total and holds iff every byte belongs to `[A-Za-z0-9._~-]`.
theorem is_uri_unreserved_bytes_exact (s : Array UInt8) :
    is_uri_unreserved_bytes s = .ok (decide (∀ b ∈ s.toList, isUnreservedSpec b = true)) := by
  unfold is_uri_unreserved_bytes
  rw [← Array.forIn_toList (m := Res)]
  exact is_uri_unreserved_list_exact s.toList

-- Exact RFC 7636 §4.1 PKCE `code_verifier` specification: total and returns `.ok true` iff
-- `43 ≤ v.size ≤ 128` and every byte is in `[A-Za-z0-9._~-]`.
theorem is_valid_code_verifier_exact (v : Array UInt8) (hsz : v.size < 2 ^ 63) :
    is_valid_code_verifier v =
      .ok (decide (43 ≤ v.size ∧ v.size ≤ 128 ∧ ∀ b ∈ v.toList, isUnreservedSpec b = true)) := by
  unfold is_valid_code_verifier
  have hlen : (Hiss.len v).toInt = (v.size : Int) := Hiss.int64_len_toInt v hsz
  have h43 : (PKCE_MIN_VERIFIER_LEN).toInt = 43 := rfl
  have h128 : (PKCE_MAX_VERIFIER_LEN).toInt = 128 := rfl
  by_cases hbounds : 43 ≤ v.size ∧ v.size ≤ 128
  · have hok : (decide (Hiss.len v ≥ PKCE_MIN_VERIFIER_LEN) &&
        decide (Hiss.len v ≤ PKCE_MAX_VERIFIER_LEN)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.le_iff_toInt_le.mpr (by omega), Int64.le_iff_toInt_le.mpr (by omega)⟩
    simp only [hok, Bool.not_true, Bool.false_eq_true, ↓reduceIte, is_uri_unreserved_bytes_exact]
    congr 1
    by_cases hall : ∀ b ∈ v.toList, isUnreservedSpec b = true
    · exact (decide_eq_true hall).trans (decide_eq_true ⟨hbounds.1, hbounds.2, hall⟩).symm
    · exact (decide_eq_false hall).trans (decide_eq_false (fun h => hall h.2.2)).symm
  · have hnot : (decide (Hiss.len v ≥ PKCE_MIN_VERIFIER_LEN) &&
        decide (Hiss.len v ≤ PKCE_MAX_VERIFIER_LEN)) = false := by
      cases hc : (decide (Hiss.len v ≥ PKCE_MIN_VERIFIER_LEN) &&
          decide (Hiss.len v ≤ PKCE_MAX_VERIFIER_LEN))
      · rfl
      · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
        have h1 := Int64.le_iff_toInt_le.mp hc.1
        have h2 := Int64.le_iff_toInt_le.mp hc.2
        exact hbounds ⟨by omega, by omega⟩
    simp only [hnot, Bool.not_false, ↓reduceIte, pure, Except.pure]
    congr 1
    have hfail : ¬(43 ≤ v.size ∧ v.size ≤ 128 ∧ ∀ b ∈ v.toList, isUnreservedSpec b = true) :=
      fun h => hbounds ⟨h.1, h.2.1⟩
    exact (decide_eq_false hfail).symm

-- RFC 7636 §4.1 rejects verifiers shorter than 43 bytes or longer than 128 bytes.
theorem is_valid_code_verifier_rejects_bad_len (v : Array UInt8)
    (hsz : v.size < 2 ^ 63) (hbad : v.size < 43 ∨ 128 < v.size) :
    is_valid_code_verifier v = .ok false := by
  rw [is_valid_code_verifier_exact v hsz]
  have hf : ¬(43 ≤ v.size ∧ v.size ≤ 128 ∧ ∀ b ∈ v.toList, isUnreservedSpec b = true) := by
    omega
  rw [decide_eq_false hf]

set_option maxRecDepth 2048 in
#guard is_valid_code_verifier (Array.replicate 43 97) == .ok true
set_option maxRecDepth 2048 in
#guard is_valid_code_verifier (Array.replicate 128 126) == .ok true
set_option maxRecDepth 2048 in
#guard is_valid_code_verifier (Array.replicate 42 97) == .ok false
set_option maxRecDepth 2048 in
#guard is_valid_code_verifier (Array.replicate 129 97) == .ok false
set_option maxRecDepth 2048 in
#guard is_valid_code_verifier (Array.replicate 43 43) == .ok false
set_option maxRecDepth 2048 in
#guard is_valid_code_verifier (Array.replicate 43 61) == .ok false

end WingProofs.AuthPkceProps

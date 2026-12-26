-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.AuthOauth

/-!
Pure-kernel formal proofs for `auth/oauth_internal.goose` (`WingProofs.Gen.AuthOauth`).

Proves RFC 8555 ACME challenge / thumbprint and OAuth duplicate-key guard invariants:
- `is_acme_base64url_chars` exact RFC 4648 §5 base64url alphabet `[A-Za-z0-9_-]`.
- `is_valid_acme_thumbprint` exact iff (`size = 43` and all base64url characters).
- `is_valid_acme_challenge_slot` token length bounds `[22, 64]`.
- `mark_device_auth_key_seen` and `mark_introspection_key_seen` exact bitmask/duplicate-detection
  specification, equivalence, sticky-error property, and monotonic bitmask accumulation.
- `is_uri_unreserved` exact RFC 3986 §2.3 unreserved alphabet across all 256 bytes.
-/

namespace WingProofs.AuthOauthProps

open Hiss
open WingProofs.Gen.AuthOauth

private def isB64UrlSpec (b : UInt8) : Bool :=
  ((97 ≤ b.toNat) && (b.toNat ≤ 122)) ||
  ((65 ≤ b.toNat) && (b.toNat ≤ 90)) ||
  ((48 ≤ b.toNat) && (b.toNat ≤ 57)) ||
  (b == 45) || (b == 95)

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

private theorem b64url_char_eq (b : UInt8) :
    (((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) = isB64UrlSpec b := by
  have h := u8_forall_fin (fun x =>
    ((((is_ascii_alphanumeric x) || (x == 45)) || (x == 95)) == isB64UrlSpec x)) (by decide) b
  exact beq_iff_eq.mp h

private theorem acme_b64url_list_iff (l : List UInt8) :
    (Id.run do
      for b in l do
        if !(((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) then
          return false
      return true) = true ↔ ∀ b ∈ l, isB64UrlSpec b = true := by
  induction l with
  | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
  | cons x xs ih =>
    cases hx : isB64UrlSpec x
    · have hcx : (((is_ascii_alphanumeric x) || (x == 45)) || (x == 95)) = false := by
        rw [b64url_char_eq]; exact hx
      have hlhs : (Id.run do
        for b in x :: xs do
          if !(((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) then
            return false
        return true) = false := by
        simp only [Id.run, List.forIn_cons, hcx, Bool.not_false, ↓reduceIte, bind, pure, Pure.pure]
      rw [hlhs]
      constructor
      · intro h; exact nomatch h
      · intro hall; have := hall x (List.mem_cons_self ..); rw [hx] at this; exact Bool.noConfusion this
    · have hcx : (((is_ascii_alphanumeric x) || (x == 45)) || (x == 95)) = true := by
        rw [b64url_char_eq]; exact hx
      have hlhs : (Id.run do
        for b in x :: xs do
          if !(((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) then
            return false
        return true) = (Id.run do
        for b in xs do
          if !(((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) then
            return false
        return true) := by
        simp only [Id.run, List.forIn_cons, hcx, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          bind, pure, Pure.pure]
      rw [hlhs, ih]
      constructor
      · intro hall b hb; rcases List.mem_cons.mp hb with rfl | hmem
        · exact hx
        · exact hall b hmem
      · intro hall b hb; exact hall b (List.mem_cons_of_mem x hb)

-- `is_acme_base64url_chars` returns `true` iff every byte is in RFC 4648 §5 base64url `[A-Za-z0-9_-]`.
theorem is_acme_base64url_chars_iff (s : Array UInt8) :
    is_acme_base64url_chars s = true ↔ ∀ b ∈ s.toList, isB64UrlSpec b = true := by
  unfold is_acme_base64url_chars
  rw [← Array.forIn_toList (m := Id)]
  exact acme_b64url_list_iff s.toList

-- `is_valid_acme_thumbprint` accepts iff length is exactly 43 (SHA-256 base64url) and all chars are base64url.
theorem is_valid_acme_thumbprint_iff (t : Array UInt8) (hsz : t.size < 2 ^ 63) :
    is_valid_acme_thumbprint t = true ↔ t.size = 43 ∧ ∀ b ∈ t.toList, isB64UrlSpec b = true := by
  unfold is_valid_acme_thumbprint
  dsimp only [Id.run, pure, Pure.pure]
  have hlen : (Hiss.len t).toInt = (t.size : Int) := Hiss.int64_len_toInt t hsz
  have h43 : (ACME_THUMBPRINT_LEN).toInt = 43 := rfl
  simp only [Bool.and_eq_true, beq_iff_eq, is_acme_base64url_chars_iff]
  constructor
  · rintro ⟨heq, hall⟩
    have := congrArg Int64.toInt heq
    exact ⟨by omega, hall⟩
  · rintro ⟨h43s, hall⟩
    refine ⟨Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq ?_), hall⟩
    change (Hiss.len t).toInt = (ACME_THUMBPRINT_LEN).toInt; omega

-- `is_valid_acme_challenge_slot` rejects tokens outside `[22, 64]` octets (RFC 8555 §8.3).
theorem is_valid_acme_challenge_slot_rejects_bad_token_len (ch : AcmeChallenge)
    (hsz : ch.token.size < 2 ^ 63) (hbad : ch.token.size < 22 ∨ 65 ≤ ch.token.size) :
    is_valid_acme_challenge_slot ch = .ok false := by
  unfold is_valid_acme_challenge_slot
  have hlen : (Hiss.len ch.token).toInt = (ch.token.size : Int) := Hiss.int64_len_toInt ch.token hsz
  have h22 : (ACME_MIN_TOKEN_LEN).toInt = 22 := rfl
  have h64 : (ACME_MAX_TOKEN_LEN).toInt = 64 := rfl
  have hnot : (decide (Hiss.len ch.token ≥ ACME_MIN_TOKEN_LEN) &&
      decide (Hiss.len ch.token ≤ ACME_MAX_TOKEN_LEN)) = false := by
    cases hc : (decide (Hiss.len ch.token ≥ ACME_MIN_TOKEN_LEN) &&
        decide (Hiss.len ch.token ≤ ACME_MAX_TOKEN_LEN))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have h1 := Int64.le_iff_toInt_le.mp hc.1
      have h2 := Int64.le_iff_toInt_le.mp hc.2
      omega
  simp [hnot, pure, Except.pure]

-- Exact bitmask accumulation and duplicate-key error flagging for `mark_device_auth_key_seen`.
theorem mark_device_auth_key_seen_exact (seen_mask bit : UInt32) (had_err : Bool) :
    mark_device_auth_key_seen seen_mask bit had_err =
      (seen_mask ||| bit, had_err || ((seen_mask &&& bit) != 0)) := by
  unfold mark_device_auth_key_seen
  dsimp only [Id.run, pure, Pure.pure]
  cases ((seen_mask &&& bit) != 0) <;> cases had_err <;> rfl

-- `mark_introspection_key_seen` is identical to `mark_device_auth_key_seen`.
theorem mark_introspection_key_seen_eq (seen_mask bit : UInt32) (had_err : Bool) :
    mark_introspection_key_seen seen_mask bit had_err =
      mark_device_auth_key_seen seen_mask bit had_err := by
  unfold mark_introspection_key_seen mark_device_auth_key_seen
  rfl

-- Duplicate key detection: setting an already-present bit ALWAYS flags `had_err' = true`,
-- and once `had_err = true` it stays sticky (`true`).
theorem mark_key_seen_duplicate_and_sticky (seen_mask bit : UInt32) (had_err : Bool) :
    ((seen_mask &&& bit) ≠ 0 → (mark_device_auth_key_seen seen_mask bit had_err).2 = true) ∧
    (had_err = true → (mark_device_auth_key_seen seen_mask bit had_err).2 = true) ∧
    ((mark_device_auth_key_seen seen_mask bit had_err).1 &&& seen_mask) = seen_mask := by
  rw [mark_device_auth_key_seen_exact]
  refine ⟨fun hne => by simp [bne_iff_ne.mpr hne], fun ht => by simp [ht], ?_⟩
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt32.toBitVec_and, UInt32.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases seen_mask.toBitVec.getLsbD i <;> simp

set_option maxRecDepth 2048 in
theorem is_uri_unreserved_exact (b : UInt8) :
    is_uri_unreserved b = .ok (isUnreservedSpec b) := by
  have h := u8_forall_fin (fun x => decide (is_uri_unreserved x = .ok (isUnreservedSpec x))) (by decide) b
  exact decide_eq_true_eq.mp h

#guard is_valid_acme_thumbprint (Array.replicate 43 97) == true
#guard is_valid_acme_thumbprint (Array.replicate 42 97) == false
#guard is_valid_acme_thumbprint (Array.replicate 43 43) == false
#guard mark_device_auth_key_seen 0x05 0x02 false == (0x07, false)
#guard mark_device_auth_key_seen 0x05 0x04 false == (0x05, true)
#guard mark_device_auth_key_seen 0x05 0x02 true == (0x07, true)

end WingProofs.AuthOauthProps

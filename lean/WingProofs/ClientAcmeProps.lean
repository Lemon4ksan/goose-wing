-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ClientAcme` (generated from client/acme.goose).
-- Covers RFC 8555 §6.5.1 ACME Replay-Nonce length (1..128) and base64url charset validation,
-- order poll-target termination, and strict separation between pollable vs terminal statuses.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ClientAcme

namespace WingProofs.ClientAcmeProps

open Hiss
open WingProofs.Gen.ClientAcme

#guard is_valid_replay_nonce #[] == false
#guard is_valid_replay_nonce #[65, 90, 97, 122, 48, 57, 45, 95] == true
#guard is_valid_replay_nonce #[65, 61] == false
#guard is_valid_replay_nonce #[65, 13, 10] == false
#guard order_reached_poll_target AcmeOrderStatus.Valid AcmePollTarget.ValidOnly == true
#guard order_reached_poll_target AcmeOrderStatus.Ready AcmePollTarget.ValidOnly == false
#guard order_reached_poll_target AcmeOrderStatus.Ready AcmePollTarget.ReadyOrValid == true
#guard is_pollable_order_status AcmeOrderStatus.Valid == false
#guard is_pollable_order_status AcmeOrderStatus.Invalid == false
#guard is_pollable_order_status AcmeOrderStatus.Pending == true

private def is_b64url_byte (b : UInt8) : Prop :=
  (97 ≤ b ∧ b ≤ 122) ∨ (65 ≤ b ∧ b ≤ 90) ∨ (48 ≤ b ∧ b ≤ 57) ∨ b = 45 ∨ b = 95

-- RFC 8555 §6.5.1: `is_valid_replay_nonce` accepts iff `1 ≤ len ≤ 128` and all bytes are base64url.
theorem is_valid_replay_nonce_iff (raw : Array UInt8) (hsz : raw.size < 2 ^ 63) :
    is_valid_replay_nonce raw = true ↔
      1 ≤ raw.size ∧ raw.size ≤ 128 ∧ ∀ b ∈ raw, is_b64url_byte b := by
  have hlen := Hiss.int64_len_toInt raw hsz
  have h128 : ACME_MAX_NONCE_LEN.toInt = 128 := by decide
  have h256 : (256 : Int64).toInt = 256 := by decide
  have h0 : (0 : Int64).toInt = 0 := rfl
  unfold is_valid_replay_nonce is_valid_acme_replay_nonce
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hrange : 1 ≤ raw.size ∧ raw.size ≤ 128
  · have hle128 : Hiss.len raw ≤ ACME_MAX_NONCE_LEN := Int64.le_iff_toInt_le.mpr (by omega)
    have hgt0 : Hiss.len raw > 0 := Int64.lt_iff_toInt_lt.mpr (by omega)
    have hle256 : Hiss.len raw ≤ 256 := Int64.le_iff_toInt_le.mpr (by omega)
    simp only [hle128, hgt0, hle256, decide_true, Bool.and_true, Bool.not_true,
      Bool.false_eq_true, ↓reduceIte, hrange.1, hrange.2, true_and]
    have hlist : ∀ l : List UInt8,
        ((do
          for b in l do
            if !(((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) then
              return false
          return true : Id Bool).run = true) ↔ ∀ b ∈ l, is_b64url_byte b := by
      intro l
      induction l with
      | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
      | cons x xs ih =>
        have hchar : (((is_ascii_alphanumeric x) || (x == 45)) || (x == 95)) = true ↔ is_b64url_byte x := by
          unfold is_ascii_alphanumeric is_ascii_alpha is_ascii_digit is_b64url_byte
          dsimp only [Id.run, pure, Pure.pure]
          simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, or_assoc]
        by_cases hx : is_b64url_byte x
        · have ht := hchar.mpr hx
          have hlhs :
              (Id.run do
                for b in x :: xs do
                  if !(((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) then
                    return false
                return true) =
              (Id.run do
                for b in xs do
                  if !(((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) then
                    return false
                return true) := by
            simp only [Id.run, List.forIn_cons, ht, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
              bind, pure, Pure.pure]
          rw [hlhs, ih]
          exact ⟨fun h b hb => (List.mem_cons.mp hb).elim (fun e => by subst e; exact hx) (h b),
            fun h b hb => h b (List.mem_cons_of_mem _ hb)⟩
        · have hf : (((is_ascii_alphanumeric x) || (x == 45)) || (x == 95)) = false := by
            cases hc : (((is_ascii_alphanumeric x) || (x == 45)) || (x == 95))
            · rfl
            · exact absurd (hchar.mp hc) hx
          simp only [Id.run, List.forIn_cons, hf, Bool.not_false, ↓reduceIte,
            bind, pure, Pure.pure, Bool.false_eq_true, false_iff]
          intro hall; exact hx (hall x List.mem_cons_self)
    have hres := hlist raw.toList
    rw [← Array.forIn_toList (m := Id)]
    change (Id.run do
      for b in raw.toList do
        if !(((is_ascii_alphanumeric b) || (b == 45)) || (b == 95)) then
          return false
      return true) = true ↔ _
    rw [hres]
    constructor
    · intro h b hb; exact h b (by simpa using hb)
    · intro h b hb; exact h b (by simpa using hb)
  · by_cases hle : raw.size ≤ 128
    · have hzero : raw.size = 0 := by omega
      have hle128 : Hiss.len raw ≤ ACME_MAX_NONCE_LEN := Int64.le_iff_toInt_le.mpr (by omega)
      have hnot0 : ¬(Hiss.len raw > 0) := fun h => by
        have := Int64.lt_iff_toInt_lt.mp h; omega
      simp [hle128, hnot0, hzero]
    · have hnot128 : ¬(Hiss.len raw ≤ ACME_MAX_NONCE_LEN) := fun h => by
        have := Int64.le_iff_toInt_le.mp h; omega
      simp [hnot128]; omega

-- RFC 8555 §7.1.6: Order polling state machine guarantees termination on Valid/Invalid/Unknown.
theorem acme_order_poll_lifecycle (status : AcmeOrderStatus) (target : AcmePollTarget) :
    (order_reached_poll_target AcmeOrderStatus.Valid target = true) ∧
    (order_reached_poll_target status AcmePollTarget.ValidOnly = true ↔ status = AcmeOrderStatus.Valid) ∧
    (order_reached_poll_target status AcmePollTarget.ReadyOrValid = true ↔
      status = AcmeOrderStatus.Valid ∨ status = AcmeOrderStatus.Ready) ∧
    (is_pollable_order_status status = true ↔
      status = AcmeOrderStatus.Pending ∨ status = AcmeOrderStatus.Processing ∨ status = AcmeOrderStatus.Ready) ∧
    (is_pollable_order_status AcmeOrderStatus.Valid = false ∧
     is_pollable_order_status AcmeOrderStatus.Invalid = false ∧
     is_pollable_order_status AcmeOrderStatus.Unknown = false) := by
  cases status <;> cases target <;> decide

end WingProofs.ClientAcmeProps

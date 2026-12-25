-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.AuthAcme` (generated from auth/acme_wire.goose).
-- Covers RFC 8555 ACME status parsers and duplicate-key rejection bitmasks.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.AuthAcme

namespace WingProofs.AuthAcmeProps

open Hiss
open WingProofs.Gen.AuthAcme

#guard parse_acme_order_status #[114, 101, 97, 100, 121] == AcmeOrderStatus.Ready
#guard parse_acme_challenge_status #[114, 101, 97, 100, 121] == AcmeOrderStatus.Unknown
#guard parse_acme_authz_status #[114, 101, 118, 111, 107, 101, 100] == AcmeAuthzStatus.Revoked

-- RFC 8555 §7.1.6: Challenges never transition through `ready`.
theorem acme_challenge_never_ready (raw : Array UInt8) :
    parse_acme_challenge_status raw ≠ AcmeOrderStatus.Ready := by
  unfold parse_acme_challenge_status
  dsimp only [Id.run, pure, Pure.pure]
  repeat (split <;> try (intro h; cases h))

theorem acme_challenge_agrees_with_order_when_known (raw : Array UInt8)
    (h : parse_acme_challenge_status raw ≠ AcmeOrderStatus.Unknown) :
    parse_acme_order_status raw = parse_acme_challenge_status raw := by
  unfold parse_acme_challenge_status at h ⊢
  unfold parse_acme_order_status
  dsimp only [Id.run, pure, Pure.pure] at h ⊢
  by_cases h1 : raw = #[112, 101, 110, 100, 105, 110, 103]
  · simp [h1]
  · by_cases h2 : raw = #[112, 114, 111, 99, 101, 115, 115, 105, 110, 103]
    · simp [h2]
    · by_cases h3 : raw = #[118, 97, 108, 105, 100]
      · simp [h3]
      · by_cases h4 : raw = #[105, 110, 118, 97, 108, 105, 100]
        · simp [h4]
        · simp [h1, h2, h3, h4] at h

theorem mark_acme_key_seen_sets_bit_and_detects_dup (seen bit : UInt32) (had_err : Bool) :
    let (seen', err') := mark_acme_key_seen seen bit had_err
    seen' = (seen ||| bit) ∧
    (err' = true ↔ had_err = true ∨ (seen &&& bit) ≠ 0) := by
  unfold mark_acme_key_seen
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : (seen &&& bit) ≠ 0
  · simp [bne_iff_ne.mpr h, h]
  · simp [bne_eq_false_iff_eq.mpr (Classical.not_not.mp h), h]

theorem mark_acme_key_seen_duplicate_triggers_err (seen bit : UInt32) (had_err : Bool)
    (hbit : bit ≠ 0) :
    let (s1, e1) := mark_acme_key_seen seen bit had_err
    (mark_acme_key_seen s1 bit e1).2 = true := by
  have h1 := mark_acme_key_seen_sets_bit_and_detects_dup seen bit had_err
  have h2 := mark_acme_key_seen_sets_bit_and_detects_dup (seen ||| bit) bit (mark_acme_key_seen seen bit had_err).2
  have hor : (seen ||| bit) &&& bit = bit := by
    apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp only [UInt32.toBitVec_and, UInt32.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
    cases bit.toBitVec.getLsbD i <;> simp
  dsimp only at h1 h2 ⊢
  rw [h1.1]
  exact h2.2.mpr (Or.inr (by rw [hor]; exact hbit))

end WingProofs.AuthAcmeProps

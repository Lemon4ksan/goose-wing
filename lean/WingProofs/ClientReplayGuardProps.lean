-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ClientReplayGuard` (generated from client/replay_guard.goose).
-- Covers RFC 8470 0-RTT early-data replay protection: exact safe-method set (`GET`/`HEAD`/
-- `TRACE`/`QUERY`/`OPTIONS`), `425 Too Early` retry gating, and non-safe request rejection.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ClientReplayGuard

namespace WingProofs.ClientReplayGuardProps

open Hiss
open WingProofs.Gen.ClientReplayGuard

#guard is_safe_for_early_data #[71, 69, 84] == true
#guard is_safe_for_early_data #[72, 69, 65, 68] == true
#guard is_safe_for_early_data #[84, 82, 65, 67, 69] == true
#guard is_safe_for_early_data #[81, 85, 69, 82, 89] == true
#guard is_safe_for_early_data #[79, 80, 84, 73, 79, 78, 83] == true
#guard is_safe_for_early_data #[80, 79, 83, 84] == false
#guard is_safe_for_early_data #[80, 85, 84] == false
#guard is_safe_for_early_data #[68, 69, 76, 69, 84, 69] == false
#guard is_safe_for_early_data #[103, 101, 116] == false
#guard evaluate_early_data_response 425 true == EarlyDataDecision.RetryOn1Rtt
#guard evaluate_early_data_response 425 false == EarlyDataDecision.Allow
#guard evaluate_early_data_response 200 true == EarlyDataDecision.Allow

-- Exact characterization of `is_safe_for_early_data`: strictly the 5 uppercase RFC safe methods.
theorem is_safe_for_early_data_iff (method : Array UInt8) (hsz : method.size < 2 ^ 63) :
    is_safe_for_early_data method = true ↔
      method = #[71, 69, 84] ∨
      method = #[72, 69, 65, 68] ∨
      method = #[84, 82, 65, 67, 69] ∨
      method = #[81, 85, 69, 82, 89] ∨
      method = #[79, 80, 84, 73, 79, 78, 83] := by
  have hlen := Hiss.int64_len_toInt method hsz
  unfold is_safe_for_early_data
  dsimp only [Id.run, pure, Pure.pure]
  constructor
  · intro h
    split at h
    · exact Or.inl (beq_iff_eq.mp h)
    · split at h
      · exact Or.inr (Or.inl (beq_iff_eq.mp h))
      · split at h
        · rcases Bool.or_eq_true_iff.mp h with h1 | h2
          · exact Or.inr (Or.inr (Or.inl (beq_iff_eq.mp h1)))
          · exact Or.inr (Or.inr (Or.inr (Or.inl (beq_iff_eq.mp h2))))
        · split at h
          · exact Or.inr (Or.inr (Or.inr (Or.inr (beq_iff_eq.mp h))))
          · cases h
  · rintro (rfl | rfl | rfl | rfl | rfl) <;> decide

-- RFC 8470 §5.2: `RetryOn1Rtt` is emitted iff `was_sent_early = true` AND `status_code = 425`.
theorem evaluate_early_data_response_iff (status_code : UInt16) (was_sent_early : Bool) :
    (evaluate_early_data_response status_code was_sent_early = EarlyDataDecision.RetryOn1Rtt ↔
      was_sent_early = true ∧ status_code = 425) ∧
    (evaluate_early_data_response status_code was_sent_early ≠ EarlyDataDecision.RejectMutating) := by
  have hcast : ((Hiss.cast status_code : Int32) = STATUS_TOO_EARLY) ↔ status_code = 425 := by
    constructor
    · intro h
      have hi := congrArg Int32.toInt h
      have hst : STATUS_TOO_EARLY.toInt = 425 := by decide
      have hlt : status_code.toNat < 65536 := status_code.toBitVec.isLt
      have hc : (Hiss.cast status_code : Int32).toInt = (status_code.toNat : Int) := by
        change (BitVec.ofInt 32 (status_code.toNat : Int)).toInt = (status_code.toNat : Int)
        rw [BitVec.toInt_ofInt]
        unfold Int.bmod; dsimp only
        have hp : ((2 ^ 32 : Nat) : Int) = 4294967296 := rfl
        rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      have hnat : status_code.toNat = 425 := by omega
      exact UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hnat)
    · rintro rfl; decide
  unfold evaluate_early_data_response
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : was_sent_early = true ∧ status_code = 425
  · rcases h with ⟨rfl, rfl⟩; decide
  · have hf : (was_sent_early && ((Hiss.cast status_code : Int32) == STATUS_TOO_EARLY)) = false := by
      cases hc : (was_sent_early && ((Hiss.cast status_code : Int32) == STATUS_TOO_EARLY))
      · rfl
      · exfalso; simp only [Bool.and_eq_true, beq_iff_eq] at hc
        exact h ⟨hc.1, hcast.mp hc.2⟩
    refine ⟨?_, ?_⟩
    · rw [hf]; simp [h]
    · rw [hf]; decide

-- Mutating methods with length outside `{3, 4, 5, 7}` (such as `DELETE`, `PROPFIND`, `MKCOL`)
-- are strictly rejected for 0-RTT unless `allow_mutating_override = true`.
theorem evaluate_early_data_request_other_len_spec (method : Array UInt8) (override : Bool)
    (hsz : method.size < 2 ^ 63)
    (h3 : method.size ≠ 3) (h4 : method.size ≠ 4) (h5 : method.size ≠ 5) (h7 : method.size ≠ 7) :
    evaluate_early_data_request method override =
      .ok (if override then EarlyDataDecision.Allow else EarlyDataDecision.RejectMutating) := by
  have hlen := Hiss.int64_len_toInt method hsz
  have h3i : (3 : Int64).toInt = 3 := rfl
  have h4i : (4 : Int64).toInt = 4 := rfl
  have h5i : (5 : Int64).toInt = 5 := rfl
  have h7i : (7 : Int64).toInt = 7 := rfl
  have hn3 : Hiss.len method ≠ 3 := fun e => h3 (by have := congrArg Int64.toInt e; omega)
  have hn4 : Hiss.len method ≠ 4 := fun e => h4 (by have := congrArg Int64.toInt e; omega)
  have hn5 : Hiss.len method ≠ 5 := fun e => h5 (by have := congrArg Int64.toInt e; omega)
  have hn7 : Hiss.len method ≠ 7 := fun e => h7 (by have := congrArg Int64.toInt e; omega)
  unfold evaluate_early_data_request is_safe_http_method is_safe_for_early_data
  cases override <;>
    simp [beq_false_of_ne hn3, beq_false_of_ne hn4, beq_false_of_ne hn5, beq_false_of_ne hn7,
      Id.run, bind, Except.bind, pure, Except.pure, Pure.pure]

end WingProofs.ClientReplayGuardProps

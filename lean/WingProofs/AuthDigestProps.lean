-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.AuthDigest` (generated from auth/digest_internal.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.AuthDigest

namespace WingProofs.AuthDigestProps

open Hiss
open WingProofs.Gen.AuthDigest

#guard try_mark_digest_param 0 1 == (true, 1)
#guard try_mark_digest_param 1 1 == (false, 1)
#guard digest_param_status_from_bool true == DigestParamStatus.Applied
#guard digest_param_status_from_bool false == DigestParamStatus.Invalid

theorem try_mark_digest_param_spec (seen bit : UInt32) :
    ((try_mark_digest_param seen bit).1 = true ↔ (seen &&& bit) = 0) ∧
    ((try_mark_digest_param seen bit).1 = true →
      (try_mark_digest_param seen bit).2 = (seen ||| bit)) ∧
    ((try_mark_digest_param seen bit).1 = false →
      (try_mark_digest_param seen bit).2 = seen) := by
  unfold try_mark_digest_param
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : (seen &&& bit) = 0
  · simp [h]
  · simp [beq_false_of_ne h, h]

theorem try_mark_digest_param_rejects_duplicate (seen bit : UInt32) (hbit : bit ≠ 0) :
    (try_mark_digest_param (try_mark_digest_param seen bit).2 bit).1 = false := by
  have hor : (seen ||| bit) &&& bit = bit := by
    apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp only [UInt32.toBitVec_and, UInt32.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
    cases bit.toBitVec.getLsbD i <;> simp
  unfold try_mark_digest_param
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : (seen &&& bit) = 0
  · simp [h, hor, beq_false_of_ne hbit]
  · simp [beq_false_of_ne h]

theorem digest_param_status_never_unhandled (ok : Bool) :
    digest_param_status_from_bool ok ≠ DigestParamStatus.Unhandled := by
  cases ok <;> decide

end WingProofs.AuthDigestProps

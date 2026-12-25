-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.SecurityCsrf` (generated from security/csrf.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.SecurityCsrf

namespace WingProofs.SecurityCsrfProps

open Hiss
open WingProofs.Gen.SecurityCsrf

#guard is_nonzero_csrf_mask #[] == false
#guard is_nonzero_csrf_mask #[0, 0, 0, 0] == false
#guard is_nonzero_csrf_mask #[0, 0, 1, 0] == true

private theorem u8_or_eq_zero_iff (a b : UInt8) :
    (a ||| b) = 0 ↔ a = 0 ∧ b = 0 := by
  constructor
  · intro h
    constructor
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hbit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) h
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hbit ⊢
      cases ha : a.toBitVec.getLsbD i <;> simp_all
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hbit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) h
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hbit ⊢
      cases hb : b.toBitVec.getLsbD i <;> simp_all
  · rintro ⟨rfl, rfl⟩; decide

private theorem foldl_or_eq_zero_iff (xs : List UInt8) (init : UInt8) :
    xs.foldl (· ||| ·) init = 0 ↔ init = 0 ∧ ∀ b ∈ xs, b = 0 := by
  induction xs generalizing init with
  | nil => simp
  | cons x xs ih =>
    simp only [List.foldl_cons, List.mem_cons]
    rw [ih, u8_or_eq_zero_iff]
    constructor
    · rintro ⟨⟨hi, hx⟩, hxs⟩
      refine ⟨hi, fun b hb => ?_⟩
      rcases hb with rfl | hb'
      · exact hx
      · exact hxs b hb'
    · rintro ⟨hi, hall⟩
      exact ⟨⟨hi, hall x (Or.inl rfl)⟩, fun b hb => hall b (Or.inr hb)⟩

private theorem forIn_or_eq_foldl (xs : List UInt8) (init : UInt8) :
    (forIn (m := Id) xs init fun b r => pure (ForInStep.yield (r ||| b))).run =
      xs.foldl (· ||| ·) init := by
  induction xs generalizing init with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.forIn_cons, List.foldl_cons, bind, pure, Pure.pure, Id.run]
    exact ih (init ||| x)

theorem is_nonzero_csrf_mask_false_iff (mask : Array UInt8) :
    is_nonzero_csrf_mask mask = false ↔ ∀ b ∈ mask, b = 0 := by
  unfold is_nonzero_csrf_mask
  have hloop :
      (forIn (m := Id) mask (0 : UInt8) fun b r => pure (ForInStep.yield (r ||| b))).run =
        mask.toList.foldl (· ||| ·) 0 := by
    rw [← Array.forIn_toList (m := Id)]
    exact forIn_or_eq_foldl mask.toList 0
  change (((forIn (m := Id) mask (0 : UInt8) fun b r => pure (ForInStep.yield (r ||| b))).run != 0) = false) ↔ _
  rw [hloop, bne_eq_false_iff_eq, foldl_or_eq_zero_iff]
  simp only [true_and, Array.mem_toList_iff]

theorem is_nonzero_csrf_mask_true_iff (mask : Array UInt8) :
    is_nonzero_csrf_mask mask = true ↔ ∃ b ∈ mask, b ≠ 0 := by
  constructor
  · intro ht
    have hnot : ¬(∀ b ∈ mask, b = 0) := by
      intro hall
      have hf := (is_nonzero_csrf_mask_false_iff mask).mpr hall
      rw [ht] at hf; cases hf
    obtain ⟨b, hb⟩ := Classical.not_forall.mp hnot
    obtain ⟨hmem, hne⟩ := Classical.not_imp.mp hb
    exact ⟨b, hmem, hne⟩
  · rintro ⟨b, hmem, hne⟩
    cases h : is_nonzero_csrf_mask mask
    · exact absurd ((is_nonzero_csrf_mask_false_iff mask).mp h b hmem) hne
    · rfl

theorem is_nonzero_csrf_mask_empty : is_nonzero_csrf_mask #[] = false := rfl

end WingProofs.SecurityCsrfProps

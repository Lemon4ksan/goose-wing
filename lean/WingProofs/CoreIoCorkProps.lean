-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreIoCork` (generated from core/io/cork.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreIoCork

namespace WingProofs.CoreIoCorkProps

open Hiss
open WingProofs.Gen.CoreIoCork

#guard cork_pending new_cork_buffer == 0
#guard cork_available new_cork_buffer == 16384
#guard cork_is_empty new_cork_buffer == true
#guard cork_is_full new_cork_buffer == false
#guard cork_as_slice new_cork_buffer == .ok #[]

theorem new_cork_buffer_invariants :
    new_cork_buffer.storage.size = 16384 ∧
    new_cork_buffer.len = 0 ∧
    new_cork_buffer.cap = CORK_BUFFER_CAP ∧
    new_cork_buffer.is_corked = true ∧
    cork_is_empty new_cork_buffer = true ∧
    cork_is_full new_cork_buffer = false := by
  refine ⟨by simp [new_cork_buffer, Id.run, pure, Pure.pure], rfl, rfl, rfl, rfl, by decide⟩

theorem cork_pending_nonneg (cb : CorkBuffer) :
    0 ≤ (cork_pending cb).toInt := by
  unfold cork_pending
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : cb.len ≥ 0
  · simp only [h, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    exact Int64.le_iff_toInt_le.mp h
  · simp only [decide_eq_false h, Bool.not_false, ↓reduceIte]
    decide

theorem cork_available_nonneg (cb : CorkBuffer) :
    0 ≤ (cork_available cb).toInt := by
  unfold cork_available Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  split
  · rename_i hlt
    have := Int64.lt_iff_toInt_lt.mp hlt
    have h0 : (0 : Int64).toInt = 0 := rfl
    omega
  · decide

theorem cork_pending_plus_available (cb : CorkBuffer)
    (hlo : 0 ≤ cb.len.toInt) (hhi : cb.len.toInt ≤ 16384) :
    (cork_pending cb).toInt + (cork_available cb).toInt = 16384 := by
  have h0 : (0 : Int64).toInt = 0 := rfl
  have hc : CORK_BUFFER_CAP.toInt = 16384 := by decide
  have hge0 : cb.len ≥ 0 := Int64.le_iff_toInt_le.mpr (by omega)
  have hsub : (CORK_BUFFER_CAP - cb.len).toInt = 16384 - cb.len.toInt := by
    rw [Int64.toInt_sub, hc]
    unfold Int.bmod
    dsimp only
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
  unfold cork_pending cork_available Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hge0, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  split
  · omega
  · rename_i hnot
    have hle := Int64.le_iff_toInt_le.mp (Int64.not_lt.mp hnot)
    omega

theorem cork_empty_full_disjoint (cb : CorkBuffer) :
    ¬(cork_is_empty cb = true ∧ cork_is_full cb = true) := by
  unfold cork_is_empty cork_is_full CORK_BUFFER_CAP
  dsimp only [Id.run, pure, Pure.pure]
  simp only [beq_iff_eq, decide_eq_true_eq]
  rintro ⟨h0, hge⟩
  rw [h0] at hge
  exact absurd hge (by decide)

theorem cork_reset_spec (cb : CorkBuffer) :
    let r := cork_reset cb
    r.len = 0 ∧ r.is_corked = true ∧ r.storage = cb.storage ∧
    cork_is_empty r = true ∧ cork_is_full r = false := by
  refine ⟨rfl, rfl, rfl, rfl, ?_⟩
  unfold cork_is_full cork_reset CORK_BUFFER_CAP
  simp [Id.run, pure, Pure.pure]

theorem cork_reset_idempotent (cb : CorkBuffer) :
    cork_reset (cork_reset cb) = cork_reset cb := rfl

theorem cork_clear_eq_reset (cb : CorkBuffer) :
    clear cb = cork_reset cb := rfl

theorem cork_as_slice_nonpos (cb : CorkBuffer) (h : cb.len ≤ 0) :
    cork_as_slice cb = .ok #[] := by
  unfold cork_as_slice
  have hnot : ¬(cb.len > 0) := Int64.not_lt.mpr h
  simp [hnot, pure, Except.pure]

theorem cork_as_slice_bounds (cb : CorkBuffer) (hsz : cb.storage.size = 16384) :
    ∃ s, cork_as_slice cb = .ok s ∧ s.size ≤ 16384 := by
  unfold cork_as_slice
  have h0 : (0 : Int64).toInt = 0 := rfl
  have hc : CORK_BUFFER_CAP.toInt = 16384 := by decide
  have hlen : (Hiss.len cb.storage).toInt = 16384 := by
    rw [Hiss.int64_len_toInt cb.storage (by omega)]; omega
  by_cases hpos : cb.len > 0
  · simp only [hpos, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hgt0 : 0 < cb.len.toInt := Int64.lt_iff_toInt_lt.mp hpos
    by_cases hfull : cb.len ≥ CORK_BUFFER_CAP
    · simp only [hfull, ↓reduceIte]
      rw [Hiss.slice_of_bounds cb.storage 0 (Hiss.len cb.storage) (by omega) (by omega) (by omega)]
      refine ⟨_, rfl, ?_⟩
      simp [Array.size_extract, hsz]
      omega
    · simp only [hfull, ↓reduceIte]
      have hlt : cb.len.toInt < 16384 := by
        have := Int64.lt_iff_toInt_lt.mp (Int64.not_le.mp hfull); omega
      rw [Hiss.slice_of_bounds cb.storage 0 cb.len (by omega) (by omega) (by omega)]
      refine ⟨_, rfl, ?_⟩
      simp [Array.size_extract, hsz]
      omega
  · simp only [decide_eq_false hpos, Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨#[], rfl, by decide⟩

end WingProofs.CoreIoCorkProps

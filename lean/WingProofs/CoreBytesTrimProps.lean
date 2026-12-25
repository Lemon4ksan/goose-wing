-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreBytesTrim` (generated from core/bytes/trim.goose).
-- Covers RFC 9110 OWS (`is_lws`), ASCII whitespace hierarchy, and trim boundary invariants.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreBytesTrim

namespace WingProofs.CoreBytesTrimProps

open Hiss
open WingProofs.Gen.CoreBytesTrim

#guard is_lws 32 == true
#guard is_lws 9 == true
#guard is_lws 10 == false
#guard is_lws 13 == false
#guard is_ascii_space 10 == true
#guard is_ascii_space 13 == true
#guard trim_lws #[32, 9, 65, 66, 9, 32] == .ok #[65, 66]
#guard trim_lws #[32, 9] == .ok #[]
#guard trim_ascii_space #[10, 13, 65, 11, 12] == .ok #[65]
#guard trim_byte #[47, 47, 97, 47] 47 == .ok #[97]

theorem is_lws_iff (b : UInt8) :
    is_lws b = true ↔ b = 32 ∨ b = 9 := by
  unfold is_lws
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq]

theorem is_ascii_space_iff (b : UInt8) :
    is_ascii_space b = true ↔ b = 32 ∨ b = 9 ∨ b = 10 ∨ b = 13 ∨ b = 0x0B ∨ b = 0x0C := by
  unfold is_ascii_space
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem is_lws_implies_ascii_space (b : UInt8) (h : is_lws b = true) :
    is_ascii_space b = true := by
  rw [is_lws_iff] at h
  rw [is_ascii_space_iff]
  rcases h with rfl | rfl <;> simp

theorem is_lws_rejects_crlf :
    is_lws 13 = false ∧ is_lws 10 = false ∧ is_lws 0 = false := by
  decide

theorem trim_start_empty_invariants (b : UInt8) :
    trim_lws_start #[] = .ok #[] ∧
    trim_ascii_space_start #[] = .ok #[] ∧
    trim_start_byte #[] b = .ok #[] := by
  exact ⟨rfl, rfl, rfl⟩

theorem trim_lws_start_single (b : UInt8) :
    trim_lws_start #[b] = .ok (if is_lws b then #[] else #[b]) := by
  unfold trim_lws_start
  cases hl : is_lws b
  · simp [hl, Hiss.len, Array.zipIdx, bind, Except.bind, pure, Except.pure]
  · simp [hl, Array.zipIdx, bind, Except.bind, pure, Except.pure]

theorem trim_ascii_space_start_single (b : UInt8) :
    trim_ascii_space_start #[b] = .ok (if is_ascii_space b then #[] else #[b]) := by
  unfold trim_ascii_space_start
  cases hl : is_ascii_space b
  · simp [hl, Hiss.len, Array.zipIdx, bind, Except.bind, pure, Except.pure]
  · simp [hl, Array.zipIdx, bind, Except.bind, pure, Except.pure]

theorem trim_start_byte_single (c b : UInt8) :
    trim_start_byte #[c] b = .ok (if c == b then #[] else #[c]) := by
  unfold trim_start_byte
  by_cases heq : c = b
  · simp [heq, Array.zipIdx, bind, Except.bind, pure, Except.pure]
  · simp [heq, Hiss.len, Array.zipIdx, bind, Except.bind, pure, Except.pure]

theorem trim_lws_start_head_non_lws (b : UInt8) (rest : Array UInt8)
    (h : is_lws b = false) (hsz : rest.size + 1 < 2 ^ 63) :
    trim_lws_start (#[b] ++ rest) = .ok (#[b] ++ rest) := by
  have hzip : (#[b] ++ rest).zipIdx.toList = (b, 0) :: (rest.zipIdx 1).toList := by
    simp [Array.zipIdx, Array.toList_append, Nat.add_comm]
  have hsl : Hiss.slice (#[b] ++ rest) 0 (Hiss.len (#[b] ++ rest)) = .ok (#[b] ++ rest) :=
    Hiss.slice_zero_len (#[b] ++ rest) (by simp; omega)
  unfold trim_lws_start
  rw [← Array.forIn_toList (m := Res), hzip]
  simp only [List.forIn_cons, h, Bool.not_false, ↓reduceIte,
    show Int64.ofNat 0 = 0 from rfl, hsl, bind, Except.bind, pure, Except.pure]

end WingProofs.CoreBytesTrimProps

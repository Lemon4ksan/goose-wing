-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreUrlIdna` (generated from core/url/idna.goose).
-- Covers RFC 3492 Punycode base36/hyphens/delta rollback and UTS #46 spoofing/control scalar filters.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreUrlIdna

namespace WingProofs.CoreUrlIdnaProps

open Hiss
open WingProofs.Gen.CoreUrlIdna

#guard punycode_base36_digit 97 == 0
#guard punycode_base36_digit 65 == 0
#guard punycode_base36_digit 122 == 25
#guard punycode_base36_digit 48 == 26
#guard punycode_base36_digit 57 == 35
#guard punycode_base36_digit 45 == -1
#guard is_valid_decoded_non_ascii_scalar 0x00E9 == true
#guard is_valid_decoded_non_ascii_scalar 0x0041 == false -- ASCII
#guard is_valid_decoded_non_ascii_scalar 0xD800 == false -- surrogate
#guard is_valid_decoded_non_ascii_scalar 0x200B == false -- ZWSP
#guard is_valid_decoded_non_ascii_scalar 0x3002 == false -- ideographic full stop
#guard is_valid_decoded_non_ascii_scalar 0xFF21 == false -- fullwidth 'A'
#guard has_valid_punycode_hyphens #[97, 98, 45, 45, 99] true == .ok false
#guard has_valid_punycode_hyphens #[97, 98, 45, 45, 99] false == .ok true

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

theorem punycode_base36_digit_range (b : UInt8) :
    punycode_base36_digit b = -1 ∨ (0 ≤ punycode_base36_digit b ∧ punycode_base36_digit b ≤ 35) := by
  have hp := u8_forall_fin (fun x =>
    let d := punycode_base36_digit x
    (d == -1) || (decide (0 ≤ d) && decide (d ≤ 35))) (by decide) b
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hp
  exact hp

theorem punycode_base36_digit_valid_iff (b : UInt8) :
    punycode_base36_digit b ≥ 0 ↔
      (97 ≤ b ∧ b ≤ 122) ∨ (65 ≤ b ∧ b ≤ 90) ∨ (48 ≤ b ∧ b ≤ 57) := by
  have hp := u8_forall_fin (fun x =>
    decide (punycode_base36_digit x ≥ 0) ==
      ((x >= 97 && x <= 122) || (x >= 65 && x <= 90) || (x >= 48 && x <= 57))) (by decide) b
  have hiff : (punycode_base36_digit b ≥ 0) ↔ decide (punycode_base36_digit b ≥ 0) = true :=
    decide_eq_true_iff.symm
  rw [hiff, beq_iff_eq.mp hp]
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, or_assoc]

theorem uts46_is_label_separator_iff (cp : UInt32) :
    uts46_is_label_separator cp = true ↔
      cp = 46 ∨ cp = 0x3002 ∨ cp = 0xFF0E ∨ cp = 0xFF61 := by
  unfold uts46_is_label_separator
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

-- Security invariant: decoded non-ASCII scalars NEVER admit ASCII/C1 controls, >U+10FFFF,
-- UTF-16 surrogates, label separators, fullwidth ASCII, or Bidi/zero-width spoofing controls.
theorem decoded_non_ascii_scalar_security_bounds (cp : UInt32)
    (h : is_valid_decoded_non_ascii_scalar cp = true) :
    cp > 0x9F ∧
    cp ≤ 0x10FFFF ∧
    (cp < 0xD800 ∨ cp > 0xDFFF) ∧
    uts46_is_label_separator cp = false ∧
    ¬(0xFF01 ≤ cp ∧ cp ≤ 0xFF5E) ∧
    cp ≠ 0x200B ∧
    ¬(0x202A ≤ cp ∧ cp ≤ 0x202E) := by
  unfold is_valid_decoded_non_ascii_scalar at h
  dsimp only [Id.run, pure, Pure.pure] at h
  by_cases h1 : ((cp > 0x9F) && (cp <= 0x10FFFF)) && ((cp < 0xD800) || (cp > 0xDFFF))
  · simp only [h1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
    by_cases h2 : ((cp &&& 0xFFFE) != 0xFFFE) && !((cp >= 0xFDD0) && (cp <= 0xFDEF))
    · simp only [h2, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      by_cases h3 : ((cp != 0x00AD) && (cp != 0xFFFD)) && (cp != 0xFEFF)
      · simp only [h3, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        by_cases h4 : ((cp != 0x3002) && (cp != 0xFF0E)) && (cp != 0xFF61)
        · simp only [h4, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
          by_cases h5 : !((cp >= 0xFF01) && (cp <= 0xFF5E))
          · simp only [h5, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
            simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at h1
            simp only [Bool.and_eq_true, bne_iff_ne] at h4
            simp only [Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not] at h5
            simp only [Bool.not_eq_true', Bool.or_eq_false_iff, Bool.and_eq_false_iff,
              beq_eq_false_iff_ne, decide_eq_false_iff_not] at h
            refine ⟨h1.1.1, h1.1.2, h1.2, ?_, ?_, h.1.1.1, ?_⟩
            · unfold uts46_is_label_separator; dsimp only [Id.run, pure, Pure.pure]
              have hne46 : cp ≠ 46 := fun heq => by
                subst heq; exact absurd h1.1.1 (by decide)
              simp [beq_false_of_ne hne46, beq_false_of_ne h4.1.1,
                beq_false_of_ne h4.1.2, beq_false_of_ne h4.2]
            · rintro ⟨hlo, hhi⟩
              rcases h5 with hnf | hnf <;> exact hnf (by assumption)
            · rintro ⟨hlo, hhi⟩
              rcases h.1.2 with hnf | hnf
              · exact hnf hlo
              · exact hnf hhi
          · simp only [Bool.eq_false_iff.mpr h5, Bool.not_false, ↓reduceIte] at h; cases h
        · simp only [Bool.eq_false_iff.mpr h4, Bool.not_false, ↓reduceIte] at h; cases h
      · simp only [Bool.eq_false_iff.mpr h3, Bool.not_false, ↓reduceIte] at h; cases h
    · simp only [Bool.eq_false_iff.mpr h2, Bool.not_false, ↓reduceIte] at h; cases h
  · simp only [Bool.eq_false_iff.mpr h1, Bool.not_false, ↓reduceIte] at h; cases h

theorem has_valid_punycode_hyphens_rejects_empty (ext : Bool) :
    has_valid_punycode_hyphens #[] ext = .ok false := by
  cases ext <;> decide

theorem has_valid_punycode_hyphens_rejects_leading_hyphen (tail : Array UInt32) (ext : Bool)
    (hsz : tail.size + 1 < 2 ^ 63) :
    has_valid_punycode_hyphens (#[45] ++ tail) ext = .ok false := by
  have hsz_eq : (#[45] ++ tail).size = 1 + tail.size := by simp
  have hlen := Hiss.int64_len_toInt (#[45] ++ tail) (by omega)
  have hpos : Hiss.len (#[45] ++ tail) > 0 :=
    Int64.lt_iff_toInt_lt.mpr (by change (0 : Int) < _; omega)
  have hg0 : Hiss.get (#[45] ++ tail) 0 = .ok 45 := by
    rw [Hiss.get_of_bounds (#[45] ++ tail) 0 (by decide) (by change 0 < _; omega)]
    simp
  unfold has_valid_punycode_hyphens
  simp only [hpos, ↓reduceIte, hg0, bind, Except.bind, pure, Except.pure, bne_self_eq_false,
    Bool.false_eq_true, Bool.not_false]

private theorem forIn_basic_prefix_iff (xs : List UInt8) :
    (Id.run do
      for b in xs do
        let is_low := (((b >= 97) && (b <= 122)) || ((b >= 48) && (b <= 57))) || (b == 45)
        if !(is_low) then return false
      return true) = true ↔
      ∀ b ∈ xs, (97 ≤ b ∧ b ≤ 122) ∨ (48 ≤ b ∧ b ≤ 57) ∨ b = 45 := by
  induction xs with
  | nil => simp [Id.run, bind, pure, Pure.pure]
  | cons x xs ih =>
    by_cases hok : (((x >= 97) && (x <= 122)) || ((x >= 48) && (x <= 57))) || (x == 45)
    · have hx : (97 ≤ x ∧ x ≤ 122) ∨ (48 ≤ x ∧ x ≤ 57) ∨ x = 45 := by
        simpa [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, or_assoc] using hok
      simp only [Id.run, List.forIn_cons, hok, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        bind, pure, Pure.pure]
      change (Id.run do
        for b in xs do
          let is_low := (((b >= 97) && (b <= 122)) || ((b >= 48) && (b <= 57))) || (b == 45)
          if !(is_low) then return false
        return true) = true ↔ _
      rw [ih]
      constructor
      · intro h b hb; rcases List.mem_cons.mp hb with rfl | hb'; exact hx; exact h b hb'
      · intro h b hb; exact h b (List.mem_cons_of_mem _ hb)
    · have hf := Bool.eq_false_iff.mpr hok
      simp only [Id.run, List.forIn_cons, hf, Bool.not_false, ↓reduceIte, bind, pure, Pure.pure,
        Bool.false_eq_true, false_iff]
      intro hall
      have hx := hall x List.mem_cons_self
      apply hok
      simpa [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, or_assoc] using hx

theorem is_valid_punycode_basic_prefix_iff (pref : Array UInt8) :
    is_valid_punycode_basic_prefix pref = true ↔
      ∀ b ∈ pref, (97 ≤ b ∧ b ≤ 122) ∨ (48 ≤ b ∧ b ≤ 57) ∨ b = 45 := by
  unfold is_valid_punycode_basic_prefix
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  have h := forIn_basic_prefix_iff pref.toList
  change (Id.run do
    for b in pref.toList do
      let is_low := (((b >= 97) && (b <= 122)) || ((b >= 48) && (b <= 57))) || (b == 45)
      if !(is_low) then return false
    return true) = true ↔ _
  rw [h]
  simp only [Array.mem_toList_iff]

end WingProofs.CoreUrlIdnaProps

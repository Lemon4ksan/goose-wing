-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.SecurityPrivacyPass`
-- (generated from security/privacypass_internal.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.SecurityPrivacyPass

namespace WingProofs.SecurityPrivacyPassProps

open Hiss
open WingProofs.Gen.SecurityPrivacyPass

#guard is_valid_quoted_pair_byte 9 == true
#guard is_valid_quoted_pair_byte 32 == true
#guard is_valid_quoted_pair_byte 34 == true
#guard is_valid_quoted_pair_byte 92 == true
#guard is_valid_quoted_pair_byte 10 == false
#guard is_valid_quoted_pair_byte 13 == false
#guard is_valid_quoted_pair_byte 0x7F == false
#guard is_valid_qdtext_byte 34 == false
#guard is_valid_qdtext_byte 92 == false
#guard is_all_zero_bytes #[0, 0, 0] == true
#guard is_all_zero_bytes #[0, 1, 0] == false

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- RFC 9110 Section 5.6.4: qdtext is strictly quoted-pair minus '"' (0x22) and '\\' (0x5C).
theorem qdtext_iff_quoted_pair_non_quote_backslash (b : UInt8) :
    is_valid_qdtext_byte b = (is_valid_quoted_pair_byte b && (b != 34) && (b != 92)) := by
  have h := u8_forall_fin (fun x =>
    is_valid_qdtext_byte x == (is_valid_quoted_pair_byte x && (x != 34) && (x != 92)))
    (by decide) b
  exact beq_iff_eq.mp h

theorem qdtext_implies_quoted_pair (b : UInt8) (h : is_valid_qdtext_byte b = true) :
    is_valid_quoted_pair_byte b = true := by
  rw [qdtext_iff_quoted_pair_non_quote_backslash] at h
  simp only [Bool.and_eq_true] at h
  exact h.1.1

theorem quoted_pair_rejects_ctl_and_del (b : UInt8)
    (h : (b < 0x20 ∧ b ≠ 9) ∨ b = 0x7F) :
    is_valid_quoted_pair_byte b = false := by
  have hall := u8_forall_fin (fun x =>
    !(((x < 0x20) && (x != 9)) || (x == 0x7F)) || !is_valid_quoted_pair_byte x)
    (by decide) b
  cases hqp : is_valid_quoted_pair_byte b
  · rfl
  · exfalso
    rw [hqp] at hall
    simp only [Bool.not_true, Bool.or_false, Bool.not_eq_true', Bool.or_eq_false_iff,
      Bool.and_eq_false_iff, decide_eq_false_iff_not, bne_eq_false_iff_eq,
      beq_eq_false_iff_ne] at hall
    rcases h with ⟨hlt, hne9⟩ | h7f
    · rcases hall.1 with hnlt | heq9
      · exact hnlt hlt
      · exact hne9 heq9
    · exact hall.2 h7f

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

theorem is_all_zero_bytes_iff (buf : Array UInt8) :
    is_all_zero_bytes buf = true ↔ ∀ b ∈ buf, b = 0 := by
  unfold is_all_zero_bytes
  have hloop :
      (forIn (m := Id) buf (0 : UInt8) fun b r => pure (ForInStep.yield (r ||| b))).run =
        buf.toList.foldl (· ||| ·) 0 := by
    rw [← Array.forIn_toList (m := Id)]
    exact forIn_or_eq_foldl buf.toList 0
  change (((forIn (m := Id) buf (0 : UInt8) fun b r => pure (ForInStep.yield (r ||| b))).run == 0) = true) ↔ _
  rw [hloop, beq_iff_eq, foldl_or_eq_zero_iff]
  simp only [true_and, Array.mem_toList_iff]

end WingProofs.SecurityPrivacyPassProps

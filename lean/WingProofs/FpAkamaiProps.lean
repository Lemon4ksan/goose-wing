-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.FpAkamai` (generated from fingerprint/akamai_internal.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.FpAkamai

namespace WingProofs.FpAkamaiProps

open Hiss
open WingProofs.Gen.FpAkamai

#guard has_all_four_pseudo_headers #[109, 97, 115, 112] == true
#guard has_all_four_pseudo_headers #[109, 115, 97, 112] == true
#guard has_all_four_pseudo_headers #[109, 109, 115, 112] == false
#guard has_all_four_pseudo_headers #[109, 97, 115] == false
#guard format_akamai_pseudo_headers #[109, 97, 115, 112] #[] == .ok #[109, 44, 97, 44, 115, 44, 112]

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private theorem u8_or_and_distrib (a b c : UInt8) :
    (a ||| b) &&& c = (a &&& c) ||| (b &&& c) := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases a.toBitVec.getLsbD i <;> cases b.toBitVec.getLsbD i <;> cases c.toBitVec.getLsbD i <;> rfl

private theorem u8_or_ne_zero_iff (a b : UInt8) :
    (a ||| b) ≠ 0 ↔ a ≠ 0 ∨ b ≠ 0 := by
  constructor
  · intro h
    by_cases ha : a = 0
    · right; intro hb; subst ha; subst hb; exact h (by decide)
    · exact Or.inl ha
  · rintro (ha | hb) hzero
    · apply ha
      apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hb' := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) hzero
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hb' ⊢
      cases hx : a.toBitVec.getLsbD i <;> simp_all
    · apply hb
      apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hb' := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) hzero
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hb' ⊢
      cases hx : b.toBitVec.getLsbD i <;> simp_all

private theorem akamai_step_spec (m b : UInt8) :
    let m' := m ||| pseudo_header_bit b
    ((m' &&& 1) ≠ 0 ↔ (m &&& 1) ≠ 0 ∨ b = 109) ∧
    ((m' &&& 2) ≠ 0 ↔ (m &&& 2) ≠ 0 ∨ b = 97) ∧
    ((m' &&& 4) ≠ 0 ↔ (m &&& 4) ≠ 0 ∨ b = 115) ∧
    ((m' &&& 8) ≠ 0 ↔ (m &&& 8) ≠ 0 ∨ b = 112) ∧
    (m' &&& 0xF0 = m &&& 0xF0) := by
  have hb_spec :
      ((pseudo_header_bit b &&& 1) ≠ 0 ↔ b = 109) ∧
      ((pseudo_header_bit b &&& 2) ≠ 0 ↔ b = 97) ∧
      ((pseudo_header_bit b &&& 4) ≠ 0 ↔ b = 115) ∧
      ((pseudo_header_bit b &&& 8) ≠ 0 ↔ b = 112) ∧
      ((pseudo_header_bit b &&& 0xF0) = 0) := by
    have hp := u8_forall_fin (fun c =>
      (((pseudo_header_bit c &&& 1) != 0) == (c == 109)) &&
      (((pseudo_header_bit c &&& 2) != 0) == (c == 97)) &&
      (((pseudo_header_bit c &&& 4) != 0) == (c == 115)) &&
      (((pseudo_header_bit c &&& 8) != 0) == (c == 112)) &&
      ((pseudo_header_bit c &&& 0xF0) == 0)) (by decide) b
    simp only [Bool.and_eq_true, beq_iff_eq] at hp
    refine ⟨?_, ?_, ?_, ?_, hp.2⟩
    · rw [← bne_iff_ne, hp.1.1.1.1, beq_iff_eq]
    · rw [← bne_iff_ne, hp.1.1.1.2, beq_iff_eq]
    · rw [← bne_iff_ne, hp.1.1.2, beq_iff_eq]
    · rw [← bne_iff_ne, hp.1.2, beq_iff_eq]
  dsimp only
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · rw [u8_or_and_distrib, u8_or_ne_zero_iff, hb_spec.1]
  · rw [u8_or_and_distrib, u8_or_ne_zero_iff, hb_spec.2.1]
  · rw [u8_or_and_distrib, u8_or_ne_zero_iff, hb_spec.2.2.1]
  · rw [u8_or_and_distrib, u8_or_ne_zero_iff, hb_spec.2.2.2.1]
  · rw [u8_or_and_distrib, hb_spec.2.2.2.2, UInt8.or_zero]

private theorem akamai_foldl_spec (bs : List UInt8) (m : UInt8) :
    let res := bs.foldl (fun acc b => acc ||| pseudo_header_bit b) m
    ((res &&& 1) ≠ 0 ↔ (m &&& 1) ≠ 0 ∨ 109 ∈ bs) ∧
    ((res &&& 2) ≠ 0 ↔ (m &&& 2) ≠ 0 ∨ 97 ∈ bs) ∧
    ((res &&& 4) ≠ 0 ↔ (m &&& 4) ≠ 0 ∨ 115 ∈ bs) ∧
    ((res &&& 8) ≠ 0 ↔ (m &&& 8) ≠ 0 ∨ 112 ∈ bs) ∧
    (res &&& 0xF0 = m &&& 0xF0) := by
  induction bs generalizing m with
  | nil => simp
  | cons b bs ih =>
    simp only [List.foldl_cons, List.mem_cons]
    have hrec := ih (m ||| pseudo_header_bit b)
    have hstep := akamai_step_spec m b
    dsimp only at hrec hstep ⊢
    refine ⟨?_, ?_, ?_, ?_, hrec.2.2.2.2.trans hstep.2.2.2.2⟩
    · rw [hrec.1, hstep.1, or_assoc]; simp only [eq_comm]
    · rw [hrec.2.1, hstep.2.1, or_assoc]; simp only [eq_comm]
    · rw [hrec.2.2.1, hstep.2.2.1, or_assoc]; simp only [eq_comm]
    · rw [hrec.2.2.2.1, hstep.2.2.2.1, or_assoc]; simp only [eq_comm]

private theorem u8_eq_0f_iff (x : UInt8) :
    x = 0x0F ↔
      (x &&& 1) ≠ 0 ∧ (x &&& 2) ≠ 0 ∧ (x &&& 4) ≠ 0 ∧ (x &&& 8) ≠ 0 ∧ (x &&& 0xF0) = 0 := by
  have hp := u8_forall_fin (fun c =>
    (c == 0x0F) == (((c &&& 1) != 0) && ((c &&& 2) != 0) && ((c &&& 4) != 0) &&
      ((c &&& 8) != 0) && ((c &&& 0xF0) == 0))) (by decide) x
  have he := beq_iff_eq.mp hp
  rw [show (x = 0x0F) ↔ ((x == 0x0F) = true) from beq_iff_eq.symm, he]
  simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq, and_assoc]

theorem pseudo_header_bit_values (b : UInt8) :
    pseudo_header_bit b = 0 ∨ pseudo_header_bit b = 1 ∨ pseudo_header_bit b = 2 ∨
    pseudo_header_bit b = 4 ∨ pseudo_header_bit b = 8 := by
  have hp := u8_forall_fin (fun c =>
    let r := pseudo_header_bit c
    (r == 0) || (r == 1) || (r == 2) || (r == 4) || (r == 8)) (by decide) b
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc] at hp
  exact hp

theorem has_all_four_pseudo_headers_iff (pseudos : Array UInt8) (hsz : pseudos.size < 2 ^ 63) :
    has_all_four_pseudo_headers pseudos = true ↔
      pseudos.size = 4 ∧
      (109 ∈ pseudos) ∧ (97 ∈ pseudos) ∧ (115 ∈ pseudos) ∧ (112 ∈ pseudos) := by
  have hlen4 : (Hiss.len pseudos == 4) = true ↔ pseudos.size = 4 := by
    rw [beq_iff_eq]
    constructor
    · intro he
      have ht := congrArg Int64.toInt he
      change (Int64.ofNat pseudos.size).toInt = (4 : Int64).toInt at ht
      rw [int64_toInt_ofNat_lt hsz] at ht
      change (pseudos.size : Int) = 4 at ht; omega
    · intro hs; rw [Hiss.len, hs]; rfl
  have hrun : ∀ (l : List UInt8) (mask : UInt8),
      (Id.run do
        let mut m := mask
        for b in l do
          m := m ||| pseudo_header_bit b
        return m) =
        l.foldl (fun m b => m ||| pseudo_header_bit b) mask := by
    intro l mask
    induction l generalizing mask with
    | nil => rfl
    | cons b bs ih =>
      simp only [Id.run, List.forIn_cons, List.foldl_cons, bind, pure, Pure.pure]
      exact ih (mask ||| pseudo_header_bit b)
  unfold has_all_four_pseudo_headers
  by_cases h4 : pseudos.size = 4
  · have hbt : (Hiss.len pseudos == 4) = true := hlen4.mpr h4
    simp only [Id.run, hbt, Bool.not_true, Bool.false_eq_true, ↓reduceIte, h4, true_and]
    have hbridge : (forIn (m := Id) pseudos 0 fun b r =>
        pure (ForInStep.yield (r ||| pseudo_header_bit b))).run =
        pseudos.toList.foldl (fun m b => m ||| pseudo_header_bit b) 0 := by
      rw [← Array.forIn_toList (m := Id)]
      exact hrun pseudos.toList 0
    change ((forIn (m := Id) pseudos 0 fun b r =>
        pure (ForInStep.yield (r ||| pseudo_header_bit b))).run == 0x0F) = true ↔ _
    rw [hbridge, beq_iff_eq, u8_eq_0f_iff]
    have hspec := akamai_foldl_spec pseudos.toList 0
    dsimp only at hspec
    rw [hspec.1, hspec.2.1, hspec.2.2.1, hspec.2.2.2.1, hspec.2.2.2.2]
    simp only [show ((0 : UInt8) &&& 1) = 0 from rfl, show ((0 : UInt8) &&& 2) = 0 from rfl,
      show ((0 : UInt8) &&& 4) = 0 from rfl, show ((0 : UInt8) &&& 8) = 0 from rfl,
      show ((0 : UInt8) &&& 0xF0) = 0 from rfl, ne_eq, not_true_eq_false, false_or, and_true,
      Array.mem_toList_iff]
  · have hbf : (Hiss.len pseudos == 4) = false :=
      Bool.eq_false_iff.mpr (fun ht => h4 (hlen4.mp ht))
    simp only [Id.run, hbf, Bool.not_false, ↓reduceIte, h4, false_and]
    refine ⟨?_, False.elim⟩
    intro hc; cases hc

end WingProofs.FpAkamaiProps

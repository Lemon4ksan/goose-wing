-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreCryptoCt` (generated from core/crypto/ct.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreCryptoCt

namespace WingProofs.CoreCryptoCtProps

open Hiss
open WingProofs.Gen.CoreCryptoCt

#guard ct_is_zero_bit #[] == 1
#guard ct_is_zero_bit #[0, 0, 0, 0] == 1
#guard ct_is_zero_bit #[0, 1, 0, 0] == 0
#guard ct_is_zero_bit #[0x80] == 0
#guard ct_is_zero_bit #[0xFF] == 0

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private theorem ct_zero_finish_spec (acc : UInt8) :
    let d := (Hiss.cast acc : UInt32)
    let non_zero := Hiss.shr (d ||| (0 - d)) 31
    (Hiss.cast (1 - non_zero) : UInt8) = if acc == 0 then 1 else 0 := by
  have h := u8_forall_fin (fun x =>
    let d := (Hiss.cast x : UInt32)
    let nz := Hiss.shr (d ||| (0 - d)) 31
    (Hiss.cast (1 - nz) : UInt8) == (if x == 0 then 1 else 0)) (by decide) acc
  exact beq_iff_eq.mp h

private theorem u8_or_eq_zero_iff (a b : UInt8) :
    (a ||| b) = 0 ↔ a = 0 ∧ b = 0 := by
  constructor
  · intro h
    constructor
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
      have hbit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) h
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hbit ⊢
      cases ha : a.toBitVec.getLsbD i <;> simp_all
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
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

theorem ct_is_zero_bit_spec (data : Array UInt8) :
    ct_is_zero_bit data = if ∀ b ∈ data, b = 0 then 1 else 0 := by
  unfold ct_is_zero_bit
  have hloop :
      (forIn (m := Id) data (0 : UInt8) fun b r => pure (ForInStep.yield (r ||| b))).run =
        data.toList.foldl (· ||| ·) 0 := by
    rw [← Array.forIn_toList (m := Id)]
    exact forIn_or_eq_foldl data.toList 0
  change (let acc := (forIn (m := Id) data (0 : UInt8) fun b r => pure (ForInStep.yield (r ||| b))).run
    let d := (Hiss.cast acc : UInt32)
    let non_zero := Hiss.shr (d ||| (0 - d)) 31
    (Hiss.cast (1 - non_zero) : UInt8)) = _
  rw [hloop, ct_zero_finish_spec]
  by_cases hall : ∀ b ∈ data, b = 0
  · have hlist : ∀ b ∈ data.toList, b = 0 := fun b hb => hall b (Array.mem_toList_iff.mp hb)
    have hz : data.toList.foldl (· ||| ·) 0 = 0 := (foldl_or_eq_zero_iff _ 0).mpr ⟨rfl, hlist⟩
    rw [hz, ite_eq_left hall]; rfl
  · have hnz : data.toList.foldl (· ||| ·) 0 ≠ 0 := by
      intro hz
      have hlist := ((foldl_or_eq_zero_iff _ 0).mp hz).2
      exact hall (fun b hb => hlist b (Array.mem_toList_iff.mpr hb))
    rw [ite_eq_right hall]
    simp only [beq_false_of_ne hnz]; rfl

theorem ct_is_zero_bit_binary (data : Array UInt8) :
    ct_is_zero_bit data = 0 ∨ ct_is_zero_bit data = 1 := by
  rw [ct_is_zero_bit_spec]
  split <;> simp

theorem ct_is_zero_bit_eq_one_iff (data : Array UInt8) :
    ct_is_zero_bit data = 1 ↔ ∀ b ∈ data, b = 0 := by
  rw [ct_is_zero_bit_spec]
  by_cases hall : ∀ b ∈ data, b = 0
  · rw [ite_eq_left hall]; exact ⟨fun _ => hall, fun _ => rfl⟩
  · rw [ite_eq_right hall]; exact ⟨fun h => (by cases h), fun h => absurd h hall⟩

theorem ct_is_zero_bit_eq_zero_iff (data : Array UInt8) :
    ct_is_zero_bit data = 0 ↔ ∃ b ∈ data, b ≠ 0 := by
  rw [ct_is_zero_bit_spec]
  by_cases hall : ∀ b ∈ data, b = 0
  · rw [ite_eq_left hall]
    constructor
    · intro h; cases h
    · rintro ⟨b, hb, hne⟩; exact absurd (hall b hb) hne
  · rw [ite_eq_right hall]
    constructor
    · intro _
      exact Classical.not_forall.mp hall |>.imp fun b hb =>
        let ⟨hmem, hne⟩ := Classical.not_imp.mp hb
        ⟨hmem, hne⟩
    · intro _; rfl

end WingProofs.CoreCryptoCtProps

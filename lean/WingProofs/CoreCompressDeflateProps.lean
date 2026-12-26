-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreCompressDeflate`
-- (generated from core/compress/deflate.goose).
-- Covers RFC 1951 bit-reversal involution, length/distance code-index totality & table bounds,
-- and incomplete distance tree validation.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreCompressDeflate

namespace WingProofs.CoreCompressDeflateProps

open Hiss
open WingProofs.Gen.CoreCompressDeflate

#guard reverse_bits_u32 0xB4 8 == .ok 0x2D
#guard reverse_bits_u32 0x2D 8 == .ok 0xB4
#guard length_code_index 3 == .ok 0
#guard length_code_index 258 == .ok 28
#guard dist_code_index 1 == .ok 0
#guard dist_code_index 32768 == .ok 29
#guard validate_incomplete_distance_codes #[0, 0] 0 2 == .ok true
#guard validate_incomplete_distance_codes #[1, 0] 0 2 == .ok true
#guard validate_incomplete_distance_codes #[2, 0] 0 2 == .ok false

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- `reverse_bits_u32` is an exact involution for every code width `len ∈ 1..8` and every `len`-bit code.
set_option maxRecDepth 4096 in
theorem reverse_bits_u32_involution_1_to_8 :
    ∀ (len : Fin 8) (v : Fin 256),
      let w : UInt32 := UInt32.ofNat (len.val + 1)
      let masked : UInt32 := UInt32.ofNat (v.val % (2 ^ (len.val + 1)))
      (do
        let r1 ← reverse_bits_u32 masked w
        reverse_bits_u32 r1 w) = .ok masked := by
  have h2d : ∀ (len : Fin 8) (hi : Fin 16) (lo : Fin 16),
      let w : UInt32 := UInt32.ofNat (len.val + 1)
      let k := hi.val * 16 + lo.val
      (if k < 2 ^ (len.val + 1) then
        let masked : UInt32 := UInt32.ofNat k
        decide ((do
          let r1 ← reverse_bits_u32 masked w
          reverse_bits_u32 r1 w) = .ok masked)
       else true) = true := by
    decide
  intro len v
  let m := v.val % (2 ^ (len.val + 1))
  have hm_lt : m < 2 ^ (len.val + 1) := Nat.mod_lt _ (Nat.pow_pos (by decide))
  have hm_256 : m < 256 :=
    Nat.lt_of_lt_of_le hm_lt (show 2 ^ (len.val + 1) ≤ 2 ^ 8 from Nat.pow_le_pow_right (by decide) (by omega))
  have hk := h2d len ⟨m / 16, by omega⟩ ⟨m % 16, by omega⟩
  have heq : (m / 16) * 16 + m % 16 = m := by omega
  simp only [heq, hm_lt, ↓reduceIte] at hk
  exact decide_eq_true_eq.mp hk

-- `BIT_REV8` is an exact 8-bit bit-reversal involution across all 256 bytes.
set_option maxRecDepth 4096 in
theorem reverse_bits_u32_byte_involution (b : UInt8) :
    (do
      let r1 ← reverse_bits_u32 (Hiss.cast b : UInt32) 8
      reverse_bits_u32 r1 8) = .ok (Hiss.cast b : UInt32) := by
  have h := u8_forall_fin (fun x =>
    decide ((do
      let r1 ← reverse_bits_u32 (Hiss.cast x : UInt32) 8
      reverse_bits_u32 r1 8) = .ok (Hiss.cast x : UInt32))) (by decide) b
  exact decide_eq_true_eq.mp h

set_option maxRecDepth 2048 in
private theorem length_sym_size : LENGTH_SYM.size = 256 := rfl

set_option maxRecDepth 4096 in
private theorem dist_sym_size : DIST_SYM.size = 512 := rfl

-- `length_code_index` is total across all `Int32` inputs and ALWAYS returns a symbol index ≤ 28.
theorem length_code_index_total_and_bounded (l : Int32) :
    ∃ sym, length_code_index l = .ok sym ∧ sym ≤ 28 := by
  unfold length_code_index
  have hmask : (((Hiss.cast l : UInt32) - 3) &&& 255).toNat < 256 := by
    rw [UInt32.toNat_and, show (255 : UInt32).toNat = 2 ^ 8 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod _ 8]
    exact Nat.mod_lt _ (by decide)
  have hcast : (Hiss.cast (((Hiss.cast l : UInt32) - 3) &&& 255) : Int64).toInt =
      ((((Hiss.cast l : UInt32) - 3) &&& 255).toNat : Int) := by
    change (BitVec.ofInt 64 ((((Hiss.cast l : UInt32) - 3) &&& 255).toNat : Int)).toInt = _
    rw [BitVec.ofInt_natCast]
    exact int64_toInt_ofNat_lt (by omega)
  have hget := Hiss.get_of_bounds LENGTH_SYM
    (Hiss.cast (((Hiss.cast l : UInt32) - 3) &&& 255) : Int64)
    (by omega) (by rw [length_sym_size]; omega)
  rw [hget]
  simp only [bind, Except.bind, pure, Except.pure]
  refine ⟨_, rfl, ?_⟩
  split
  · rename_i hlt
    have hlt_n : (LENGTH_SYM[(Hiss.cast (((Hiss.cast l : UInt32) - 3) &&& 255) : Int64).toInt.toNat]'(by
      rw [length_sym_size]; omega)).toNat < 29 := UInt8.lt_iff_toNat_lt.mp hlt
    apply UInt32.le_iff_toNat_le.mpr
    rw [Hiss.cast_u8_u32_eq]
    change (BitVec.setWidth 32 _).toNat ≤ 28
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
    exact Nat.le_of_lt_succ hlt_n
  · decide

-- `dist_code_index` is total across all `Int32` inputs and ALWAYS returns a symbol index ≤ 29.
theorem dist_code_index_total_and_bounded (d : Int32) :
    ∃ sym, dist_code_index d = .ok sym ∧ sym ≤ 29 := by
  unfold dist_code_index
  dsimp only
  generalize (if (Hiss.cast d : UInt32) - 1 < 256 then (Hiss.cast d : UInt32) - 1
              else 256 + Hiss.shr ((Hiss.cast d : UInt32) - 1) 7) = idx
  have hds := dist_sym_size
  generalize DIST_SYM = tbl at hds ⊢
  have hmask : (idx &&& 511).toNat < 512 := by
    rw [UInt32.toNat_and, show (511 : UInt32).toNat = 2 ^ 9 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod _ 9]
    exact Nat.mod_lt _ (by decide)
  have hcast : (Hiss.cast (idx &&& 511) : Int64).toInt = ((idx &&& 511).toNat : Int) := by
    change (BitVec.ofInt 64 ((idx &&& 511).toNat : Int)).toInt = _
    rw [BitVec.ofInt_natCast]
    exact int64_toInt_ofNat_lt (by omega)
  have hget := Hiss.get_of_bounds tbl
    (Hiss.cast (idx &&& 511) : Int64)
    (by omega) (by rw [hds]; omega)
  rw [hget]
  simp only [bind, Except.bind, pure, Except.pure]
  refine ⟨_, rfl, ?_⟩
  split
  · rename_i hlt
    have hlt_n : (tbl[(Hiss.cast (idx &&& 511) : Int64).toInt.toNat]'(by
      rw [hds]; omega)).toNat < 30 := UInt8.lt_iff_toNat_lt.mp hlt
    apply UInt32.le_iff_toNat_le.mpr
    rw [Hiss.cast_u8_u32_eq]
    change (BitVec.setWidth 32 _).toNat ≤ 29
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
    exact Nat.le_of_lt_succ hlt_n
  · decide

-- RFC 1951 §3.2.5: `length_code_index` is monotone on all valid DEFLATE match lengths [3, 258].
set_option maxRecDepth 16384 in
theorem length_code_index_monotone_valid :
    ∀ k : Fin 255,
      match length_code_index (Int32.ofNat (k.val + 3)),
            length_code_index (Int32.ofNat (k.val + 4)) with
      | .ok a, .ok b => a ≤ b
      | _, _ => False := by
  have h2d : ∀ (hi : Fin 16) (lo : Fin 16),
      let k := hi.val * 16 + lo.val
      (if k < 255 then
        match length_code_index (Int32.ofNat (k + 3)),
              length_code_index (Int32.ofNat (k + 4)) with
        | .ok a, .ok b => decide (a ≤ b)
        | _, _ => false
       else true) = true := by
    decide
  intro k
  have hk := h2d ⟨k.val / 16, by omega⟩ ⟨k.val % 16, by omega⟩
  have heq : (k.val / 16) * 16 + k.val % 16 = k.val := by omega
  simp only [heq, k.isLt, ↓reduceIte] at hk
  cases h1 : length_code_index (Int32.ofNat (k.val + 3)) with
  | error e => rw [h1] at hk; cases hk
  | ok a =>
    cases h2 : length_code_index (Int32.ofNat (k.val + 4)) with
    | error e => rw [h1, h2] at hk; cases hk
    | ok b =>
      rw [h1, h2] at hk
      exact decide_eq_true_eq.mp hk

end WingProofs.CoreCompressDeflateProps

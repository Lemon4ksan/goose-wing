-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreMathFlatIndex` (generated from core/math/flat_index.goose).
-- Covers SWAR 7-bit SwissTable tag isolation (occupied tags NEVER collide with EMPTY/DELETED),
-- SWAR match bitmask hygiene, power-of-two capacity invariants, and `flat_index_clear` size/gen safety.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreMathFlatIndex

namespace WingProofs.CoreMathFlatIndexProps

open Hiss
open WingProofs.Gen.CoreMathFlatIndex

#guard swar_tag_byte 0 == 0
#guard swar_tag_byte 0xFFFFFFFFFFFFFFFF == 0x7F
#guard swar_match_empty 0x8080808080808080 == 0x8080808080808080
#guard swar_match_empty 0x0000000000000000 == 0
#guard swar_match_free 0x80FE007F80FE007F == 0x8080000080800000
#guard swar_slices_valid 8 8 8 8 == true
#guard swar_slices_valid 7 7 7 7 == false
#guard swar_slices_valid 12 12 12 12 == false
#guard swar_slices_valid 8 8 8 4 == false

-- Occupied SWAR tags ALWAYS lie strictly in `[0x00, 0x7F]`, so they NEVER collide with
-- `SWAR_CTRL_EMPTY` (0x80) or `SWAR_CTRL_DELETED` (0xFE) or any free sentinel (high bit 1).
theorem swar_tag_byte_lt_128 (h : UInt64) :
    (swar_tag_byte h).toNat < 128 ∧
    swar_tag_byte h ≠ SWAR_CTRL_EMPTY ∧
    swar_tag_byte h ≠ 0xFE ∧
    (swar_tag_byte h &&& 0x80) = 0 := by
  have hlt : (swar_tag_byte h).toNat < 128 := by
    unfold swar_tag_byte
    dsimp only [Id.run, pure, Pure.pure]
    rw [Hiss.shr_u64_nat_eq, show UInt64.ofNat (57 % 64) = 57 from rfl, Hiss.cast_u64_u8_eq]
    have hbv : h.toNat < 2 ^ 64 := h.toBitVec.isLt
    have hshr : (h >>> (57 : UInt64)).toNat < 128 := by
      rw [UInt64.toNat_shiftRight, show (57 : UInt64).toNat % 64 = 57 from rfl,
        Nat.shiftRight_eq_div_pow]
      omega
    have hshr' : (h >>> (57 : UInt64)).toBitVec.toNat < 128 := hshr
    change ((h >>> (57 : UInt64)).toBitVec.setWidth 8).toNat < 128
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
    exact hshr'
  refine ⟨hlt, ?_, ?_, ?_⟩
  · intro heq; rw [heq] at hlt; exact absurd hlt (by decide)
  · intro heq; rw [heq] at hlt; exact absurd hlt (by decide)
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq
    intro i hi
    rw [UInt8.toBitVec_and, BitVec.getLsbD_and,
      show (0 : UInt8).toBitVec = 0#8 from rfl, BitVec.getLsbD_zero]
    change ((swar_tag_byte h).toNat.testBit i && (0x80 : UInt8).toBitVec.getLsbD i) = false
    by_cases h7 : i = 7
    · subst h7
      have htb : (swar_tag_byte h).toNat.testBit 7 = false :=
        Nat.testBit_lt_two_pow (by change (swar_tag_byte h).toNat < 128; exact hlt)
      simp [htb]
    · have h0 : (0x80 : UInt8).toBitVec.getLsbD i = false := by
        match i with
        | 0 | 1 | 2 | 3 | 4 | 5 | 6 => decide
        | 7 => exact absurd rfl h7
        | k + 8 => omega
      rw [h0]; simp

-- `swar_match_byte` and `swar_match_free` ONLY ever set bits in `SWAR_MASK_HI` (bit 7 of each lane).
theorem swar_match_masks_only_high_bits (word : UInt64) (needle : UInt8) :
    (swar_match_byte word needle &&& ~~~SWAR_MASK_HI) = 0 ∧
    (swar_match_empty word &&& ~~~SWAR_MASK_HI) = 0 ∧
    (swar_match_free word &&& ~~~SWAR_MASK_HI) = 0 := by
  have hmask : ∀ x : UInt64, (x &&& SWAR_MASK_HI) &&& ~~~SWAR_MASK_HI = 0 := fun x => by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt64.toBitVec_and, UInt64.toBitVec_not, BitVec.getLsbD_and, BitVec.getLsbD_not,
      decide_eq_true hi, Bool.true_and]
    cases SWAR_MASK_HI.toBitVec.getLsbD i <;> simp
  exact ⟨hmask _, hmask _, hmask _⟩

-- Uniform word of `needle` matches ALL 8 lanes (`SWAR_MASK_HI = 0x8080808080808080`).
theorem swar_match_byte_uniform_matches_all (needle : UInt8) :
    swar_match_byte ((Hiss.cast needle : UInt64) * SWAR_MASK_LO) needle = SWAR_MASK_HI := by
  unfold swar_match_byte
  dsimp only [Id.run, pure, Pure.pure]
  have hxor : ((Hiss.cast needle : UInt64) * SWAR_MASK_LO) ^^^ ((Hiss.cast needle : UInt64) * SWAR_MASK_LO) = 0 := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp
  rw [hxor]
  decide

-- `swar_match_free` is idempotent.
theorem swar_match_free_idempotent (word : UInt64) :
    swar_match_free (swar_match_free word) = swar_match_free word := by
  unfold swar_match_free
  dsimp only [Id.run, pure, Pure.pure]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt64.toBitVec_and, BitVec.getLsbD_and]
  cases SWAR_MASK_HI.toBitVec.getLsbD i <;> simp

-- `swar_slices_valid` enforces power-of-two capacity in `[8, FLAT_INDEX_MAX_CAP]` and equal lengths.
theorem swar_slices_valid_spec (cl kl sl gl : Int64) :
    swar_slices_valid cl kl sl gl = true ↔
      cl ≥ 8 ∧
      (Hiss.cast cl : UInt64) ≤ FLAT_INDEX_MAX_CAP ∧
      is_pow2_u64 (Hiss.cast cl : UInt64) = true ∧
      kl = cl ∧ sl = cl ∧ gl = cl := by
  unfold swar_slices_valid
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h8 : cl ≥ 8
  · simp only [h8, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, true_and, and_assoc]
  · simp only [decide_eq_false h8, Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
    intro h; exact h8 h.1

theorem swar_slices_valid_rejects_lt8 (cl kl sl gl : Int64) (h : cl < 8) :
    swar_slices_valid cl kl sl gl = false := by
  cases hb : swar_slices_valid cl kl sl gl
  · rfl
  · exfalso
    exact Int64.not_le.mpr h ((swar_slices_valid_spec cl kl sl gl).mp hb).1

theorem is_pow2_u64_zero : is_pow2_u64 0 = false := rfl

theorem mul_wide_u64_exact (a b : UInt64) :
    (WingProofs.Gen.CoreMathFlatIndex.mul_wide_u64 a b).1.toNat +
    (WingProofs.Gen.CoreMathFlatIndex.mul_wide_u64 a b).2.toNat * 2 ^ 64 = a.toNat * b.toNat := by
  have hspec := Hiss.mul_wide_u64_spec a b
  unfold WingProofs.Gen.CoreMathFlatIndex.mul_wide_u64
  dsimp only [Id.run, pure, Pure.pure]
  have h1 : (a * b).toNat = (Hiss.mul_wide_u64 a b).1.toNat := by
    unfold Hiss.mul_wide_u64
    rw [UInt64.toNat_mul, UInt64.toNat_ofNat']
  rw [h1]
  exact hspec

-- `flat_index_clear` preserves bucket array length.
theorem flat_index_clear_preserves_size (buckets : Array FlatIndexBucket) :
    (flat_index_clear buckets).size = buckets.size := by
  unfold flat_index_clear
  have hinv := Hiss.forIn_range_inv buckets.size buckets
    (fun _ s => s.size = buckets.size)
    (fun i s => pure (ForInStep.yield
      (s.set! i { (s.getD i default) with occupied := false, key := 0 })))
    rfl
    (fun i s _ hs => ⟨_, rfl, by simp [hs]⟩)
  exact hinv

end WingProofs.CoreMathFlatIndexProps

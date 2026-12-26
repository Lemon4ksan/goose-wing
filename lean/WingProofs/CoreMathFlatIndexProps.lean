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

private theorem fi_u64_and_mask32 (x : UInt64) :
    (x &&& 0xFFFFFFFF).toNat = x.toNat % 2 ^ 32 := by
  rw [UInt64.toNat_and, show (0xFFFFFFFF : UInt64).toNat = 2 ^ 32 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod]

private theorem fi_u64_shr32 (x : UInt64) :
    (Hiss.shr x 32).toNat = x.toNat / 2 ^ 32 := by
  rw [Hiss.shr_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
    UInt64.toNat_shiftRight, show (32 : UInt64).toNat % 64 = 32 from rfl,
    Nat.shiftRight_eq_div_pow]

private theorem fi_u64_shl32 (x : UInt64) :
    (Hiss.shl x 32).toNat = (x.toNat % 2 ^ 32) * 2 ^ 32 := by
  rw [Hiss.shl_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
    UInt64.toNat_shiftLeft, show (32 : UInt64).toNat % 64 = 32 from rfl, Nat.shiftLeft_eq]
  have h1 : (x.toNat * 2 ^ 32) % (2 ^ 32 * 2 ^ 32) = (x.toNat % 2 ^ 32) * 2 ^ 32 := by
    rw [Nat.mul_mod_mul_right]
  simpa [show (2 ^ 64 : Nat) = 2 ^ 32 * 2 ^ 32 by decide] using h1

private theorem fi_nat_or_disjoint_32 (a b : Nat) (ha : a < 2 ^ 32) :
    a ||| (b * 2 ^ 32) = a + b * 2 ^ 32 := by
  have hdisj : a &&& (b * 2 ^ 32) = 0 := by
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_and, Nat.zero_testBit, Nat.testBit_mul_two_pow]
    by_cases hi : i < 32
    · simp [show ¬(32 ≤ i) by omega]
    · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le ha (Nat.pow_le_pow_right (by decide) (by omega))),
        Bool.false_and]
  have hor_add : ∀ x y : Nat, x &&& y = 0 → x ||| y = x + y := by
    intro x
    induction x using Nat.strongRecOn with
    | ind x ih =>
      intro y h
      by_cases hx : x = 0
      · subst hx; simp
      · have hhalf : (x / 2) &&& (y / 2) = 0 := by
          apply Nat.eq_of_testBit_eq; intro j
          have := congrArg (fun z => z.testBit (j + 1)) h
          rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.zero_testBit] at this
          rw [Nat.testBit_and, Nat.zero_testBit]; exact this
        have hbit0 : ¬(x % 2 = 1 ∧ y % 2 = 1) := by
          intro ⟨hx1, hy1⟩
          have := congrArg (fun z => z.testBit 0) h
          rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.zero_testBit, hx1, hy1] at this
          exact Bool.noConfusion this
        have hrec := ih (x / 2) (by omega) (y / 2) hhalf
        apply Nat.eq_of_testBit_eq; intro i
        cases i with
        | zero =>
          rw [Nat.testBit_or, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
          have : x % 2 = 0 ∨ x % 2 = 1 := by omega
          have : y % 2 = 0 ∨ y % 2 = 1 := by omega
          rcases ‹x % 2 = 0 ∨ x % 2 = 1› with hA | hA <;>
            rcases ‹y % 2 = 0 ∨ y % 2 = 1› with hB | hB <;>
            simp_all [Nat.add_mod]
        | succ k =>
          rw [Nat.testBit_or, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
          have hdiv : (x + y) / 2 = x / 2 + y / 2 := by omega
          rw [hdiv, ← hrec, Nat.testBit_or]
  exact hor_add a (b * 2 ^ 32) hdisj

theorem mul_wide_u64_exact (a b : UInt64) :
    (WingProofs.Gen.CoreMathFlatIndex.mul_wide_u64 a b).1.toNat +
    (WingProofs.Gen.CoreMathFlatIndex.mul_wide_u64 a b).2.toNat * 2 ^ 64 = a.toNat * b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  let a0 := a.toNat % 2 ^ 32
  let a1 := a.toNat / 2 ^ 32
  let b0 := b.toNat % 2 ^ 32
  let b1 := b.toNat / 2 ^ 32
  have ha0 : a0 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hb0 : b0 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have ha1 : a1 < 2 ^ 32 := by dsimp only [a1]; omega
  have hb1 : b1 < 2 ^ 32 := by dsimp only [b1]; omega
  have hmul_lt : ∀ x y : Nat, x < 2 ^ 32 → y < 2 ^ 32 → x * y < 2 ^ 64 := fun x y hx hy => by
    have hle : x * y ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
      Nat.mul_le_mul (Nat.le_sub_one_of_lt hx) (Nat.le_sub_one_of_lt hy)
    have hmax : (2 ^ 32 - 1) * (2 ^ 32 - 1) < 2 ^ 64 := by decide
    omega
  have hp0 : ((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF)).toNat = a0 * b0 := by
    rw [UInt64.toNat_mul, fi_u64_and_mask32, fi_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a0 b0 ha0 hb0)]
  have hp1 : ((a &&& 0xFFFFFFFF) * Hiss.shr b 32).toNat = a0 * b1 := by
    rw [UInt64.toNat_mul, fi_u64_and_mask32, fi_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a0 b1 ha0 hb1)]
  have hp2 : (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)).toNat = a1 * b0 := by
    rw [UInt64.toNat_mul, fi_u64_shr32, fi_u64_and_mask32, Nat.mod_eq_of_lt (hmul_lt a1 b0 ha1 hb0)]
  have hp3 : (Hiss.shr a 32 * Hiss.shr b 32).toNat = a1 * b1 := by
    rw [UInt64.toNat_mul, fi_u64_shr32, fi_u64_shr32, Nat.mod_eq_of_lt (hmul_lt a1 b1 ha1 hb1)]
  have hp0_le : a0 * b0 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha0) (Nat.le_sub_one_of_lt hb0)
  have hp1_le : a0 * b1 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha0) (Nat.le_sub_one_of_lt hb1)
  have hp2_le : a1 * b0 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha1) (Nat.le_sub_one_of_lt hb0)
  have hp3_le : a1 * b1 ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha1) (Nat.le_sub_one_of_lt hb1)
  have hp0_hi : a0 * b0 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  have hp1_lo : a0 * b1 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hp2_lo : a1 * b0 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have hp1_hi : a0 * b1 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  have hp2_hi : a1 * b0 / 2 ^ 32 ≤ 2 ^ 32 - 2 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) / 2 ^ 32 = 2 ^ 32 - 2 := by decide
    omega
  let mid_u : UInt64 :=
    ((Hiss.shr ((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF)) 32) +
      (((a &&& 0xFFFFFFFF) * Hiss.shr b 32) &&& 0xFFFFFFFF)) +
    ((Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) &&& 0xFFFFFFFF)
  have hmid : mid_u.toNat = a0 * b0 / 2 ^ 32 + a0 * b1 % 2 ^ 32 + a1 * b0 % 2 ^ 32 := by
    dsimp only [mid_u]
    rw [UInt64.toNat_add, UInt64.toNat_add, fi_u64_shr32, fi_u64_and_mask32, fi_u64_and_mask32,
      hp0, hp1, hp2, Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  have hmid_hi : mid_u.toNat / 2 ^ 32 ≤ 2 := by rw [hmid]; omega
  have hlo : (((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF) &&& 0xFFFFFFFF) ||| Hiss.shl mid_u 32).toNat =
      a0 * b0 % 2 ^ 32 + (mid_u.toNat % 2 ^ 32) * 2 ^ 32 := by
    rw [UInt64.toNat_or, fi_u64_and_mask32, hp0, fi_u64_shl32]
    exact fi_nat_or_disjoint_32 _ _ (Nat.mod_lt _ (by decide))
  have hhi_sum_lt : a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 + mid_u.toNat / 2 ^ 32 < 2 ^ 64 := by
    have : (2 ^ 32 - 1) * (2 ^ 32 - 1) + (2 ^ 32 - 2) + (2 ^ 32 - 2) + 2 < 2 ^ 64 := by decide
    omega
  have hhi :
      ((((Hiss.shr a 32 * Hiss.shr b 32) +
          Hiss.shr ((a &&& 0xFFFFFFFF) * Hiss.shr b 32) 32) +
        Hiss.shr (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) 32) +
       Hiss.shr mid_u 32).toNat =
      a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 + mid_u.toNat / 2 ^ 32 := by
    rw [UInt64.toNat_add, UInt64.toNat_add, UInt64.toNat_add,
      hp3, fi_u64_shr32, hp1, fi_u64_shr32, hp2, fi_u64_shr32]
    rw [Nat.mod_eq_of_lt (by omega : a1 * b1 + a0 * b1 / 2 ^ 32 < 2 ^ 64)]
    rw [Nat.mod_eq_of_lt (by omega : a1 * b1 + a0 * b1 / 2 ^ 32 + a1 * b0 / 2 ^ 32 < 2 ^ 64)]
    rw [Nat.mod_eq_of_lt hhi_sum_lt]
  unfold WingProofs.Gen.CoreMathFlatIndex.mul_wide_u64
  dsimp only [Id.run, pure, Pure.pure]
  change (((a &&& 0xFFFFFFFF) * (b &&& 0xFFFFFFFF) &&& 0xFFFFFFFF) ||| Hiss.shl mid_u 32).toNat +
    ((((Hiss.shr a 32 * Hiss.shr b 32) +
        Hiss.shr ((a &&& 0xFFFFFFFF) * Hiss.shr b 32) 32) +
      Hiss.shr (Hiss.shr a 32 * (b &&& 0xFFFFFFFF)) 32) +
     Hiss.shr mid_u 32).toNat * 2 ^ 64 = _
  rw [hlo, hhi]
  have ha_eq : a.toNat = a0 + a1 * 2 ^ 32 := by dsimp only [a0, a1]; omega
  have hb_eq : b.toNat = b0 + b1 * 2 ^ 32 := by dsimp only [b0, b1]; omega
  have hmul_exp : (a0 + a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32) =
      a0 * b0 + (a0 * b1 + a1 * b0) * 2 ^ 32 + a1 * b1 * 2 ^ 64 := by
    calc (a0 + a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32)
        = a0 * (b0 + b1 * 2 ^ 32) + (a1 * 2 ^ 32) * (b0 + b1 * 2 ^ 32) := Nat.add_mul _ _ _
      _ = (a0 * b0 + a0 * (b1 * 2 ^ 32)) + ((a1 * 2 ^ 32) * b0 + (a1 * 2 ^ 32) * (b1 * 2 ^ 32)) := by
            rw [Nat.mul_add, Nat.mul_add]
      _ = a0 * b0 + ((a0 * b1) * 2 ^ 32 + (a1 * b0) * 2 ^ 32) + (a1 * b1) * (2 ^ 32 * 2 ^ 32) := by
            have h1 : a0 * (b1 * 2 ^ 32) = (a0 * b1) * 2 ^ 32 := (Nat.mul_assoc _ _ _).symm
            have h2 : (a1 * 2 ^ 32) * b0 = (a1 * b0) * 2 ^ 32 := Nat.mul_right_comm _ _ _
            have h3 : (a1 * 2 ^ 32) * (b1 * 2 ^ 32) = (a1 * b1) * (2 ^ 32 * 2 ^ 32) := by
              rw [Nat.mul_assoc a1 (2 ^ 32), Nat.mul_left_comm (2 ^ 32) b1 (2 ^ 32), ← Nat.mul_assoc]
            rw [h1, h2, h3]; omega
      _ = a0 * b0 + (a0 * b1 + a1 * b0) * 2 ^ 32 + a1 * b1 * 2 ^ 64 := by
            rw [← Nat.add_mul, show (2 ^ 32 * 2 ^ 32 : Nat) = 2 ^ 64 by decide]
  rw [ha_eq, hb_eq, hmul_exp]
  have h0 : a0 * b0 = a0 * b0 % 2 ^ 32 + (a0 * b0 / 2 ^ 32) * 2 ^ 32 := by omega
  have h1 : a0 * b1 = a0 * b1 % 2 ^ 32 + (a0 * b1 / 2 ^ 32) * 2 ^ 32 := by omega
  have h2 : a1 * b0 = a1 * b0 % 2 ^ 32 + (a1 * b0 / 2 ^ 32) * 2 ^ 32 := by omega
  have hm : mid_u.toNat = mid_u.toNat % 2 ^ 32 + (mid_u.toNat / 2 ^ 32) * 2 ^ 32 := by omega
  omega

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

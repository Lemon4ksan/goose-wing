-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.CoreBits` (generated from core/math/bits.goose).
-- Pure kernel proofs (zero decision-procedure tactics or extra axioms).
-- Note: write_le_u16/u32/u64 are excluded due to hiss v0.4.0 codegen bug emitting raw Goose syntax.
import WingModels.CoreBits

namespace WingVerify.CoreBits

open Hiss
open WingModels.CoreBits

#guard rotl32 0x12345678 8 == 0x34567812
#guard rotr32 0x34567812 8 == 0x12345678
#guard rotl64 0x0123456789ABCDEF 16 == 0x456789ABCDEF0123
#guard rotr64 0x456789ABCDEF0123 16 == 0x0123456789ABCDEF
#guard is_pow2_u64 0 == false
#guard is_pow2_u64 1 == true
#guard is_pow2_u64 0x8000000000000000 == true
#guard is_pow2_u64 6 == false
#guard next_pow2_u64 0 == 1
#guard next_pow2_u64 1 == 1
#guard next_pow2_u64 5 == 8
#guard next_pow2_u64 8 == 8
#guard next_pow2_u64 0x8000000000000001 == 0x8000000000000000
#guard read_le_u16 #[0x34, 0x12] 0 == .ok 0x1234
#guard read_be_u16 #[0x12, 0x34] 0 == .ok 0x1234
#guard read_le_u24 #[0x56, 0x34, 0x12] 0 == .ok 0x123456
#guard read_be_u24 #[0x12, 0x34, 0x56] 0 == .ok 0x123456
#guard read_le_u32 #[0x78, 0x56, 0x34, 0x12] 0 == .ok 0x12345678
#guard read_be_u32 #[0x12, 0x34, 0x56, 0x78] 0 == .ok 0x12345678
#guard read_le_u64 #[0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01] 0 == .ok 0x0123456789ABCDEF
#guard read_be_u64 #[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF] 0 == .ok 0x0123456789ABCDEF
#guard swar_eq_mask 0x4142414341444145 0x41 == 0x8000800080008000
#guard swar_has_zero_byte 0x0102030405060708 == false
#guard swar_has_zero_byte 0x0102000405060708 == true
#guard swar_has_ctl_or_del 0x4142434445464748 == false
#guard swar_has_ctl_or_del 0x41421F4445464748 == true
#guard swar_has_ctl_or_del 0x41427F4445464748 == true

private theorem shl_u32_u32_eq (x b : UInt32) :
    Hiss.shl x b = x <<< (UInt32.ofNat (b.toNat % 32)) := by
  simpa [Hiss.shl, ShiftCount.toIntCount] using shl_u32_nat_eq x b.toNat

private theorem shr_u64_u64_eq (x b : UInt64) :
    Hiss.shr x b = x >>> (UInt64.ofNat (b.toNat % 64)) := by
  simpa [Hiss.shr, ShiftCount.toIntCount] using shr_u64_nat_eq x b.toNat

private theorem shl_u64_u64_eq (x b : UInt64) :
    Hiss.shl x b = x <<< (UInt64.ofNat (b.toNat % 64)) := by
  simpa [Hiss.shl, ShiftCount.toIntCount] using shl_u64_nat_eq x b.toNat

private theorem u32_and31_toNat (r : UInt32) : (r &&& 31).toNat = r.toNat % 32 := by
  change r.toNat &&& 31 = r.toNat % 32
  exact Nat.and_two_pow_sub_one_eq_mod r.toNat 5

private theorem u32_and63_toNat (r : UInt32) : (r &&& 63).toNat = r.toNat % 64 := by
  change r.toNat &&& 63 = r.toNat % 64
  exact Nat.and_two_pow_sub_one_eq_mod r.toNat 6

private theorem u32_neg_and31 (r : UInt32) : ((0 - r) &&& 31).toNat = (32 - r.toNat % 32) % 32 := by
  rw [u32_and31_toNat]
  have hr : r.toNat < 2 ^ 32 := r.toBitVec.isLt
  change (2 ^ 32 - r.toNat + 0) % 2 ^ 32 % 32 = (32 - r.toNat % 32) % 32
  omega

private theorem u32_neg_and63 (r : UInt32) : ((0 - r) &&& 63).toNat = (64 - r.toNat % 64) % 64 := by
  rw [u32_and63_toNat]
  have hr : r.toNat < 2 ^ 32 := r.toBitVec.isLt
  change (2 ^ 32 - r.toNat + 0) % 2 ^ 32 % 64 = (64 - r.toNat % 64) % 64
  omega

private theorem bv_getLsbD_rotl {w : Nat} (x : BitVec w) (k i : Nat) (hk : k < w) (hi : i < w) :
    ((x <<< k) ||| (x >>> ((w - k) % w))).getLsbD i =
      x.getLsbD ((i + w - k) % w) := by
  rw [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_ushiftRight]
  by_cases h0 : k = 0
  · subst h0
    simp only [Nat.sub_zero, Nat.mod_self, Nat.add_zero, Nat.mod_eq_of_lt hi,
      Nat.not_lt_zero, decide_false, Bool.false_and, hi, decide_true, Bool.true_and,
      Bool.false_or]
    have hadd_mod : (i + w) % w = i := by rw [Nat.add_mod_right, Nat.mod_eq_of_lt hi]
    simp [hadd_mod, Nat.not_lt.mpr (Nat.zero_le i)]
  · have hinv : (w - k) % w = w - k := Nat.mod_eq_of_lt (by omega)
    rw [hinv]
    by_cases hlt : i < k
    · simp only [show i < k from hlt, decide_true, Bool.not_true, Bool.false_and,
        Bool.false_or, decide_eq_true hi, Bool.true_and]
      have hidx : w - k + i = (i + w - k) % w := by
        rw [Nat.mod_eq_of_lt (by omega)]; omega
      rw [hidx]
    · have hge : k ≤ i := by omega
      have hge_w : w ≤ w - k + i := by omega
      have hof : x.getLsbD (w - k + i) = false := BitVec.getLsbD_of_ge x _ hge_w
      simp only [show ¬(i < k) from hlt, decide_false, Bool.not_false, Bool.true_and,
        decide_eq_true hi, hof, Bool.or_false]
      rw [show i - k = (i + w - k) % w by
        rw [show i + w - k = (i - k) + w by omega, Nat.add_mod_right,
          Nat.mod_eq_of_lt (by omega)]]

private theorem bv_getLsbD_rotr {w : Nat} (x : BitVec w) (k i : Nat) (hk : k < w) (hi : i < w) :
    ((x >>> k) ||| (x <<< ((w - k) % w))).getLsbD i =
      x.getLsbD ((i + k) % w) := by
  rw [BitVec.getLsbD_or, BitVec.getLsbD_ushiftRight, BitVec.getLsbD_shiftLeft]
  by_cases h0 : k = 0
  · subst h0
    simp only [Nat.sub_zero, Nat.mod_self, Nat.add_zero, Nat.mod_eq_of_lt hi,
      decide_eq_true hi, Bool.true_and, Nat.not_lt_zero, decide_false, Bool.false_and,
      Bool.or_false]
    simp [Nat.not_lt.mpr (Nat.zero_le i)]
  · have hinv : (w - k) % w = w - k := Nat.mod_eq_of_lt (by omega)
    rw [hinv]
    by_cases hlt : i < w - k
    · have h1 : decide (i < w - k) = true := decide_eq_true hlt
      simp only [h1, Bool.not_true, Bool.false_and, Bool.or_false,
        decide_eq_true hi, Bool.true_and]
      rw [show k + i = (i + k) % w by rw [Nat.mod_eq_of_lt (by omega)]; omega]
    · have hge : w - k ≤ i := by omega
      have hof : x.getLsbD (k + i) = false := BitVec.getLsbD_of_ge x _ (by omega)
      simp only [hof, Bool.false_or, decide_eq_true hi, Bool.true_and,
        show decide (i < w - k) = false from decide_eq_false hlt, Bool.not_false]
      rw [show i - (w - k) = (i + k) % w by
        rw [show i + k = (i - (w - k)) + w by omega, Nat.add_mod_right,
          Nat.mod_eq_of_lt (by omega)]]

private theorem rotl32_getLsbD (x r : UInt32) (i : Nat) (hi : i < 32) :
    (rotl32 x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + 32 - r.toNat % 32) % 32) := by
  unfold rotl32
  dsimp only [Id.run, pure, Pure.pure]
  rw [shl_u32_u32_eq, shr_u32_u32_eq, UInt32.toBitVec_or, UInt32.toBitVec_shiftLeft,
    UInt32.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have h1 : ((UInt32.ofNat ((r &&& 31).toNat % 32)).toBitVec % 32).toNat = r.toNat % 32 := by
    rw [u32_and31_toNat]; change ((r.toNat % 32 % 32) % 2 ^ 32) % 32 = r.toNat % 32; omega
  have h2 : ((UInt32.ofNat (((0 - r) &&& 31).toNat % 32)).toBitVec % 32).toNat =
      (32 - r.toNat % 32) % 32 := by
    rw [u32_neg_and31]
    change (((32 - r.toNat % 32) % 32 % 32) % 2 ^ 32) % 32 = (32 - r.toNat % 32) % 32; omega
  rw [h1, h2]
  exact bv_getLsbD_rotl x.toBitVec (r.toNat % 32) i (Nat.mod_lt _ (by omega)) hi

private theorem rotr32_getLsbD (x r : UInt32) (i : Nat) (hi : i < 32) :
    (rotr32 x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + r.toNat % 32) % 32) := by
  unfold rotr32
  dsimp only [Id.run, pure, Pure.pure]
  rw [shl_u32_u32_eq, shr_u32_u32_eq, UInt32.toBitVec_or, UInt32.toBitVec_shiftLeft,
    UInt32.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have h1 : ((UInt32.ofNat ((r &&& 31).toNat % 32)).toBitVec % 32).toNat = r.toNat % 32 := by
    rw [u32_and31_toNat]; change ((r.toNat % 32 % 32) % 2 ^ 32) % 32 = r.toNat % 32; omega
  have h2 : ((UInt32.ofNat (((0 - r) &&& 31).toNat % 32)).toBitVec % 32).toNat =
      (32 - r.toNat % 32) % 32 := by
    rw [u32_neg_and31]
    change (((32 - r.toNat % 32) % 32 % 32) % 2 ^ 32) % 32 = (32 - r.toNat % 32) % 32; omega
  rw [h1, h2]
  exact bv_getLsbD_rotr x.toBitVec (r.toNat % 32) i (Nat.mod_lt _ (by omega)) hi

private theorem rotl64_getLsbD (x : UInt64) (r : UInt32) (i : Nat) (hi : i < 64) :
    (rotl64 x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + 64 - r.toNat % 64) % 64) := by
  unfold rotl64
  dsimp only [Id.run, pure, Pure.pure]
  rw [shl_u64_u64_eq, shr_u64_u64_eq, UInt64.toBitVec_or, UInt64.toBitVec_shiftLeft,
    UInt64.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have h1 : ((UInt64.ofNat ((Hiss.cast (r &&& 63) : UInt64).toNat % 64)).toBitVec % 64).toNat =
      r.toNat % 64 := by
    rw [cast_u32_u64_eq]
    change (((r &&& 63).toBitVec.setWidth 64).toNat % 64 % 2 ^ 64) % 64 = r.toNat % 64
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans (r &&& 63).toBitVec.isLt (by omega))]
    change (r &&& 63).toNat % 64 % 2 ^ 64 % 64 = r.toNat % 64
    rw [u32_and63_toNat]; omega
  have h2 : ((UInt64.ofNat ((Hiss.cast ((0 - r) &&& 63) : UInt64).toNat % 64)).toBitVec % 64).toNat =
      (64 - r.toNat % 64) % 64 := by
    rw [cast_u32_u64_eq]
    change ((((0 - r) &&& 63).toBitVec.setWidth 64).toNat % 64 % 2 ^ 64) % 64 =
      (64 - r.toNat % 64) % 64
    rw [BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt (Nat.lt_trans ((0 - r) &&& 63).toBitVec.isLt (by omega))]
    change ((0 - r) &&& 63).toNat % 64 % 2 ^ 64 % 64 = (64 - r.toNat % 64) % 64
    rw [u32_neg_and63]; omega
  rw [h1, h2]
  exact bv_getLsbD_rotl x.toBitVec (r.toNat % 64) i (Nat.mod_lt _ (by omega)) hi

private theorem rotr64_getLsbD (x : UInt64) (r : UInt32) (i : Nat) (hi : i < 64) :
    (rotr64 x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + r.toNat % 64) % 64) := by
  unfold rotr64
  dsimp only [Id.run, pure, Pure.pure]
  rw [shl_u64_u64_eq, shr_u64_u64_eq, UInt64.toBitVec_or, UInt64.toBitVec_shiftLeft,
    UInt64.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have h1 : ((UInt64.ofNat ((Hiss.cast (r &&& 63) : UInt64).toNat % 64)).toBitVec % 64).toNat =
      r.toNat % 64 := by
    rw [cast_u32_u64_eq]
    change (((r &&& 63).toBitVec.setWidth 64).toNat % 64 % 2 ^ 64) % 64 = r.toNat % 64
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans (r &&& 63).toBitVec.isLt (by omega))]
    change (r &&& 63).toNat % 64 % 2 ^ 64 % 64 = r.toNat % 64
    rw [u32_and63_toNat]; omega
  have h2 : ((UInt64.ofNat ((Hiss.cast ((0 - r) &&& 63) : UInt64).toNat % 64)).toBitVec % 64).toNat =
      (64 - r.toNat % 64) % 64 := by
    rw [cast_u32_u64_eq]
    change ((((0 - r) &&& 63).toBitVec.setWidth 64).toNat % 64 % 2 ^ 64) % 64 =
      (64 - r.toNat % 64) % 64
    rw [BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt (Nat.lt_trans ((0 - r) &&& 63).toBitVec.isLt (by omega))]
    change ((0 - r) &&& 63).toNat % 64 % 2 ^ 64 % 64 = (64 - r.toNat % 64) % 64
    rw [u32_neg_and63]; omega
  rw [h1, h2]
  exact bv_getLsbD_rotr x.toBitVec (r.toNat % 64) i (Nat.mod_lt _ (by omega)) hi

theorem rotl32_rotr32_inv (x r : UInt32) : rotr32 (rotl32 x r) r = x := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotr32_getLsbD _ r i hi, rotl32_getLsbD x r _ (Nat.mod_lt _ (by omega))]
  congr 1; omega

theorem rotr32_rotl32_inv (x r : UInt32) : rotl32 (rotr32 x r) r = x := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl32_getLsbD _ r i hi, rotr32_getLsbD x r _ (Nat.mod_lt _ (by omega))]
  congr 1; omega

theorem rotl32_zero (x : UInt32) : rotl32 x 0 = x := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl32_getLsbD x 0 i hi]; congr 1
  change (i + 32 - 0 % 32) % 32 = i; omega

theorem rotl64_rotr64_inv (x : UInt64) (r : UInt32) : rotr64 (rotl64 x r) r = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotr64_getLsbD _ r i hi, rotl64_getLsbD x r _ (Nat.mod_lt _ (by omega))]
  congr 1; omega

theorem rotr64_rotl64_inv (x : UInt64) (r : UInt32) : rotl64 (rotr64 x r) r = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl64_getLsbD _ r i hi, rotr64_getLsbD x r _ (Nat.mod_lt _ (by omega))]
  congr 1; omega

theorem rotl64_zero (x : UInt64) : rotl64 x 0 = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl64_getLsbD x 0 i hi]; congr 1
  change (i + 64 - 0 % 64) % 64 = i; omega

theorem rotl32_mod32 (x r : UInt32) : rotl32 x (r &&& 31) = rotl32 x r := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl32_getLsbD x (r &&& 31) i hi, rotl32_getLsbD x r i hi, u32_and31_toNat]
  congr 1; omega

theorem rotl64_mod64 (x : UInt64) (r : UInt32) : rotl64 x (r &&& 63) = rotl64 x r := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl64_getLsbD x (r &&& 63) i hi, rotl64_getLsbD x r i hi, u32_and63_toNat]
  congr 1; omega

private theorem nat_and_pred_zero_iff (n : Nat) (hpos : 0 < n) :
    (n &&& (n - 1)) = 0 ↔ ∃ k : Nat, n = 2 ^ k := by
  constructor
  · intro hand
    induction n using Nat.strongRecOn with
    | ind m ih =>
      by_cases h1 : m = 1
      · exact ⟨0, by simp [h1]⟩
      · have hge2 : 2 ≤ m := by omega
        by_cases hodd : m % 2 = 1
        · have hodd' : m % 2 = 1 := hodd
          have hlow' : (m / 2) &&& ((m - 1) / 2) = 0 := by
            apply Nat.eq_of_testBit_eq; intro j
            have := congrArg (fun z => z.testBit (j + 1)) hand
            rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.zero_testBit] at this
            rw [Nat.testBit_and, Nat.zero_testBit]
            exact this
          have hmd : (m - 1) / 2 = m / 2 := by omega
          rw [hmd, Nat.and_self] at hlow'
          omega
        · have hev : m % 2 = 0 := by omega
          have hsub : (m / 2) &&& (m / 2 - 1) = 0 := by
            apply Nat.eq_of_testBit_eq; intro j
            have := congrArg (fun z => z.testBit (j + 1)) hand
            rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.zero_testBit] at this
            have hmd : (m - 1) / 2 = m / 2 - 1 := by omega
            rw [hmd] at this
            rw [Nat.testBit_and, Nat.zero_testBit]
            exact this
          obtain ⟨k, hk⟩ := ih (m / 2) (by omega) (by omega) hsub
          exact ⟨k + 1, by rw [Nat.pow_succ]; omega⟩
  · rintro ⟨k, rfl⟩
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_and, Nat.zero_testBit, Nat.testBit_two_pow]
    by_cases he : k = i
    · subst he
      rw [Nat.testBit_two_pow_sub_one, decide_eq_false (Nat.lt_irrefl _), Bool.and_false]
    · simp [he]

theorem is_pow2_u64_iff_exists_pow (x : UInt64) :
    is_pow2_u64 x = true ↔ ∃ k : Nat, k < 64 ∧ x.toNat = 2 ^ k := by
  unfold is_pow2_u64
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq]
  constructor
  · rintro ⟨hne, hand⟩
    have hpos : 0 < x.toNat :=
      Nat.pos_of_ne_zero (fun h => hne (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)))
    have hsub : (x - 1).toNat = x.toNat - 1 := by
      have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
      change (2 ^ 64 - 1 + x.toNat) % 2 ^ 64 = x.toNat - 1
      rw [show 2 ^ 64 - 1 + x.toNat = (x.toNat - 1) + 2 ^ 64 by omega,
        Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
    have hand_nat : (x.toNat &&& (x.toNat - 1)) = 0 := by
      have := congrArg UInt64.toNat hand
      rw [UInt64.toNat_and, hsub] at this
      exact this
    obtain ⟨k, hk⟩ := (nat_and_pred_zero_iff x.toNat hpos).mp hand_nat
    have hlt : k < 64 := by
      rcases Nat.lt_or_ge k 64 with hok | hge
      · exact hok
      · have hp : 2 ^ 64 ≤ 2 ^ k := Nat.pow_le_pow_right (by omega) hge
        have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
        omega
    exact ⟨k, hlt, hk⟩
  · rintro ⟨k, hk, hxk⟩
    have hpos : 0 < x.toNat := by rw [hxk]; exact Nat.pow_pos (by omega)
    refine ⟨?_, ?_⟩
    · intro hz
      have : x.toNat = 0 := congrArg UInt64.toNat hz
      omega
    · apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (x &&& (x - 1)).toNat = 0
      have hsub : (x - 1).toNat = x.toNat - 1 := by
        have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
        change (2 ^ 64 - 1 + x.toNat) % 2 ^ 64 = x.toNat - 1
        rw [show 2 ^ 64 - 1 + x.toNat = (x.toNat - 1) + 2 ^ 64 by omega,
          Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
      rw [UInt64.toNat_and, hsub]
      exact (nat_and_pred_zero_iff x.toNat hpos).mpr ⟨k, hxk⟩

private theorem clzAux_spec (n bit acc : Nat) (hpos : 0 < n) (hlt : n < 2 ^ bit) :
    let lz := clzAux n bit acc - acc
    lz < bit ∧ 2 ^ (bit - 1 - lz) ≤ n ∧ n < 2 ^ (bit - lz) := by
  induction bit generalizing acc with
  | zero => simp at hlt; omega
  | succ b ih =>
    unfold clzAux
    have hpow : 2 ^ (b + 1) = 2 * 2 ^ b := Nat.pow_succ' ..
    by_cases hbit : n < 2 ^ b
    · have hzero : ((n >>> b) &&& 1 == 0) = true := by
        rw [Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt hbit]; simp
      simp only [hzero, ↓reduceIte]
      have hih := ih (acc + 1) hbit
      have hge := clzAux_ge n b (acc + 1)
      dsimp only at hih ⊢
      refine ⟨by omega, ?_, ?_⟩
      · rw [show b + 1 - 1 - (clzAux n b (acc + 1) - acc) =
            b - 1 - (clzAux n b (acc + 1) - (acc + 1)) by omega]
        exact hih.2.1
      · rw [show b + 1 - (clzAux n b (acc + 1) - acc) =
            b - (clzAux n b (acc + 1) - (acc + 1)) by omega]
        exact hih.2.2
    · have hge_b : 2 ^ b ≤ n := by omega
      have hdiv : n / 2 ^ b = 1 := by
        apply Nat.div_eq_of_lt_le <;> omega
      have hnonzero : ((n >>> b) &&& 1 == 0) = false := by
        rw [Nat.shiftRight_eq_div_pow, hdiv]; decide
      simp only [hnonzero, Bool.false_eq_true, ↓reduceIte, Nat.sub_self, Nat.sub_zero]
      exact ⟨by omega, by simpa using hge_b, hlt⟩

theorem next_pow2_u64_le_one (x : UInt64) (h : x ≤ 1) : next_pow2_u64 x = 1 := by
  unfold next_pow2_u64; dsimp only [Id.run, pure, Pure.pure]; simp [h]

theorem next_pow2_u64_overflow_clamp (x : UInt64) (h : x > 0x8000000000000000) :
    next_pow2_u64 x = 0x8000000000000000 := by
  unfold next_pow2_u64; dsimp only [Id.run, pure, Pure.pure]
  have h1 : ¬(x ≤ 1) := by
    intro hle
    have hle' : x.toNat ≤ (1 : UInt64).toNat := UInt64.le_iff_toNat_le.mp hle
    have hgt' : (0x8000000000000000 : UInt64).toNat < x.toNat := UInt64.lt_iff_toNat_lt.mp h
    have hc1 : (1 : UInt64).toNat = 1 := rfl
    have hc2 : (0x8000000000000000 : UInt64).toNat = 9223372036854775808 := by decide
    omega
  simp [h1, h]

private theorem int_bmod_64_self (x : Int) (h1 : -(2 ^ 63 : Int) ≤ x) (h2 : x < (2 ^ 63 : Int)) :
    Int.bmod x (2 ^ 64 : Nat) = x := by
  have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  have hh : (2 ^ 63 : Int) = 9223372036854775808 := rfl
  unfold Int.bmod; dsimp only; rw [hp]
  by_cases hn : x < 0
  · have hm : x % 18446744073709551616 = x + 18446744073709551616 := by
      rw [← Int.add_emod_right x 18446744073709551616, Int.emod_eq_of_lt (by omega) (by omega)]
    rw [hm, ite_eq_right (by omega)]; omega
  · rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

theorem next_pow2_u64_spec (x : UInt64) :
    is_pow2_u64 (next_pow2_u64 x) = true ∧
    (x ≤ 0x8000000000000000 → x ≤ next_pow2_u64 x) := by
  by_cases h1 : x ≤ 1
  · rw [next_pow2_u64_le_one x h1]
    exact ⟨(is_pow2_u64_iff_exists_pow 1).mpr ⟨0, by omega, rfl⟩, fun _ => h1⟩
  · by_cases hhi : x > 0x8000000000000000
    · rw [next_pow2_u64_overflow_clamp x hhi]
      exact ⟨(is_pow2_u64_iff_exists_pow 0x8000000000000000).mpr ⟨63, by omega, by decide⟩,
        fun hle => absurd hhi (UInt64.not_lt.mpr hle)⟩
    · have hx_gt1 : 1 < x.toNat := by
        have := UInt64.not_le.mp h1; exact UInt64.lt_iff_toNat_lt.mp this
      have hx_le : x.toNat ≤ 2 ^ 63 := by
        have := UInt64.not_lt.mp hhi
        exact UInt64.le_iff_toNat_le.mp this
      have hsub : (x - 1).toNat = x.toNat - 1 := by
        have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
        change (2 ^ 64 - 1 + x.toNat) % 2 ^ 64 = x.toNat - 1
        rw [show 2 ^ 64 - 1 + x.toNat = (x.toNat - 1) + 2 ^ 64 by omega,
          Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
      have hspec := clzAux_spec (x - 1).toNat 64 0 (by omega) (by omega)
      simp only [Nat.sub_zero] at hspec
      have hlz_lt : clzAux (x - 1).toNat 64 0 < 64 := hspec.1
      have h64_sub : 64 - clzAux (x - 1).toNat 64 0 ≤ 63 := by
        cases hcz : clzAux (x - 1).toNat 64 0 with
        | zero =>
          have hlo := hspec.2.1
          rw [hcz] at hlo
          omega
        | succ n => omega
      have hlz_pos : 1 ≤ clzAux (x - 1).toNat 64 0 := by omega
      have hclz_toInt : (Hiss.clz (x - 1)).toInt = (clzAux (x - 1).toNat 64 0 : Int) :=
        int64_toInt_ofNat_lt (by omega)
      have hsh_nat : (Hiss.cast ((64 : Int64) - Hiss.clz (x - 1)) : UInt64).toNat =
          64 - clzAux (x - 1).toNat 64 0 := by
        rw [cast_i64_u64_eq]
        let diff : Int64 := (64 : Int64) - Hiss.clz (x - 1)
        change diff.toBitVec.toNat = _
        have hti : diff.toInt = ((64 - clzAux (x - 1).toNat 64 0 : Nat) : Int) := by
          change ((64 : Int64) - Hiss.clz (x - 1)).toInt = _
          rw [Int64.toInt_sub, show (64 : Int64).toInt = 64 from rfl, hclz_toInt,
            int_bmod_64_self _ (by omega) (by omega)]
          omega
        have hlt_bv : diff.toBitVec.toNat < 18446744073709551616 := diff.toBitVec.isLt
        have htb : diff.toBitVec.toInt = Int.bmod diff.toBitVec.toNat (2 ^ 64 : Nat) :=
          BitVec.toInt_eq_toNat_bmod diff.toBitVec
        have hteq : diff.toBitVec.toInt = diff.toInt := rfl
        rw [hteq, hti] at htb
        unfold Int.bmod at htb; dsimp only at htb
        rw [show ((2 ^ 64 : Nat) : Int) = 18446744073709551616 from rfl,
          Int.emod_eq_of_lt (by omega) (by omega)] at htb
        split at htb <;> omega
      have hres_nat : (Hiss.shl (1 : UInt64) (Hiss.cast ((64 : Int64) - Hiss.clz (x - 1)) : UInt64)).toNat =
          2 ^ (64 - clzAux (x - 1).toNat 64 0) := by
        rw [shl_u64_u64_eq, hsh_nat, Nat.mod_eq_of_lt (by omega)]
        rw [UInt64.toNat_shiftLeft]
        have hm : ((UInt64.ofNat (64 - clzAux (x - 1).toNat 64 0)).toNat % 64) =
            64 - clzAux (x - 1).toNat 64 0 := by
          change (64 - clzAux (x - 1).toNat 64 0) % 2 ^ 64 % 64 = _
          omega
        rw [hm, show (1 : UInt64).toNat = 1 from rfl, Nat.shiftLeft_eq, Nat.one_mul]
        exact Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) (by omega))
      unfold next_pow2_u64
      dsimp only [Id.run, pure, Pure.pure]
      simp only [h1, hhi, ↓reduceIte]
      refine ⟨?_, ?_⟩
      · exact (is_pow2_u64_iff_exists_pow _).mpr ⟨64 - clzAux (x - 1).toNat 64 0, by omega, hres_nat⟩
      · intro _
        apply UInt64.le_iff_toNat_le.mpr
        rw [hres_nat]
        have := hspec.2.2
        omega

private theorem len_toInt_eq (data : Array UInt8) (hsz : data.size < 2 ^ 63) :
    (Hiss.len data).toInt = (data.size : Int) :=
  int64_toInt_ofNat_lt hsz

private theorem cast_u8_toNat_u16 (b : UInt8) : (Hiss.cast b : UInt16).toNat = b.toNat := by
  rw [cast_u8_u16_eq]
  change (b.toBitVec.setWidth 16).toNat = b.toNat
  rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans b.toBitVec.isLt (by omega))]; rfl

private theorem cast_u8_toNat_u32 (b : UInt8) : (Hiss.cast b : UInt32).toNat = b.toNat := by
  rw [cast_u8_u32_eq]
  change (b.toBitVec.setWidth 32).toNat = b.toNat
  rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans b.toBitVec.isLt (by omega))]; rfl

private theorem cast_u8_toNat_u64 (b : UInt8) : (Hiss.cast b : UInt64).toNat = b.toNat := by
  rw [cast_u8_u64_eq]
  change (b.toBitVec.setWidth 64).toNat = b.toNat
  rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans b.toBitVec.isLt (by omega))]; rfl

private theorem shl_u16_nat_eq (x : UInt16) (n : Nat) :
    Hiss.shl x n = x <<< (UInt16.ofNat (n % 16)) := by
  apply UInt16.eq_of_toBitVec_eq
  change BitVec.ofInt 16 ((x.toNat : Int) * ((2 ^ ((n : Int).emod (16 : Nat)).toNat : Nat) : Int)) =
    x.toBitVec <<< ((UInt16.ofNat (n % 16)).toBitVec % 16)
  rw [show ((n : Int).emod (16 : Nat)).toNat = n % 16 by
      rw [show (n : Int).emod (16 : Nat) = ((n % 16 : Nat) : Int) from rfl]; rfl,
    ← Int.natCast_mul, BitVec.ofInt_natCast]
  have hm : ((UInt16.ofNat (n % 16)).toBitVec % 16).toNat = n % 16 := by
    change ((n % 16) % 2 ^ 16) % 16 = n % 16; omega
  rw [BitVec.shiftLeft_eq', hm]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]

private theorem slice_get_ok (data : Array UInt8) (offset : Int64) (k j : Nat)
    (hsz : data.size < 2 ^ 63) (hlo : 0 ≤ offset.toInt) (hhi : offset.toInt.toNat + k ≤ data.size)
    (hj : j < k) :
    let s := data.extract offset.toInt.toNat (offset + Int64.ofNat k).toInt.toNat
    Hiss.slice data offset (offset + Int64.ofNat k) = .ok s ∧
    Hiss.get s (Int64.ofNat j) = .ok (data[offset.toInt.toNat + j]'(by omega)) := by
  have hadd_ti : (offset + Int64.ofNat k).toInt = offset.toInt + (k : Int) := by
    rw [Int64.toInt_add, int64_toInt_ofNat_lt (n := k) (by omega),
      int_bmod_64_self _ (by omega) (by omega)]
  have hadd_nat : (offset + Int64.ofNat k).toInt.toNat = offset.toInt.toNat + k := by omega
  have hs_sz : (data.extract offset.toInt.toNat (offset + Int64.ofNat k).toInt.toNat).size = k := by
    rw [Array.size_extract, hadd_nat]; omega
  refine ⟨slice_of_bounds data offset (offset + Int64.ofNat k) hlo (by omega) (by omega), ?_⟩
  have hj_ti : (Int64.ofNat j).toInt = (j : Int) := int64_toInt_ofNat_lt (by omega)
  rw [get_of_bounds _ _ (by omega) (by rw [hs_sz]; omega)]
  congr 1
  simp only [Array.getElem_extract, hj_ti, Int.toNat_natCast]

private theorem read_guard_iff (data : Array UInt8) (offset : Int64) (k : Nat)
    (hk : k ≤ 8) (hsz : data.size < 2 ^ 63) :
    ((offset >= 0) && (offset <= (Hiss.len data) - Int64.ofNat k)) = true ↔
      0 ≤ offset.toInt ∧ offset.toInt.toNat + k ≤ data.size := by
  have hlen := len_toInt_eq data hsz
  have hsub : ((Hiss.len data) - Int64.ofNat k).toInt = (data.size : Int) - (k : Int) := by
    rw [Int64.toInt_sub, hlen, int64_toInt_ofNat_lt (by omega),
      int_bmod_64_self _ (by omega) (by omega)]
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · rintro ⟨h1, h2⟩
    have h1' : (0 : Int) ≤ offset.toInt := Int64.le_iff_toInt_le.mp h1
    have h2' : offset.toInt ≤ ((Hiss.len data) - Int64.ofNat k).toInt :=
      Int64.le_iff_toInt_le.mp h2
    rw [hsub] at h2'
    exact ⟨h1', by omega⟩
  · rintro ⟨h1, h2⟩
    exact ⟨Int64.le_iff_toInt_le.mpr h1, Int64.le_iff_toInt_le.mpr (by rw [hsub]; omega)⟩

private theorem nat_or_add_of_disjoint (a b : Nat) (h : a &&& b = 0) :
    a ||| b = a + b := by
  induction a using Nat.strongRecOn generalizing b with
  | ind a ih =>
    by_cases ha : a = 0
    · subst ha; simp
    · have hhalf : (a / 2) &&& (b / 2) = 0 := by
        apply Nat.eq_of_testBit_eq; intro j
        have := congrArg (fun z => z.testBit (j + 1)) h
        rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.zero_testBit] at this
        rw [Nat.testBit_and, Nat.zero_testBit]
        exact this
      have h0 : (a % 2) &&& (b % 2) = 0 := by
        have := congrArg (fun z => z.testBit 0) h
        rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.zero_testBit] at this
        have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
        have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
        rcases ha2 with hA | hA <;> rcases hb2 with hB | hB
        · simp [hA, hB]
        · simp [hA, hB]
        · simp [hA, hB]
        · simp [hA, hB] at this
      have hrec := ih (a / 2) (by omega) (b / 2) hhalf
      have ha2 : a % 2 = 0 ∨ a % 2 = 1 := by omega
      have hb2 : b % 2 = 0 ∨ b % 2 = 1 := by omega
      apply Nat.eq_of_testBit_eq; intro i
      cases i with
      | zero =>
        rw [Nat.testBit_or, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
        rcases ha2 with hA | hA <;> rcases hb2 with hB | hB
        · simp [Nat.add_mod, hA, hB]
        · simp [Nat.add_mod, hA, hB]
        · simp [Nat.add_mod, hA, hB]
        · simp [hA, hB] at h0
      | succ k =>
        rw [Nat.testBit_or, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
        have hdiv_add : (a + b) / 2 = a / 2 + b / 2 := by
          rcases ha2 with hA | hA <;> rcases hb2 with hB | hB
          · omega
          · omega
          · omega
          · simp [hA, hB] at h0
        rw [hdiv_add, ← hrec, Nat.testBit_or]

theorem read_le_u16_spec (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    if h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 2 ≤ data.size then
      let p := offset.toInt.toNat
      ∃ v, read_le_u16 data offset = .ok v ∧
        v.toNat = (data[p]'(by omega)).toNat + (data[p + 1]'(by omega)).toNat * 2 ^ 8
    else
      read_le_u16 data offset = .ok 0 := by
  unfold read_le_u16
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 2 ≤ data.size
  · rw [dif_pos h]
    have hg := (read_guard_iff data offset 2 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 2 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 2 1 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hs hg0 hg1
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1,
      bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h0 : (data[offset.toInt.toNat + 0]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 0]'(by omega)).toBitVec.isLt
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    rw [shl_u16_nat_eq, UInt16.toNat_or, UInt16.toNat_shiftLeft,
      cast_u8_toNat_u16, cast_u8_toNat_u16,
      show (UInt16.ofNat (8 % 16)).toNat % 16 = 8 from rfl,
      Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
    rw [show data[offset.toInt.toNat + 0] = data[offset.toInt.toNat] from by congr 1]
    exact nat_or_add_of_disjoint _ _ (by
      apply Nat.eq_of_testBit_eq; intro i
      rw [Nat.testBit_and, Nat.zero_testBit, Nat.testBit_mul_two_pow]
      by_cases hi : i < 8
      · simp [show ¬(8 ≤ i) by omega]
      · have hzero : (data[offset.toInt.toNat]'(by omega)).toNat.testBit i = false :=
          Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (show (data[offset.toInt.toNat]'(by omega)).toNat < 2 ^ 8 from h0)
            (Nat.pow_le_pow_right (by omega) (by omega : 8 ≤ i)))
        rw [hzero, Bool.false_and])
  · rw [dite_eq_right h]
    have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 2)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 2))
      · rfl
      · exact absurd ((read_guard_iff data offset 2 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 2 : Int64) = 2 from rfl]; exact hc)) h
    simp [hf]; rfl

theorem read_be_u16_spec (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    if h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 2 ≤ data.size then
      let p := offset.toInt.toNat
      ∃ v, read_be_u16 data offset = .ok v ∧
        v.toNat = (data[p]'(by omega)).toNat * 2 ^ 8 + (data[p + 1]'(by omega)).toNat
    else
      read_be_u16 data offset = .ok 0 := by
  unfold read_be_u16
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 2 ≤ data.size
  · rw [dif_pos h]
    have hg := (read_guard_iff data offset 2 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 2 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 2 1 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hs hg0 hg1
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1,
      bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h0 : (data[offset.toInt.toNat + 0]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 0]'(by omega)).toBitVec.isLt
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    rw [shl_u16_nat_eq, UInt16.toNat_or, UInt16.toNat_shiftLeft,
      cast_u8_toNat_u16, cast_u8_toNat_u16,
      show (UInt16.ofNat (8 % 16)).toNat % 16 = 8 from rfl,
      Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
    rw [show data[offset.toInt.toNat + 0] = data[offset.toInt.toNat] from by congr 1]
    exact nat_or_add_of_disjoint _ _ (by
      apply Nat.eq_of_testBit_eq; intro i
      rw [Nat.testBit_and, Nat.zero_testBit, Nat.testBit_mul_two_pow]
      by_cases hi : i < 8
      · simp [show ¬(8 ≤ i) by omega]
      · have hzero : (data[offset.toInt.toNat + 1]'(by omega)).toNat.testBit i = false :=
          Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (show (data[offset.toInt.toNat + 1]'(by omega)).toNat < 2 ^ 8 from h1)
            (Nat.pow_le_pow_right (by omega) (by omega : 8 ≤ i)))
        rw [hzero, Bool.and_false])
  · rw [dite_eq_right h]
    have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 2)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 2))
      · rfl
      · exact absurd ((read_guard_iff data offset 2 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 2 : Int64) = 2 from rfl]; exact hc)) h
    simp [hf]; rfl

private theorem nat_or_lt_pow24 (a b : Nat) (ha : a < 2 ^ 24) (hb : b < 2 ^ 24) :
    a ||| b < 2 ^ 24 := by
  have hmod : (a ||| b) % 2 ^ 24 = a ||| b := by
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_mod_two_pow]
    by_cases hi : i < 24
    · simp [hi]
    · have hle : 24 ≤ i := by omega
      rw [Nat.testBit_or,
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le ha (Nat.pow_le_pow_right (by omega) hle)),
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by omega) hle))]
      simp [hi]
  rw [← hmod]; exact Nat.mod_lt _ (Nat.pow_pos (by omega))

theorem read_le_u24_bound (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    ∃ v, read_le_u24 data offset = .ok v ∧ v.toNat < 2 ^ 24 := by
  unfold read_le_u24
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 3 ≤ data.size
  · have hg := (read_guard_iff data offset 3 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 3 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 3 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 3 2 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hs hg0 hg1 hg2
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1, hg2,
      bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h0 : (data[offset.toInt.toNat + 0]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 0]'(by omega)).toBitVec.isLt
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    have h2 : (data[offset.toInt.toNat + 2]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 2]'(by omega)).toBitVec.isLt
    rw [shl_u32_nat_eq, shl_u32_nat_eq, UInt32.toNat_or, UInt32.toNat_or,
      UInt32.toNat_shiftLeft, UInt32.toNat_shiftLeft,
      cast_u8_toNat_u32, cast_u8_toNat_u32, cast_u8_toNat_u32,
      show (UInt32.ofNat (8 % 32)).toNat % 32 = 8 from rfl,
      show (UInt32.ofNat (16 % 32)).toNat % 32 = 16 from rfl,
      Nat.shiftLeft_eq, Nat.shiftLeft_eq]
    exact nat_or_lt_pow24 _ _
      (nat_or_lt_pow24 _ _ (by omega) (by rw [Nat.mod_eq_of_lt (by omega)]; omega))
      (by rw [Nat.mod_eq_of_lt (by omega)]; omega)
  · have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 3)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 3))
      · rfl
      · exact absurd ((read_guard_iff data offset 3 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 3 : Int64) = 3 from rfl]; exact hc)) h
    simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨0, rfl, by decide⟩

theorem read_be_u24_bound (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    ∃ v, read_be_u24 data offset = .ok v ∧ v.toNat < 2 ^ 24 := by
  unfold read_be_u24
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 3 ≤ data.size
  · have hg := (read_guard_iff data offset 3 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 3 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 3 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 3 2 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hs hg0 hg1 hg2
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1, hg2,
      bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h0 : (data[offset.toInt.toNat + 0]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 0]'(by omega)).toBitVec.isLt
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    have h2 : (data[offset.toInt.toNat + 2]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 2]'(by omega)).toBitVec.isLt
    rw [shl_u32_nat_eq, shl_u32_nat_eq, UInt32.toNat_or, UInt32.toNat_or,
      UInt32.toNat_shiftLeft, UInt32.toNat_shiftLeft,
      cast_u8_toNat_u32, cast_u8_toNat_u32, cast_u8_toNat_u32,
      show (UInt32.ofNat (16 % 32)).toNat % 32 = 16 from rfl,
      show (UInt32.ofNat (8 % 32)).toNat % 32 = 8 from rfl,
      Nat.shiftLeft_eq, Nat.shiftLeft_eq]
    exact nat_or_lt_pow24 _ _
      (nat_or_lt_pow24 _ _ (by rw [Nat.mod_eq_of_lt (by omega)]; omega)
        (by rw [Nat.mod_eq_of_lt (by omega)]; omega))
      (by omega)
  · have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 3)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 3))
      · rfl
      · exact absurd ((read_guard_iff data offset 3 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 3 : Int64) = 3 from rfl]; exact hc)) h
    simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨0, rfl, by decide⟩

theorem read_le_u32_total (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    ∃ v, read_le_u32 data offset = .ok v := by
  unfold read_le_u32
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 4 ≤ data.size
  · have hg := (read_guard_iff data offset 4 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 4 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 4 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 4 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 4 3 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hs hg0 hg1 hg2 hg3
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1, hg2, hg3,
      bind, Except.bind, pure, Except.pure]
    exact ⟨_, rfl⟩
  · have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 4)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 4))
      · rfl
      · exact absurd ((read_guard_iff data offset 4 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 4 : Int64) = 4 from rfl]; exact hc)) h
    simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨0, rfl⟩

theorem read_be_u32_total (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    ∃ v, read_be_u32 data offset = .ok v := by
  unfold read_be_u32
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 4 ≤ data.size
  · have hg := (read_guard_iff data offset 4 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 4 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 4 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 4 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 4 3 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hs hg0 hg1 hg2 hg3
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1, hg2, hg3,
      bind, Except.bind, pure, Except.pure]
    exact ⟨_, rfl⟩
  · have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 4)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 4))
      · rfl
      · exact absurd ((read_guard_iff data offset 4 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 4 : Int64) = 4 from rfl]; exact hc)) h
    simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨0, rfl⟩

theorem read_le_u64_total (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    ∃ v, read_le_u64 data offset = .ok v := by
  unfold read_le_u64
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 8 ≤ data.size
  · have hg := (read_guard_iff data offset 8 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 8 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 8 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 8 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 8 3 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg4⟩ := slice_get_ok data offset 8 4 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg5⟩ := slice_get_ok data offset 8 5 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg6⟩ := slice_get_ok data offset 8 6 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg7⟩ := slice_get_ok data offset 8 7 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hs hg0 hg1 hg2 hg3 hg4 hg5 hg6 hg7
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg4
    rw [show (Int64.ofNat 5 : Int64) = 5 from rfl] at hg5
    rw [show (Int64.ofNat 6 : Int64) = 6 from rfl] at hg6
    rw [show (Int64.ofNat 7 : Int64) = 7 from rfl] at hg7
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs,
      hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7, bind, Except.bind, pure, Except.pure]
    exact ⟨_, rfl⟩
  · have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 8)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 8))
      · rfl
      · exact absurd ((read_guard_iff data offset 8 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 8 : Int64) = 8 from rfl]; exact hc)) h
    simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨0, rfl⟩

theorem read_be_u64_total (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    ∃ v, read_be_u64 data offset = .ok v := by
  unfold read_be_u64
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 8 ≤ data.size
  · have hg := (read_guard_iff data offset 8 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 8 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 8 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 8 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 8 3 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg4⟩ := slice_get_ok data offset 8 4 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg5⟩ := slice_get_ok data offset 8 5 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg6⟩ := slice_get_ok data offset 8 6 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg7⟩ := slice_get_ok data offset 8 7 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hs hg0 hg1 hg2 hg3 hg4 hg5 hg6 hg7
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg4
    rw [show (Int64.ofNat 5 : Int64) = 5 from rfl] at hg5
    rw [show (Int64.ofNat 6 : Int64) = 6 from rfl] at hg6
    rw [show (Int64.ofNat 7 : Int64) = 7 from rfl] at hg7
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs,
      hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7, bind, Except.bind, pure, Except.pure]
    exact ⟨_, rfl⟩
  · have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 8)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 8))
      · rfl
      · exact absurd ((read_guard_iff data offset 8 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 8 : Int64) = 8 from rfl]; exact hc)) h
    simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨0, rfl⟩

theorem read_le_u64_matches_hiss (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    let (v, ok) := Hiss.read_u64le data offset
    read_le_u64 data offset = .ok (if ok then v else 0) := by
  unfold read_le_u64 Hiss.read_u64le
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 8 ≤ data.size
  · have hg := (read_guard_iff data offset 8 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 8 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 8 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 8 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 8 3 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg4⟩ := slice_get_ok data offset 8 4 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg5⟩ := slice_get_ok data offset 8 5 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg6⟩ := slice_get_ok data offset 8 6 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg7⟩ := slice_get_ok data offset 8 7 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hs hg0 hg1 hg2 hg3 hg4 hg5 hg6 hg7
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg4
    rw [show (Int64.ofNat 5 : Int64) = 5 from rfl] at hg5
    rw [show (Int64.ofNat 6 : Int64) = 6 from rfl] at hg6
    rw [show (Int64.ofNat 7 : Int64) = 7 from rfl] at hg7
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs,
      hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7, bind, Except.bind, pure, Except.pure,
      h.1, h.2, dite_true]
    have hbang : ∀ k (hk : offset.toInt.toNat + k < data.size),
        (data[offset.toInt.toNat + k]!).toUInt64 = (Hiss.cast (data[offset.toInt.toNat + k]'hk) : UInt64) := by
      intro k hk
      rw [getElem!_pos data (offset.toInt.toNat + k) hk]
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (data[offset.toInt.toNat + k]'hk).toUInt64.toNat =
        (Hiss.cast (data[offset.toInt.toNat + k]'hk) : UInt64).toNat
      rw [cast_u8_toNat_u64]; rfl
    simp only [shl_u64_nat_eq,
      show UInt64.ofNat (8 % 64) = 8 from rfl,
      show UInt64.ofNat (16 % 64) = 16 from rfl,
      show UInt64.ofNat (24 % 64) = 24 from rfl,
      show UInt64.ofNat (32 % 64) = 32 from rfl,
      show UInt64.ofNat (40 % 64) = 40 from rfl,
      show UInt64.ofNat (48 % 64) = 48 from rfl,
      show UInt64.ofNat (56 % 64) = 56 from rfl,
      hbang 0 (by omega), hbang 1 (by omega), hbang 2 (by omega), hbang 3 (by omega),
      hbang 4 (by omega), hbang 5 (by omega), hbang 6 (by omega), hbang 7 (by omega)]
  · have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 8)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 8))
      · rfl
      · exact absurd ((read_guard_iff data offset 8 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 8 : Int64) = 8 from rfl]; exact hc)) h
    simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]
    by_cases h1 : 0 ≤ offset.toInt
    · have h2 : ¬(offset.toInt.toNat + 8 ≤ data.size) := fun hx => h ⟨h1, hx⟩
      rw [dite_eq_left h1, dite_eq_right h2]; rfl
    · rw [dite_eq_right h1]; rfl

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

def lane (w : UInt64) (k : Nat) : UInt8 :=
  UInt8.ofNat ((w.toNat / 2 ^ (8 * k)) % 256)

private theorem testBit_lane (w : UInt64) (k i : Nat) (hk : k < 8) (hi : i < 8) :
    (lane w k).toNat.testBit i = w.toNat.testBit (8 * k + i) := by
  unfold lane
  change ((w.toNat / 2 ^ (8 * k)) % 256 % 256).testBit i = _
  rw [Nat.mod_mod, show (256 : Nat) = 2 ^ 8 from rfl, Nat.testBit_mod_two_pow,
    decide_eq_true hi, Bool.true_and, Nat.testBit_div_two_pow, Nat.add_comm]

private theorem testBit_rep_byte (b : UInt8) (j : Nat) (hj : j < 64) :
    ((0x0101010101010101 : UInt64) * (Hiss.cast b : UInt64)).toNat.testBit j =
      b.toNat.testBit (j % 8) := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  have hmul : ((0x0101010101010101 : UInt64) * (Hiss.cast b : UInt64)).toNat =
      b.toNat * 0x0101010101010101 := by
    rw [UInt64.toNat_mul, cast_u8_toNat_u64,
      show (0x0101010101010101 : UInt64).toNat = 0x0101010101010101 from rfl,
      Nat.mod_eq_of_lt (by omega)]
    exact Nat.mul_comm _ _
  rw [hmul]
  have hdiv : ((b.toNat * 0x0101010101010101) / 2 ^ (8 * (j / 8))) % 256 = b.toNat := by
    have hmul_eq : b.toNat * 0x0101010101010101 =
        b.toNat + 256 * (b.toNat + 256 * (b.toNat + 256 * (b.toNat +
          256 * (b.toNat + 256 * (b.toNat + 256 * (b.toNat + 256 * b.toNat)))))) := by omega
    rw [hmul_eq]
    have hcases : j / 8 = 0 ∨ j / 8 = 1 ∨ j / 8 = 2 ∨ j / 8 = 3 ∨
        j / 8 = 4 ∨ j / 8 = 5 ∨ j / 8 = 6 ∨ j / 8 = 7 := by omega
    rcases hcases with h | h | h | h | h | h | h | h <;> rw [h]
    · omega
    · simp only [show 2 ^ (8 * 1) = 256 from rfl,
        Nat.add_mul_div_left _ _ (by omega : 0 < 256), Nat.div_eq_of_lt hb, Nat.zero_add,
        Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hb]
    · simp only [show 2 ^ (8 * 2) = 256 * 256 from rfl, ← Nat.div_div_eq_div_mul,
        Nat.add_mul_div_left _ _ (by omega : 0 < 256), Nat.div_eq_of_lt hb, Nat.zero_add,
        Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hb]
    · simp only [show 2 ^ (8 * 3) = 256 * (256 * 256) from rfl, ← Nat.div_div_eq_div_mul,
        Nat.add_mul_div_left _ _ (by omega : 0 < 256), Nat.div_eq_of_lt hb, Nat.zero_add,
        Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hb]
    · simp only [show 2 ^ (8 * 4) = 256 * (256 * (256 * 256)) from rfl, ← Nat.div_div_eq_div_mul,
        Nat.add_mul_div_left _ _ (by omega : 0 < 256), Nat.div_eq_of_lt hb, Nat.zero_add,
        Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hb]
    · simp only [show 2 ^ (8 * 5) = 256 * (256 * (256 * (256 * 256))) from rfl, ← Nat.div_div_eq_div_mul,
        Nat.add_mul_div_left _ _ (by omega : 0 < 256), Nat.div_eq_of_lt hb, Nat.zero_add,
        Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hb]
    · simp only [show 2 ^ (8 * 6) = 256 * (256 * (256 * (256 * (256 * 256)))) from rfl, ← Nat.div_div_eq_div_mul,
        Nat.add_mul_div_left _ _ (by omega : 0 < 256), Nat.div_eq_of_lt hb, Nat.zero_add,
        Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hb]
    · simp only [show 2 ^ (8 * 7) = 256 * (256 * (256 * (256 * (256 * (256 * 256))))) from rfl,
        ← Nat.div_div_eq_div_mul, Nat.add_mul_div_left _ _ (by omega : 0 < 256), Nat.div_eq_of_lt hb,
        Nat.zero_add, Nat.mod_eq_of_lt hb]
  have := congrArg (fun n => n.testBit (j % 8)) hdiv
  rw [show (256 : Nat) = 2 ^ 8 from rfl, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow,
    decide_eq_true (Nat.mod_lt j (by omega)), Bool.true_and] at this
  rwa [show j % 8 + 8 * (j / 8) = j by omega] at this

theorem swar_eq_mask_lane (w : UInt64) (b : UInt8) (k : Nat) (hk : k < 8) :
    lane (swar_eq_mask w b) k = if lane w k = b then 0x80 else 0x00 := by
  unfold swar_eq_mask
  dsimp only [Id.run, pure, Pure.pure]
  let rep := (0x0101010101010101 : UInt64) * (Hiss.cast b : UInt64)
  let x := w ^^^ rep
  have hx_lane : ∀ j : Nat, j < 8 → lane x j = lane w j ^^^ b := by
    intro j hj
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    change (lane x j).toNat.testBit i = ((lane w j).toNat ^^^ b.toNat).testBit i
    rw [testBit_lane x j i hj hi, UInt64.toNat_xor, Nat.testBit_xor,
      testBit_rep_byte b (8 * j + i) (by omega),
      show (8 * j + i) % 8 = i by omega,
      Nat.testBit_xor, testBit_lane w j i hj hi]
  have hbyte_eq : ∀ u : UInt8,
      ((~~~(((u &&& 0x7F) + 0x7F) ||| u)) &&& 0x80) = if u = 0 then 0x80 else 0x00 := fun u =>
    beq_iff_eq.mp (u8_forall_fin (fun c =>
      ((~~~(((c &&& 0x7F) + 0x7F) ||| c)) &&& 0x80) == (if c = 0 then 0x80 else 0x00)) (by decide) u)
  have h7f_eq : ∀ j : Nat, j < 8 →
      ((x &&& 0x7F7F7F7F7F7F7F7F).toNat / 2 ^ (8 * j)) % 256 = (lane x j &&& 0x7F).toNat := by
    intro j hj
    apply Nat.eq_of_testBit_eq; intro i
    by_cases hi : i < 8
    · rw [show (256 : Nat) = 2 ^ 8 from rfl, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow,
        decide_eq_true hi, Bool.true_and, UInt64.toNat_and, Nat.testBit_and,
        UInt8.toNat_and, Nat.testBit_and, testBit_lane x j i hj hi]
      rw [Nat.add_comm i (8 * j)]
      congr 1
      have hrep := testBit_rep_byte 0x7F (8 * j + i) (by omega)
      have hc7f : ((0x0101010101010101 : UInt64) * (Hiss.cast (0x7F : UInt8) : UInt64)).toNat =
          9187201950435737471 := by decide
      change ((0x0101010101010101 : UInt64) * (Hiss.cast (0x7F : UInt8) : UInt64)).toNat.testBit (8 * j + i) =
        (0x7F : UInt8).toNat.testBit ((8 * j + i) % 8) at hrep
      rw [hc7f, show (8 * j + i) % 8 = i by omega] at hrep
      exact hrep
    · rw [show (256 : Nat) = 2 ^ 8 from rfl, Nat.testBit_mod_two_pow,
        decide_eq_false hi, Bool.false_and]
      have hlt : (lane x j &&& 0x7F).toNat < 2 ^ i :=
        Nat.lt_of_lt_of_le (lane x j &&& 0x7F).toBitVec.isLt
          (Nat.pow_le_pow_right (by omega) (by omega))
      exact (Nat.testBit_lt_two_pow hlt).symm
  have h7f_lt : ∀ j : Nat, j < 8 → ((x &&& 0x7F7F7F7F7F7F7F7F).toNat / 2 ^ (8 * j)) % 256 < 128 := by
    intro j hj
    rw [h7f_eq j hj]
    change (lane x j).toNat &&& 127 < 128
    rw [Nat.and_two_pow_sub_one_eq_mod _ 7]; exact Nat.mod_lt _ (by omega)
  have hadd_sum : ((x &&& 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F).toNat / 2 ^ (8 * k) % 256 =
      (lane x k &&& 0x7F).toNat + 0x7F := by
    have h0 := h7f_lt 0 (by omega); have h1 := h7f_lt 1 (by omega)
    have h2 := h7f_lt 2 (by omega); have h3 := h7f_lt 3 (by omega)
    have h4 := h7f_lt 4 (by omega); have h5 := h7f_lt 5 (by omega)
    have h6 := h7f_lt 6 (by omega); have h7 := h7f_lt 7 (by omega)
    have hxlt : (x &&& 0x7F7F7F7F7F7F7F7F).toNat < 2 ^ 64 := (x &&& 0x7F7F7F7F7F7F7F7F).toBitVec.isLt
    let a := (x &&& 0x7F7F7F7F7F7F7F7F).toNat
    have ha0 : a / 1 % 256 < 128 := h0
    have ha1 : a / 256 % 256 < 128 := h1
    have ha2 : a / 65536 % 256 < 128 := h2
    have ha3 : a / 16777216 % 256 < 128 := h3
    have ha4 : a / 4294967296 % 256 < 128 := h4
    have ha5 : a / 1099511627776 % 256 < 128 := h5
    have ha6 : a / 281474976710656 % 256 < 128 := h6
    have ha7 : a / 72057594037927936 % 256 < 128 := h7
    have hlt_sum : a + 0x7F7F7F7F7F7F7F7F < 2 ^ 64 := by
      have : a = a % 256 + 256 * (a / 256 % 256 + 256 * (a / 65536 % 256 +
        256 * (a / 16777216 % 256 + 256 * (a / 4294967296 % 256 +
        256 * (a / 1099511627776 % 256 + 256 * (a / 281474976710656 % 256 +
        256 * (a / 72057594037927936 % 256))))))) := by omega
      omega
    rw [UInt64.toNat_add, show (0x7F7F7F7F7F7F7F7F : UInt64).toNat = 0x7F7F7F7F7F7F7F7F from rfl,
      Nat.mod_eq_of_lt hlt_sum, ← h7f_eq k hk]
    have hkc : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 ∨ k = 5 ∨ k = 6 ∨ k = 7 := by omega
    rcases hkc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    · change (a + 0x7F7F7F7F7F7F7F7F) / 1 % 256 = a / 1 % 256 + 127; omega
    · change (a + 0x7F7F7F7F7F7F7F7F) / 256 % 256 = a / 256 % 256 + 127; omega
    · change (a + 0x7F7F7F7F7F7F7F7F) / 65536 % 256 = a / 65536 % 256 + 127; omega
    · change (a + 0x7F7F7F7F7F7F7F7F) / 16777216 % 256 = a / 16777216 % 256 + 127; omega
    · change (a + 0x7F7F7F7F7F7F7F7F) / 4294967296 % 256 = a / 4294967296 % 256 + 127; omega
    · change (a + 0x7F7F7F7F7F7F7F7F) / 1099511627776 % 256 = a / 1099511627776 % 256 + 127; omega
    · change (a + 0x7F7F7F7F7F7F7F7F) / 281474976710656 % 256 = a / 281474976710656 % 256 + 127; omega
    · change (a + 0x7F7F7F7F7F7F7F7F) / 72057594037927936 % 256 = a / 72057594037927936 % 256 + 127; omega
  have hbit7_lhs : lane ((~~~(((x &&& 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) ||| x)) &&& 0x8080808080808080) k =
      ((~~~(((lane x k &&& 0x7F) + 0x7F) ||| lane x k)) &&& 0x80) := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    change (lane _ k).toNat.testBit i = _
    rw [testBit_lane _ k i hk hi, UInt64.toNat_and, Nat.testBit_and]
    have h80_w : (0x8080808080808080 : Nat).testBit (8 * k + i) = decide (i = 7) := by
      have := testBit_rep_byte 0x80 (8 * k + i) (by omega)
      have hconst : ((0x0101010101010101 : UInt64) * (Hiss.cast (0x80 : UInt8) : UInt64)).toNat =
          0x8080808080808080 := by decide
      rw [hconst, show (8 * k + i) % 8 = i by omega] at this
      rw [this]; match i with | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 => decide
    have h80_b : (0x80 : UInt8).toBitVec.getLsbD i = decide (i = 7) := by
      match i with | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 => decide
    rw [show (0x8080808080808080 : UInt64).toNat = 0x8080808080808080 from rfl,
      h80_w, UInt8.toBitVec_and, BitVec.getLsbD_and, h80_b]
    by_cases hi7 : i = 7
    · subst hi7
      simp only [decide_true, Bool.and_true]
      change (~~~(((x &&& 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) ||| x)).toBitVec.getLsbD (8 * k + 7) =
        (~~~(((lane x k &&& 0x7F) + 0x7F) ||| lane x k)).toBitVec.getLsbD 7
      rw [UInt64.toBitVec_not, UInt8.toBitVec_not, BitVec.getLsbD_not, BitVec.getLsbD_not,
        decide_eq_true (show 8 * k + 7 < 64 by omega),
        decide_eq_true (show 7 < 8 by omega), Bool.true_and, Bool.true_and,
        UInt64.toBitVec_or, UInt8.toBitVec_or, BitVec.getLsbD_or, BitVec.getLsbD_or]
      have hleft :
          ((x &&& 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F).toBitVec.getLsbD (8 * k + 7) =
            ((lane x k &&& 0x7F) + 0x7F).toBitVec.getLsbD 7 := by
        have := congrArg (fun n => n.testBit 7) hadd_sum
        rw [show (256 : Nat) = 2 ^ 8 from rfl, Nat.testBit_mod_two_pow,
          Nat.testBit_div_two_pow, decide_eq_true (by omega : 7 < 8), Bool.true_and] at this
        have hlt8 : (lane x k &&& 0x7F).toNat + 0x7F < 256 := by
          have := h7f_lt k hk; rw [h7f_eq k hk] at this; omega
        change ((x &&& 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F).toNat.testBit (8 * k + 7) =
          (((lane x k &&& 0x7F).toNat + 0x7F) % 256).testBit 7
        rw [Nat.mod_eq_of_lt hlt8]
        rw [show 8 * k + 7 = 7 + 8 * k by omega]; exact this
      have hright : x.toBitVec.getLsbD (8 * k + 7) = (lane x k).toBitVec.getLsbD 7 := by
        change x.toNat.testBit (8 * k + 7) = (lane x k).toNat.testBit 7
        exact (testBit_lane x k 7 hk (by omega)).symm
      rw [hleft, hright]
    · simp [hi7]
  rw [hbit7_lhs, hbyte_eq, hx_lane k hk]
  have hxor0 : (lane w k ^^^ b = 0) ↔ lane w k = b := by
    constructor
    · intro h0
      apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
      have := congrArg (fun u : UInt8 => u.toBitVec.getLsbD i) h0
      simp only [UInt8.toBitVec_xor, BitVec.getLsbD_xor, show (0 : UInt8).toBitVec = 0#8 from rfl,
        BitVec.getLsbD_zero] at this
      cases h1 : (lane w k).toBitVec.getLsbD i <;> cases h2 : b.toBitVec.getLsbD i <;>
        simp [h1, h2] at this ⊢
    · intro he; subst he
      apply UInt8.eq_of_toBitVec_eq; simp
  by_cases h : lane w k = b
  · rw [ite_eq_left (hxor0.mpr h), ite_eq_left h]
  · rw [ite_eq_right (fun hx => h (hxor0.mp hx)), ite_eq_right h]

private theorem swar_sub_detect_iff (w : UInt64) (c : UInt8) (hc : c = 0x01 ∨ c = 0x20) :
    let rep := (0x0101010101010101 : UInt64) * (Hiss.cast c : UInt64)
    (((w - rep) &&& (~~~w)) &&& 0x8080808080808080 != 0) = true ↔
      ∃ k : Nat, k < 8 ∧ (lane w k).toNat < c.toNat := by
  have hw : w.toNat < 2 ^ 64 := w.toBitVec.isLt
  have hclt : c.toNat = 1 ∨ c.toNat = 32 := by
    rcases hc with rfl | rfl
    · exact Or.inl rfl
    · exact Or.inr rfl
  have hrep_val : ((0x0101010101010101 : UInt64) * (Hiss.cast c : UInt64)).toNat =
      c.toNat * 0x0101010101010101 := by
    rw [UInt64.toNat_mul, cast_u8_toNat_u64,
      show (0x0101010101010101 : UInt64).toNat = 0x0101010101010101 from rfl,
      Nat.mod_eq_of_lt (by rcases hclt with h | h <;> omega)]
    exact Nat.mul_comm _ _
  have htest : ∀ (z : UInt64), (z &&& 0x8080808080808080 != 0) = true ↔
      ∃ k : Nat, k < 8 ∧ z.toNat.testBit (8 * k + 7) = true := by
    intro z
    rw [bne_iff_ne]
    constructor
    · intro hne
      have hno_or : (∀ k : Nat, k < 8 → z.toNat.testBit (8 * k + 7) = false) ∨
          (∃ k : Nat, k < 8 ∧ z.toNat.testBit (8 * k + 7) = true) := by
        cases h0 : z.toNat.testBit 7
        · cases h1 : z.toNat.testBit 15
          · cases h2 : z.toNat.testBit 23
            · cases h3 : z.toNat.testBit 31
              · cases h4 : z.toNat.testBit 39
                · cases h5 : z.toNat.testBit 47
                  · cases h6 : z.toNat.testBit 55
                    · cases h7 : z.toNat.testBit 63
                      · left; intro k hk
                        have hc : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 ∨ k = 5 ∨ k = 6 ∨ k = 7 := by omega
                        rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> assumption
                      · exact Or.inr ⟨7, by omega, h7⟩
                    · exact Or.inr ⟨6, by omega, h6⟩
                  · exact Or.inr ⟨5, by omega, h5⟩
                · exact Or.inr ⟨4, by omega, h4⟩
              · exact Or.inr ⟨3, by omega, h3⟩
            · exact Or.inr ⟨2, by omega, h2⟩
          · exact Or.inr ⟨1, by omega, h1⟩
        · exact Or.inr ⟨0, by omega, h0⟩
      rcases hno_or with hno | hex
      · exfalso; apply hne
        apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
        rw [show (0 : UInt64).toBitVec.getLsbD i = false from BitVec.getLsbD_zero]
        change (z.toNat &&& (0x8080808080808080 : UInt64).toNat).testBit i = false
        rw [show (0x8080808080808080 : UInt64).toNat = 0x8080808080808080 from rfl, Nat.testBit_and]
        have h80 : (0x8080808080808080 : Nat).testBit i = decide (i % 8 = 7) := by
          have := testBit_rep_byte 0x80 i hi
          have hconst : ((0x0101010101010101 : UInt64) * (Hiss.cast (0x80 : UInt8) : UInt64)).toNat =
              0x8080808080808080 := by decide
          rw [hconst] at this; rw [this]
          have hc : i % 8 = 0 ∨ i % 8 = 1 ∨ i % 8 = 2 ∨ i % 8 = 3 ∨
              i % 8 = 4 ∨ i % 8 = 5 ∨ i % 8 = 6 ∨ i % 8 = 7 := by omega
          rcases hc with hm | hm | hm | hm | hm | hm | hm | hm <;> rw [hm] <;> decide
        rw [h80]
        by_cases hm : i % 8 = 7
        · rw [show i = 8 * (i / 8) + 7 by omega, hno (i / 8) (by omega), Bool.false_and]
        · simp [hm]
      · exact hex
    · rintro ⟨k, hk, ht⟩ hz
      have := congrArg (fun u : UInt64 => u.toNat.testBit (8 * k + 7)) hz
      rw [UInt64.toNat_and, Nat.testBit_and, ht] at this
      have h80 : (0x8080808080808080 : Nat).testBit (8 * k + 7) = true := by
        have := testBit_rep_byte 0x80 (8 * k + 7) (by omega)
        have hconst : ((0x0101010101010101 : UInt64) * (Hiss.cast (0x80 : UInt8) : UInt64)).toNat =
            0x8080808080808080 := by decide
        rw [hconst, show (8 * k + 7) % 8 = 7 by omega] at this
        exact this
      rw [show (0x8080808080808080 : UInt64).toNat = 0x8080808080808080 from rfl,
        show (0 : UInt64).toNat = 0 from rfl, h80] at this
      exact Bool.false_ne_true (by simpa using this.symm)
  have hlane_nat : ∀ k : Nat, (lane w k).toNat = (w.toNat / 2 ^ (8 * k)) % 256 := fun k =>
    Nat.mod_mod _ _
  have hsub_nat : (w - (0x0101010101010101 : UInt64) * (Hiss.cast c : UInt64)).toNat =
      (2 ^ 64 + w.toNat - c.toNat * 0x0101010101010101) % 2 ^ 64 := by
    change (2 ^ 64 - ((0x0101010101010101 : UInt64) * (Hiss.cast c : UInt64)).toNat + w.toNat) % 2 ^ 64 = _
    rw [hrep_val]; congr 1; rcases hclt with h | h <;> omega
  have hbit7_sub : ∀ (x : Nat), x < 256 →
      (((256 + x - c.toNat) % 256).testBit 7 && (!x.testBit 7)) = decide (x < c.toNat) := by
    intro x hx
    have h7_ge : ∀ n : Nat, n < 256 → n.testBit 7 = decide (128 ≤ n) := by
      intro n hn
      rw [Nat.testBit_eq_decide_div_mod_eq, show (2 ^ 7 : Nat) = 128 from rfl]
      by_cases h128 : 128 ≤ n
      · have hd : n / 128 = 1 := by omega
        simp [h128, hd]
      · have hd : n / 128 = 0 := by omega
        simp [h128, hd]
    rw [h7_ge _ (Nat.mod_lt _ (by omega)), h7_ge _ hx]
    rcases hclt with hc' | hc' <;> rw [hc']
    · by_cases h1 : x < 128
      · by_cases h2 : x < 1
        · have : x = 0 := by omega
          subst this; decide
        · rw [decide_eq_false (by omega : ¬(128 ≤ (256 + x - 1) % 256)),
            decide_eq_false (by omega : ¬(128 ≤ x)), decide_eq_false h2]
          rfl
      · rw [decide_eq_true (by omega : 128 ≤ x), decide_eq_false (by omega : ¬(x < 1))]
        simp
    · by_cases h1 : x < 128
      · by_cases h2 : x < 32
        · rw [decide_eq_true (by omega : 128 ≤ (256 + x - 32) % 256),
            decide_eq_false (by omega : ¬(128 ≤ x)), decide_eq_true h2]
          rfl
        · rw [decide_eq_false (by omega : ¬(128 ≤ (256 + x - 32) % 256)),
            decide_eq_false (by omega : ¬(128 ≤ x)), decide_eq_false h2]
          rfl
      · rw [decide_eq_true (by omega : 128 ≤ x), decide_eq_false (by omega : ¬(x < 32))]
        simp
  have hsub_no_borrow : ∀ (k : Nat), k < 8 →
      (∀ j : Nat, j < k → c.toNat ≤ (w.toNat / 2 ^ (8 * j)) % 256) →
      ((2 ^ 64 + w.toNat - c.toNat * 0x0101010101010101) % 2 ^ 64 / 2 ^ (8 * k)) % 256 =
        (256 + (w.toNat / 2 ^ (8 * k)) % 256 - c.toNat) % 256 := by
    intro k hk hprev
    have hkc : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 ∨ k = 5 ∨ k = 6 ∨ k = 7 := by omega
    rcases hclt with hc' | hc' <;> rw [hc'] at hprev ⊢ <;> rcases hkc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    · omega
    · have h0 := hprev 0 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); have h3 := hprev 3 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); have h3 := hprev 3 (by omega); have h4 := hprev 4 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); have h3 := hprev 3 (by omega); have h4 := hprev 4 (by omega); have h5 := hprev 5 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); have h3 := hprev 3 (by omega); have h4 := hprev 4 (by omega); have h5 := hprev 5 (by omega); have h6 := hprev 6 (by omega); omega
    · omega
    · have h0 := hprev 0 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); have h3 := hprev 3 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); have h3 := hprev 3 (by omega); have h4 := hprev 4 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); have h3 := hprev 3 (by omega); have h4 := hprev 4 (by omega); have h5 := hprev 5 (by omega); omega
    · have h0 := hprev 0 (by omega); have h1 := hprev 1 (by omega); have h2 := hprev 2 (by omega); have h3 := hprev 3 (by omega); have h4 := hprev 4 (by omega); have h5 := hprev 5 (by omega); have h6 := hprev 6 (by omega); omega
  have hlane_bit : ∀ k : Nat, k < 8 →
      ((w - (0x0101010101010101 : UInt64) * (Hiss.cast c : UInt64)) &&& (~~~w)).toNat.testBit (8 * k + 7) =
        ((((w - (0x0101010101010101 : UInt64) * (Hiss.cast c : UInt64)).toNat / 2 ^ (8 * k)) % 256).testBit 7 &&
        (!((w.toNat / 2 ^ (8 * k)) % 256).testBit 7)) := by
    intro k hk
    have hnot : (~~~w).toNat.testBit (8 * k + 7) = !(w.toNat.testBit (8 * k + 7)) := by
      change (~~~w).toBitVec.getLsbD (8 * k + 7) = !(w.toBitVec.getLsbD (8 * k + 7))
      rw [UInt64.toBitVec_not, BitVec.getLsbD_not,
        decide_eq_true (show 8 * k + 7 < 64 by omega), Bool.true_and]
    rw [UInt64.toNat_and, Nat.testBit_and, hnot, show (256 : Nat) = 2 ^ 8 from rfl,
      Nat.testBit_mod_two_pow, Nat.testBit_mod_two_pow,
      Nat.testBit_div_two_pow, Nat.testBit_div_two_pow,
      decide_eq_true (show 7 < 8 by omega), Bool.true_and, Bool.true_and,
      show 7 + 8 * k = 8 * k + 7 by omega]
  dsimp only
  rw [htest]
  constructor
  · intro ⟨k, hk, ht⟩
    by_cases hnone : ∃ j : Nat, j < 8 ∧ (lane w j).toNat < c.toNat
    · exact hnone
    · exfalso
      have hall : ∀ j : Nat, j < 8 → c.toNat ≤ (w.toNat / 2 ^ (8 * j)) % 256 := by
        intro j hj
        rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * j)) % 256) c.toNat with hlt | hge
        · exact absurd ⟨j, hj, by rw [hlane_nat j]; exact hlt⟩ hnone
        · exact hge
      rw [hlane_bit k hk, hsub_nat, hsub_no_borrow k hk (fun j hj => hall j (by omega)),
        hbit7_sub _ (Nat.mod_lt _ (by omega)), decide_eq_true_eq] at ht
      exact absurd ht (Nat.not_lt.mpr (hall k hk))
  · rintro ⟨k0, hk0, hlt0⟩
    have hex_min : ∃ k : Nat, k < 8 ∧ (w.toNat / 2 ^ (8 * k)) % 256 < c.toNat ∧
        ∀ j : Nat, j < k → c.toNat ≤ (w.toNat / 2 ^ (8 * j)) % 256 := by
      rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * 0)) % 256) c.toNat with a0 | b0
      · exact ⟨0, by omega, a0, fun j hj => absurd hj (Nat.not_lt_zero j)⟩
      rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * 1)) % 256) c.toNat with a1 | b1
      · exact ⟨1, by omega, a1, fun j hj => by match j with | 0 => exact b0⟩
      rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * 2)) % 256) c.toNat with a2 | b2
      · exact ⟨2, by omega, a2, fun j hj => by match j with | 0 => exact b0 | 1 => exact b1⟩
      rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * 3)) % 256) c.toNat with a3 | b3
      · exact ⟨3, by omega, a3, fun j hj => by match j with | 0 => exact b0 | 1 => exact b1 | 2 => exact b2⟩
      rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * 4)) % 256) c.toNat with a4 | b4
      · exact ⟨4, by omega, a4, fun j hj => by match j with | 0 => exact b0 | 1 => exact b1 | 2 => exact b2 | 3 => exact b3⟩
      rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * 5)) % 256) c.toNat with a5 | b5
      · exact ⟨5, by omega, a5, fun j hj => by match j with | 0 => exact b0 | 1 => exact b1 | 2 => exact b2 | 3 => exact b3 | 4 => exact b4⟩
      rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * 6)) % 256) c.toNat with a6 | b6
      · exact ⟨6, by omega, a6, fun j hj => by match j with | 0 => exact b0 | 1 => exact b1 | 2 => exact b2 | 3 => exact b3 | 4 => exact b4 | 5 => exact b5⟩
      rcases Nat.lt_or_ge ((w.toNat / 2 ^ (8 * 7)) % 256) c.toNat with a7 | b7
      · exact ⟨7, by omega, a7, fun j hj => by match j with | 0 => exact b0 | 1 => exact b1 | 2 => exact b2 | 3 => exact b3 | 4 => exact b4 | 5 => exact b5 | 6 => exact b6⟩
      exfalso; rw [hlane_nat k0] at hlt0
      match k0 with | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 => omega
    obtain ⟨k, hk, hlt, hprev⟩ := hex_min
    refine ⟨k, hk, ?_⟩
    rw [hlane_bit k hk, hsub_nat, hsub_no_borrow k hk hprev,
      hbit7_sub _ (Nat.mod_lt _ (by omega)), decide_eq_true_eq]
    exact hlt

theorem swar_has_zero_byte_iff (w : UInt64) :
    swar_has_zero_byte w = true ↔ ∃ k : Nat, k < 8 ∧ lane w k = 0 := by
  unfold swar_has_zero_byte
  dsimp only [Id.run, pure, Pure.pure]
  have h := swar_sub_detect_iff w 0x01 (Or.inl rfl)
  dsimp only at h
  rw [show (0x0101010101010101 : UInt64) * (Hiss.cast (0x01 : UInt8) : UInt64) =
      0x0101010101010101 from by decide] at h
  rw [h]
  constructor
  · rintro ⟨k, hk, hlt⟩
    exact ⟨k, hk, UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by
      change (lane w k).toNat = 0; change (lane w k).toNat < 1 at hlt; omega))⟩
  · rintro ⟨k, hk, heq⟩
    exact ⟨k, hk, by rw [heq]; decide⟩

theorem swar_has_byte_iff (w : UInt64) (b : UInt8) :
    swar_has_byte w b = true ↔ ∃ k : Nat, k < 8 ∧ lane w k = b := by
  unfold swar_has_byte
  dsimp only [Id.run, pure, Pure.pure]
  rw [swar_has_zero_byte_iff]
  have hlane_xor : ∀ k : Nat, k < 8 →
      (lane (w ^^^ (0x0101010101010101 * (Hiss.cast b : UInt64))) k = 0 ↔ lane w k = b) := by
    intro k hk
    have hbit : ∀ i : Nat, i < 8 →
        (lane (w ^^^ (0x0101010101010101 * (Hiss.cast b : UInt64))) k).toNat.testBit i =
          xor ((lane w k).toNat.testBit i) (b.toNat.testBit i) := by
      intro i hi
      rw [testBit_lane _ k i hk hi, UInt64.toNat_xor, Nat.testBit_xor,
        testBit_rep_byte b (8 * k + i) (by omega), show (8 * k + i) % 8 = i by omega,
        testBit_lane w k i hk hi]
    constructor
    · intro h0
      apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
      have htb := hbit i hi
      rw [h0, show (0 : UInt8).toNat = 0 from rfl, Nat.zero_testBit] at htb
      change (lane w k).toNat.testBit i = b.toNat.testBit i
      cases h1 : (lane w k).toNat.testBit i <;> cases h2 : b.toNat.testBit i <;>
        simp [h1, h2] at htb ⊢
    · intro heq
      apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
      rw [show (0 : UInt8).toBitVec.getLsbD i = false from BitVec.getLsbD_zero]
      change (lane (w ^^^ (0x0101010101010101 * (Hiss.cast b : UInt64))) k).toNat.testBit i = false
      rw [hbit i hi, heq]; simp
  constructor
  · rintro ⟨k, hk, h0⟩; exact ⟨k, hk, (hlane_xor k hk).mp h0⟩
  · rintro ⟨k, hk, heq⟩; exact ⟨k, hk, (hlane_xor k hk).mpr heq⟩

theorem swar_has_ctl_or_del_iff (w : UInt64) :
    swar_has_ctl_or_del w = true ↔
      ∃ k : Nat, k < 8 ∧ ((lane w k).toNat < 0x20 ∨ lane w k = 0x7F) := by
  unfold swar_has_ctl_or_del
  dsimp only [Id.run, pure, Pure.pure]
  have h := swar_sub_detect_iff w 0x20 (Or.inr rfl)
  dsimp only at h
  rw [show (0x0101010101010101 : UInt64) * (Hiss.cast (0x20 : UInt8) : UInt64) =
      0x2020202020202020 from by decide] at h
  rw [Bool.or_eq_true, h, swar_has_byte_iff]
  constructor
  · rintro (⟨k, hk, hlt⟩ | ⟨k, hk, hdel⟩)
    · exact ⟨k, hk, Or.inl hlt⟩
    · exact ⟨k, hk, Or.inr hdel⟩
  · rintro ⟨k, hk, hlt | hdel⟩
    · exact Or.inl ⟨k, hk, hlt⟩
    · exact Or.inr ⟨k, hk, hdel⟩

private theorem nat_or_mul_two_pow (lo hi k : Nat) (hlo : lo < 2 ^ k) :
    lo ||| (hi * 2 ^ k) = lo + hi * 2 ^ k := by
  apply nat_or_add_of_disjoint
  apply Nat.eq_of_testBit_eq; intro i
  rw [Nat.testBit_and, Nat.zero_testBit, Nat.testBit_mul_two_pow]
  by_cases hik : i < k
  · simp [show ¬(k ≤ i) by omega]
  · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hlo (Nat.pow_le_pow_right (by omega) (by omega : k ≤ i))),
      Bool.false_and]

private theorem be_or_step (acc b s s' : Nat) (hs : s' = s + 8) (hb : b < 256) :
    (acc * 2 ^ s') ||| (b * 2 ^ s) = (acc * 256 + b) * 2 ^ s := by
  subst hs
  have hlt : b * 2 ^ s < 2 ^ (s + 8) := by
    rw [Nat.pow_add, show (2 ^ 8 : Nat) = 256 from rfl, Nat.mul_comm (2 ^ s) 256]
    exact Nat.mul_lt_mul_of_pos_right hb (Nat.pow_pos (by omega))
  rw [Nat.or_comm, nat_or_mul_two_pow (b * 2 ^ s) acc (s + 8) hlt,
    Nat.pow_add, show (2 ^ 8 : Nat) = 256 from rfl,
    Nat.add_comm, Nat.add_mul, Nat.mul_assoc, Nat.mul_comm 256 (2 ^ s)]

private theorem be_or_end (acc b : Nat) (hb : b < 256) :
    (acc * 2 ^ 8) ||| b = acc * 256 + b := by
  have h := be_or_step acc b 0 8 rfl hb
  simpa using h

private theorem u32_shl_byte_toNat (b : UInt8) (s : Nat) (hs : s ≤ 24) :
    (Hiss.shl (Hiss.cast b : UInt32) s).toNat = b.toNat * 2 ^ s := by
  have hb : b.toNat < 2 ^ 8 := b.toBitVec.isLt
  have hsm : s % 32 = s := Nat.mod_eq_of_lt (by omega)
  have hlt : b.toNat * 2 ^ s < 2 ^ 32 := by
    have hp : 2 ^ s ≤ 2 ^ 24 := Nat.pow_le_pow_right (by omega) hs
    calc b.toNat * 2 ^ s < 2 ^ 8 * 2 ^ s := Nat.mul_lt_mul_of_pos_right hb (Nat.pow_pos (by omega))
      _ ≤ 2 ^ 8 * 2 ^ 24 := Nat.mul_le_mul_left _ hp
      _ = 2 ^ 32 := by rw [← Nat.pow_add]
  rw [shl_u32_nat_eq, hsm, UInt32.toNat_shiftLeft, cast_u8_toNat_u32]
  have hmod32 : (UInt32.ofNat s).toNat % 32 = s := by
    change s % 2 ^ 32 % 32 = s; omega
  rw [hmod32, Nat.shiftLeft_eq, Nat.mod_eq_of_lt hlt]

private theorem u64_shl_byte_toNat (b : UInt8) (s : Nat) (hs : s ≤ 56) :
    (Hiss.shl (Hiss.cast b : UInt64) s).toNat = b.toNat * 2 ^ s := by
  have hb : b.toNat < 2 ^ 8 := b.toBitVec.isLt
  have hsm : s % 64 = s := Nat.mod_eq_of_lt (by omega)
  have hlt : b.toNat * 2 ^ s < 2 ^ 64 := by
    have hp : 2 ^ s ≤ 2 ^ 56 := Nat.pow_le_pow_right (by omega) hs
    calc b.toNat * 2 ^ s < 2 ^ 8 * 2 ^ s := Nat.mul_lt_mul_of_pos_right hb (Nat.pow_pos (by omega))
      _ ≤ 2 ^ 8 * 2 ^ 56 := Nat.mul_le_mul_left _ hp
      _ = 2 ^ 64 := by rw [← Nat.pow_add]
  rw [shl_u64_nat_eq, hsm, UInt64.toNat_shiftLeft, cast_u8_toNat_u64]
  have hmod64 : (UInt64.ofNat s).toNat % 64 = s := by
    change s % 2 ^ 64 % 64 = s; omega
  rw [hmod64, Nat.shiftLeft_eq, Nat.mod_eq_of_lt hlt]

theorem read_le_u24_spec (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    if h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 3 ≤ data.size then
      let p := offset.toInt.toNat
      ∃ v, read_le_u24 data offset = .ok v ∧
        v.toNat =
          (data[p]'(by omega)).toNat +
          (data[p + 1]'(by omega)).toNat * 2 ^ 8 +
          (data[p + 2]'(by omega)).toNat * 2 ^ 16
    else
      read_le_u24 data offset = .ok 0 := by
  unfold read_le_u24
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 3 ≤ data.size
  · rw [dif_pos h]
    have hg := (read_guard_iff data offset 3 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 3 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 3 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 3 2 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hs hg0 hg1 hg2
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1, hg2,
      bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h0 : (data[offset.toInt.toNat + 0]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 0]'(by omega)).toBitVec.isLt
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    rw [UInt32.toNat_or, UInt32.toNat_or, cast_u8_toNat_u32,
      u32_shl_byte_toNat _ 8 (by omega), u32_shl_byte_toNat _ 16 (by omega),
      nat_or_mul_two_pow _ _ 8 (by omega), nat_or_mul_two_pow _ _ 16 (by omega)]
    rw [show data[offset.toInt.toNat + 0] = data[offset.toInt.toNat] from by congr 1]
  · rw [dite_eq_right h]
    have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 3)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 3))
      · rfl
      · exact absurd ((read_guard_iff data offset 3 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 3 : Int64) = 3 from rfl]; exact hc)) h
    simp [hf]; rfl

theorem read_be_u24_spec (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    if h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 3 ≤ data.size then
      let p := offset.toInt.toNat
      ∃ v, read_be_u24 data offset = .ok v ∧
        v.toNat =
          (data[p]'(by omega)).toNat * 2 ^ 16 +
          (data[p + 1]'(by omega)).toNat * 2 ^ 8 +
          (data[p + 2]'(by omega)).toNat
    else
      read_be_u24 data offset = .ok 0 := by
  unfold read_be_u24
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 3 ≤ data.size
  · rw [dif_pos h]
    have hg := (read_guard_iff data offset 3 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 3 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 3 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 3 2 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hs hg0 hg1 hg2
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1, hg2,
      bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    have h2 : (data[offset.toInt.toNat + 2]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 2]'(by omega)).toBitVec.isLt
    rw [UInt32.toNat_or, UInt32.toNat_or, cast_u8_toNat_u32,
      u32_shl_byte_toNat _ 16 (by omega), u32_shl_byte_toNat _ 8 (by omega),
      be_or_step _ _ 8 16 rfl h1, be_or_end _ _ h2]
    rw [show data[offset.toInt.toNat + 0] = data[offset.toInt.toNat] from by congr 1]
    omega
  · rw [dite_eq_right h]
    have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 3)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 3))
      · rfl
      · exact absurd ((read_guard_iff data offset 3 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 3 : Int64) = 3 from rfl]; exact hc)) h
    simp [hf]; rfl

theorem read_le_u32_spec (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    if h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 4 ≤ data.size then
      let p := offset.toInt.toNat
      ∃ v, read_le_u32 data offset = .ok v ∧
        v.toNat =
          (data[p]'(by omega)).toNat +
          (data[p + 1]'(by omega)).toNat * 2 ^ 8 +
          (data[p + 2]'(by omega)).toNat * 2 ^ 16 +
          (data[p + 3]'(by omega)).toNat * 2 ^ 24
    else
      read_le_u32 data offset = .ok 0 := by
  unfold read_le_u32
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 4 ≤ data.size
  · rw [dif_pos h]
    have hg := (read_guard_iff data offset 4 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 4 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 4 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 4 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 4 3 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hs hg0 hg1 hg2 hg3
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1, hg2, hg3,
      bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h0 : (data[offset.toInt.toNat + 0]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 0]'(by omega)).toBitVec.isLt
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    have h2 : (data[offset.toInt.toNat + 2]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 2]'(by omega)).toBitVec.isLt
    rw [UInt32.toNat_or, UInt32.toNat_or, UInt32.toNat_or, cast_u8_toNat_u32,
      u32_shl_byte_toNat _ 8 (by omega), u32_shl_byte_toNat _ 16 (by omega),
      u32_shl_byte_toNat _ 24 (by omega),
      nat_or_mul_two_pow _ _ 8 (by omega), nat_or_mul_two_pow _ _ 16 (by omega),
      nat_or_mul_two_pow _ _ 24 (by omega)]
    rw [show data[offset.toInt.toNat + 0] = data[offset.toInt.toNat] from by congr 1]
  · rw [dite_eq_right h]
    have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 4)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 4))
      · rfl
      · exact absurd ((read_guard_iff data offset 4 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 4 : Int64) = 4 from rfl]; exact hc)) h
    simp [hf]; rfl

theorem read_be_u32_spec (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    if h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 4 ≤ data.size then
      let p := offset.toInt.toNat
      ∃ v, read_be_u32 data offset = .ok v ∧
        v.toNat =
          (data[p]'(by omega)).toNat * 2 ^ 24 +
          (data[p + 1]'(by omega)).toNat * 2 ^ 16 +
          (data[p + 2]'(by omega)).toNat * 2 ^ 8 +
          (data[p + 3]'(by omega)).toNat
    else
      read_be_u32 data offset = .ok 0 := by
  unfold read_be_u32
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 4 ≤ data.size
  · rw [dif_pos h]
    have hg := (read_guard_iff data offset 4 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 4 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 4 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 4 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 4 3 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hs hg0 hg1 hg2 hg3
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs, hg0, hg1, hg2, hg3,
      bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    have h2 : (data[offset.toInt.toNat + 2]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 2]'(by omega)).toBitVec.isLt
    have h3 : (data[offset.toInt.toNat + 3]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 3]'(by omega)).toBitVec.isLt
    rw [UInt32.toNat_or, UInt32.toNat_or, UInt32.toNat_or, cast_u8_toNat_u32,
      u32_shl_byte_toNat _ 24 (by omega), u32_shl_byte_toNat _ 16 (by omega),
      u32_shl_byte_toNat _ 8 (by omega),
      be_or_step _ _ 16 24 rfl h1, be_or_step _ _ 8 16 rfl h2, be_or_end _ _ h3]
    rw [show data[offset.toInt.toNat + 0] = data[offset.toInt.toNat] from by congr 1]
    omega
  · rw [dite_eq_right h]
    have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 4)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 4))
      · rfl
      · exact absurd ((read_guard_iff data offset 4 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 4 : Int64) = 4 from rfl]; exact hc)) h
    simp [hf]; rfl

theorem read_le_u64_spec (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    if h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 8 ≤ data.size then
      let p := offset.toInt.toNat
      ∃ v, read_le_u64 data offset = .ok v ∧
        v.toNat =
          (data[p]'(by omega)).toNat +
          (data[p + 1]'(by omega)).toNat * 2 ^ 8 +
          (data[p + 2]'(by omega)).toNat * 2 ^ 16 +
          (data[p + 3]'(by omega)).toNat * 2 ^ 24 +
          (data[p + 4]'(by omega)).toNat * 2 ^ 32 +
          (data[p + 5]'(by omega)).toNat * 2 ^ 40 +
          (data[p + 6]'(by omega)).toNat * 2 ^ 48 +
          (data[p + 7]'(by omega)).toNat * 2 ^ 56
    else
      read_le_u64 data offset = .ok 0 := by
  unfold read_le_u64
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 8 ≤ data.size
  · rw [dif_pos h]
    have hg := (read_guard_iff data offset 8 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 8 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 8 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 8 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 8 3 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg4⟩ := slice_get_ok data offset 8 4 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg5⟩ := slice_get_ok data offset 8 5 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg6⟩ := slice_get_ok data offset 8 6 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg7⟩ := slice_get_ok data offset 8 7 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hs hg0 hg1 hg2 hg3 hg4 hg5 hg6 hg7
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg4
    rw [show (Int64.ofNat 5 : Int64) = 5 from rfl] at hg5
    rw [show (Int64.ofNat 6 : Int64) = 6 from rfl] at hg6
    rw [show (Int64.ofNat 7 : Int64) = 7 from rfl] at hg7
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs,
      hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7, bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h0 : (data[offset.toInt.toNat + 0]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 0]'(by omega)).toBitVec.isLt
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    have h2 : (data[offset.toInt.toNat + 2]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 2]'(by omega)).toBitVec.isLt
    have h3 : (data[offset.toInt.toNat + 3]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 3]'(by omega)).toBitVec.isLt
    have h4 : (data[offset.toInt.toNat + 4]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 4]'(by omega)).toBitVec.isLt
    have h5 : (data[offset.toInt.toNat + 5]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 5]'(by omega)).toBitVec.isLt
    have h6 : (data[offset.toInt.toNat + 6]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 6]'(by omega)).toBitVec.isLt
    simp only [UInt64.toNat_or, cast_u8_toNat_u64,
      u64_shl_byte_toNat _ 8 (by omega), u64_shl_byte_toNat _ 16 (by omega),
      u64_shl_byte_toNat _ 24 (by omega), u64_shl_byte_toNat _ 32 (by omega),
      u64_shl_byte_toNat _ 40 (by omega), u64_shl_byte_toNat _ 48 (by omega),
      u64_shl_byte_toNat _ 56 (by omega)]
    rw [nat_or_mul_two_pow _ _ 8 (by omega), nat_or_mul_two_pow _ _ 16 (by omega),
      nat_or_mul_two_pow _ _ 24 (by omega), nat_or_mul_two_pow _ _ 32 (by omega),
      nat_or_mul_two_pow _ _ 40 (by omega), nat_or_mul_two_pow _ _ 48 (by omega),
      nat_or_mul_two_pow _ _ 56 (by omega)]
    rw [show data[offset.toInt.toNat + 0] = data[offset.toInt.toNat] from by congr 1]
  · rw [dite_eq_right h]
    have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 8)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 8))
      · rfl
      · exact absurd ((read_guard_iff data offset 8 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 8 : Int64) = 8 from rfl]; exact hc)) h
    simp [hf]; rfl

theorem read_be_u64_spec (data : Array UInt8) (offset : Int64) (hsz : data.size < 2 ^ 63) :
    if h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 8 ≤ data.size then
      let p := offset.toInt.toNat
      ∃ v, read_be_u64 data offset = .ok v ∧
        v.toNat =
          (data[p]'(by omega)).toNat * 2 ^ 56 +
          (data[p + 1]'(by omega)).toNat * 2 ^ 48 +
          (data[p + 2]'(by omega)).toNat * 2 ^ 40 +
          (data[p + 3]'(by omega)).toNat * 2 ^ 32 +
          (data[p + 4]'(by omega)).toNat * 2 ^ 24 +
          (data[p + 5]'(by omega)).toNat * 2 ^ 16 +
          (data[p + 6]'(by omega)).toNat * 2 ^ 8 +
          (data[p + 7]'(by omega)).toNat
    else
      read_be_u64 data offset = .ok 0 := by
  unfold read_be_u64
  by_cases h : 0 ≤ offset.toInt ∧ offset.toInt.toNat + 8 ≤ data.size
  · rw [dif_pos h]
    have hg := (read_guard_iff data offset 8 (by omega) hsz).mpr h
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hg
    obtain ⟨hs, hg0⟩ := slice_get_ok data offset 8 0 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg1⟩ := slice_get_ok data offset 8 1 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg2⟩ := slice_get_ok data offset 8 2 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg3⟩ := slice_get_ok data offset 8 3 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg4⟩ := slice_get_ok data offset 8 4 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg5⟩ := slice_get_ok data offset 8 5 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg6⟩ := slice_get_ok data offset 8 6 hsz h.1 h.2 (by omega)
    obtain ⟨_, hg7⟩ := slice_get_ok data offset 8 7 hsz h.1 h.2 (by omega)
    rw [show (Int64.ofNat 8 : Int64) = 8 from rfl] at hs hg0 hg1 hg2 hg3 hg4 hg5 hg6 hg7
    rw [show (Int64.ofNat 0 : Int64) = 0 from rfl] at hg0
    rw [show (Int64.ofNat 1 : Int64) = 1 from rfl] at hg1
    rw [show (Int64.ofNat 2 : Int64) = 2 from rfl] at hg2
    rw [show (Int64.ofNat 3 : Int64) = 3 from rfl] at hg3
    rw [show (Int64.ofNat 4 : Int64) = 4 from rfl] at hg4
    rw [show (Int64.ofNat 5 : Int64) = 5 from rfl] at hg5
    rw [show (Int64.ofNat 6 : Int64) = 6 from rfl] at hg6
    rw [show (Int64.ofNat 7 : Int64) = 7 from rfl] at hg7
    simp only [hg, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs,
      hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7, bind, Except.bind, pure, Except.pure]
    refine ⟨_, rfl, ?_⟩
    have h1 : (data[offset.toInt.toNat + 1]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 1]'(by omega)).toBitVec.isLt
    have h2 : (data[offset.toInt.toNat + 2]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 2]'(by omega)).toBitVec.isLt
    have h3 : (data[offset.toInt.toNat + 3]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 3]'(by omega)).toBitVec.isLt
    have h4 : (data[offset.toInt.toNat + 4]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 4]'(by omega)).toBitVec.isLt
    have h5 : (data[offset.toInt.toNat + 5]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 5]'(by omega)).toBitVec.isLt
    have h6 : (data[offset.toInt.toNat + 6]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 6]'(by omega)).toBitVec.isLt
    have h7 : (data[offset.toInt.toNat + 7]'(by omega)).toNat < 256 :=
      (data[offset.toInt.toNat + 7]'(by omega)).toBitVec.isLt
    simp only [UInt64.toNat_or, cast_u8_toNat_u64,
      u64_shl_byte_toNat _ 56 (by omega), u64_shl_byte_toNat _ 48 (by omega),
      u64_shl_byte_toNat _ 40 (by omega), u64_shl_byte_toNat _ 32 (by omega),
      u64_shl_byte_toNat _ 24 (by omega), u64_shl_byte_toNat _ 16 (by omega),
      u64_shl_byte_toNat _ 8 (by omega)]
    rw [be_or_step _ _ 48 56 rfl h1, be_or_step _ _ 40 48 rfl h2,
      be_or_step _ _ 32 40 rfl h3, be_or_step _ _ 24 32 rfl h4,
      be_or_step _ _ 16 24 rfl h5, be_or_step _ _ 8 16 rfl h6,
      be_or_end _ _ h7]
    rw [show data[offset.toInt.toNat + 0] = data[offset.toInt.toNat] from by congr 1]
    omega
  · rw [dite_eq_right h]
    have hf : ((offset >= 0) && (offset <= (Hiss.len data) - 8)) = false := by
      cases hc : ((offset >= 0) && (offset <= (Hiss.len data) - 8))
      · rfl
      · exact absurd ((read_guard_iff data offset 8 (by omega) hsz).mp (by
          rw [show (Int64.ofNat 8 : Int64) = 8 from rfl]; exact hc)) h
    simp [hf]; rfl

end WingVerify.CoreBits

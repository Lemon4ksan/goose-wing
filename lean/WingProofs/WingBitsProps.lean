-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WingBits` (translated from goose-wing/core/math/bits.goose).
import WingProofs.Gen.WingBits

namespace WingProofs.WingBitsProps

open Hiss
open WingProofs.Gen.WingBits

-- Concrete ground-truth checks.
#guard rotl32 0x12345678 8 == 0x34567812
#guard rotr32 0x34567812 8 == 0x12345678
#guard rotl64 0x0123456789ABCDEF 16 == 0x456789ABCDEF0123
#guard rotr64 0x456789ABCDEF0123 16 == 0x0123456789ABCDEF
#guard is_pow2_u64 0 == false
#guard is_pow2_u64 1 == true
#guard is_pow2_u64 2 == true
#guard is_pow2_u64 3 == false
#guard is_pow2_u64 0x8000000000000000 == true
#guard next_pow2_u64 0 == 1
#guard next_pow2_u64 1 == 1
#guard next_pow2_u64 5 == 8
#guard next_pow2_u64 8 == 8
#guard next_pow2_u64 0x8000000000000001 == 0x8000000000000000
#guard swar_has_zero_byte 0x0102030405060708 == false
#guard swar_has_zero_byte 0x0102030005060708 == true
#guard swar_eq_mask 0x0D010D020304050D 0x0D == 0x8000800000000080
#guard swar_has_ctl_or_del 0x4142434445464748 == false
#guard swar_has_ctl_or_del 0x4142431F45464748 == true
#guard swar_has_ctl_or_del 0x4142437F45464748 == true
#guard swar_has_ctl_or_del 0x4142432045464748 == false
#guard (write_le_u16 #[] 0xBEEF >>= fun b => read_le_u16 b 0) == .ok 0xBEEF
#guard (write_le_u32 #[] 0xDEADBEEF >>= fun b => read_le_u32 b 0) == .ok 0xDEADBEEF
#guard (write_le_u64 #[] 0x0123456789ABCDEF >>= fun b => read_le_u64 b 0) == .ok 0x0123456789ABCDEF

private theorem cast_u32_u64_eq' (x : UInt32) :
    (Hiss.cast x : UInt64) = UInt64.ofBitVec (x.toBitVec.setWidth 64) := by
  apply UInt64.toBitVec_inj.mp
  change BitVec.ofInt 64 (x.toNat : Int) = x.toBitVec.setWidth 64
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem cast_u8_u16_eq' (x : UInt8) :
    (Hiss.cast x : UInt16) = UInt16.ofBitVec (x.toBitVec.setWidth 16) := by
  apply UInt16.toBitVec_inj.mp
  change BitVec.ofInt 16 (x.toNat : Int) = x.toBitVec.setWidth 16
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem cast_u8_u64_eq' (x : UInt8) :
    (Hiss.cast x : UInt64) = UInt64.ofBitVec (x.toBitVec.setWidth 64) := by
  apply UInt64.toBitVec_inj.mp
  change BitVec.ofInt 64 (x.toNat : Int) = x.toBitVec.setWidth 64
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem cast_u16_u8_eq' (x : UInt16) :
    (Hiss.cast x : UInt8) = UInt8.ofBitVec (x.toBitVec.setWidth 8) := by
  apply UInt8.toBitVec_inj.mp
  change BitVec.ofInt 8 (x.toNat : Int) = x.toBitVec.setWidth 8
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem cast_u32_u8_eq' (x : UInt32) :
    (Hiss.cast x : UInt8) = UInt8.ofBitVec (x.toBitVec.setWidth 8) := by
  apply UInt8.toBitVec_inj.mp
  change BitVec.ofInt 8 (x.toNat : Int) = x.toBitVec.setWidth 8
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem cast_u64_u8_eq' (x : UInt64) :
    (Hiss.cast x : UInt8) = UInt8.ofBitVec (x.toBitVec.setWidth 8) := by
  apply UInt8.toBitVec_inj.mp
  change BitVec.ofInt 8 (x.toNat : Int) = x.toBitVec.setWidth 8
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem shl_u32_u32_eq' (x s : UInt32) :
    Hiss.shl x s = x <<< (s &&& 31) := by
  have hs : Hiss.shl x s = x <<< (UInt32.ofNat (s.toNat % 32)) := by
    simpa [Hiss.shl, ShiftCount.toIntCount] using shl_u32_nat_eq x s.toNat
  rw [hs]; congr 1
  apply UInt32.toBitVec_inj.mp; apply BitVec.eq_of_toNat_eq
  change (s.toNat % 32) % 2 ^ 32 = (s &&& 31).toNat
  rw [UInt32.toNat_and, show (31 : UInt32).toNat = 2 ^ 5 - 1 by decide,
      Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (by omega)]

private theorem shr_u32_u32_eq' (x s : UInt32) :
    Hiss.shr x s = x >>> (s &&& 31) := by
  rw [shr_u32_u32_eq]; congr 1
  apply UInt32.toBitVec_inj.mp; apply BitVec.eq_of_toNat_eq
  change (s.toNat % 32) % 2 ^ 32 = (s &&& 31).toNat
  rw [UInt32.toNat_and, show (31 : UInt32).toNat = 2 ^ 5 - 1 by decide,
      Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (by omega)]

private theorem shl_u64_u64_eq' (x s : UInt64) :
    Hiss.shl x s = x <<< (s &&& 63) := by
  have hs : Hiss.shl x s = x <<< (UInt64.ofNat (s.toNat % 64)) := by
    simpa [Hiss.shl, ShiftCount.toIntCount] using shl_u64_nat_eq x s.toNat
  rw [hs]; congr 1
  apply UInt64.toBitVec_inj.mp; apply BitVec.eq_of_toNat_eq
  change (s.toNat % 64) % 2 ^ 64 = (s &&& 63).toNat
  rw [UInt64.toNat_and, show (63 : UInt64).toNat = 2 ^ 6 - 1 by decide,
      Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (by omega)]

private theorem shr_u64_u64_eq' (x s : UInt64) :
    Hiss.shr x s = x >>> (s &&& 63) := by
  have hs : Hiss.shr x s = x >>> (UInt64.ofNat (s.toNat % 64)) := by
    simpa [Hiss.shr, ShiftCount.toIntCount] using shr_u64_nat_eq x s.toNat
  rw [hs]; congr 1
  apply UInt64.toBitVec_inj.mp; apply BitVec.eq_of_toNat_eq
  change (s.toNat % 64) % 2 ^ 64 = (s &&& 63).toNat
  rw [UInt64.toNat_and, show (63 : UInt64).toNat = 2 ^ 6 - 1 by decide,
      Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (by omega)]

-- ---------------------------------------------------------------------------
-- 32-bit and 64-bit circular rotations
-- ---------------------------------------------------------------------------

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
    · have hge_w : w ≤ w - k + i := by omega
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
    · have hof : x.getLsbD (k + i) = false := BitVec.getLsbD_of_ge x _ (by omega)
      simp only [hof, Bool.false_or, decide_eq_true hi, Bool.true_and,
        show decide (i < w - k) = false from decide_eq_false hlt, Bool.not_false]
      rw [show i - (w - k) = (i + k) % w by
        rw [show i + k = (i - (w - k)) + w by omega, Nat.add_mod_right,
          Nat.mod_eq_of_lt (by omega)]]

private theorem rotl32_getLsbD (x r : UInt32) (i : Nat) (hi : i < 32) :
    (rotl32 x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + 32 - r.toNat % 32) % 32) := by
  unfold rotl32
  dsimp only [Id.run, pure, Pure.pure]
  rw [shl_u32_u32_eq', shr_u32_u32_eq', UInt32.toBitVec_or, UInt32.toBitVec_shiftLeft,
    UInt32.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have h1 : (((r &&& 31) &&& 31).toBitVec % 32).toNat = r.toNat % 32 := by
    change ((r &&& 31) &&& 31).toNat % 32 = r.toNat % 32
    rw [u32_and31_toNat, u32_and31_toNat]; omega
  have h2 : ((((0 - r) &&& 31) &&& 31).toBitVec % 32).toNat = (32 - r.toNat % 32) % 32 := by
    change (((0 - r) &&& 31) &&& 31).toNat % 32 = (32 - r.toNat % 32) % 32
    rw [u32_and31_toNat, u32_neg_and31]; omega
  rw [h1, h2]
  exact bv_getLsbD_rotl x.toBitVec (r.toNat % 32) i (Nat.mod_lt _ (by omega)) hi

private theorem rotr32_getLsbD (x r : UInt32) (i : Nat) (hi : i < 32) :
    (rotr32 x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + r.toNat % 32) % 32) := by
  unfold rotr32
  dsimp only [Id.run, pure, Pure.pure]
  rw [shl_u32_u32_eq', shr_u32_u32_eq', UInt32.toBitVec_or, UInt32.toBitVec_shiftLeft,
    UInt32.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have h1 : (((r &&& 31) &&& 31).toBitVec % 32).toNat = r.toNat % 32 := by
    change ((r &&& 31) &&& 31).toNat % 32 = r.toNat % 32
    rw [u32_and31_toNat, u32_and31_toNat]; omega
  have h2 : ((((0 - r) &&& 31) &&& 31).toBitVec % 32).toNat = (32 - r.toNat % 32) % 32 := by
    change (((0 - r) &&& 31) &&& 31).toNat % 32 = (32 - r.toNat % 32) % 32
    rw [u32_and31_toNat, u32_neg_and31]; omega
  rw [h1, h2]
  exact bv_getLsbD_rotr x.toBitVec (r.toNat % 32) i (Nat.mod_lt _ (by omega)) hi

private theorem rotl64_getLsbD (x : UInt64) (r : UInt32) (i : Nat) (hi : i < 64) :
    (rotl64 x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + 64 - r.toNat % 64) % 64) := by
  unfold rotl64
  dsimp only [Id.run, pure, Pure.pure]
  rw [shl_u64_u64_eq', shr_u64_u64_eq', UInt64.toBitVec_or, UInt64.toBitVec_shiftLeft,
    UInt64.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have h1 : (((Hiss.cast (r &&& 63) : UInt64) &&& 63).toBitVec % 64).toNat = r.toNat % 64 := by
    rw [cast_u32_u64_eq]
    change (((r &&& 63).toBitVec.setWidth 64).toNat &&& 63) % 64 = r.toNat % 64
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans (r &&& 63).toBitVec.isLt (by omega)),
      show (63 : Nat) = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
    change (r &&& 63).toNat % 64 % 64 = r.toNat % 64
    rw [u32_and63_toNat]; omega
  have h2 : (((Hiss.cast ((0 - r) &&& 63) : UInt64) &&& 63).toBitVec % 64).toNat =
      (64 - r.toNat % 64) % 64 := by
    rw [cast_u32_u64_eq]
    change ((((0 - r) &&& 63).toBitVec.setWidth 64).toNat &&& 63) % 64 = (64 - r.toNat % 64) % 64
    rw [BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt (Nat.lt_trans ((0 - r) &&& 63).toBitVec.isLt (by omega)),
      show (63 : Nat) = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
    change ((0 - r) &&& 63).toNat % 64 % 64 = (64 - r.toNat % 64) % 64
    rw [u32_neg_and63]; omega
  rw [h1, h2]
  exact bv_getLsbD_rotl x.toBitVec (r.toNat % 64) i (Nat.mod_lt _ (by omega)) hi

private theorem rotr64_getLsbD (x : UInt64) (r : UInt32) (i : Nat) (hi : i < 64) :
    (rotr64 x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + r.toNat % 64) % 64) := by
  unfold rotr64
  dsimp only [Id.run, pure, Pure.pure]
  rw [shl_u64_u64_eq', shr_u64_u64_eq', UInt64.toBitVec_or, UInt64.toBitVec_shiftLeft,
    UInt64.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have h1 : (((Hiss.cast (r &&& 63) : UInt64) &&& 63).toBitVec % 64).toNat = r.toNat % 64 := by
    rw [cast_u32_u64_eq]
    change (((r &&& 63).toBitVec.setWidth 64).toNat &&& 63) % 64 = r.toNat % 64
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans (r &&& 63).toBitVec.isLt (by omega)),
      show (63 : Nat) = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
    change (r &&& 63).toNat % 64 % 64 = r.toNat % 64
    rw [u32_and63_toNat]; omega
  have h2 : (((Hiss.cast ((0 - r) &&& 63) : UInt64) &&& 63).toBitVec % 64).toNat =
      (64 - r.toNat % 64) % 64 := by
    rw [cast_u32_u64_eq]
    change ((((0 - r) &&& 63).toBitVec.setWidth 64).toNat &&& 63) % 64 = (64 - r.toNat % 64) % 64
    rw [BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt (Nat.lt_trans ((0 - r) &&& 63).toBitVec.isLt (by omega)),
      show (63 : Nat) = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
    change ((0 - r) &&& 63).toNat % 64 % 64 = (64 - r.toNat % 64) % 64
    rw [u32_neg_and63]; omega
  rw [h1, h2]
  exact bv_getLsbD_rotr x.toBitVec (r.toNat % 64) i (Nat.mod_lt _ (by omega)) hi

theorem rotr32_rotl32 (x r : UInt32) : rotr32 (rotl32 x r) r = x := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotr32_getLsbD _ r i hi, rotl32_getLsbD x r _ (Nat.mod_lt _ (by omega))]
  congr 1; omega

theorem rotl32_rotr32 (x r : UInt32) : rotl32 (rotr32 x r) r = x := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl32_getLsbD _ r i hi, rotr32_getLsbD x r _ (Nat.mod_lt _ (by omega))]
  congr 1; omega

theorem rotl32_zero (x : UInt32) : rotl32 x 0 = x := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl32_getLsbD x 0 i hi]; congr 1
  change (i + 32 - 0 % 32) % 32 = i; omega

theorem rotl32_32 (x : UInt32) : rotl32 x 32 = x := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl32_getLsbD x 32 i hi]; congr 1
  change (i + 32 - 32 % 32) % 32 = i; omega

theorem rotr64_rotl64 (x : UInt64) (r : UInt32) : rotr64 (rotl64 x r) r = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotr64_getLsbD _ r i hi, rotl64_getLsbD x r _ (Nat.mod_lt _ (by omega))]
  congr 1; omega

theorem rotl64_rotr64 (x : UInt64) (r : UInt32) : rotl64 (rotr64 x r) r = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl64_getLsbD _ r i hi, rotr64_getLsbD x r _ (Nat.mod_lt _ (by omega))]
  congr 1; omega

theorem rotl64_zero (x : UInt64) : rotl64 x 0 = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl64_getLsbD x 0 i hi]; congr 1
  change (i + 64 - 0 % 64) % 64 = i; omega

theorem rotl64_64 (x : UInt64) : rotl64 x 64 = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [rotl64_getLsbD x 64 i hi]; congr 1
  change (i + 64 - 64 % 64) % 64 = i; omega

-- ---------------------------------------------------------------------------
-- Powers of two (`is_pow2_u64`, `next_pow2_u64`)
-- ---------------------------------------------------------------------------

theorem is_pow2_u64_iff_mask (x : UInt64) :
    is_pow2_u64 x = true ↔ (x ≠ 0 ∧ x &&& (x - 1) = 0) := by
  unfold is_pow2_u64
  simp only [Id.run, pure, Pure.pure, Bool.and_eq_true, bne_iff_ne, beq_iff_eq]

private theorem clzAux_spec (n bit acc : Nat) (hbound : n < 2 ^ bit) (hn : 0 < n) :
    acc ≤ Hiss.clzAux n bit acc ∧
    Hiss.clzAux n bit acc < acc + bit ∧
    2 ^ (bit - 1 - (Hiss.clzAux n bit acc - acc)) ≤ n ∧
    n < 2 ^ (bit - (Hiss.clzAux n bit acc - acc)) := by
  induction bit generalizing acc with
  | zero => simp at hbound; omega
  | succ b ih =>
      unfold Hiss.clzAux
      have hdiv : n >>> b = n / 2 ^ b := Nat.shiftRight_eq_div_pow n b
      have hq_lt : n / 2 ^ b < 2 := Nat.div_lt_of_lt_mul (by
        have : 2 ^ (b + 1) = 2 ^ b * 2 := by rw [Nat.pow_succ]
        omega)
      by_cases hbit : ((n >>> b) &&& 1 == 0) = true
      · have hq0 : n / 2 ^ b = 0 := by
          have hb_eq : (n / 2 ^ b) &&& 1 = 0 := by
            have := eq_of_beq hbit; rwa [hdiv] at this
          rw [Nat.and_one_is_mod] at hb_eq
          match hqm : n / 2 ^ b with
          | 0 => rfl
          | 1 => rw [hqm] at hb_eq; exact absurd hb_eq (by decide)
          | k + 2 => rw [hqm] at hq_lt; exact absurd hq_lt (by omega)
        have hlt_b : n < 2 ^ b :=
          match Nat.lt_or_ge n (2 ^ b) with
          | .inl hlt => hlt
          | .inr hge => absurd hq0 (Nat.ne_of_gt (Nat.div_pos hge (Nat.two_pow_pos b)))
        have hih := ih (acc + 1) hlt_b
        rcases hih with ⟨h1, h2, h3, h4⟩
        rw [ite_eq_left hbit]
        refine ⟨by omega, by omega, ?_, ?_⟩
        · have heq : b + 1 - 1 - (Hiss.clzAux n b (acc + 1) - acc) =
              b - 1 - (Hiss.clzAux n b (acc + 1) - (acc + 1)) := by omega
          rwa [heq]
        · have heq : b + 1 - (Hiss.clzAux n b (acc + 1) - acc) =
              b - (Hiss.clzAux n b (acc + 1) - (acc + 1)) := by omega
          rwa [heq]
      · have hq1 : n / 2 ^ b = 1 := by
          have hb_ne : (n / 2 ^ b) &&& 1 ≠ 0 := by
            intro heq; exact hbit (by rw [hdiv, heq]; rfl)
          rw [Nat.and_one_is_mod] at hb_ne
          match hqm : n / 2 ^ b with
          | 0 => rw [hqm] at hb_ne; exact absurd rfl hb_ne
          | 1 => rfl
          | k + 2 => rw [hqm] at hq_lt; exact absurd hq_lt (by omega)
        have hge_b : 2 ^ b ≤ n := by
          have := Nat.div_mul_le_self n (2 ^ b)
          rw [hq1, Nat.one_mul] at this
          exact this
        rw [ite_eq_right hbit]
        refine ⟨Nat.le_refl _, by omega, ?_, ?_⟩
        · simpa using hge_b
        · simpa using hbound

private theorem pow2_bv_is_pow2 (k : BitVec 64) (hk : k < 64#64) :
    (1#64 <<< k) ≠ 0#64 ∧ ((1#64 <<< k) &&& ((1#64 <<< k) - 1#64)) = 0#64 := by
  have hk_lt : k.toNat < 64 := BitVec.lt_def.mp hk
  have hp : (1#64 <<< k).toNat = 2 ^ k.toNat := by
    rw [BitVec.shiftLeft_eq', BitVec.toNat_shiftLeft,
      show (1#64 : BitVec 64).toNat = 1 from rfl, Nat.shiftLeft_eq, Nat.one_mul,
      Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by decide) hk_lt)]
  have hpos : 0 < 2 ^ k.toNat := Nat.pow_pos (by decide)
  constructor
  · intro hz
    have := congrArg BitVec.toNat hz
    rw [hp] at this
    change 2 ^ k.toNat = 0 at this
    omega
  · apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_and, BitVec.toNat_sub, hp, show (1#64 : BitVec 64).toNat = 1 from rfl,
      show (0#64 : BitVec 64).toNat = 0 from rfl]
    have hlt64 : 2 ^ k.toNat < 2 ^ 64 := Nat.pow_lt_pow_right (by decide) hk_lt
    have hsub : (2 ^ 64 - 1 + 2 ^ k.toNat) % 2 ^ 64 = 2 ^ k.toNat - 1 := by
      rw [show 2 ^ 64 - 1 + 2 ^ k.toNat = (2 ^ k.toNat - 1) + 2 ^ 64 by omega,
        Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
    rw [hsub]
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_and, Nat.zero_testBit, Nat.testBit_two_pow, Nat.testBit_two_pow_sub_one]
    by_cases hki : k.toNat = i
    · subst hki; simp
    · simp [hki]

theorem next_pow2_u64_is_pow2 (x : UInt64) :
    is_pow2_u64 (next_pow2_u64 x) = true := by
  unfold next_pow2_u64
  simp only [Id.run, pure, Pure.pure]
  by_cases h1 : x ≤ 1
  · rw [ite_eq_left h1]; decide
  rw [ite_eq_right h1]
  by_cases h2 : x > 0x8000000000000000
  · rw [ite_eq_left h2]; decide
  rw [ite_eq_right h2]
  have hx_ge : 2 ≤ x.toNat := by
    have : ¬ (x.toNat ≤ 1) := fun hle => h1 (UInt64.le_iff_toNat_le.mpr hle)
    omega
  have hx_le : x.toNat ≤ 2 ^ 63 :=
    Nat.le_of_not_lt fun hgt => h2 (UInt64.lt_iff_toNat_lt.mpr hgt)
  have hm1_to : (x - 1).toNat = x.toNat - 1 := by
    rw [UInt64.toNat_sub_of_le]
    · rfl
    · exact UInt64.le_iff_toNat_le.mpr (by show (1 : UInt64).toNat ≤ x.toNat; change 1 ≤ x.toNat; omega)
  have hxm1_lt64 : (x - 1).toNat < 2 ^ 64 := (x - 1).toBitVec.isLt
  obtain ⟨hlo_lz, hhi_lz, _, _⟩ := clzAux_spec (x - 1).toNat 64 0 hxm1_lt64 (by omega)
  have hlz_to : (Hiss.clz (x - 1)).toInt = (Hiss.clzAux (x - 1).toNat 64 0 : Int) := by
    unfold Hiss.clz
    exact int64_toInt_ofNat_lt (by omega)
  have hshift_nat : (Hiss.cast ((64 : Int64) - Hiss.clz (x - 1)) : UInt64).toNat =
      64 - Hiss.clzAux (x - 1).toNat 64 0 := by
    have hsub : ((64 : Int64) - Hiss.clz (x - 1)).toInt = 64 - (Hiss.clzAux (x - 1).toNat 64 0 : Int) := by
      rw [Int64.toInt_sub, show (64 : Int64).toInt = 64 by decide, hlz_to]
      unfold Int.bmod
      have hsz_i : (Int64.size : Int) = 2 ^ 64 := by decide
      have hm : (64 - (Hiss.clzAux (x - 1).toNat 64 0 : Int)) % (Int64.size : Int) =
          64 - (Hiss.clzAux (x - 1).toNat 64 0 : Int) := by
        rw [hsz_i]; exact Int.emod_eq_of_lt (by omega) (by omega)
      dsimp only; rw [hm]
      have hh : 64 - (Hiss.clzAux (x - 1).toNat 64 0 : Int) < (Int64.size + 1) / 2 := by
        rw [hsz_i]; omega
      split <;> omega
    rw [cast_i64_u64_eq]
    change ((64 : Int64) - Hiss.clz (x - 1)).toBitVec.toNat = _
    rw [Int64.toInt, BitVec.toInt_eq_toNat_cond] at hsub
    have hlt64 := ((64 : Int64) - Hiss.clz (x - 1)).toBitVec.isLt
    split at hsub <;> omega
  let k := 64 - Hiss.clzAux (x - 1).toNat 64 0
  have hk_lt : k < 64 := by
    have hge1 : 1 ≤ Hiss.clzAux (x - 1).toNat 64 0 := by
      have hxm1_lt : (x - 1).toNat < 2 ^ 63 := by omega
      unfold Hiss.clzAux
      have hz : ((x - 1).toNat >>> 63 &&& 1 == 0) = true := by
        rw [Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt hxm1_lt]; decide
      rw [ite_eq_left hz]
      have := (clzAux_spec (x - 1).toNat 63 1 hxm1_lt (by omega)).1
      omega
    omega
  have hval : Hiss.shl (1 : UInt64) (Hiss.cast ((64 : Int64) - Hiss.clz (x - 1)) : UInt64) =
      (1 : UInt64) <<< UInt64.ofNat k := by
    rw [shl_u64_u64_eq']
    congr 1
    apply UInt64.toBitVec_inj.mp
    apply BitVec.eq_of_toNat_eq
    change ((Hiss.cast ((64 : Int64) - Hiss.clz (x - 1)) : UInt64) &&& 63).toNat =
      (UInt64.ofNat k).toNat
    rw [UInt64.toNat_and, show (63 : UInt64).toNat = 63 by decide, hshift_nat,
        UInt64.toNat_ofNat']
    change k &&& (2 ^ 6 - 1) = k % 2 ^ 64
    rw [Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt hk_lt,
        Nat.mod_eq_of_lt (by omega : k < 2 ^ 64)]
  rw [hval, is_pow2_u64_iff_mask]
  have hk_bv : (UInt64.ofNat k).toBitVec < 64#64 := by
    change BitVec.ofNat 64 k < 64#64
    exact BitVec.lt_def.mpr (by
      rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : k < 2 ^ 64)]; exact hk_lt)
  have hshl_bv : ((1 : UInt64) <<< UInt64.ofNat k).toBitVec = 1#64 <<< (UInt64.ofNat k).toBitVec := by
    rw [UInt64.toBitVec_shiftLeft]
    have hm : ((UInt64.ofNat k).toBitVec % 64).toNat = (UInt64.ofNat k).toBitVec.toNat := by
      rw [BitVec.toNat_umod]; simp [UInt64.toBitVec_ofNat, BitVec.toNat_ofNat]; omega
    rw [BitVec.shiftLeft_eq', hm]; rfl
  have h := pow2_bv_is_pow2 (UInt64.ofNat k).toBitVec hk_bv
  have hzero : (0 : UInt64).toBitVec = 0#64 := rfl
  exact ⟨fun e => h.1 (by have := congrArg UInt64.toBitVec e; rwa [hshl_bv, hzero] at this),
         UInt64.toBitVec_inj.mp (by
           change (((1 : UInt64) <<< UInt64.ofNat k).toBitVec &&&
                   (((1 : UInt64) <<< UInt64.ofNat k).toBitVec - 1#64)) = 0#64
           rw [hshl_bv]; exact h.2)⟩

theorem next_pow2_u64_spec (x : UInt64) (hle : x ≤ 0x8000000000000000) :
    x ≤ next_pow2_u64 x ∧ (next_pow2_u64 x).toNat < 2 * x.toNat + 2 := by
  unfold next_pow2_u64
  simp only [Id.run, pure, Pure.pure]
  by_cases h1 : x ≤ 1
  · rw [ite_eq_left h1]
    constructor
    · exact h1
    · have : x.toNat ≤ 1 := h1; rw [show (1 : UInt64).toNat = 1 by decide]; omega
  rw [ite_eq_right h1]
  have hnotgt : ¬ (x > 0x8000000000000000) := fun hgt =>
    UInt64.not_le.mpr hgt hle
  rw [ite_eq_right hnotgt]
  have hx_ge : 2 ≤ x.toNat := by
    have : ¬ (x.toNat ≤ 1) := fun hle' => h1 (UInt64.le_iff_toNat_le.mpr hle')
    omega
  have hx_le : x.toNat ≤ 2 ^ 63 := hle
  have hm1_to : (x - 1).toNat = x.toNat - 1 := by
    rw [UInt64.toNat_sub_of_le]
    · rfl
    · exact UInt64.le_iff_toNat_le.mpr (by show (1 : UInt64).toNat ≤ x.toNat; change 1 ≤ x.toNat; omega)
  have hxm1_lt : (x - 1).toNat < 2 ^ 63 := by omega
  obtain ⟨_, hhi_lz, hpow_lo, hpow_hi⟩ := clzAux_spec (x - 1).toNat 64 0 (by omega) (by omega)
  have hge1 : 1 ≤ Hiss.clzAux (x - 1).toNat 64 0 := by
    unfold Hiss.clzAux
    have hz : ((x - 1).toNat >>> 63 &&& 1 == 0) = true := by
      rw [Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt hxm1_lt]; decide
    rw [ite_eq_left hz]
    exact (clzAux_spec (x - 1).toNat 63 1 hxm1_lt (by omega)).1
  have hlz_to : (Hiss.clz (x - 1)).toInt = (Hiss.clzAux (x - 1).toNat 64 0 : Int) :=
    int64_toInt_ofNat_lt (by omega)
  let k := 64 - Hiss.clzAux (x - 1).toNat 64 0
  have hk_lt : k < 64 := by omega
  have hshift_nat : (Hiss.cast ((64 : Int64) - Hiss.clz (x - 1)) : UInt64).toNat = k := by
    have hsub : ((64 : Int64) - Hiss.clz (x - 1)).toInt = (k : Int) := by
      rw [Int64.toInt_sub, show (64 : Int64).toInt = 64 by decide, hlz_to]
      unfold Int.bmod
      have hsz_i : (Int64.size : Int) = 2 ^ 64 := by decide
      have hm : (64 - (Hiss.clzAux (x - 1).toNat 64 0 : Int)) % (Int64.size : Int) = (k : Int) := by
        rw [hsz_i]
        have heq : 64 - (Hiss.clzAux (x - 1).toNat 64 0 : Int) = (k : Int) := by omega
        rw [heq]; exact Int.emod_eq_of_lt (by omega) (by omega)
      dsimp only; rw [hm]
      have hh : (k : Int) < (Int64.size + 1) / 2 := by
        rw [hsz_i]; omega
      split <;> omega
    rw [cast_i64_u64_eq]
    change ((64 : Int64) - Hiss.clz (x - 1)).toBitVec.toNat = k
    rw [Int64.toInt, BitVec.toInt_eq_toNat_cond] at hsub
    have hlt64 := ((64 : Int64) - Hiss.clz (x - 1)).toBitVec.isLt
    split at hsub <;> omega
  have hres_nat : (Hiss.shl (1 : UInt64) (Hiss.cast ((64 : Int64) - Hiss.clz (x - 1)) : UInt64)).toNat = 2 ^ k := by
    rw [shl_u64_u64_eq']
    have hm : ((Hiss.cast ((64 : Int64) - Hiss.clz (x - 1)) : UInt64) &&& 63).toNat = k := by
      rw [UInt64.toNat_and, show (63 : UInt64).toNat = 63 by decide, hshift_nat]
      change k &&& (2 ^ 6 - 1) = k
      rw [Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt hk_lt]
    rw [UInt64.toNat_shiftLeft, show (1 : UInt64).toNat = 1 by decide,
        hm, Nat.mod_eq_of_lt hk_lt, Nat.shiftLeft_eq, Nat.one_mul,
        Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by decide) hk_lt)]
  have hlo' : 2 ^ (k - 1) ≤ x.toNat - 1 := by
    have heq : 64 - 1 - (Hiss.clzAux (x - 1).toNat 64 0 - 0) = k - 1 := by omega
    rw [heq] at hpow_lo; omega
  have hhi' : x.toNat - 1 < 2 ^ k := by
    have heq : 64 - (Hiss.clzAux (x - 1).toNat 64 0 - 0) = k := by omega
    rw [heq] at hpow_hi; omega
  have hpow2 : 2 ^ k = 2 * 2 ^ (k - 1) := by
    have hk_pos : 1 ≤ k := by omega
    calc 2 ^ k = 2 ^ ((k - 1) + 1) := by congr 1; omega
      _ = 2 ^ (k - 1) * 2 := Nat.pow_succ 2 (k - 1)
      _ = 2 * 2 ^ (k - 1) := Nat.mul_comm _ _
  constructor
  · exact UInt64.le_iff_toNat_le.mpr (by rw [hres_nat]; omega)
  · rw [hres_nat]; omega

theorem next_pow2_u64_clamp (x : UInt64) (h : x > 0x8000000000000000) :
    next_pow2_u64 x = 0x8000000000000000 := by
  unfold next_pow2_u64
  simp only [Id.run, pure, Pure.pure]
  have hn1 : ¬ (x ≤ 1) := by
    intro hle
    have h1 : x.toNat ≤ (1 : UInt64).toNat := UInt64.le_iff_toNat_le.mp hle
    have h2 : (0x8000000000000000 : UInt64).toNat < x.toNat := UInt64.lt_iff_toNat_lt.mp h
    have c1 : (1 : UInt64).toNat = 1 := rfl
    have c2 : (0x8000000000000000 : UInt64).toNat = 9223372036854775808 := by decide
    omega
  rw [ite_eq_right hn1, ite_eq_left h]

-- ---------------------------------------------------------------------------
-- SWAR exact bytewise equivalences over all `UInt64` words
-- ---------------------------------------------------------------------------

private def getByte (w : UInt64) (i : Nat) : UInt8 :=
  UInt8.ofBitVec ((w >>> UInt64.ofNat (8 * i)).toBitVec.setWidth 8)

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private def lane (w : UInt64) (k : Nat) : UInt8 :=
  UInt8.ofNat ((w.toNat / 2 ^ (8 * k)) % 256)

private theorem getByte_eq_lane (w : UInt64) (k : Nat) (hk : k < 8) :
    getByte w k = lane w k := by
  unfold getByte lane
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change ((w >>> UInt64.ofNat (8 * k)).toBitVec.setWidth 8).toNat =
    ((w.toNat / 2 ^ (8 * k)) % 256) % 256
  rw [BitVec.toNat_setWidth, Nat.mod_mod]
  change (w >>> UInt64.ofNat (8 * k)).toNat % 256 = (w.toNat / 2 ^ (8 * k)) % 256
  rw [UInt64.toNat_shiftRight, UInt64.toNat_ofNat',
    Nat.mod_eq_of_lt (by omega : 8 * k < 2 ^ 64),
    Nat.mod_eq_of_lt (by omega : 8 * k < 64), Nat.shiftRight_eq_div_pow]

private theorem testBit_lane (w : UInt64) (k i : Nat) (hk : k < 8) (hi : i < 8) :
    (lane w k).toNat.testBit i = w.toNat.testBit (8 * k + i) := by
  unfold lane
  change ((w.toNat / 2 ^ (8 * k)) % 256 % 256).testBit i = _
  rw [Nat.mod_mod, show (256 : Nat) = 2 ^ 8 from rfl, Nat.testBit_mod_two_pow,
    decide_eq_true hi, Bool.true_and, Nat.testBit_div_two_pow, Nat.add_comm]

private theorem cast_u8_toNat_u64 (b : UInt8) : (Hiss.cast b : UInt64).toNat = b.toNat := by
  rw [cast_u8_u64_eq]
  change (b.toBitVec.setWidth 64).toNat = b.toNat
  rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans b.toBitVec.isLt (by omega))]; rfl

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

private theorem exists_lt8_iff (P : Nat → Prop) :
    (∃ k : Nat, k < 8 ∧ P k) ↔
      P 0 ∨ P 1 ∨ P 2 ∨ P 3 ∨ P 4 ∨ P 5 ∨ P 6 ∨ P 7 := by
  constructor
  · rintro ⟨k, hk, hp⟩
    have hc : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 ∨ k = 5 ∨ k = 6 ∨ k = 7 := by omega
    rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp [hp]
  · rintro (h | h | h | h | h | h | h | h)
    · exact ⟨0, by decide, h⟩
    · exact ⟨1, by decide, h⟩
    · exact ⟨2, by decide, h⟩
    · exact ⟨3, by decide, h⟩
    · exact ⟨4, by decide, h⟩
    · exact ⟨5, by decide, h⟩
    · exact ⟨6, by decide, h⟩
    · exact ⟨7, by decide, h⟩

private theorem swar_eq_mask_lane (w : UInt64) (b : UInt8) (k : Nat) (hk : k < 8) :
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

private theorem swar_has_zero_byte_iff (w : UInt64) :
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

private theorem swar_has_byte_iff (w : UInt64) (b : UInt8) :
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

private theorem swar_has_ctl_or_del_iff (w : UInt64) :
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

/-- `swar_has_zero_byte w = true` iff at least one of the 8 bytes of `w` is `0x00`. -/
theorem swar_has_zero_byte_iff_bytewise (w : UInt64) :
    swar_has_zero_byte w = true ↔
      (getByte w 0 = 0 ∨ getByte w 1 = 0 ∨ getByte w 2 = 0 ∨ getByte w 3 = 0 ∨
       getByte w 4 = 0 ∨ getByte w 5 = 0 ∨ getByte w 6 = 0 ∨ getByte w 7 = 0) := by
  rw [swar_has_zero_byte_iff, exists_lt8_iff (fun k => lane w k = 0),
    getByte_eq_lane w 0 (by decide), getByte_eq_lane w 1 (by decide),
    getByte_eq_lane w 2 (by decide), getByte_eq_lane w 3 (by decide),
    getByte_eq_lane w 4 (by decide), getByte_eq_lane w 5 (by decide),
    getByte_eq_lane w 6 (by decide), getByte_eq_lane w 7 (by decide)]

private theorem swar_eq_mask_bit_lane (w : UInt64) (b : UInt8) (k : Nat) (hk : k < 8)
    (m : UInt64) (hm : m.toNat = 2 ^ (8 * k + 7)) :
    ((swar_eq_mask w b &&& m) ≠ 0) ↔ getByte w k = b := by
  rw [getByte_eq_lane w k hk]
  have hbit : ((swar_eq_mask w b &&& m) ≠ 0) ↔ (swar_eq_mask w b).toNat.testBit (8 * k + 7) = true := by
    constructor
    · intro hne
      cases ht : (swar_eq_mask w b).toNat.testBit (8 * k + 7)
      · exfalso; apply hne
        apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
        rw [UInt64.toBitVec_and, BitVec.getLsbD_and,
          show (0 : UInt64).toBitVec.getLsbD i = false from BitVec.getLsbD_zero]
        change ((swar_eq_mask w b).toNat.testBit i && m.toNat.testBit i) = false
        rw [hm, Nat.testBit_two_pow]
        by_cases he : 8 * k + 7 = i
        · subst he; simp [ht]
        · simp [he]
      · rfl
    · intro ht hz
      have := congrArg (fun u : UInt64 => u.toNat.testBit (8 * k + 7)) hz
      rw [UInt64.toNat_and, Nat.testBit_and, ht, hm, Nat.testBit_two_pow] at this
      simp [show (0 : UInt64).toNat = 0 from rfl] at this
  rw [hbit, ← testBit_lane (swar_eq_mask w b) k 7 hk (by decide), swar_eq_mask_lane w b k hk]
  by_cases he : lane w k = b
  · rw [ite_eq_left he]; exact ⟨fun _ => he, fun _ => by decide⟩
  · rw [ite_eq_right he]; exact ⟨fun h => absurd h (by decide), fun h => absurd h he⟩

/-- `swar_eq_mask w b` has bit `8*i + 7` set iff byte `i` of `w` equals `b`, with zero false bits. -/
theorem swar_eq_mask_bit_iff (w : UInt64) (b : UInt8) :
    (swar_eq_mask w b &&& ~~~0x8080808080808080 = 0) ∧
    (((swar_eq_mask w b &&& (0x80 : UInt64)) ≠ 0) ↔ getByte w 0 = b) ∧
    (((swar_eq_mask w b &&& (0x8000 : UInt64)) ≠ 0) ↔ getByte w 1 = b) ∧
    (((swar_eq_mask w b &&& (0x800000 : UInt64)) ≠ 0) ↔ getByte w 2 = b) ∧
    (((swar_eq_mask w b &&& (0x80000000 : UInt64)) ≠ 0) ↔ getByte w 3 = b) ∧
    (((swar_eq_mask w b &&& (0x8000000000 : UInt64)) ≠ 0) ↔ getByte w 4 = b) ∧
    (((swar_eq_mask w b &&& (0x800000000000 : UInt64)) ≠ 0) ↔ getByte w 5 = b) ∧
    (((swar_eq_mask w b &&& (0x80000000000000 : UInt64)) ≠ 0) ↔ getByte w 6 = b) ∧
    (((swar_eq_mask w b &&& (0x8000000000000000 : UInt64)) ≠ 0) ↔ getByte w 7 = b) := by
  refine ⟨?_,
    swar_eq_mask_bit_lane w b 0 (by decide) 0x80 (by decide),
    swar_eq_mask_bit_lane w b 1 (by decide) 0x8000 (by decide),
    swar_eq_mask_bit_lane w b 2 (by decide) 0x800000 (by decide),
    swar_eq_mask_bit_lane w b 3 (by decide) 0x80000000 (by decide),
    swar_eq_mask_bit_lane w b 4 (by decide) 0x8000000000 (by decide),
    swar_eq_mask_bit_lane w b 5 (by decide) 0x800000000000 (by decide),
    swar_eq_mask_bit_lane w b 6 (by decide) 0x80000000000000 (by decide),
    swar_eq_mask_bit_lane w b 7 (by decide) 0x8000000000000000 (by decide)⟩
  unfold swar_eq_mask
  dsimp only [Id.run, pure, Pure.pure]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt64.toBitVec_and, UInt64.toBitVec_not, BitVec.getLsbD_and, BitVec.getLsbD_not,
    show (0 : UInt64).toBitVec = 0#64 from rfl, BitVec.getLsbD_zero, decide_eq_true hi, Bool.true_and]
  cases (0x8080808080808080 : UInt64).toBitVec.getLsbD i <;> simp

/-- `swar_has_byte w b = true` iff at least one of the 8 bytes of `w` equals `b`. -/
theorem swar_has_byte_iff_bytewise (w : UInt64) (b : UInt8) :
    swar_has_byte w b = true ↔
      (getByte w 0 = b ∨ getByte w 1 = b ∨ getByte w 2 = b ∨ getByte w 3 = b ∨
       getByte w 4 = b ∨ getByte w 5 = b ∨ getByte w 6 = b ∨ getByte w 7 = b) := by
  rw [swar_has_byte_iff, exists_lt8_iff (fun k => lane w k = b),
    getByte_eq_lane w 0 (by decide), getByte_eq_lane w 1 (by decide),
    getByte_eq_lane w 2 (by decide), getByte_eq_lane w 3 (by decide),
    getByte_eq_lane w 4 (by decide), getByte_eq_lane w 5 (by decide),
    getByte_eq_lane w 6 (by decide), getByte_eq_lane w 7 (by decide)]

/-- `swar_has_ctl_or_del w = true` iff at least one byte of `w` is `< 0x20` or `== 0x7F`. -/
theorem swar_has_ctl_or_del_iff_bytewise (w : UInt64) :
    swar_has_ctl_or_del w = true ↔
      ((getByte w 0 < 0x20 ∨ getByte w 0 = 0x7F) ∨
       (getByte w 1 < 0x20 ∨ getByte w 1 = 0x7F) ∨
       (getByte w 2 < 0x20 ∨ getByte w 2 = 0x7F) ∨
       (getByte w 3 < 0x20 ∨ getByte w 3 = 0x7F) ∨
       (getByte w 4 < 0x20 ∨ getByte w 4 = 0x7F) ∨
       (getByte w 5 < 0x20 ∨ getByte w 5 = 0x7F) ∨
       (getByte w 6 < 0x20 ∨ getByte w 6 = 0x7F) ∨
       (getByte w 7 < 0x20 ∨ getByte w 7 = 0x7F)) := by
  have hlt_iff : ∀ u : UInt8, (u < 0x20) ↔ u.toNat < 0x20 := fun u =>
    UInt8.lt_iff_toNat_lt
  rw [swar_has_ctl_or_del_iff, exists_lt8_iff (fun k => (lane w k).toNat < 0x20 ∨ lane w k = 0x7F),
    getByte_eq_lane w 0 (by decide), getByte_eq_lane w 1 (by decide),
    getByte_eq_lane w 2 (by decide), getByte_eq_lane w 3 (by decide),
    getByte_eq_lane w 4 (by decide), getByte_eq_lane w 5 (by decide),
    getByte_eq_lane w 6 (by decide), getByte_eq_lane w 7 (by decide)]
  simp only [hlt_iff]

-- ---------------------------------------------------------------------------
-- Little-Endian / Big-Endian read/write round-trips
-- ---------------------------------------------------------------------------

private theorem bv_byte_lane_getLsbD {w : Nat} (hw : 8 ≤ w) (val : BitVec w) (k i : Nat)
    (hi : i < w) :
    (((((val >>> (8 * k)) &&& BitVec.ofNat w 0xFF).setWidth 8).setWidth w) <<< (8 * k)).getLsbD i =
      (decide (8 * k ≤ i ∧ i < 8 * k + 8) && val.getLsbD i) := by
  rw [BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth, BitVec.getLsbD_setWidth,
    BitVec.getLsbD_and, BitVec.getLsbD_ushiftRight]
  by_cases h1 : i < 8 * k
  · simp [h1, show ¬(8 * k ≤ i ∧ i < 8 * k + 8) by omega]
  · by_cases h2 : i - 8 * k < 8
    · have hff : (BitVec.ofNat w 0xFF).getLsbD (i - 8 * k) = true := by
        rw [BitVec.getLsbD_ofNat, decide_eq_true (by omega : i - 8 * k < w), Bool.true_and]
        have : ∀ j : Fin 8, (0xFF : Nat).testBit j.val = true := by decide
        exact this ⟨i - 8 * k, h2⟩
      rw [decide_eq_true hi, decide_eq_false h1, decide_eq_true (by omega : i - 8 * k < w),
        decide_eq_true h2, decide_eq_true (by omega : 8 * k ≤ i ∧ i < 8 * k + 8),
        hff, show 8 * k + (i - 8 * k) = i by omega]
      simp
    · simp [h1, h2, show ¬(8 * k ≤ i ∧ i < 8 * k + 8) by omega]

theorem read_le_u16_write_le_u16 (out : Array UInt8) (val : UInt16)
    (hsz : out.size + 2 < 2 ^ 63) :
    (write_le_u16 out val >>= fun b => read_le_u16 b (Hiss.len out)) = .ok val := by
  have hl_out : (Hiss.len out).toInt = (out.size : Int) := int64_len_toInt out (by omega)
  let bytes : Array UInt8 := #[(Hiss.cast (val &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 8) &&& 0xFF) : UInt8)]
  have hbytes_len : (Hiss.len bytes).toInt = 2 := by
    rw [int64_len_toInt bytes (by show 2 < 2 ^ 63; decide)]; rfl
  have hbytes_sl : Hiss.slice bytes 0 (Hiss.len bytes) = .ok bytes := by
    rw [Hiss.slice_of_bounds bytes 0 (Hiss.len bytes) (by decide)
      (by rw [hbytes_len]; decide) (by rw [hbytes_len]; show (2 : Int).toNat ≤ 2; decide)]
    congr 1
  have hwr : write_le_u16 out val = .ok (out ++ bytes) := by
    unfold write_le_u16
    simp only [bytes, hbytes_sl, bind, Except.bind, pure, Except.pure]
  rw [hwr]
  dsimp only [bind, Except.bind]
  unfold read_le_u16
  have hl_app : (Hiss.len (out ++ bytes)).toInt = (out.size : Int) + 2 := by
    rw [int64_len_toInt _ (by rw [Array.size_append]; change out.size + 2 < 2 ^ 63; omega)]
    rw [Array.size_append]; change ((out.size + 2 : Nat) : Int) = (out.size : Int) + 2; omega
  have hadd2 : (Hiss.len out + 2).toInt = (out.size : Int) + 2 :=
    (int64_add_ofNat_toInt (Hiss.len out) 2 (by omega) (by omega)).trans (by rw [hl_out]; rfl)
  have hsub2 : (Hiss.len (out ++ bytes) - 2).toInt = (out.size : Int) :=
    (int64_sub_ofNat_toInt (Hiss.len (out ++ bytes)) 2 (by omega) (by omega)).trans (by rw [hl_app]; omega)
  have hcond : ((Hiss.len out >= 0) && (Hiss.len out <= Hiss.len (out ++ bytes) - 2)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by rw [show (0 : Int64).toInt = 0 by decide]; omega),
           Int64.le_iff_toInt_le.mpr (by omega)⟩
  rw [if_neg (by rw [hcond]; decide)]
  rw [Hiss.slice_of_bounds (out ++ bytes) (Hiss.len out) (Hiss.len out + 2) (by omega) (by omega)
    (by rw [hadd2, Array.size_append]; show ((out.size : Int) + 2).toNat ≤ out.size + 2; omega)]
  dsimp only [bind, Except.bind]
  have hlo_nat : (Hiss.len out).toInt.toNat = out.size := by omega
  have hhi_nat : (Hiss.len out + 2).toInt.toNat = out.size + 2 := by omega
  have hsz_ext : ((out ++ bytes).extract out.size (out.size + 2)).size = 2 := by
    rw [Array.size_extract, Array.size_append, show bytes.size = 2 from rfl,
      Nat.min_self, Nat.add_sub_cancel_left]
  rw [hlo_nat, hhi_nat]
  rw [Hiss.get_of_bounds _ 0 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 1 (by decide) (by rw [hsz_ext]; decide)]
  simp only [bind, Except.bind, pure, Except.pure, Except.ok.injEq,
    show (0 : Int64).toInt.toNat = 0 by decide, show (1 : Int64).toInt.toNat = 1 by decide,
    Array.getElem_extract, Nat.add_zero, Array.getElem_append_right (Nat.le_refl _),
    Array.getElem_append_right (Nat.le_add_right _ _), Nat.sub_self, Nat.add_sub_cancel_left]
  have hg0 : ∀ (a0 a1 : UInt8), (#[a0, a1][0]'(by show 0 < 2; decide)) = a0 := fun _ _ => rfl
  have hg1 : ∀ (a0 a1 : UInt8), (#[a0, a1][1]'(by show 1 < 2; decide)) = a1 := fun _ _ => rfl
  simp only [bytes, hg0, hg1,
    cast_u8_u16_eq, cast_u16_u8_eq, shl_u16_nat_eq, shr_u16_nat_eq,
    show UInt16.ofNat (8 % 16) = 8 from rfl]
  apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  have hl0 := bv_byte_lane_getLsbD (w := 16) (by decide) val.toBitVec 0 i hi
  have hl1 := bv_byte_lane_getLsbD (w := 16) (by decide) val.toBitVec 1 i hi
  simp only [Nat.mul_zero, Nat.zero_add, BitVec.ushiftRight_zero, BitVec.shiftLeft_zero] at hl0
  rw [UInt16.toBitVec_or, UInt16.toBitVec_shiftLeft, BitVec.getLsbD_or]
  change ((((val.toBitVec &&& BitVec.ofNat 16 0xFF).setWidth 8).setWidth 16).getLsbD i ||
    (((((val.toBitVec >>> 8) &&& BitVec.ofNat 16 0xFF).setWidth 8).setWidth 16) <<< 8).getLsbD i) =
    val.toBitVec.getLsbD i
  rw [hl0, hl1]
  by_cases h8 : i < 8 <;> simp [h8, show 8 ≤ i ↔ ¬(i < 8) by omega, hi]

theorem read_le_u32_write_le_u32 (out : Array UInt8) (val : UInt32)
    (hsz : out.size + 4 < 2 ^ 63) :
    (write_le_u32 out val >>= fun b => read_le_u32 b (Hiss.len out)) = .ok val := by
  have hl_out : (Hiss.len out).toInt = (out.size : Int) := int64_len_toInt out (by omega)
  let bytes : Array UInt8 := #[
    (Hiss.cast (val &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 8) &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 16) &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 24) &&& 0xFF) : UInt8)]
  have hbytes_len : (Hiss.len bytes).toInt = 4 := by
    rw [int64_len_toInt bytes (by show 4 < 2 ^ 63; decide)]; rfl
  have hbytes_sl : Hiss.slice bytes 0 (Hiss.len bytes) = .ok bytes := by
    rw [Hiss.slice_of_bounds bytes 0 (Hiss.len bytes) (by decide)
      (by rw [hbytes_len]; decide) (by rw [hbytes_len]; show (4 : Int).toNat ≤ 4; decide)]
    congr 1
  have hwr : write_le_u32 out val = .ok (out ++ bytes) := by
    unfold write_le_u32
    simp only [bytes, hbytes_sl, bind, Except.bind, pure, Except.pure]
  rw [hwr]
  dsimp only [bind, Except.bind]
  unfold read_le_u32
  have hl_app : (Hiss.len (out ++ bytes)).toInt = (out.size : Int) + 4 := by
    rw [int64_len_toInt _ (by rw [Array.size_append]; change out.size + 4 < 2 ^ 63; omega)]
    rw [Array.size_append]; change ((out.size + 4 : Nat) : Int) = (out.size : Int) + 4; omega
  have hadd4 : (Hiss.len out + 4).toInt = (out.size : Int) + 4 :=
    (int64_add_ofNat_toInt (Hiss.len out) 4 (by omega) (by omega)).trans (by rw [hl_out]; rfl)
  have hsub4 : (Hiss.len (out ++ bytes) - 4).toInt = (out.size : Int) :=
    (int64_sub_ofNat_toInt (Hiss.len (out ++ bytes)) 4 (by omega) (by omega)).trans (by rw [hl_app]; omega)
  have hcond : ((Hiss.len out >= 0) && (Hiss.len out <= Hiss.len (out ++ bytes) - 4)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by rw [show (0 : Int64).toInt = 0 by decide]; omega),
           Int64.le_iff_toInt_le.mpr (by omega)⟩
  rw [if_neg (by rw [hcond]; decide)]
  rw [Hiss.slice_of_bounds (out ++ bytes) (Hiss.len out) (Hiss.len out + 4) (by omega) (by omega)
    (by rw [hadd4, Array.size_append]; show ((out.size : Int) + 4).toNat ≤ out.size + 4; omega)]
  dsimp only [bind, Except.bind]
  have hlo_nat : (Hiss.len out).toInt.toNat = out.size := by omega
  have hhi_nat : (Hiss.len out + 4).toInt.toNat = out.size + 4 := by omega
  have hsz_ext : ((out ++ bytes).extract out.size (out.size + 4)).size = 4 := by
    rw [Array.size_extract, Array.size_append, show bytes.size = 4 from rfl,
      Nat.min_self, Nat.add_sub_cancel_left]
  rw [hlo_nat, hhi_nat]
  rw [Hiss.get_of_bounds _ 0 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 1 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 2 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 3 (by decide) (by rw [hsz_ext]; decide)]
  simp only [bind, Except.bind, pure, Except.pure, Except.ok.injEq,
    show (0 : Int64).toInt.toNat = 0 by decide, show (1 : Int64).toInt.toNat = 1 by decide,
    show (2 : Int64).toInt.toNat = 2 by decide, show (3 : Int64).toInt.toNat = 3 by decide,
    Array.getElem_extract, Nat.add_zero, Array.getElem_append_right (Nat.le_refl _),
    Array.getElem_append_right (Nat.le_add_right _ _), Nat.sub_self, Nat.add_sub_cancel_left]
  have hg0 : ∀ (a0 a1 a2 a3 : UInt8), (#[a0, a1, a2, a3][0]'(by show 0 < 4; decide)) = a0 := fun _ _ _ _ => rfl
  have hg1 : ∀ (a0 a1 a2 a3 : UInt8), (#[a0, a1, a2, a3][1]'(by show 1 < 4; decide)) = a1 := fun _ _ _ _ => rfl
  have hg2 : ∀ (a0 a1 a2 a3 : UInt8), (#[a0, a1, a2, a3][2]'(by show 2 < 4; decide)) = a2 := fun _ _ _ _ => rfl
  have hg3 : ∀ (a0 a1 a2 a3 : UInt8), (#[a0, a1, a2, a3][3]'(by show 3 < 4; decide)) = a3 := fun _ _ _ _ => rfl
  simp only [bytes, hg0, hg1, hg2, hg3,
    cast_u8_u32_eq, cast_u32_u8_eq, shl_u32_nat_eq, shr_u32_nat_eq,
    show UInt32.ofNat (8 % 32) = 8 from rfl,
    show UInt32.ofNat (16 % 32) = 16 from rfl,
    show UInt32.ofNat (24 % 32) = 24 from rfl]
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  have hl0 := bv_byte_lane_getLsbD (w := 32) (by decide) val.toBitVec 0 i hi
  have hl1 := bv_byte_lane_getLsbD (w := 32) (by decide) val.toBitVec 1 i hi
  have hl2 := bv_byte_lane_getLsbD (w := 32) (by decide) val.toBitVec 2 i hi
  have hl3 := bv_byte_lane_getLsbD (w := 32) (by decide) val.toBitVec 3 i hi
  simp only [Nat.mul_zero, Nat.zero_add, BitVec.ushiftRight_zero, BitVec.shiftLeft_zero] at hl0
  simp only [UInt32.toBitVec_or, UInt32.toBitVec_shiftLeft, BitVec.getLsbD_or]
  change (((((((val.toBitVec &&& BitVec.ofNat 32 0xFF).setWidth 8).setWidth 32)).getLsbD i ||
    (((((val.toBitVec >>> 8) &&& BitVec.ofNat 32 0xFF).setWidth 8).setWidth 32) <<< 8).getLsbD i) ||
    (((((val.toBitVec >>> 16) &&& BitVec.ofNat 32 0xFF).setWidth 8).setWidth 32) <<< 16).getLsbD i) ||
    (((((val.toBitVec >>> 24) &&& BitVec.ofNat 32 0xFF).setWidth 8).setWidth 32) <<< 24).getLsbD i) =
    val.toBitVec.getLsbD i
  rw [hl0, hl1, hl2, hl3]
  have hc : i < 8 ∨ (8 ≤ i ∧ i < 16) ∨ (16 ≤ i ∧ i < 24) ∨ (24 ≤ i ∧ i < 32) := by omega
  rcases hc with h | h | h | h
  · simp [show i < 8 by omega, show ¬(8 ≤ i) by omega, show ¬(16 ≤ i) by omega,
      show ¬(24 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, h.1, h.2, show ¬(16 ≤ i) by omega, show ¬(24 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, show ¬(i < 16) by omega, h.1, h.2, show ¬(24 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, show ¬(i < 16) by omega, show ¬(i < 24) by omega, h.1, h.2]

theorem read_le_u64_write_le_u64 (out : Array UInt8) (val : UInt64)
    (hsz : out.size + 8 < 2 ^ 63) :
    (write_le_u64 out val >>= fun b => read_le_u64 b (Hiss.len out)) = .ok val := by
  have hl_out : (Hiss.len out).toInt = (out.size : Int) := int64_len_toInt out (by omega)
  let bytes : Array UInt8 := #[
    (Hiss.cast (val &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 8) &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 16) &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 24) &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 32) &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 40) &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 48) &&& 0xFF) : UInt8),
    (Hiss.cast ((Hiss.shr val 56) &&& 0xFF) : UInt8)]
  have hbytes_len : (Hiss.len bytes).toInt = 8 := by
    rw [int64_len_toInt bytes (by show 8 < 2 ^ 63; decide)]; rfl
  have hbytes_sl : Hiss.slice bytes 0 (Hiss.len bytes) = .ok bytes := by
    rw [Hiss.slice_of_bounds bytes 0 (Hiss.len bytes) (by decide)
      (by rw [hbytes_len]; decide) (by rw [hbytes_len]; show (8 : Int).toNat ≤ 8; decide)]
    congr 1
  have hwr : write_le_u64 out val = .ok (out ++ bytes) := by
    unfold write_le_u64
    simp only [bytes, hbytes_sl, bind, Except.bind, pure, Except.pure]
  rw [hwr]
  dsimp only [bind, Except.bind]
  unfold read_le_u64
  have hl_app : (Hiss.len (out ++ bytes)).toInt = (out.size : Int) + 8 := by
    rw [int64_len_toInt _ (by rw [Array.size_append]; change out.size + 8 < 2 ^ 63; omega)]
    rw [Array.size_append]; change ((out.size + 8 : Nat) : Int) = (out.size : Int) + 8; omega
  have hadd8 : (Hiss.len out + 8).toInt = (out.size : Int) + 8 :=
    (int64_add_ofNat_toInt (Hiss.len out) 8 (by omega) (by omega)).trans (by rw [hl_out]; rfl)
  have hsub8 : (Hiss.len (out ++ bytes) - 8).toInt = (out.size : Int) :=
    (int64_sub_ofNat_toInt (Hiss.len (out ++ bytes)) 8 (by omega) (by omega)).trans (by rw [hl_app]; omega)
  have hcond : ((Hiss.len out >= 0) && (Hiss.len out <= Hiss.len (out ++ bytes) - 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by rw [show (0 : Int64).toInt = 0 by decide]; omega),
           Int64.le_iff_toInt_le.mpr (by omega)⟩
  rw [if_neg (by rw [hcond]; decide)]
  rw [Hiss.slice_of_bounds (out ++ bytes) (Hiss.len out) (Hiss.len out + 8) (by omega) (by omega)
    (by rw [hadd8, Array.size_append]; show ((out.size : Int) + 8).toNat ≤ out.size + 8; omega)]
  dsimp only [bind, Except.bind]
  have hlo_nat : (Hiss.len out).toInt.toNat = out.size := by omega
  have hhi_nat : (Hiss.len out + 8).toInt.toNat = out.size + 8 := by omega
  have hsz_ext : ((out ++ bytes).extract out.size (out.size + 8)).size = 8 := by
    rw [Array.size_extract, Array.size_append, show bytes.size = 8 from rfl,
      Nat.min_self, Nat.add_sub_cancel_left]
  rw [hlo_nat, hhi_nat]
  rw [Hiss.get_of_bounds _ 0 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 1 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 2 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 3 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 4 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 5 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 6 (by decide) (by rw [hsz_ext]; decide)]
  rw [Hiss.get_of_bounds _ 7 (by decide) (by rw [hsz_ext]; decide)]
  simp only [bind, Except.bind, pure, Except.pure, Except.ok.injEq,
    show (0 : Int64).toInt.toNat = 0 by decide, show (1 : Int64).toInt.toNat = 1 by decide,
    show (2 : Int64).toInt.toNat = 2 by decide, show (3 : Int64).toInt.toNat = 3 by decide,
    show (4 : Int64).toInt.toNat = 4 by decide, show (5 : Int64).toInt.toNat = 5 by decide,
    show (6 : Int64).toInt.toNat = 6 by decide, show (7 : Int64).toInt.toNat = 7 by decide,
    Array.getElem_extract, Nat.add_zero, Array.getElem_append_right (Nat.le_refl _),
    Array.getElem_append_right (Nat.le_add_right _ _), Nat.sub_self, Nat.add_sub_cancel_left]
  have hg0 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][0]'(by show 0 < 8; decide)) = a0 := fun _ _ _ _ _ _ _ _ => rfl
  have hg1 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][1]'(by show 1 < 8; decide)) = a1 := fun _ _ _ _ _ _ _ _ => rfl
  have hg2 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][2]'(by show 2 < 8; decide)) = a2 := fun _ _ _ _ _ _ _ _ => rfl
  have hg3 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][3]'(by show 3 < 8; decide)) = a3 := fun _ _ _ _ _ _ _ _ => rfl
  have hg4 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][4]'(by show 4 < 8; decide)) = a4 := fun _ _ _ _ _ _ _ _ => rfl
  have hg5 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][5]'(by show 5 < 8; decide)) = a5 := fun _ _ _ _ _ _ _ _ => rfl
  have hg6 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][6]'(by show 6 < 8; decide)) = a6 := fun _ _ _ _ _ _ _ _ => rfl
  have hg7 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][7]'(by show 7 < 8; decide)) = a7 := fun _ _ _ _ _ _ _ _ => rfl
  simp only [bytes, hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7,
    cast_u8_u64_eq, cast_u64_u8_eq, shl_u64_nat_eq, shr_u64_nat_eq,
    show UInt64.ofNat (8 % 64) = 8 from rfl,
    show UInt64.ofNat (16 % 64) = 16 from rfl,
    show UInt64.ofNat (24 % 64) = 24 from rfl,
    show UInt64.ofNat (32 % 64) = 32 from rfl,
    show UInt64.ofNat (40 % 64) = 40 from rfl,
    show UInt64.ofNat (48 % 64) = 48 from rfl,
    show UInt64.ofNat (56 % 64) = 56 from rfl]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  have hl0 := bv_byte_lane_getLsbD (w := 64) (by decide) val.toBitVec 0 i hi
  have hl1 := bv_byte_lane_getLsbD (w := 64) (by decide) val.toBitVec 1 i hi
  have hl2 := bv_byte_lane_getLsbD (w := 64) (by decide) val.toBitVec 2 i hi
  have hl3 := bv_byte_lane_getLsbD (w := 64) (by decide) val.toBitVec 3 i hi
  have hl4 := bv_byte_lane_getLsbD (w := 64) (by decide) val.toBitVec 4 i hi
  have hl5 := bv_byte_lane_getLsbD (w := 64) (by decide) val.toBitVec 5 i hi
  have hl6 := bv_byte_lane_getLsbD (w := 64) (by decide) val.toBitVec 6 i hi
  have hl7 := bv_byte_lane_getLsbD (w := 64) (by decide) val.toBitVec 7 i hi
  simp only [Nat.mul_zero, Nat.zero_add, BitVec.ushiftRight_zero, BitVec.shiftLeft_zero] at hl0
  simp only [UInt64.toBitVec_or, UInt64.toBitVec_shiftLeft, BitVec.getLsbD_or]
  change (((((((((((val.toBitVec &&& BitVec.ofNat 64 0xFF).setWidth 8).setWidth 64)).getLsbD i ||
    (((((val.toBitVec >>> 8) &&& BitVec.ofNat 64 0xFF).setWidth 8).setWidth 64) <<< 8).getLsbD i) ||
    (((((val.toBitVec >>> 16) &&& BitVec.ofNat 64 0xFF).setWidth 8).setWidth 64) <<< 16).getLsbD i) ||
    (((((val.toBitVec >>> 24) &&& BitVec.ofNat 64 0xFF).setWidth 8).setWidth 64) <<< 24).getLsbD i) ||
    (((((val.toBitVec >>> 32) &&& BitVec.ofNat 64 0xFF).setWidth 8).setWidth 64) <<< 32).getLsbD i) ||
    (((((val.toBitVec >>> 40) &&& BitVec.ofNat 64 0xFF).setWidth 8).setWidth 64) <<< 40).getLsbD i) ||
    (((((val.toBitVec >>> 48) &&& BitVec.ofNat 64 0xFF).setWidth 8).setWidth 64) <<< 48).getLsbD i) ||
    (((((val.toBitVec >>> 56) &&& BitVec.ofNat 64 0xFF).setWidth 8).setWidth 64) <<< 56).getLsbD i) =
    val.toBitVec.getLsbD i
  rw [hl0, hl1, hl2, hl3, hl4, hl5, hl6, hl7]
  have hc : (i < 8) ∨ (8 ≤ i ∧ i < 16) ∨ (16 ≤ i ∧ i < 24) ∨ (24 ≤ i ∧ i < 32) ∨
      (32 ≤ i ∧ i < 40) ∨ (40 ≤ i ∧ i < 48) ∨ (48 ≤ i ∧ i < 56) ∨ (56 ≤ i ∧ i < 64) := by omega
  rcases hc with h | h | h | h | h | h | h | h
  · simp [show i < 8 by omega, show ¬(8 ≤ i) by omega, show ¬(16 ≤ i) by omega,
      show ¬(24 ≤ i) by omega, show ¬(32 ≤ i) by omega, show ¬(40 ≤ i) by omega,
      show ¬(48 ≤ i) by omega, show ¬(56 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, h.1, h.2, show ¬(16 ≤ i) by omega,
      show ¬(24 ≤ i) by omega, show ¬(32 ≤ i) by omega, show ¬(40 ≤ i) by omega,
      show ¬(48 ≤ i) by omega, show ¬(56 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, show ¬(i < 16) by omega, h.1, h.2,
      show ¬(24 ≤ i) by omega, show ¬(32 ≤ i) by omega, show ¬(40 ≤ i) by omega,
      show ¬(48 ≤ i) by omega, show ¬(56 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, show ¬(i < 16) by omega, show ¬(i < 24) by omega, h.1, h.2,
      show ¬(32 ≤ i) by omega, show ¬(40 ≤ i) by omega, show ¬(48 ≤ i) by omega,
      show ¬(56 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, show ¬(i < 16) by omega, show ¬(i < 24) by omega,
      show ¬(i < 32) by omega, h.1, h.2, show ¬(40 ≤ i) by omega, show ¬(48 ≤ i) by omega,
      show ¬(56 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, show ¬(i < 16) by omega, show ¬(i < 24) by omega,
      show ¬(i < 32) by omega, show ¬(i < 40) by omega, h.1, h.2, show ¬(48 ≤ i) by omega,
      show ¬(56 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, show ¬(i < 16) by omega, show ¬(i < 24) by omega,
      show ¬(i < 32) by omega, show ¬(i < 40) by omega, show ¬(i < 48) by omega, h.1, h.2,
      show ¬(56 ≤ i) by omega]
  · simp [show ¬(i < 8) by omega, show ¬(i < 16) by omega, show ¬(i < 24) by omega,
      show ¬(i < 32) by omega, show ¬(i < 40) by omega, show ¬(i < 48) by omega,
      show ¬(i < 56) by omega, h.1, h.2]

/-- Short or negative offsets to `read_le_u64` and `read_be_u64` safely return `0` without aborting. -/
theorem read_u64_short_returns_zero (data : Array UInt8) (offset : Int64)
    (hsz : data.size < 2 ^ 63)
    (hshort : offset.toInt < 0 ∨ data.size < offset.toInt.toNat + 8) :
    read_le_u64 data offset = .ok 0 ∧ read_be_u64 data offset = .ok 0 := by
  have hl : (Hiss.len data).toInt = (data.size : Int) := int64_len_toInt data hsz
  have hsub : (Hiss.len data - 8).toInt = (data.size : Int) - 8 := by
    have h8 : (8 : Int64).toInt = 8 := by decide
    rw [Int64.toInt_sub, hl, h8]
    unfold Int.bmod
    have hsz_i : (Int64.size : Int) = 2 ^ 64 := by decide
    have hm : ((data.size : Int) - 8) % (Int64.size : Int) =
        if 0 ≤ (data.size : Int) - 8 then (data.size : Int) - 8 else (data.size : Int) - 8 + 2 ^ 64 := by
      split
      · rw [hsz_i]; exact Int.emod_eq_of_lt (by omega) (by omega)
      · have : ((data.size : Int) - 8 + 2 ^ 64) % (Int64.size : Int) =
            ((data.size : Int) - 8) % (Int64.size : Int) := by
          rw [hsz_i]; exact Int.add_emod_right _ _
        rw [← this, hsz_i]
        exact Int.emod_eq_of_lt (by omega) (by omega)
    dsimp only; rw [hm]
    split <;> split <;> omega
  have hcond : ¬ ((offset >= 0) && (offset <= Hiss.len data - 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨h0, h1⟩
    have h0' : (0 : Int) ≤ offset.toInt := by
      have := Int64.le_iff_toInt_le.mp h0
      rwa [show (0 : Int64).toInt = 0 by decide] at this
    have h1' : offset.toInt ≤ (data.size : Int) - 8 := by
      have := Int64.le_iff_toInt_le.mp h1; omega
    omega
  constructor <;> (first | unfold read_le_u64 | unfold read_be_u64) <;>
    simp [hcond, pure, Except.pure]

/-- `read_le_u16` on `[b0, b1]` equals `read_be_u16` on `[b1, b0]`. -/
theorem read_le_u16_rev_eq_be_u16 (b0 b1 : UInt8) :
    read_le_u16 #[b0, b1] 0 = read_be_u16 #[b1, b0] 0 := by
  have hsz1 : #[b0, b1].size = 2 := rfl
  have hsz2 : #[b1, b0].size = 2 := rfl
  have hg0 : ∀ (a0 a1 : UInt8), (#[a0, a1][0]'(by show 0 < 2; decide)) = a0 := fun _ _ => rfl
  have hg1 : ∀ (a0 a1 : UInt8), (#[a0, a1][1]'(by show 1 < 2; decide)) = a1 := fun _ _ => rfl
  unfold read_le_u16 read_be_u16
  rw [show Hiss.len #[b0, b1] = 2 from rfl, show Hiss.len #[b1, b0] = 2 from rfl,
      if_neg (by decide), if_neg (by decide),
      show (0 : Int64) + 2 = 2 from rfl,
      Hiss.slice_of_bounds #[b0, b1] 0 2 (by decide) (by decide) (by rw [hsz1]; decide),
      Hiss.slice_of_bounds #[b1, b0] 0 2 (by decide) (by decide) (by rw [hsz2]; decide),
      show (0 : Int64).toInt.toNat = 0 from rfl, show (2 : Int64).toInt.toNat = 2 from rfl,
      show (#[b0, b1].extract 0 2) = #[b0, b1] from rfl,
      show (#[b1, b0].extract 0 2) = #[b1, b0] from rfl]
  dsimp only [bind, Except.bind]
  rw [Hiss.get_of_bounds #[b0, b1] 0 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1] 1 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b1, b0] 0 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b1, b0] 1 (by decide) (by rw [hsz2]; decide)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  congr 1
  simp only [show (0 : Int64).toInt.toNat = 0 by decide, show (1 : Int64).toInt.toNat = 1 by decide,
    hg0, hg1, cast_u8_u16_eq, shl_u16_nat_eq, show UInt16.ofNat (8 % 16) = 8 from rfl]
  apply UInt16.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt16.toBitVec_or, BitVec.getLsbD_or]
  ac_rfl

/-- `read_le_u32` on `[b0, b1, b2, b3]` equals `read_be_u32` on `[b3, b2, b1, b0]`. -/
theorem read_le_u32_rev_eq_be_u32 (b0 b1 b2 b3 : UInt8) :
    read_le_u32 #[b0, b1, b2, b3] 0 = read_be_u32 #[b3, b2, b1, b0] 0 := by
  have hsz1 : #[b0, b1, b2, b3].size = 4 := rfl
  have hsz2 : #[b3, b2, b1, b0].size = 4 := rfl
  have hg0 : ∀ (a0 a1 a2 a3 : UInt8), (#[a0, a1, a2, a3][0]'(by show 0 < 4; decide)) = a0 := fun _ _ _ _ => rfl
  have hg1 : ∀ (a0 a1 a2 a3 : UInt8), (#[a0, a1, a2, a3][1]'(by show 1 < 4; decide)) = a1 := fun _ _ _ _ => rfl
  have hg2 : ∀ (a0 a1 a2 a3 : UInt8), (#[a0, a1, a2, a3][2]'(by show 2 < 4; decide)) = a2 := fun _ _ _ _ => rfl
  have hg3 : ∀ (a0 a1 a2 a3 : UInt8), (#[a0, a1, a2, a3][3]'(by show 3 < 4; decide)) = a3 := fun _ _ _ _ => rfl
  unfold read_le_u32 read_be_u32
  rw [show Hiss.len #[b0, b1, b2, b3] = 4 from rfl, show Hiss.len #[b3, b2, b1, b0] = 4 from rfl,
      if_neg (by decide), if_neg (by decide),
      show (0 : Int64) + 4 = 4 from rfl,
      Hiss.slice_of_bounds #[b0, b1, b2, b3] 0 4 (by decide) (by decide) (by rw [hsz1]; decide),
      Hiss.slice_of_bounds #[b3, b2, b1, b0] 0 4 (by decide) (by decide) (by rw [hsz2]; decide),
      show (0 : Int64).toInt.toNat = 0 from rfl, show (4 : Int64).toInt.toNat = 4 from rfl,
      show (#[b0, b1, b2, b3].extract 0 4) = #[b0, b1, b2, b3] from rfl,
      show (#[b3, b2, b1, b0].extract 0 4) = #[b3, b2, b1, b0] from rfl]
  dsimp only [bind, Except.bind]
  rw [Hiss.get_of_bounds #[b0, b1, b2, b3] 0 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3] 1 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3] 2 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3] 3 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b3, b2, b1, b0] 0 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b3, b2, b1, b0] 1 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b3, b2, b1, b0] 2 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b3, b2, b1, b0] 3 (by decide) (by rw [hsz2]; decide)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  congr 1
  simp only [show (0 : Int64).toInt.toNat = 0 by decide, show (1 : Int64).toInt.toNat = 1 by decide,
    show (2 : Int64).toInt.toNat = 2 by decide, show (3 : Int64).toInt.toNat = 3 by decide,
    hg0, hg1, hg2, hg3, cast_u8_u32_eq, shl_u32_nat_eq,
    show UInt32.ofNat (8 % 32) = 8 from rfl,
    show UInt32.ofNat (16 % 32) = 16 from rfl,
    show UInt32.ofNat (24 % 32) = 24 from rfl]
  apply UInt32.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt32.toBitVec_or, BitVec.getLsbD_or]
  ac_rfl

/-- `read_le_u64` on `[b0..b7]` equals `read_be_u64` on `[b7..b0]`. -/
theorem read_le_u64_rev_eq_be_u64 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    read_le_u64 #[b0, b1, b2, b3, b4, b5, b6, b7] 0 =
      read_be_u64 #[b7, b6, b5, b4, b3, b2, b1, b0] 0 := by
  have hsz1 : #[b0, b1, b2, b3, b4, b5, b6, b7].size = 8 := rfl
  have hsz2 : #[b7, b6, b5, b4, b3, b2, b1, b0].size = 8 := rfl
  have hg0 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][0]'(by show 0 < 8; decide)) = a0 := fun _ _ _ _ _ _ _ _ => rfl
  have hg1 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][1]'(by show 1 < 8; decide)) = a1 := fun _ _ _ _ _ _ _ _ => rfl
  have hg2 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][2]'(by show 2 < 8; decide)) = a2 := fun _ _ _ _ _ _ _ _ => rfl
  have hg3 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][3]'(by show 3 < 8; decide)) = a3 := fun _ _ _ _ _ _ _ _ => rfl
  have hg4 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][4]'(by show 4 < 8; decide)) = a4 := fun _ _ _ _ _ _ _ _ => rfl
  have hg5 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][5]'(by show 5 < 8; decide)) = a5 := fun _ _ _ _ _ _ _ _ => rfl
  have hg6 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][6]'(by show 6 < 8; decide)) = a6 := fun _ _ _ _ _ _ _ _ => rfl
  have hg7 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][7]'(by show 7 < 8; decide)) = a7 := fun _ _ _ _ _ _ _ _ => rfl
  unfold read_le_u64 read_be_u64
  rw [show Hiss.len #[b0, b1, b2, b3, b4, b5, b6, b7] = 8 from rfl,
      show Hiss.len #[b7, b6, b5, b4, b3, b2, b1, b0] = 8 from rfl,
      if_neg (by decide), if_neg (by decide),
      show (0 : Int64) + 8 = 8 from rfl,
      Hiss.slice_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 0 8 (by decide) (by decide) (by rw [hsz1]; decide),
      Hiss.slice_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 0 8 (by decide) (by decide) (by rw [hsz2]; decide),
      show (0 : Int64).toInt.toNat = 0 from rfl, show (8 : Int64).toInt.toNat = 8 from rfl,
      show (#[b0, b1, b2, b3, b4, b5, b6, b7].extract 0 8) = #[b0, b1, b2, b3, b4, b5, b6, b7] from rfl,
      show (#[b7, b6, b5, b4, b3, b2, b1, b0].extract 0 8) = #[b7, b6, b5, b4, b3, b2, b1, b0] from rfl]
  dsimp only [bind, Except.bind]
  rw [Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 0 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 1 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 2 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 3 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 4 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 5 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 6 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 7 (by decide) (by rw [hsz1]; decide),
      Hiss.get_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 0 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 1 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 2 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 3 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 4 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 5 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 6 (by decide) (by rw [hsz2]; decide),
      Hiss.get_of_bounds #[b7, b6, b5, b4, b3, b2, b1, b0] 7 (by decide) (by rw [hsz2]; decide)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  congr 1
  simp only [show (0 : Int64).toInt.toNat = 0 by decide, show (1 : Int64).toInt.toNat = 1 by decide,
    show (2 : Int64).toInt.toNat = 2 by decide, show (3 : Int64).toInt.toNat = 3 by decide,
    show (4 : Int64).toInt.toNat = 4 by decide, show (5 : Int64).toInt.toNat = 5 by decide,
    show (6 : Int64).toInt.toNat = 6 by decide, show (7 : Int64).toInt.toNat = 7 by decide,
    hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7, cast_u8_u64_eq, shl_u64_nat_eq,
    show UInt64.ofNat (8 % 64) = 8 from rfl,
    show UInt64.ofNat (16 % 64) = 16 from rfl,
    show UInt64.ofNat (24 % 64) = 24 from rfl,
    show UInt64.ofNat (32 % 64) = 32 from rfl,
    show UInt64.ofNat (40 % 64) = 40 from rfl,
    show UInt64.ofNat (48 % 64) = 48 from rfl,
    show UInt64.ofNat (56 % 64) = 56 from rfl]
  apply UInt64.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt64.toBitVec_or, BitVec.getLsbD_or]
  ac_rfl

end WingProofs.WingBitsProps

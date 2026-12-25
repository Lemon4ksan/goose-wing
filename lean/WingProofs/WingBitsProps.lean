-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WingBits` (translated from goose-wing/core/math/bits.goose).
import Std.Tactic.BVDecide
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

theorem rotr32_rotl32 (x r : UInt32) : rotr32 (rotl32 x r) r = x := by
  simp only [rotr32, rotl32, shl_u32_u32_eq', shr_u32_u32_eq', Id.run, pure, Pure.pure]
  bv_decide

theorem rotl32_rotr32 (x r : UInt32) : rotl32 (rotr32 x r) r = x := by
  simp only [rotr32, rotl32, shl_u32_u32_eq', shr_u32_u32_eq', Id.run, pure, Pure.pure]
  bv_decide

theorem rotl32_zero (x : UInt32) : rotl32 x 0 = x := by
  simp only [rotl32, shl_u32_u32_eq', shr_u32_u32_eq', Id.run, pure, Pure.pure]
  bv_decide

theorem rotl32_32 (x : UInt32) : rotl32 x 32 = x := by
  simp only [rotl32, shl_u32_u32_eq', shr_u32_u32_eq', Id.run, pure, Pure.pure]
  bv_decide

theorem rotr64_rotl64 (x : UInt64) (r : UInt32) : rotr64 (rotl64 x r) r = x := by
  simp only [rotr64, rotl64, cast_u32_u64_eq, shl_u64_u64_eq', shr_u64_u64_eq',
    Id.run, pure, Pure.pure]
  bv_decide

theorem rotl64_rotr64 (x : UInt64) (r : UInt32) : rotl64 (rotr64 x r) r = x := by
  simp only [rotr64, rotl64, cast_u32_u64_eq, shl_u64_u64_eq', shr_u64_u64_eq',
    Id.run, pure, Pure.pure]
  bv_decide

theorem rotl64_zero (x : UInt64) : rotl64 x 0 = x := by
  simp only [rotl64, cast_u32_u64_eq, shl_u64_u64_eq', shr_u64_u64_eq',
    Id.run, pure, Pure.pure]
  bv_decide

theorem rotl64_64 (x : UInt64) : rotl64 x 64 = x := by
  simp only [rotl64, cast_u32_u64_eq, shl_u64_u64_eq', shr_u64_u64_eq',
    Id.run, pure, Pure.pure]
  bv_decide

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
  bv_decide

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
  have hn1 : ¬ (x ≤ 1) := by bv_decide
  rw [ite_eq_right hn1, ite_eq_left h]

-- ---------------------------------------------------------------------------
-- SWAR exact bytewise equivalences over all `UInt64` words
-- ---------------------------------------------------------------------------

private def getByte (w : UInt64) (i : Nat) : UInt8 :=
  UInt8.ofBitVec ((w >>> UInt64.ofNat (8 * i)).toBitVec.setWidth 8)

private theorem swar_has_zero_bv (w : BitVec 64) :
    ((((w - 0x0101010101010101#64) &&& ~~~w) &&& 0x8080808080808080#64) != 0#64) = true ↔
      ((w >>> 0).setWidth 8 = 0#8 ∨ (w >>> 8).setWidth 8 = 0#8 ∨
       (w >>> 16).setWidth 8 = 0#8 ∨ (w >>> 24).setWidth 8 = 0#8 ∨
       (w >>> 32).setWidth 8 = 0#8 ∨ (w >>> 40).setWidth 8 = 0#8 ∨
       (w >>> 48).setWidth 8 = 0#8 ∨ (w >>> 56).setWidth 8 = 0#8) := by
  bv_decide

/-- `swar_has_zero_byte w = true` iff at least one of the 8 bytes of `w` is `0x00`. -/
theorem swar_has_zero_byte_iff_bytewise (w : UInt64) :
    swar_has_zero_byte w = true ↔
      (getByte w 0 = 0 ∨ getByte w 1 = 0 ∨ getByte w 2 = 0 ∨ getByte w 3 = 0 ∨
       getByte w 4 = 0 ∨ getByte w 5 = 0 ∨ getByte w 6 = 0 ∨ getByte w 7 = 0) := by
  have h_get : ∀ i : Nat, ∀ h : i < 8,
      (getByte w i).toBitVec = (w.toBitVec >>> (8 * i)).setWidth 8 := by
    intro i hi
    unfold getByte
    change (w >>> UInt64.ofNat (8 * i)).toBitVec.setWidth 8 = (w.toBitVec >>> (8 * i)).setWidth 8
    congr 1
    change w.toBitVec >>> ((UInt64.ofNat (8 * i)).toBitVec % 64) = w.toBitVec >>> (8 * i)
    have hlt64 : 8 * i < 64 := by omega
    have hm : ((UInt64.ofNat (8 * i)).toBitVec % 64).toNat = 8 * i := by
      rw [BitVec.toNat_umod]; simp [UInt64.toBitVec_ofNat, BitVec.toNat_ofNat]; omega
    rw [BitVec.ushiftRight_eq', hm]
  have hg_zero : ∀ i : Nat, i < 8 →
      (getByte w i = 0 ↔ (w.toBitVec >>> (8 * i)).setWidth 8 = 0#8) :=
    fun i hi => by rw [← UInt8.toBitVec_inj, h_get i hi]; rfl
  unfold swar_has_zero_byte
  simp only [Id.run, pure, Pure.pure,
    hg_zero 0 (by decide), hg_zero 1 (by decide), hg_zero 2 (by decide), hg_zero 3 (by decide),
    hg_zero 4 (by decide), hg_zero 5 (by decide), hg_zero 6 (by decide), hg_zero 7 (by decide),
    show 8 * 0 = 0 from rfl, show 8 * 1 = 8 from rfl, show 8 * 2 = 16 from rfl,
    show 8 * 3 = 24 from rfl, show 8 * 4 = 32 from rfl, show 8 * 5 = 40 from rfl,
    show 8 * 6 = 48 from rfl, show 8 * 7 = 56 from rfl]
  have h0 : ((w - 0x0101010101010101) &&& ~~~w &&& 0x8080808080808080 != 0) =
      ((((w.toBitVec - 0x0101010101010101#64) &&& ~~~w.toBitVec) &&& 0x8080808080808080#64) != 0#64) := rfl
  rw [h0]
  exact swar_has_zero_bv w.toBitVec

private theorem swar_eq_mask_bv (w : BitVec 64) (b : BitVec 8) :
    let x := w ^^^ (0x0101010101010101#64 * b.setWidth 64)
    let m := (~~~(((x &&& 0x7F7F7F7F7F7F7F7F#64) + 0x7F7F7F7F7F7F7F7F#64) ||| x)) &&& 0x8080808080808080#64
    (m &&& ~~~0x8080808080808080#64 = 0#64) ∧
    ((m &&& 0x80#64 ≠ 0#64) ↔ (w >>> 0).setWidth 8 = b) ∧
    ((m &&& 0x8000#64 ≠ 0#64) ↔ (w >>> 8).setWidth 8 = b) ∧
    ((m &&& 0x800000#64 ≠ 0#64) ↔ (w >>> 16).setWidth 8 = b) ∧
    ((m &&& 0x80000000#64 ≠ 0#64) ↔ (w >>> 24).setWidth 8 = b) ∧
    ((m &&& 0x8000000000#64 ≠ 0#64) ↔ (w >>> 32).setWidth 8 = b) ∧
    ((m &&& 0x800000000000#64 ≠ 0#64) ↔ (w >>> 40).setWidth 8 = b) ∧
    ((m &&& 0x80000000000000#64 ≠ 0#64) ↔ (w >>> 48).setWidth 8 = b) ∧
    ((m &&& 0x8000000000000000#64 ≠ 0#64) ↔ (w >>> 56).setWidth 8 = b) := by
  bv_decide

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
  have h_get : ∀ i : Nat, i < 8 →
      (getByte w i).toBitVec = (w.toBitVec >>> (8 * i)).setWidth 8 := by
    intro i hi
    unfold getByte
    change (w >>> UInt64.ofNat (8 * i)).toBitVec.setWidth 8 = (w.toBitVec >>> (8 * i)).setWidth 8
    congr 1
    change w.toBitVec >>> ((UInt64.ofNat (8 * i)).toBitVec % 64) = w.toBitVec >>> (8 * i)
    have hm : ((UInt64.ofNat (8 * i)).toBitVec % 64).toNat = 8 * i := by
      rw [BitVec.toNat_umod]; simp [UInt64.toBitVec_ofNat, BitVec.toNat_ofNat]; omega
    rw [BitVec.ushiftRight_eq', hm]
  have heq_g : ∀ i : Nat, i < 8 → (getByte w i = b ↔ (w.toBitVec >>> (8 * i)).setWidth 8 = b.toBitVec) :=
    fun i hi => by rw [← UInt8.toBitVec_inj, h_get i hi]
  have hmask : (swar_eq_mask w b).toBitVec =
      let x := w.toBitVec ^^^ (0x0101010101010101#64 * b.toBitVec.setWidth 64)
      (~~~(((x &&& 0x7F7F7F7F7F7F7F7F#64) + 0x7F7F7F7F7F7F7F7F#64) ||| x)) &&& 0x8080808080808080#64 := by
    unfold swar_eq_mask; simp only [cast_u8_u64_eq, Id.run, pure, Pure.pure]; rfl
  have hbv := swar_eq_mask_bv w.toBitVec b.toBitVec
  dsimp only at hbv
  rw [← hmask] at hbv
  have hbit : ∀ (m : UInt64) (mb : BitVec 64) (i : Nat) (s : Nat), i < 8 →
      8 * i = s → m.toBitVec = mb →
      (((swar_eq_mask w b).toBitVec &&& mb ≠ 0#64) ↔ (w.toBitVec >>> s).setWidth 8 = b.toBitVec) →
      (((swar_eq_mask w b &&& m) ≠ 0) ↔ getByte w i = b) := by
    intro m mb i s hi hs hm hiff
    rw [heq_g i hi, hs]
    have hlhs : ((swar_eq_mask w b &&& m) ≠ 0) ↔ ((swar_eq_mask w b).toBitVec &&& mb ≠ 0#64) := by
      rw [ne_eq, ne_eq, ← UInt64.toBitVec_inj, UInt64.toBitVec_and, hm]; rfl
    exact hlhs.trans hiff
  refine ⟨UInt64.toBitVec_inj.mp hbv.1,
    hbit 0x80 0x80#64 0 0 (by decide) rfl rfl hbv.2.1,
    hbit 0x8000 0x8000#64 1 8 (by decide) rfl rfl hbv.2.2.1,
    hbit 0x800000 0x800000#64 2 16 (by decide) rfl rfl hbv.2.2.2.1,
    hbit 0x80000000 0x80000000#64 3 24 (by decide) rfl rfl hbv.2.2.2.2.1,
    hbit 0x8000000000 0x8000000000#64 4 32 (by decide) rfl rfl hbv.2.2.2.2.2.1,
    hbit 0x800000000000 0x800000000000#64 5 40 (by decide) rfl rfl hbv.2.2.2.2.2.2.1,
    hbit 0x80000000000000 0x80000000000000#64 6 48 (by decide) rfl rfl hbv.2.2.2.2.2.2.2.1,
    hbit 0x8000000000000000 0x8000000000000000#64 7 56 (by decide) rfl rfl hbv.2.2.2.2.2.2.2.2⟩

private theorem swar_has_byte_bv (w : BitVec 64) (b : BitVec 8) :
    let z := w ^^^ (0x0101010101010101#64 * b.setWidth 64)
    ((((z - 0x0101010101010101#64) &&& ~~~z) &&& 0x8080808080808080#64) != 0#64) = true ↔
      ((w >>> 0).setWidth 8 = b ∨ (w >>> 8).setWidth 8 = b ∨
       (w >>> 16).setWidth 8 = b ∨ (w >>> 24).setWidth 8 = b ∨
       (w >>> 32).setWidth 8 = b ∨ (w >>> 40).setWidth 8 = b ∨
       (w >>> 48).setWidth 8 = b ∨ (w >>> 56).setWidth 8 = b) := by
  bv_decide

/-- `swar_has_byte w b = true` iff at least one of the 8 bytes of `w` equals `b`. -/
theorem swar_has_byte_iff_bytewise (w : UInt64) (b : UInt8) :
    swar_has_byte w b = true ↔
      (getByte w 0 = b ∨ getByte w 1 = b ∨ getByte w 2 = b ∨ getByte w 3 = b ∨
       getByte w 4 = b ∨ getByte w 5 = b ∨ getByte w 6 = b ∨ getByte w 7 = b) := by
  have h_get : ∀ i : Nat, i < 8 →
      (getByte w i).toBitVec = (w.toBitVec >>> (8 * i)).setWidth 8 := by
    intro i hi
    unfold getByte
    change (w >>> UInt64.ofNat (8 * i)).toBitVec.setWidth 8 = (w.toBitVec >>> (8 * i)).setWidth 8
    congr 1
    change w.toBitVec >>> ((UInt64.ofNat (8 * i)).toBitVec % 64) = w.toBitVec >>> (8 * i)
    have hm : ((UInt64.ofNat (8 * i)).toBitVec % 64).toNat = 8 * i := by
      rw [BitVec.toNat_umod]; simp [UInt64.toBitVec_ofNat, BitVec.toNat_ofNat]; omega
    rw [BitVec.ushiftRight_eq', hm]
  have heq_g : ∀ i : Nat, i < 8 → (getByte w i = b ↔ (w.toBitVec >>> (8 * i)).setWidth 8 = b.toBitVec) :=
    fun i hi => by rw [← UInt8.toBitVec_inj, h_get i hi]
  unfold swar_has_byte swar_has_zero_byte
  simp only [cast_u8_u64_eq, Id.run, pure, Pure.pure,
    heq_g 0 (by decide), heq_g 1 (by decide), heq_g 2 (by decide), heq_g 3 (by decide),
    heq_g 4 (by decide), heq_g 5 (by decide), heq_g 6 (by decide), heq_g 7 (by decide),
    show 8 * 0 = 0 from rfl, show 8 * 1 = 8 from rfl, show 8 * 2 = 16 from rfl,
    show 8 * 3 = 24 from rfl, show 8 * 4 = 32 from rfl, show 8 * 5 = 40 from rfl,
    show 8 * 6 = 48 from rfl, show 8 * 7 = 56 from rfl]
  exact swar_has_byte_bv w.toBitVec b.toBitVec

private theorem swar_ctl_or_del_bv (w : BitVec 64) :
    let z := w ^^^ (0x0101010101010101#64 * (0x7F#8).setWidth 64)
    (((((w - 0x2020202020202020#64) &&& ~~~w) &&& 0x8080808080808080#64) != 0#64) ||
     ((((z - 0x0101010101010101#64) &&& ~~~z) &&& 0x8080808080808080#64) != 0#64)) = true ↔
      (((w >>> 0).setWidth 8 < 0x20#8 ∨ (w >>> 0).setWidth 8 = 0x7F#8) ∨
       ((w >>> 8).setWidth 8 < 0x20#8 ∨ (w >>> 8).setWidth 8 = 0x7F#8) ∨
       ((w >>> 16).setWidth 8 < 0x20#8 ∨ (w >>> 16).setWidth 8 = 0x7F#8) ∨
       ((w >>> 24).setWidth 8 < 0x20#8 ∨ (w >>> 24).setWidth 8 = 0x7F#8) ∨
       ((w >>> 32).setWidth 8 < 0x20#8 ∨ (w >>> 32).setWidth 8 = 0x7F#8) ∨
       ((w >>> 40).setWidth 8 < 0x20#8 ∨ (w >>> 40).setWidth 8 = 0x7F#8) ∨
       ((w >>> 48).setWidth 8 < 0x20#8 ∨ (w >>> 48).setWidth 8 = 0x7F#8) ∨
       ((w >>> 56).setWidth 8 < 0x20#8 ∨ (w >>> 56).setWidth 8 = 0x7F#8)) := by
  bv_decide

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
  have h_get : ∀ i : Nat, i < 8 →
      (getByte w i).toBitVec = (w.toBitVec >>> (8 * i)).setWidth 8 := by
    intro i hi
    unfold getByte
    change (w >>> UInt64.ofNat (8 * i)).toBitVec.setWidth 8 = (w.toBitVec >>> (8 * i)).setWidth 8
    congr 1
    change w.toBitVec >>> ((UInt64.ofNat (8 * i)).toBitVec % 64) = w.toBitVec >>> (8 * i)
    have hm : ((UInt64.ofNat (8 * i)).toBitVec % 64).toNat = 8 * i := by
      rw [BitVec.toNat_umod]; simp [UInt64.toBitVec_ofNat, BitVec.toNat_ofNat]; omega
    rw [BitVec.ushiftRight_eq', hm]
  have hg_cond : ∀ i : Nat, i < 8 →
      ((getByte w i < 0x20 ∨ getByte w i = 0x7F) ↔
        ((w.toBitVec >>> (8 * i)).setWidth 8 < 0x20#8 ∨ (w.toBitVec >>> (8 * i)).setWidth 8 = 0x7F#8)) := by
    intro i hi
    rw [UInt8.lt_iff_toBitVec_lt, ← UInt8.toBitVec_inj, h_get i hi]; rfl
  unfold swar_has_ctl_or_del swar_has_byte swar_has_zero_byte
  simp only [cast_u8_u64_eq, Id.run, pure, Pure.pure,
    hg_cond 0 (by decide), hg_cond 1 (by decide), hg_cond 2 (by decide), hg_cond 3 (by decide),
    hg_cond 4 (by decide), hg_cond 5 (by decide), hg_cond 6 (by decide), hg_cond 7 (by decide),
    show 8 * 0 = 0 from rfl, show 8 * 1 = 8 from rfl, show 8 * 2 = 16 from rfl,
    show 8 * 3 = 24 from rfl, show 8 * 4 = 32 from rfl, show 8 * 5 = 40 from rfl,
    show 8 * 6 = 48 from rfl, show 8 * 7 = 56 from rfl]
  exact swar_ctl_or_del_bv w.toBitVec

-- ---------------------------------------------------------------------------
-- Little-Endian / Big-Endian read/write round-trips
-- ---------------------------------------------------------------------------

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
  bv_decide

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
  bv_decide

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
  bv_decide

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
  bv_decide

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
  bv_decide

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
  bv_decide

end WingProofs.WingBitsProps

-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.H2Framing` (translated from goose-wing/http2/framing.goose).
-- Covers RFC 9113 §4.1 (9-byte header parse), §4.2 (frame sizes, mod 6), §6.5.2 (SETTINGS),
-- and padding/priority slice bounds safety.
import Std.Tactic.BVDecide
import WingProofs.Gen.H2Framing

namespace WingProofs.H2FramingProps

open Hiss
open WingProofs.Gen.H2Framing

-- Ground-truth checks (RFC 9113 §4.1, §4.2, §6.5.2).
#guard parse_frame_header #[0x00, 0x00, 0x04, 0x00, 0x01, 0x80, 0x00, 0x00, 0x01] 16384 ==
  .ok ({ length := 4, frame_type := 0, flags := 1, stream_id := 1 }, H2_ERR_NO_ERROR)
#guard parse_frame_header #[0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01] 16384 ==
  .ok ({ length := 16385, frame_type := 0, flags := 0, stream_id := 1 }, H2_ERR_FRAME_SIZE_ERROR)
#guard parse_frame_header #[0x00, 0x00, 0x00] 16384 == .ok ({}, H2_ERR_FRAME_SIZE_ERROR)
#guard is_multiple_of_six 0 == true
#guard is_multiple_of_six 6 == true
#guard is_multiple_of_six 12 == true
#guard is_multiple_of_six 16386 == true
#guard is_multiple_of_six 5 == false
#guard is_multiple_of_six 8 == false
#guard is_multiple_of_six 0xFFFFFFFF == false
#guard validate_settings_parameter H2_SETTING_MAX_FRAME_SIZE 16383 false == H2_ERR_PROTOCOL_ERROR
#guard validate_settings_parameter H2_SETTING_MAX_FRAME_SIZE 16384 false == H2_ERR_NO_ERROR
#guard validate_settings_parameter H2_SETTING_MAX_FRAME_SIZE 16777215 false == H2_ERR_NO_ERROR
#guard validate_settings_parameter H2_SETTING_MAX_FRAME_SIZE 16777216 false == H2_ERR_PROTOCOL_ERROR
#guard validate_settings_parameter H2_SETTING_INITIAL_WINDOW_SIZE 0x7FFFFFFF false == H2_ERR_NO_ERROR
#guard validate_settings_parameter H2_SETTING_INITIAL_WINDOW_SIZE 0x80000000 false == H2_ERR_FLOW_CONTROL_ERROR
#guard validate_settings_parameter H2_SETTING_ENABLE_PUSH 1 true == H2_ERR_PROTOCOL_ERROR
#guard validate_settings_parameter H2_SETTING_ENABLE_PUSH 1 false == H2_ERR_NO_ERROR
#guard extract_padded_frame_payload { flags := H2_FLAG_PADDED, length := 6 }
  #[0x02, 0x64, 0x61, 0x74, 0x00, 0x00] == .ok (#[0x64, 0x61, 0x74], H2_ERR_NO_ERROR)
#guard extract_padded_frame_payload { flags := H2_FLAG_PADDED, length := 2 }
  #[0x02, 0x00] == .ok (#[0x02, 0x00], H2_ERR_PROTOCOL_ERROR)

private theorem int64_toInt_add_ofNat (p : Int64) (k : Nat)
    (hlo : 0 ≤ p.toInt) (hhi : p.toInt + k < 2 ^ 63) :
    (p + Int64.ofNat k).toInt = p.toInt + k := by
  have hk : (Int64.ofNat k).toInt = (k : Int) := int64_toInt_ofNat_lt (by omega)
  have hs64 : (Int64.size : Int) = 2 ^ 64 := rfl
  rw [Int64.toInt_add, hk]
  unfold Int.bmod
  dsimp only
  rw [hs64]
  split <;> omega

private theorem shl_u16_8 (x : UInt16) : Hiss.shl x 8 = x <<< 8 := by
  apply UInt16.eq_of_toBitVec_eq
  change BitVec.ofInt 16 ((x.toNat : Int) * ((2 ^ ((8 : Int).emod (16 : Nat)).toNat : Nat) : Int)) =
    x.toBitVec <<< ((8 : UInt16).toBitVec % 16)
  have hm : ((8 : UInt16).toBitVec % 16).toNat = 8 := by decide
  rw [show ((8 : Int).emod (16 : Nat)).toNat = 8 by decide, ← Int.natCast_mul,
    BitVec.ofInt_natCast, BitVec.shiftLeft_eq', hm]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]

private theorem int64_lt_toInt (a b : Int64) : (a < b) = decide (a.toInt < b.toInt) := by
  simp only [Int64.lt_iff_toInt_lt, decide_eq_true_eq]

private theorem int64_cast_u8_toInt (b : UInt8) : (Hiss.cast b : Int64).toInt = (b.toNat : Int) := by
  have hblt : b.toNat < 2 ^ 63 := by
    have hb : b.toNat < 256 := b.toBitVec.isLt
    omega
  have heq : (Hiss.cast b : Int64) = Int64.ofNat b.toNat := by
    apply Int64.toBitVec_inj.mp
    change BitVec.ofInt 64 (b.toNat : Int) = BitVec.ofNat 64 b.toNat
    rw [BitVec.ofInt_natCast]
  rw [heq, int64_toInt_ofNat_lt hblt]

private theorem add_sat_u32_eq_of_no_ovf (a b : UInt32) (h : a.toNat + b.toNat < 2 ^ 32) :
    add_sat_u32 a b = a + b := by
  have hsum_nat : (a + b).toNat = a.toNat + b.toNat := by
    rw [UInt32.toNat_add, Nat.mod_eq_of_lt h]
  have hbit : ct_lt_u32 (a + b) a = 0 := by
    have hsh : ∀ x : UInt32, Hiss.shr x 31 = x >>> 31 := by
      intro x; rw [shr_u32_nat_eq]; rfl
    simp only [ct_lt_u32, hsh, Id.run, pure, Pure.pure]
    have hsub_msb : ((a + b) - a).toNat < 2 ^ 32 := ((a + b) - a).toBitVec.isLt
    have hdiff_eq : (a + b) - a = b := by
      apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change ((a + b).toBitVec - a.toBitVec).toNat = b.toNat
      rw [BitVec.toNat_sub]
      have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
      have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
      change (2 ^ 32 - a.toNat + (a + b).toNat) % 2 ^ 32 = b.toNat
      rw [hsum_nat, show 2 ^ 32 - a.toNat + (a.toNat + b.toNat) = 2 ^ 32 + b.toNat by omega,
        Nat.add_mod_left, Nat.mod_eq_of_lt hb]
    rw [hdiff_eq]
    have hmsbs : (((~~~(a + b)) &&& a) ||| (((~~~(a + b)) ^^^ a) &&& b)).toNat < 2 ^ 31 := by
      have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
      have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
      have htest : ∀ z : UInt32, z.toNat < 2 ^ 31 ↔ z.toNat.testBit 31 = false := by
        intro z
        have hz : z.toNat < 2 ^ 32 := z.toBitVec.isLt
        rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
      have hor_msb :
          ∀ x y : UInt32, (x ||| y).toNat < 2 ^ 31 ↔ x.toNat < 2 ^ 31 ∧ y.toNat < 2 ^ 31 := by
        intro x y
        rw [htest, htest, htest]
        change ((x.toNat ||| y.toNat).testBit 31 = false) ↔ _
        rw [Nat.testBit_or]
        cases x.toNat.testBit 31 <;> cases y.toNat.testBit 31 <;> simp
      have hnot_msb : ∀ x : UInt32, (~~~x).toNat < 2 ^ 31 ↔ 2 ^ 31 ≤ x.toNat := by
        intro x
        have hx : x.toNat < 2 ^ 32 := x.toBitVec.isLt
        have : (~~~x).toNat = 2 ^ 32 - 1 - x.toNat := by
          change (~~~x.toBitVec).toNat = 2 ^ 32 - 1 - x.toNat
          rw [BitVec.toNat_not]; rfl
        omega
      have hand_msb : ∀ x y : UInt32, (x &&& y).toNat < 2 ^ 31 ↔ x.toNat < 2 ^ 31 ∨ y.toNat < 2 ^ 31 := by
        intro x y
        rw [htest, htest, htest]
        change ((x.toNat &&& y.toNat).testBit 31 = false) ↔ _
        rw [Nat.testBit_and]
        cases x.toNat.testBit 31 <;> cases y.toNat.testBit 31 <;> simp
      have hxor_msb : ∀ x y : UInt32,
          (x ^^^ y).toNat < 2 ^ 31 ↔ (x.toNat < 2 ^ 31 ↔ y.toNat < 2 ^ 31) := by
        intro x y
        rw [htest, htest, htest]
        change ((x.toNat ^^^ y.toNat).testBit 31 = false) ↔ _
        rw [Nat.testBit_xor]
        cases x.toNat.testBit 31 <;> cases y.toNat.testBit 31 <;> simp
      rw [hor_msb, hand_msb, hand_msb, hxor_msb, hnot_msb]
      omega
    have hshr0 : ((((~~~(a + b)) &&& a) ||| (((~~~(a + b)) ^^^ a) &&& b)) >>> 31).toNat = 0 := by
      rw [UInt32.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
      exact Nat.div_eq_of_lt (by simpa using hmsbs)
    apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((((~~~(a + b)) &&& a) ||| (((~~~(a + b)) ^^^ a) &&& b)) >>> 31).toNat &&& 1 = 0
    rw [hshr0]; rfl
  simp [add_sat_u32, sat_mask_u32, hbit, Id.run, pure, Pure.pure]

private theorem fold_mod3 (a m : Nat) (hm : m % 3 = 1) :
    (a % m + a / m) % 3 = a % 3 := by
  have h1 : (m * (a / m) + a % m) % 3 = (a % m + a / m) % 3 := by
    rw [Nat.add_mod, Nat.mul_mod, hm, Nat.one_mul, Nat.mod_mod, Nat.add_comm, ← Nat.add_mod]
  rw [← h1, Nat.div_add_mod]

/-- RFC 9113 §4.2 / §6.5: Branchless `is_multiple_of_six` is exact for every `UInt32`. -/
theorem is_multiple_of_six_spec (len : UInt32) :
    is_multiple_of_six len = (len % 6 == 0) := by
  by_cases heven : (len &&& 1) == 0
  · have hmod2 : len.toNat % 2 = 0 := by
      have h0 : len.toNat &&& 1 = 0 := by
        have := eq_of_beq heven
        exact congrArg UInt32.toNat this
      rwa [Nat.and_one_is_mod] at h0
    let x0 := Hiss.shr len 1
    have hx0_nat : x0.toNat = len.toNat / 2 := by
      simp [x0, shr_u32_nat_eq, UInt32.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
    have hx0_le : x0.toNat ≤ 0x7FFFFFFF := by
      have hlen_lt : len.toNat < 2 ^ 32 := len.toBitVec.isLt
      rw [hx0_nat]; omega
    let x1 := add_sat_u32 (x0 &&& 0xFFFF) (Hiss.shr x0 16)
    have hx1_nat : x1.toNat = x0.toNat % 65536 + x0.toNat / 65536 := by
      have h1a : (x0 &&& 0xFFFF).toNat = x0.toNat % 65536 := by
        change x0.toNat &&& 65535 = x0.toNat % 65536; exact Nat.and_two_pow_sub_one_eq_mod x0.toNat 16
      have h1b : (Hiss.shr x0 16).toNat = x0.toNat / 65536 := by
        simp [shr_u32_nat_eq, UInt32.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
      have hlt : (x0 &&& 0xFFFF).toNat + (Hiss.shr x0 16).toNat < 2 ^ 32 := by
        rw [h1a, h1b]; omega
      simp only [x1]; rw [add_sat_u32_eq_of_no_ovf _ _ hlt, UInt32.toNat_add, Nat.mod_eq_of_lt hlt, h1a, h1b]
    have hx1_le : x1.toNat ≤ 0x17FFE := by omega
    let x2 := add_sat_u32 (x1 &&& 0xFF) (Hiss.shr x1 8)
    have hx2_nat : x2.toNat = x1.toNat % 256 + x1.toNat / 256 := by
      have h2a : (x1 &&& 0xFF).toNat = x1.toNat % 256 := by
        change x1.toNat &&& 255 = x1.toNat % 256; exact Nat.and_two_pow_sub_one_eq_mod x1.toNat 8
      have h2b : (Hiss.shr x1 8).toNat = x1.toNat / 256 := by
        simp [shr_u32_nat_eq, UInt32.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
      have hlt : (x1 &&& 0xFF).toNat + (Hiss.shr x1 8).toNat < 2 ^ 32 := by
        rw [h2a, h2b]; omega
      simp only [x2]; rw [add_sat_u32_eq_of_no_ovf _ _ hlt, UInt32.toNat_add, Nat.mod_eq_of_lt hlt, h2a, h2b]
    have hx2_le : x2.toNat ≤ 0x27D := by omega
    let x3 := add_sat_u32 (x2 &&& 0xF) (Hiss.shr x2 4)
    have hx3_nat : x3.toNat = x2.toNat % 16 + x2.toNat / 16 := by
      have h3a : (x2 &&& 0xF).toNat = x2.toNat % 16 := by
        change x2.toNat &&& 15 = x2.toNat % 16; exact Nat.and_two_pow_sub_one_eq_mod x2.toNat 4
      have h3b : (Hiss.shr x2 4).toNat = x2.toNat / 16 := by
        simp [shr_u32_nat_eq, UInt32.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
      have hlt : (x2 &&& 0xF).toNat + (Hiss.shr x2 4).toNat < 2 ^ 32 := by
        rw [h3a, h3b]; omega
      simp only [x3]; rw [add_sat_u32_eq_of_no_ovf _ _ hlt, UInt32.toNat_add, Nat.mod_eq_of_lt hlt, h3a, h3b]
    have hx3_le : x3.toNat ≤ 0x36 := by omega
    let x4 := add_sat_u32 (x3 &&& 0x3) (Hiss.shr x3 2)
    have hx4_nat : x4.toNat = x3.toNat % 4 + x3.toNat / 4 := by
      have h4a : (x3 &&& 0x3).toNat = x3.toNat % 4 := by
        change x3.toNat &&& 3 = x3.toNat % 4; exact Nat.and_two_pow_sub_one_eq_mod x3.toNat 2
      have h4b : (Hiss.shr x3 2).toNat = x3.toNat / 4 := by
        simp [shr_u32_nat_eq, UInt32.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
      have hlt : (x3 &&& 0x3).toNat + (Hiss.shr x3 2).toNat < 2 ^ 32 := by
        rw [h4a, h4b]; omega
      simp only [x4]; rw [add_sat_u32_eq_of_no_ovf _ _ hlt, UInt32.toNat_add, Nat.mod_eq_of_lt hlt, h4a, h4b]
    have hx4_le : x4.toNat ≤ 0x10 := by omega
    let x5 := add_sat_u32 (x4 &&& 0x3) (Hiss.shr x4 2)
    have hx5_nat : x5.toNat = x4.toNat % 4 + x4.toNat / 4 := by
      have h5a : (x4 &&& 0x3).toNat = x4.toNat % 4 := by
        change x4.toNat &&& 3 = x4.toNat % 4; exact Nat.and_two_pow_sub_one_eq_mod x4.toNat 2
      have h5b : (Hiss.shr x4 2).toNat = x4.toNat / 4 := by
        simp [shr_u32_nat_eq, UInt32.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
      have hlt : (x4 &&& 0x3).toNat + (Hiss.shr x4 2).toNat < 2 ^ 32 := by
        rw [h5a, h5b]; omega
      simp only [x5]; rw [add_sat_u32_eq_of_no_ovf _ _ hlt, UInt32.toNat_add, Nat.mod_eq_of_lt hlt, h5a, h5b]
    have hx5_le : x5.toNat ≤ 6 := by omega
    have hmod_eq : x5.toNat % 3 = x0.toNat % 3 := by
      rw [hx5_nat, fold_mod3 _ 4 rfl,
          hx4_nat, fold_mod3 _ 4 rfl,
          hx3_nat, fold_mod3 _ 16 rfl,
          hx2_nat, fold_mod3 _ 256 rfl,
          hx1_nat, fold_mod3 _ 65536 rfl]
    clear hx1_nat hx2_nat hx3_nat hx4_nat hx5_nat hx0_le hx1_le hx2_le hx3_le hx4_le
    have h3_6 : x5.toNat % 3 = 0 ↔ len.toNat % 6 = 0 := by
      rw [hmod_eq, hx0_nat]; omega
    have hgoal : (((x5 == 0) || (x5 == 3)) || (x5 == 6)) = (len % 6 == 0) := by
      apply Bool.eq_iff_iff.mpr
      simp only [Bool.or_eq_true, beq_iff_eq]
      constructor
      · intro hx5
        have h3 : x5.toNat = 0 ∨ x5.toNat = 3 ∨ x5.toNat = 6 := by
          rcases hx5 with (h | h) | h
          · left; exact congrArg UInt32.toNat h
          · right; left; exact congrArg UInt32.toNat h
          · right; right; exact congrArg UInt32.toNat h
        apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
        change len.toNat % 6 = 0
        exact h3_6.mp (by omega)
      · intro h6
        have h6n : len.toNat % 6 = 0 := congrArg UInt32.toNat h6
        have h3z : x5.toNat % 3 = 0 := h3_6.mpr h6n
        have h5v : x5.toNat = 0 ∨ x5.toNat = 3 ∨ x5.toNat = 6 := by omega
        rcases h5v with h | h | h
        · left; left; apply UInt32.eq_of_toBitVec_eq; exact BitVec.eq_of_toNat_eq h
        · left; right; apply UInt32.eq_of_toBitVec_eq; exact BitVec.eq_of_toNat_eq h
        · right; apply UInt32.eq_of_toBitVec_eq; exact BitVec.eq_of_toNat_eq h
    simp only [is_multiple_of_six, heven, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      Id.run, pure, Pure.pure]
    exact hgoal
  · have hodd : len.toNat % 2 ≠ 0 := by
      intro h0
      have : len &&& 1 = 0 := by
        apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
        change len.toNat &&& 1 = 0; rw [Nat.and_one_is_mod]; exact h0
      exact heven (beq_iff_eq.mpr this)
    have hnot6 : (len % 6 == 0) = false := by
      apply beq_false_of_ne; intro h6
      have h6n : len.toNat % 6 = 0 := congrArg UInt32.toNat h6
      omega
    simp [is_multiple_of_six, heven, hnot6]

theorem h2_read_be_u16_short (s : Array UInt8) (h : s.size < 2) (hsz : s.size < 2 ^ 63) :
    h2_read_be_u16 s = .ok 0 := by
  unfold h2_read_be_u16 Hiss.len
  have hlt : Int64.ofNat s.size < 2 := by
    rw [int64_lt_toInt, decide_eq_true_eq, int64_toInt_ofNat_lt hsz]
    have h2 : (2 : Int64).toInt = 2 := by decide
    omega
  simp [hlt, pure, Except.pure]

theorem h2_read_be_u24_lt_2_24 (s : Array UInt8) (hsz : s.size < 2 ^ 63)
    (v : UInt32) (hv : h2_read_be_u24 s = .ok v) : v < 0x1000000 := by
  unfold h2_read_be_u24 at hv
  by_cases hlen : Hiss.len s < 3
  · simp [hlen, pure, Except.pure] at hv; subst hv; decide
  · simp only [hlen, ↓reduceIte] at hv
    have hge3 : 3 ≤ s.size := by
      have hlen_i : (Hiss.len s).toInt = (s.size : Int) := int64_toInt_ofNat_lt hsz
      have h3 : (3 : Int64).toInt = 3 := by decide
      by_cases hlt3 : s.size < 3
      · exfalso; apply hlen
        exact Int64.lt_iff_toInt_lt.mpr (by omega)
      · omega
    have hnot2 : ¬ (Hiss.len s < 2) := by
      intro hl
      have hl' := Int64.lt_iff_toInt_lt.mp hl
      have hlen_i : (Hiss.len s).toInt = (s.size : Int) := int64_toInt_ofNat_lt hsz
      have h2 : (2 : Int64).toInt = 2 := by decide
      omega
    unfold h2_read_be_u16 at hv
    simp only [hnot2, ↓reduceIte] at hv
    have h0 : (0 : Int64).toInt = 0 := by decide
    have h1 : (1 : Int64).toInt = 1 := by decide
    have h2 : (2 : Int64).toInt = 2 := by decide
    have hget0 : Hiss.get s 0 = .ok s[0] :=
      Hiss.get_of_bounds s 0 (by omega) (by omega)
    have hget1 : Hiss.get s 1 = .ok s[1] :=
      Hiss.get_of_bounds s 1 (by omega) (by omega)
    have hget2 : Hiss.get s 2 = .ok s[2] :=
      Hiss.get_of_bounds s 2 (by omega) (by omega)
    rw [hget0, hget1, hget2] at hv
    simp only [bind, Except.bind, pure, Except.pure, Except.ok.injEq] at hv
    subst hv
    have hb0 : s[0].toNat < 256 := s[0].toBitVec.isLt
    have hb1 : s[1].toNat < 256 := s[1].toBitVec.isLt
    have hb2 : s[2].toNat < 256 := s[2].toBitVec.isLt
    apply UInt32.lt_iff_toNat_lt.mpr
    change (((Hiss.shl (Hiss.cast (((Hiss.shl (Hiss.cast s[0] : UInt16) 8) ||| (Hiss.cast s[1] : UInt16))) : UInt32) 8) |||
      (Hiss.cast s[2] : UInt32)).toNat) < 0x1000000
    simp only [cast_u8_u16_eq, cast_u16_u32_eq, cast_u8_u32_eq, shl_u16_8, shl_u32_nat_eq]
    have hhi16 : ((s[0].toUInt16 <<< 8) ||| s[1].toUInt16).toNat < 2 ^ 16 :=
      ((s[0].toUInt16 <<< 8) ||| s[1].toUInt16).toBitVec.isLt
    have hsh8 : (((s[0].toUInt16 <<< 8) ||| s[1].toUInt16).toUInt32 <<< 8).toNat < 2 ^ 24 := by
      have hm : (8 % 32 : Nat) = 8 := by decide
      rw [UInt32.toNat_shiftLeft]
      change (((s[0].toUInt16 <<< 8) ||| s[1].toUInt16).toNat <<< (8 % 32)) % 2 ^ 32 < 2 ^ 24
      rw [hm, Nat.shiftLeft_eq]
      exact Nat.lt_of_le_of_lt (Nat.mod_le _ _) (by omega)
    have hb2_32 : s[2].toUInt32.toNat < 2 ^ 24 := by
      change s[2].toNat < 2 ^ 24; omega
    exact Nat.or_lt_two_pow hsh8 hb2_32

theorem parse_frame_header_short (buf : Array UInt8) (max_sz : UInt32)
    (h : buf.size < 9) (hsz : buf.size < 2 ^ 63) :
    parse_frame_header buf max_sz = .ok ({}, H2_ERR_FRAME_SIZE_ERROR) := by
  unfold parse_frame_header Hiss.len
  have hnot : ¬ (Int64.ofNat buf.size >= 9) := by
    intro hge
    have : (9 : Int64).toInt ≤ (Int64.ofNat buf.size).toInt := Int64.le_iff_toInt_le.mp hge
    rw [int64_toInt_ofNat_lt hsz] at this
    have h9 : (9 : Int64).toInt = 9 := by decide
    omega
  simp [hnot, pure, Except.pure]

/-- RFC 9113 §4.1: `parse_frame_header` never aborts on valid array sizes, masks R-bit,
and bounds length to 24 bits. -/
theorem parse_frame_header_bounds_safe (buf : Array UInt8) (max_sz : UInt32)
    (hsz : buf.size < 2 ^ 63) :
    (∃ hdr err, parse_frame_header buf max_sz = .ok (hdr, err) ∧
      hdr.length < 0x1000000 ∧ hdr.stream_id < 0x80000000 ∧
      (err = H2_ERR_NO_ERROR ↔ hdr.length ≤ max_sz)) ∨
    (buf.size < 9 ∧ parse_frame_header buf max_sz = .ok ({}, H2_ERR_FRAME_SIZE_ERROR)) := by
  by_cases h9 : buf.size < 9
  · right; exact ⟨h9, parse_frame_header_short buf max_sz h9 hsz⟩
  · left
    have hlen : (Hiss.len buf).toInt = (buf.size : Int) := int64_toInt_ofNat_lt hsz
    have hge9 : Hiss.len buf >= 9 := by
      change (9 : Int64) ≤ Hiss.len buf
      have h9v : (9 : Int64).toInt = 9 := by decide
      exact Int64.le_iff_toInt_le.mpr (by omega)
    have hs5 : Hiss.slice buf 5 (Hiss.len buf) = .ok (buf.extract 5 buf.size) := by
      have h5 : (5 : Int64).toInt = 5 := by decide
      have := Hiss.slice_of_bounds buf 5 (Hiss.len buf) (by omega) (by omega) (by omega)
      simpa [hlen] using this
    have hsub_sz : (buf.extract 5 buf.size).size = buf.size - 5 := by simp [Array.size_extract]
    have h0 : (0 : Int64).toInt = 0 := by decide
    have h1 : (1 : Int64).toInt = 1 := by decide
    have h2 : (2 : Int64).toInt = 2 := by decide
    have h3 : (3 : Int64).toInt = 3 := by decide
    have h4 : (4 : Int64).toInt = 4 := by decide
    have hsub_ge4 : 4 ≤ (buf.extract 5 buf.size).size := by omega
    have hsub_lt : (buf.extract 5 buf.size).size < 2 ^ 63 := by omega
    have hsub_len : (Hiss.len (buf.extract 5 buf.size)).toInt = ((buf.extract 5 buf.size).size : Int) :=
      int64_toInt_ofNat_lt hsub_lt
    have hs2 : Hiss.slice (buf.extract 5 buf.size) 2 (Hiss.len (buf.extract 5 buf.size)) =
        .ok ((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size) := by
      have hsub_ge2 : (2 : Int64).toInt ≤ (Hiss.len (buf.extract 5 buf.size)).toInt := by omega
      have h02 : (0 : Int64).toInt ≤ (2 : Int64).toInt := by omega
      have hle_s : (Hiss.len (buf.extract 5 buf.size)).toInt.toNat ≤ (buf.extract 5 buf.size).size := by
        rw [hsub_len, Int.toNat_natCast]; exact Nat.le_refl _
      have := Hiss.slice_of_bounds (buf.extract 5 buf.size) 2 (Hiss.len (buf.extract 5 buf.size))
        h02 hsub_ge2 hle_s
      have h2n : (2 : Int64).toInt.toNat = 2 := by decide
      have heq_e : (Hiss.len (buf.extract 5 buf.size)).toInt.toNat = (buf.extract 5 buf.size).size := by
        rw [hsub_len]; exact Int.toNat_natCast _
      rw [h2n, heq_e] at this
      exact this
    have h1s : (buf.extract 5 buf.size).size = buf.size - 5 := by
      rw [Array.size_extract, Nat.min_eq_left (Nat.le_refl _)]
    have hsub2_sz : ((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size).size ≥ 2 := by
      rw [Array.size_extract, Nat.min_self, h1s]; omega
    have hbuf_sz_lt : buf.size < 2 ^ 63 := hsz
    have hs5_len : (Hiss.len (buf.extract 5 buf.size)).toInt = ((buf.size - 5 : Nat) : Int) := by
      rw [hsub_len, h1s]
    have hs2_len : (Hiss.len ((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size)).toInt =
        (((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size).size : Int) :=
      int64_toInt_ofNat_lt (by rw [Array.size_extract, Nat.min_self, h1s]; omega)
    have hn3 : ¬ (Hiss.len buf < 3) := fun hl => by
      have hl' := Int64.lt_iff_toInt_lt.mp hl; omega
    have hn2 : ¬ (Hiss.len buf < 2) := fun hl => by
      have hl' := Int64.lt_iff_toInt_lt.mp hl; omega
    have hn4 : ¬ (Hiss.len (buf.extract 5 buf.size) < 4) := fun hl => by
      have hl' := Int64.lt_iff_toInt_lt.mp hl; omega
    have hsn2 : ¬ (Hiss.len (buf.extract 5 buf.size) < 2) := fun hl => by
      have hl' := Int64.lt_iff_toInt_lt.mp hl; omega
    have hs2n2 : ¬ (Hiss.len ((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size) < 2) := fun hl => by
      have hl' := Int64.lt_iff_toInt_lt.mp hl; omega
    have hge9_b : decide (Hiss.len buf >= 9) = true := decide_eq_true hge9
    unfold parse_frame_header h2_read_be_u24 h2_read_be_u32 h2_read_be_u16
    dsimp only [bind, Except.bind]
    rw [if_neg (by rw [hge9_b]; decide)]
    rw [if_neg hn3, if_neg hn2]
    have hg0 := Hiss.get_of_bounds buf 0 (by omega) (by omega)
    have hg1 := Hiss.get_of_bounds buf 1 (by omega) (by omega)
    have hg2 := Hiss.get_of_bounds buf 2 (by omega) (by omega)
    have hg3 := Hiss.get_of_bounds buf 3 (by omega) (by omega)
    have hg4 := Hiss.get_of_bounds buf 4 (by omega) (by omega)
    have hgs0 := Hiss.get_of_bounds (buf.extract 5 buf.size) 0 (by omega) (by omega)
    have hgs1 := Hiss.get_of_bounds (buf.extract 5 buf.size) 1 (by omega) (by omega)
    have hgs20 := Hiss.get_of_bounds ((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size) 0 (by omega) (by omega)
    have hgs21 := Hiss.get_of_bounds ((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size) 1 (by omega) (by omega)
    rw [hg0, hg1, hg2, hg3, hg4, hs5]
    dsimp only
    rw [if_neg hn4, if_neg hsn2, hgs0, hgs1, hs2]
    dsimp only
    rw [if_neg hs2n2, hgs20, hgs21]
    dsimp only [pure, Except.pure]
    have h0n : (0 : Int64).toInt.toNat = 0 := by decide
    have h1n : (1 : Int64).toInt.toNat = 1 := by decide
    have h2n : (2 : Int64).toInt.toNat = 2 := by decide
    have h3n : (3 : Int64).toInt.toNat = 3 := by decide
    have h4n : (4 : Int64).toInt.toNat = 4 := by decide
    simp only [h0n, h1n, h2n, h3n, h4n]
    let raw_len := (Hiss.shl (Hiss.cast ((Hiss.shl (Hiss.cast buf[0] : UInt16) 8) ||| (Hiss.cast buf[1] : UInt16)) : UInt32) 8) ||| (Hiss.cast buf[2] : UInt32)
    let raw_sid := ((Hiss.shl (Hiss.cast ((Hiss.shl (Hiss.cast (buf.extract 5 buf.size)[0] : UInt16) 8) ||| (Hiss.cast (buf.extract 5 buf.size)[1] : UInt16)) : UInt32) 16) |||
      (Hiss.cast ((Hiss.shl (Hiss.cast ((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size)[0] : UInt16) 8) ||| (Hiss.cast ((buf.extract 5 buf.size).extract 2 (buf.extract 5 buf.size).size)[1] : UInt16)) : UInt32)) &&& 0x7FFFFFFF
    refine ⟨{ length := raw_len, frame_type := buf[3], flags := buf[4], stream_id := raw_sid },
      if raw_len > max_sz then H2_ERR_FRAME_SIZE_ERROR else H2_ERR_NO_ERROR, ?_, ?_, ?_, ?_⟩
    · split
      · rename_i hgt
        simp only [raw_len, raw_sid, hgt, ↓reduceIte]
      · rename_i hngt
        simp only [raw_len, raw_sid, hngt, ↓reduceIte]
    · have hb0 : buf[0].toNat < 256 := buf[0].toBitVec.isLt
      have hb1 : buf[1].toNat < 256 := buf[1].toBitVec.isLt
      have hb2 : buf[2].toNat < 256 := buf[2].toBitVec.isLt
      apply UInt32.lt_iff_toNat_lt.mpr
      change (((Hiss.shl (Hiss.cast ((Hiss.shl (Hiss.cast buf[0] : UInt16) 8) ||| (Hiss.cast buf[1] : UInt16)) : UInt32) 8) |||
        (Hiss.cast buf[2] : UInt32)).toNat) < 0x1000000
      simp only [cast_u8_u16_eq, cast_u16_u32_eq, cast_u8_u32_eq, shl_u16_8, shl_u32_nat_eq]
      have hhi16 : ((buf[0].toUInt16 <<< 8) ||| buf[1].toUInt16).toNat < 2 ^ 16 :=
        ((buf[0].toUInt16 <<< 8) ||| buf[1].toUInt16).toBitVec.isLt
      have hsh8 : (((buf[0].toUInt16 <<< 8) ||| buf[1].toUInt16).toUInt32 <<< 8).toNat < 2 ^ 24 := by
        have hm : (8 % 32 : Nat) = 8 := by decide
        rw [UInt32.toNat_shiftLeft]
        change (((buf[0].toUInt16 <<< 8) ||| buf[1].toUInt16).toNat <<< (8 % 32)) % 2 ^ 32 < 2 ^ 24
        rw [hm, Nat.shiftLeft_eq]
        exact Nat.lt_of_le_of_lt (Nat.mod_le _ _) (by omega)
      have hb2_32 : buf[2].toUInt32.toNat < 2 ^ 24 := by
        change buf[2].toNat < 2 ^ 24; omega
      exact Nat.or_lt_two_pow hsh8 hb2_32
    · rw [UInt32.lt_iff_toNat_lt]
      change (_ &&& 0x7FFFFFFF) < 0x80000000
      rw [Nat.and_two_pow_sub_one_eq_mod _ 31]
      exact Nat.mod_lt _ (by decide)
    · split
      · rename_i hgt
        simp only [H2_ERR_FRAME_SIZE_ERROR, H2_ERR_NO_ERROR]
        exact ⟨fun h => absurd h (by decide), fun hle => by
          have h1 := UInt32.lt_iff_toNat_lt.mp hgt
          have h2 := UInt32.le_iff_toNat_le.mp hle
          omega⟩
      · rename_i hngt
        simp only [H2_ERR_NO_ERROR]
        exact ⟨fun _ => UInt32.le_iff_toNat_le.mpr (by
          have h1 : ¬ (max_sz.toNat < raw_len.toNat) :=
            fun hh => hngt (UInt32.lt_iff_toNat_lt.mpr hh)
          omega), fun _ => trivial⟩

/-- RFC 9113 §6.5.2 (CVE-2026-33814): `MAX_FRAME_SIZE` must lie in `[16384, 16777215]`. -/
theorem validate_settings_max_frame_size (val : UInt32) (rc : Bool) :
    validate_settings_parameter H2_SETTING_MAX_FRAME_SIZE val rc = H2_ERR_NO_ERROR ↔
    (16384 ≤ val ∧ val ≤ 16777215) := by
  simp only [validate_settings_parameter, H2_SETTING_MAX_FRAME_SIZE, H2_SETTING_ENABLE_PUSH,
    H2_SETTING_INITIAL_WINDOW_SIZE, H2_SETTING_ENABLE_CONNECT_PROTO, H2_SETTING_NO_RFC7540_PRIORITIES,
    H2_ERR_PROTOCOL_ERROR, H2_ERR_FLOW_CONTROL_ERROR, H2_ERR_NO_ERROR, Id.run, pure, Pure.pure]
  by_cases h1 : val < 16384 <;> by_cases h2 : val > 16777215 <;>
    simp_all [UInt32.le_iff_toNat_le, UInt32.lt_iff_toNat_lt] <;> omega

/-- RFC 9113 §6.5.2: `INITIAL_WINDOW_SIZE > 2^31 - 1` yields `FLOW_CONTROL_ERROR`. -/
theorem validate_settings_initial_window_size (val : UInt32) (rc : Bool) :
    validate_settings_parameter H2_SETTING_INITIAL_WINDOW_SIZE val rc = H2_ERR_FLOW_CONTROL_ERROR ↔
    val > 0x7FFFFFFF := by
  simp only [validate_settings_parameter, H2_SETTING_MAX_FRAME_SIZE, H2_SETTING_ENABLE_PUSH,
    H2_SETTING_INITIAL_WINDOW_SIZE, H2_SETTING_ENABLE_CONNECT_PROTO, H2_SETTING_NO_RFC7540_PRIORITIES,
    H2_ERR_PROTOCOL_ERROR, H2_ERR_FLOW_CONTROL_ERROR, H2_ERR_NO_ERROR, Id.run, pure, Pure.pure]
  by_cases hgt : val > 0x7FFFFFFF <;> simp [hgt]

/-- RFC 9113 §6.5.2: Clients reject `ENABLE_PUSH != 0` with `PROTOCOL_ERROR`. -/
theorem validate_settings_enable_push_client (val : UInt32) :
    validate_settings_parameter H2_SETTING_ENABLE_PUSH val true = H2_ERR_NO_ERROR ↔ val = 0 := by
  simp only [validate_settings_parameter, H2_SETTING_MAX_FRAME_SIZE, H2_SETTING_ENABLE_PUSH,
    H2_SETTING_INITIAL_WINDOW_SIZE, H2_SETTING_ENABLE_CONNECT_PROTO, H2_SETTING_NO_RFC7540_PRIORITIES,
    H2_ERR_PROTOCOL_ERROR, H2_ERR_FLOW_CONTROL_ERROR, H2_ERR_NO_ERROR, Id.run, pure, Pure.pure]
  by_cases h0 : val = 0 <;> simp [h0]

/-- RFC 9113 §6.5.2: Servers accept only `ENABLE_PUSH ∈ {0, 1}`. -/
theorem validate_settings_enable_push_server (val : UInt32) :
    validate_settings_parameter H2_SETTING_ENABLE_PUSH val false = H2_ERR_NO_ERROR ↔
    (val = 0 ∨ val = 1) := by
  simp only [validate_settings_parameter, H2_SETTING_MAX_FRAME_SIZE, H2_SETTING_ENABLE_PUSH,
    H2_SETTING_INITIAL_WINDOW_SIZE, H2_SETTING_ENABLE_CONNECT_PROTO, H2_SETTING_NO_RFC7540_PRIORITIES,
    H2_ERR_PROTOCOL_ERROR, H2_ERR_FLOW_CONTROL_ERROR, H2_ERR_NO_ERROR, Id.run, pure, Pure.pure]
  by_cases h0 : val = 0 <;> by_cases h1 : val = 1 <;> simp [h0, h1]

/-- RFC 8441 §3: `ENABLE_CONNECT_PROTOCOL` accepts only `0` or `1` regardless of endpoint role. -/
theorem validate_settings_connect_proto (val : UInt32) (rc : Bool) :
    validate_settings_parameter H2_SETTING_ENABLE_CONNECT_PROTO val rc = H2_ERR_NO_ERROR ↔
    (val = 0 ∨ val = 1) := by
  simp only [validate_settings_parameter, H2_SETTING_MAX_FRAME_SIZE, H2_SETTING_ENABLE_PUSH,
    H2_SETTING_INITIAL_WINDOW_SIZE, H2_SETTING_ENABLE_CONNECT_PROTO, H2_SETTING_NO_RFC7540_PRIORITIES,
    H2_ERR_PROTOCOL_ERROR, H2_ERR_FLOW_CONTROL_ERROR, H2_ERR_NO_ERROR, Id.run, pure, Pure.pure]
  by_cases h0 : val = 0 <;> by_cases h1 : val = 1 <;> simp [h0, h1]

/-- RFC 9218 §5.1: `NO_RFC7540_PRIORITIES` accepts only `0` or `1`. -/
theorem validate_settings_no_rfc7540_prio (val : UInt32) (rc : Bool) :
    validate_settings_parameter H2_SETTING_NO_RFC7540_PRIORITIES val rc = H2_ERR_NO_ERROR ↔
    (val = 0 ∨ val = 1) := by
  simp only [validate_settings_parameter, H2_SETTING_MAX_FRAME_SIZE, H2_SETTING_ENABLE_PUSH,
    H2_SETTING_INITIAL_WINDOW_SIZE, H2_SETTING_ENABLE_CONNECT_PROTO, H2_SETTING_NO_RFC7540_PRIORITIES,
    H2_ERR_PROTOCOL_ERROR, H2_ERR_FLOW_CONTROL_ERROR, H2_ERR_NO_ERROR, Id.run, pure, Pure.pure]
  by_cases h0 : val = 0 <;> by_cases h1 : val = 1 <;> simp [h0, h1]

theorem validate_frame_header_rules_too_big (hdr : FrameHeader) (max_sz : UInt32)
    (h : hdr.length > max_sz) :
    validate_frame_header_rules hdr max_sz = H2_ERR_FRAME_SIZE_ERROR := by
  have hn : ¬ (hdr.length <= max_sz) := by
    intro hle
    have := UInt32.le_iff_toNat_le.mp hle
    have := UInt32.lt_iff_toNat_lt.mp h
    omega
  simp [validate_frame_header_rules, hn]

theorem validate_settings_ack_length (hdr : FrameHeader)
    (hft : hdr.frame_type = H2_FRAME_SETTINGS) (hack : (hdr.flags &&& H2_FLAG_ACK) ≠ 0) :
    validate_fixed_frame_length hdr = H2_ERR_NO_ERROR ↔ hdr.length = 0 := by
  have hne : ((hdr.flags &&& H2_FLAG_ACK) != 0) = true := bne_iff_ne.mpr hack
  simp [validate_fixed_frame_length, hft, hne, H2_ERR_NO_ERROR, H2_ERR_FRAME_SIZE_ERROR]

theorem validate_settings_non_ack_mod6 (hdr : FrameHeader)
    (hft : hdr.frame_type = H2_FRAME_SETTINGS) (hack : (hdr.flags &&& H2_FLAG_ACK) = 0) :
    validate_fixed_frame_length hdr = H2_ERR_NO_ERROR ↔ hdr.length % 6 = 0 := by
  have heq : ((hdr.flags &&& H2_FLAG_ACK) != 0) = false := by simp [hack]
  simp [validate_fixed_frame_length, hft, heq, is_multiple_of_six_spec,
    H2_ERR_NO_ERROR, H2_ERR_FRAME_SIZE_ERROR]

theorem min_variable_frame_length_le_8 (hdr : FrameHeader) :
    min_variable_frame_length hdr ≤ 8 := by
  unfold min_variable_frame_length
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : hdr.frame_type = H2_FRAME_GOAWAY
  · simp [h1]
  by_cases h2 : hdr.frame_type = H2_FRAME_PRIORITY_UPDATE
  · simp [h1, h2]; decide
  by_cases h3 : hdr.frame_type = H2_FRAME_ALTSVC
  · simp [h1, h2, h3]; decide
  by_cases h4 : hdr.frame_type = H2_FRAME_PUSH_PROMISE
  · simp only [h1, h2, h3, h4, beq_self_eq_true, ↓reduceIte, beq_iff_eq]
    cases (hdr.flags &&& H2_FLAG_PADDED) != 0 <;> decide
  by_cases h5 : hdr.frame_type = H2_FRAME_DATA
  · simp only [h1, h2, h3, h4, h5, beq_self_eq_true, ↓reduceIte, beq_iff_eq]
    cases (hdr.flags &&& H2_FLAG_PADDED) != 0 <;> decide
  by_cases h6 : hdr.frame_type = H2_FRAME_HEADERS
  · simp only [h1, h2, h3, h4, h5, h6, beq_self_eq_true, ↓reduceIte, beq_iff_eq]
    cases (hdr.flags &&& H2_FLAG_PADDED) != 0 <;>
    cases (hdr.flags &&& H2_FLAG_PRIORITY) != 0 <;> decide
  · simp only [h1, h2, h3, h4, h5, h6, beq_iff_eq, ↓reduceIte]
    decide

theorem extract_padded_unflagged (hdr : FrameHeader) (payload : Array UInt8)
    (h : (hdr.flags &&& H2_FLAG_PADDED) = 0) :
    extract_padded_frame_payload hdr payload = .ok (payload, H2_ERR_NO_ERROR) := by
  simp [extract_padded_frame_payload, h, pure, Except.pure]

/-- RFC 9113 §6.1: `extract_padded_frame_payload` never aborts and never returns a larger slice. -/
theorem extract_padded_bounds_safe (hdr : FrameHeader) (payload : Array UInt8)
    (hsz : payload.size < 2 ^ 63) :
    ∃ out err, extract_padded_frame_payload hdr payload = .ok (out, err) ∧ out.size ≤ payload.size := by
  unfold extract_padded_frame_payload
  by_cases hp : (hdr.flags &&& H2_FLAG_PADDED) = 0
  · exact ⟨payload, H2_ERR_NO_ERROR, by simp [hp, pure, Except.pure], Nat.le_refl _⟩
  · simp only [hp, beq_iff_eq, ↓reduceIte]
    have hlen : (Hiss.len payload).toInt = (payload.size : Int) := int64_toInt_ofNat_lt hsz
    by_cases h1 : payload.size < 1
    · have hlt : ¬ (Hiss.len payload >= 1) := by
        intro hg; have := Int64.le_iff_toInt_le.mp hg
        have h1v : (1 : Int64).toInt = 1 := by decide
        omega
      exact ⟨payload, H2_ERR_FRAME_SIZE_ERROR, by simp [hlt, pure, Except.pure], Nat.le_refl _⟩
    · have hge1 : Hiss.len payload >= 1 := by
        change (1 : Int64) ≤ Hiss.len payload
        have h1v : (1 : Int64).toInt = 1 := by decide
        exact Int64.le_iff_toInt_le.mpr (by omega)
      have hge1_b : decide (Hiss.len payload >= 1) = true := decide_eq_true hge1
      simp only [hge1_b, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      have h0v : (0 : Int64).toInt = 0 := by decide
      have hget0 : Hiss.get payload 0 = .ok payload[0] :=
        Hiss.get_of_bounds payload 0 (by omega) (by omega)
      dsimp only [bind, Except.bind]
      rw [hget0]
      dsimp only
      let pad := payload[0].toNat
      have hpad_le : pad ≤ 255 := by
        have hp_lt : payload[0].toNat < 256 := payload[0].toBitVec.isLt
        change payload[0].toNat ≤ 255; omega
      have h1v : (1 : Int64).toInt = 1 := by decide
      have hpad_i : (Hiss.cast payload[0] : Int64).toInt = (pad : Int) := int64_cast_u8_toInt payload[0]
      have h1p : ((1 : Int64) + (Hiss.cast payload[0] : Int64)).toInt = 1 + (pad : Int) := by
        have := int64_toInt_add_ofNat (Hiss.cast payload[0] : Int64) 1 (by omega) (by omega)
        rw [Int64.add_comm] at this
        have h1e : Int64.ofNat 1 = (1 : Int64) := rfl
        rw [h1e] at this
        omega
      by_cases hfits : 1 + pad ≤ payload.size
      · have hle : (1 : Int64) + (Hiss.cast payload[0] : Int64) ≤ Hiss.len payload :=
          Int64.le_iff_toInt_le.mpr (by omega)
        have hle_b : decide ((1 : Int64) + (Hiss.cast payload[0] : Int64) ≤ Hiss.len payload) = true :=
          decide_eq_true hle
        have heff_i : (Hiss.len payload - (Hiss.cast payload[0] : Int64)).toInt = (payload.size : Int) - pad := by
          have hs64 : (Int64.size : Int) = 2 ^ 64 := rfl
          rw [Int64.toInt_sub, hlen, hpad_i]; unfold Int.bmod
          dsimp only; rw [hs64]; split <;> omega
        have heff_ge : Hiss.len payload - (Hiss.cast payload[0] : Int64) >= 1 := by
          change (1 : Int64) ≤ _
          exact Int64.le_iff_toInt_le.mpr (by omega)
        have heff_le : Hiss.len payload - (Hiss.cast payload[0] : Int64) <= Hiss.len payload := by
          change _ ≤ _; exact Int64.le_iff_toInt_le.mpr (by omega)
        have hsl := Hiss.slice_of_bounds payload 1 (Hiss.len payload - (Hiss.cast payload[0] : Int64))
          (by omega) (by omega) (by omega)
        refine ⟨payload.extract 1 (Hiss.len payload - (Hiss.cast payload[0] : Int64)).toInt.toNat,
          H2_ERR_NO_ERROR, ?_, by rw [Array.size_extract]; omega⟩
        rw [if_neg (by rw [hle_b]; decide)]
        have hheff_g : decide (Hiss.len payload - (Hiss.cast payload[0] : Int64) >= 1) = true := decide_eq_true heff_ge
        have hheff_l : decide (Hiss.len payload - (Hiss.cast payload[0] : Int64) <= Hiss.len payload) = true := decide_eq_true heff_le
        rw [if_neg (by simp only [hheff_g, hheff_l, Bool.and_self, Bool.not_true, Bool.false_eq_true, not_false_eq_true])]
        rw [hsl]
        rfl
      · have hnle : ¬ ((1 : Int64) + (Hiss.cast payload[0] : Int64) <= Hiss.len payload) := by
          intro hh; have := Int64.le_iff_toInt_le.mp hh; omega
        refine ⟨payload, H2_ERR_PROTOCOL_ERROR, ?_, Nat.le_refl _⟩
        rw [if_pos (by simp [hnle])]
        rfl

theorem extract_headers_unflagged (hdr : FrameHeader) (payload : Array UInt8) (nr : Bool)
    (hp : (hdr.flags &&& H2_FLAG_PADDED) = 0) (hpr : (hdr.flags &&& H2_FLAG_PRIORITY) = 0)
    (hsz : payload.size < 2 ^ 63) :
    extract_headers_frame_payload hdr payload nr = .ok (payload, H2_ERR_NO_ERROR) := by
  have hge0 : Hiss.len payload >= 0 := by
    change (0 : Int64) ≤ Hiss.len payload
    have hz : (0 : Int64).toInt = 0 := by decide
    have hlen : (Hiss.len payload).toInt = (payload.size : Int) := int64_toInt_ofNat_lt hsz
    exact Int64.le_iff_toInt_le.mpr (by omega)
  simp [extract_headers_frame_payload, hp, hpr, hge0, pure, Except.pure]

end WingProofs.H2FramingProps

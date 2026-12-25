-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.H3Quic` (translated from goose-wing/rfc/h3_quic.goose).
-- Covers RFC 9000 §16 varint decoding and RFC 9114 §7.2 / §7.2.8 frame placement and GREASE.
import WingProofs.Gen.H3Quic

namespace WingProofs.H3QuicProps

open Hiss
open WingProofs.Gen.H3Quic

-- ---- Concrete RFC 9000 §A.1 & RFC 9114 §7.2 ground-truth checks ----

#guard quic_varint_len 0x25 == 1
#guard quic_varint_len 0x40 == 2
#guard quic_varint_len 0x9d == 4
#guard quic_varint_len 0xc2 == 8
#guard decode_varint #[0x25] 0 == .ok (37, 1, true)
#guard decode_varint #[0x40, 0x25] 0 == .ok (37, 2, true)
#guard decode_varint #[0x7b, 0xbd] 0 == .ok (15293, 2, true)
#guard decode_varint #[0x9d, 0x7f, 0x3e, 0x7d] 0 == .ok (494878333, 4, true)
#guard decode_varint #[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c] 0 == .ok (151288809941952652, 8, true)
#guard decode_varint #[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff] 0 == .ok (QUIC_VARINT_MAX, 8, true)
#guard decode_varint #[0x40] 0 == .ok (0, 0, false)
#guard decode_varint #[0x80, 0x01, 0x02] 0 == .ok (0, 0, false)
#guard decode_varint #[0xc0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06] 0 == .ok (0, 0, false)
#guard decode_varint #[] 0 == .ok (0, 0, false)
#guard is_h3_grease_frame 0x21 == .ok true
#guard is_h3_grease_frame 0x40 == .ok true
#guard is_h3_grease_frame (0x1F * 5 + 0x21) == .ok true
#guard is_h3_grease_frame 0x20 == .ok false
#guard is_h3_grease_frame 0x22 == .ok false
#guard is_h3_grease_frame (QUIC_VARINT_MAX + 1) == .ok false
#guard is_allowed_on_control_stream H3_FRAME_SETTINGS == true
#guard is_allowed_on_control_stream H3_FRAME_DATA == false
#guard is_allowed_on_request_stream H3_FRAME_DATA == true
#guard is_allowed_on_request_stream H3_FRAME_SETTINGS == false
#guard is_allowed_on_request_stream H3_FRAME_PRIORITY_UPDATE_REQUEST == false
#guard is_h2_reserved_frame_in_h3 0x02 == true
#guard is_h2_reserved_frame_in_h3 0x06 == true
#guard is_h2_reserved_setting_in_h3 0x00 == true
#guard is_h2_reserved_setting_in_h3 0x01 == false

-- ---- Local bit-vector & Int64 helpers (reusing `Hiss.Prelude` where available) ----

private theorem cast_u64_i64_of_lt (x : UInt64) (h : x.toNat < 2 ^ 63) :
    (Hiss.cast x : Int64).toInt = (x.toNat : Int) := by
  have heq : (Hiss.cast x : Int64) = Int64.ofNat x.toNat := by
    apply Int64.toBitVec_inj.mp
    change BitVec.ofInt 64 (x.toNat : Int) = BitVec.ofNat 64 x.toNat
    exact BitVec.ofInt_natCast 64 x.toNat
  rw [heq]
  exact int64_toInt_ofNat_lt h

private theorem cast_i64_u64_of_nonneg (x : Int64) (h : 0 ≤ x.toInt) :
    (Hiss.cast x : UInt64).toNat = x.toInt.toNat := by
  have hlt : x.toInt < 2 ^ 63 := int64_toInt_lt x
  have heq : (Hiss.cast x : UInt64) = UInt64.ofNat x.toInt.toNat := by
    apply UInt64.eq_of_toBitVec_eq
    change BitVec.ofInt 64 x.toInt = BitVec.ofNat 64 x.toInt.toNat
    have hx : x.toInt = (x.toInt.toNat : Int) := by omega
    rw [hx]
    exact BitVec.ofInt_natCast 64 x.toInt.toNat
  rw [heq, UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]

private theorem emod_u64_ok (a b : UInt64) (hb : b ≠ 0) :
    Hiss.emod a b = .ok (a % b) := by
  unfold Hiss.emod
  have hbn : (b.toNat : Int) ≠ 0 := by
    intro hz
    apply hb
    apply UInt64.eq_of_toBitVec_eq
    apply BitVec.eq_of_toNat_eq
    exact Int.ofNat_eq_zero.mp hz
  simp only [goose_int_toInt_u64, beq_iff_eq, hbn, ↓reduceIte]
  congr 1
  apply UInt64.eq_of_toBitVec_eq
  change BitVec.ofInt 64 ((a.toNat : Int).emod (b.toNat : Int)) = a.toBitVec % b.toBitVec
  rw [show (a.toNat : Int).emod (b.toNat : Int) = ((a.toNat % b.toNat : Nat) : Int) from rfl,
      BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  have hlt : a.toNat % b.toNat < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.mod_le _ _) a.toBitVec.isLt
  simp [BitVec.toNat_ofNat, BitVec.toNat_umod, Nat.mod_eq_of_lt hlt]

-- ---- `quic_varint_len` (RFC 9000 §16) ----

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private theorem nat_or_lt_two_pow (a b k : Nat) (ha : a < 2 ^ k) (hb : b < 2 ^ k) :
    a ||| b < 2 ^ k := by
  have hmod : (a ||| b) % 2 ^ k = a ||| b := by
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_mod_two_pow]
    by_cases hi : i < k
    · simp [hi]
    · have hle : k ≤ i := by omega
      rw [Nat.testBit_or,
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le ha (Nat.pow_le_pow_right (by omega) hle)),
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by omega) hle))]
      simp [hi]
  rw [← hmod]; exact Nat.mod_lt _ (Nat.two_pow_pos k)

private theorem u64_shl8_or_u8_lt (a : UInt64) (b : UInt8) (k : Nat) (hk : k ≤ 56)
    (ha : a.toNat < 2 ^ k) :
    ((a <<< (8 : UInt64)) ||| UInt64.ofBitVec (b.toBitVec.setWidth 64)).toNat < 2 ^ (k + 8) := by
  have hb : (UInt64.ofBitVec (b.toBitVec.setWidth 64)).toNat < 2 ^ 8 := by
    change (b.toBitVec.setWidth 64).toNat < 2 ^ 8
    have hlt : b.toNat < 2 ^ 8 := b.toBitVec.isLt
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]; exact hlt
  have hpow : 2 ^ (k + 8) = 2 ^ k * 2 ^ 8 := Nat.pow_add 2 k 8
  have hpow64 : 2 ^ (k + 8) ≤ 2 ^ 64 := Nat.pow_le_pow_right (by decide) (by omega)
  have hsh_lt : a.toNat * 2 ^ 8 < 2 ^ (k + 8) := by
    rw [hpow]; exact Nat.mul_lt_mul_of_pos_right ha (by decide)
  have hsh : (a <<< (8 : UInt64)).toNat = a.toNat * 2 ^ 8 := by
    rw [UInt64.toNat_shiftLeft, show (8 : UInt64).toNat % 64 = 8 from rfl,
      Nat.shiftLeft_eq, Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le hsh_lt hpow64)]
  rw [UInt64.toNat_or, hsh]
  exact nat_or_lt_two_pow _ _ (k + 8) hsh_lt
    (Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by decide) (by omega)))

private theorem varint_tag_cases (b : UInt8) :
    let tag := (b >>> (UInt8.ofNat (6 % 8))) &&& 0x03
    tag = 0 ∨ tag = 1 ∨ tag = 2 ∨ tag = 3 := by
  dsimp only
  rw [show UInt8.ofNat (6 % 8) = 6 by decide]
  have hall := u8_forall_fin (fun x =>
    let t := (x >>> 6) &&& 0x03
    (t == 0) || (t == 1) || (t == 2) || (t == 3)) (by decide) b
  simp only [Bool.or_eq_true, beq_iff_eq] at hall
  rcases hall with (((h | h) | h) | h)
  · exact Or.inl h
  · exact Or.inr (Or.inl h)
  · exact Or.inr (Or.inr (Or.inl h))
  · exact Or.inr (Or.inr (Or.inr h))

theorem quic_varint_len_cases (b : UInt8) :
    quic_varint_len b = 1 ∨ quic_varint_len b = 2 ∨ quic_varint_len b = 4 ∨ quic_varint_len b = 8 := by
  simp only [quic_varint_len, Id.run, pure, Pure.pure, shr_u8_nat_eq, shl_u8_u8_eq]
  rcases varint_tag_cases b with ht | ht | ht | ht <;> rw [ht] <;> decide

theorem quic_varint_len_exact (b : UInt8) :
    quic_varint_len b =
      if b < 0x40 then 1
      else if b < 0x80 then 2
      else if b < 0xC0 then 4
      else 8 :=
  beq_iff_eq.mp (u8_forall_fin (fun x =>
    quic_varint_len x ==
      (if x < 0x40 then 1 else if x < 0x80 then 2 else if x < 0xC0 then 4 else 8)) (by decide) b)

theorem quic_varint_len_bounds (b : UInt8) :
    1 ≤ (quic_varint_len b).toNat ∧ (quic_varint_len b).toNat ≤ 8 := by
  rcases quic_varint_len_cases b with h | h | h | h <;> simp [h]

-- ---- `varint_read_{2,4,8}` exact bounds & values (RFC 9000 §16) ----

private theorem varint_read_2_ok (src : Array UInt8) (idx : Int64) (first : UInt8)
    (hlo : 0 ≤ idx.toInt) (hhi : idx.toInt.toNat + 2 ≤ src.size) (hsz : src.size < 2 ^ 63) :
    ∃ v, varint_read_2 src idx first = .ok v ∧ v ≤ 0x3FFF := by
  have hlen := Hiss.int64_len_toInt src hsz
  have hcond : ((idx < 0) || (idx > Hiss.len src)) = false := by
    have h1 : ¬ (idx < 0) := by
      intro hh
      have := Int64.lt_iff_toInt_lt.mp hh
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h2 : ¬ (idx > Hiss.len src) := by
      intro hh; have := Int64.lt_iff_toInt_lt.mp hh; omega
    simp [h1, h2]
  have hidx_le : idx.toInt ≤ (Hiss.len src).toInt := by omega
  have hlen_nat : (Hiss.len src).toInt.toNat = src.size := by omega
  unfold varint_read_2
  rw [hcond]
  simp only [Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
  rw [Hiss.slice_of_bounds src idx (Hiss.len src) hlo hidx_le (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  let tail := src.extract idx.toInt.toNat (Hiss.len src).toInt.toNat
  have htail_sz : tail.size = src.size - idx.toInt.toNat := by
    simp only [tail, Array.size_extract]; omega
  have htail_len := Hiss.int64_len_toInt tail (by omega)
  have hnot_lt2 : ¬ (Hiss.len tail < 2) := by
    intro hh
    have := Int64.lt_iff_toInt_lt.mp hh
    have h2 : (2 : Int64).toInt = 2 := by decide
    omega
  rw [ite_eq_right hnot_lt2]
  have h1_to : (1 : Int64).toInt = 1 := by decide
  rw [Hiss.get_of_bounds tail 1 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  refine ⟨_, rfl, ?_⟩
  simp only [cast_u8_u64_eq, shl_u64_nat_eq]
  have hc8 : UInt64.ofNat (8 % 64) = 8 := by decide
  rw [hc8]
  have hf : (UInt64.ofBitVec ((first &&& 0x3F).toBitVec.setWidth 64)).toNat < 2 ^ 6 := by
    change ((first &&& 0x3F).toBitVec.setWidth 64).toNat < 2 ^ 6
    rw [BitVec.toNat_setWidth]
    have h6 : (first &&& 0x3F).toNat < 2 ^ 6 := by
      rw [UInt8.toNat_and, show (0x3F : UInt8).toNat = 2 ^ 6 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod]
      exact Nat.mod_lt _ (by decide)
    rw [Nat.mod_eq_of_lt (by omega)]; exact h6
  apply UInt64.le_iff_toNat_le.mpr
  have hm : (0x3FFF : UInt64).toNat = 2 ^ 14 - 1 := by decide
  rw [hm]
  exact Nat.le_sub_one_of_lt (u64_shl8_or_u8_lt _ _ 6 (by omega) hf)

private theorem varint_read_4_ok (src : Array UInt8) (idx : Int64) (first : UInt8)
    (hlo : 0 ≤ idx.toInt) (hhi : idx.toInt.toNat + 4 ≤ src.size) (hsz : src.size < 2 ^ 63) :
    ∃ v, varint_read_4 src idx first = .ok v ∧ v ≤ 0x3FFFFFFF := by
  have hlen := Hiss.int64_len_toInt src hsz
  have hcond : ((idx < 0) || (idx > Hiss.len src)) = false := by
    have h1 : ¬ (idx < 0) := by
      intro hh
      have := Int64.lt_iff_toInt_lt.mp hh
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h2 : ¬ (idx > Hiss.len src) := by
      intro hh; have := Int64.lt_iff_toInt_lt.mp hh; omega
    simp [h1, h2]
  have hidx_le : idx.toInt ≤ (Hiss.len src).toInt := by omega
  have hlen_nat : (Hiss.len src).toInt.toNat = src.size := by omega
  unfold varint_read_4
  rw [hcond]
  simp only [Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
  rw [Hiss.slice_of_bounds src idx (Hiss.len src) hlo hidx_le (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  let tail := src.extract idx.toInt.toNat (Hiss.len src).toInt.toNat
  have htail_sz : tail.size = src.size - idx.toInt.toNat := by
    simp only [tail, Array.size_extract]; omega
  have htail_len := Hiss.int64_len_toInt tail (by omega)
  have hnot_lt4 : ¬ (Hiss.len tail < 4) := by
    intro hh
    have := Int64.lt_iff_toInt_lt.mp hh
    have h4 : (4 : Int64).toInt = 4 := by decide
    omega
  rw [ite_eq_right hnot_lt4]
  have hz : (0 : Int64).toInt = 0 := by decide
  obtain ⟨v1, hv1, hv1_le⟩ := varint_read_2_ok tail 0 first (by omega) (by omega) (by omega)
  rw [hv1]
  dsimp only [bind, Except.bind, pure, Except.pure]
  have h2_to : (2 : Int64).toInt = 2 := by decide
  have h3_to : (3 : Int64).toInt = 3 := by decide
  rw [Hiss.get_of_bounds tail 2 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [Hiss.get_of_bounds tail 3 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  refine ⟨_, rfl, ?_⟩
  simp only [cast_u8_u64_eq, shl_u64_nat_eq]
  have hc8 : UInt64.ofNat (8 % 64) = 8 := by decide
  rw [hc8]
  have h1 : v1.toNat < 2 ^ 14 := by
    have := UInt64.le_iff_toNat_le.mp hv1_le
    have hm : (0x3FFF : UInt64).toNat = 2 ^ 14 - 1 := by decide
    omega
  apply UInt64.le_iff_toNat_le.mpr
  have hm : (0x3FFFFFFF : UInt64).toNat = 2 ^ 30 - 1 := by decide
  rw [hm]
  exact Nat.le_sub_one_of_lt
    (u64_shl8_or_u8_lt _ _ 22 (by omega) (u64_shl8_or_u8_lt _ _ 14 (by omega) h1))

private theorem varint_read_8_ok (src : Array UInt8) (idx : Int64) (first : UInt8)
    (hlo : 0 ≤ idx.toInt) (hhi : idx.toInt.toNat + 8 ≤ src.size) (hsz : src.size < 2 ^ 63) :
    ∃ v, varint_read_8 src idx first = .ok v ∧ v ≤ QUIC_VARINT_MAX := by
  have hlen := Hiss.int64_len_toInt src hsz
  have hcond : ((idx < 0) || (idx > Hiss.len src)) = false := by
    have h1 : ¬ (idx < 0) := by
      intro hh
      have := Int64.lt_iff_toInt_lt.mp hh
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h2 : ¬ (idx > Hiss.len src) := by
      intro hh; have := Int64.lt_iff_toInt_lt.mp hh; omega
    simp [h1, h2]
  have hidx_le : idx.toInt ≤ (Hiss.len src).toInt := by omega
  have hlen_nat : (Hiss.len src).toInt.toNat = src.size := by omega
  unfold varint_read_8
  rw [hcond]
  simp only [Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure]
  rw [Hiss.slice_of_bounds src idx (Hiss.len src) hlo hidx_le (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  let tail := src.extract idx.toInt.toNat (Hiss.len src).toInt.toNat
  have htail_sz : tail.size = src.size - idx.toInt.toNat := by
    simp only [tail, Array.size_extract]; omega
  have htail_len := Hiss.int64_len_toInt tail (by omega)
  have hnot_lt8 : ¬ (Hiss.len tail < 8) := by
    intro hh
    have := Int64.lt_iff_toInt_lt.mp hh
    have h8 : (8 : Int64).toInt = 8 := by decide
    omega
  rw [ite_eq_right hnot_lt8]
  have hz : (0 : Int64).toInt = 0 := by decide
  obtain ⟨v3, hv3, hv3_le⟩ := varint_read_4_ok tail 0 first (by omega) (by omega) (by omega)
  rw [hv3]
  dsimp only [bind, Except.bind, pure, Except.pure]
  have h4_to : (4 : Int64).toInt = 4 := by decide
  have h5_to : (5 : Int64).toInt = 5 := by decide
  have h6_to : (6 : Int64).toInt = 6 := by decide
  have h7_to : (7 : Int64).toInt = 7 := by decide
  rw [Hiss.get_of_bounds tail 4 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [Hiss.get_of_bounds tail 5 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [Hiss.get_of_bounds tail 6 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [Hiss.get_of_bounds tail 7 (by omega) (by omega)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  refine ⟨_, rfl, ?_⟩
  simp only [QUIC_VARINT_MAX, cast_u8_u64_eq, shl_u64_nat_eq]
  have hc8 : UInt64.ofNat (8 % 64) = 8 := by decide
  rw [hc8]
  have h1 : v3.toNat < 2 ^ 30 := by
    have := UInt64.le_iff_toNat_le.mp hv3_le
    have hm : (0x3FFFFFFF : UInt64).toNat = 2 ^ 30 - 1 := by decide
    omega
  apply UInt64.le_iff_toNat_le.mpr
  have hm : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 62 - 1 := by decide
  rw [hm]
  exact Nat.le_sub_one_of_lt
    (u64_shl8_or_u8_lt _ _ 54 (by omega)
      (u64_shl8_or_u8_lt _ _ 46 (by omega)
        (u64_shl8_or_u8_lt _ _ 38 (by omega)
          (u64_shl8_or_u8_lt _ _ 30 (by omega) h1))))

-- ---- `decode_varint_cursor` & `decode_varint` (RFC 9000 §16) ----

theorem decode_varint_cursor_empty_or_oob (src : Array UInt8) (idx : Int64)
    (h : idx.toInt < 0 ∨ src.size ≤ idx.toInt.toNat) (hsz : src.size < 2 ^ 63) :
    decode_varint_cursor src idx = .ok (0, false, idx) := by
  have hlen := Hiss.int64_len_toInt src hsz
  have hcond : ¬ ((idx >= 0) && (idx < Hiss.len src)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨h0, h1⟩
    have h0' : (0 : Int) ≤ idx.toInt := by
      have := Int64.le_iff_toInt_le.mp h0
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h1' : idx.toInt < (src.size : Int) := by
      have := Int64.lt_iff_toInt_lt.mp h1; omega
    omega
  unfold decode_varint_cursor
  simp [hcond, pure, Except.pure]

theorem decode_varint_cursor_truncated (src : Array UInt8) (idx : Int64)
    (hlo : 0 ≤ idx.toInt) (hhi : idx.toInt.toNat < src.size)
    (hsz : src.size + 8 < 2 ^ 63)
    (htrunc : src.size < idx.toInt.toNat + (quic_varint_len src[idx.toInt.toNat]).toNat) :
    decode_varint_cursor src idx = .ok (0, false, idx) := by
  have hlen := Hiss.int64_len_toInt src (by omega)
  have hpos_ge : idx >= 0 := by
    have hz : (0 : Int64).toInt = 0 := by decide
    change (0 : Int64) ≤ idx
    exact Int64.le_iff_toInt_le.mpr (by omega)
  have hpos_lt : idx < Hiss.len src := Int64.lt_iff_toInt_lt.mpr (by omega)
  let first := src[idx.toInt.toNat]
  let vl := (quic_varint_len first).toNat
  have hvl_b := quic_varint_len_bounds first
  have hvl_le : vl ≤ 8 := hvl_b.2
  have htr_vl : src.size < idx.toInt.toNat + vl := htrunc
  have hvlen_cast : (Hiss.cast (quic_varint_len first) : Int64) = Int64.ofNat vl := by
    apply Int64.toBitVec_inj.mp
    change BitVec.ofInt 64 (vl : Int) = BitVec.ofNat 64 vl
    exact BitVec.ofInt_natCast 64 vl
  have hnext_to : (idx + Int64.ofNat vl).toInt = idx.toInt + vl :=
    int64_add_ofNat_toInt idx vl hlo (by omega)
  have hnot_le : ¬ ((idx + Int64.ofNat vl) <= Hiss.len src) := by
    intro hh; have := Int64.le_iff_toInt_le.mp hh; omega
  unfold decode_varint_cursor
  simp only [hpos_ge, hpos_lt, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [Hiss.get_of_bounds src idx hlo hhi]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [show quic_varint_len src[idx.toInt.toNat] = quic_varint_len first from rfl, hvlen_cast]
  simp only [hnot_le, decide_false, Bool.not_false, ↓reduceIte]

theorem decode_varint_cursor_ok_spec (src : Array UInt8) (idx : Int64)
    (hlo : 0 ≤ idx.toInt) (hhi : idx.toInt.toNat < src.size)
    (hsz : src.size + 8 < 2 ^ 63)
    (hfit : idx.toInt.toNat + (quic_varint_len src[idx.toInt.toNat]).toNat ≤ src.size) :
    ∃ val idx',
      decode_varint_cursor src idx = .ok (val, true, idx') ∧
      val ≤ QUIC_VARINT_MAX ∧
      idx'.toInt = idx.toInt + (quic_varint_len src[idx.toInt.toNat]).toNat ∧
      idx'.toInt ≤ src.size := by
  have hlen := Hiss.int64_len_toInt src (by omega)
  have hpos_ge : idx >= 0 := by
    have hz : (0 : Int64).toInt = 0 := by decide
    change (0 : Int64) ≤ idx
    exact Int64.le_iff_toInt_le.mpr (by omega)
  have hpos_lt : idx < Hiss.len src := Int64.lt_iff_toInt_lt.mpr (by omega)
  let first := src[idx.toInt.toNat]
  let vl := (quic_varint_len first).toNat
  have hvl_b := quic_varint_len_bounds first
  have hvl_le : vl ≤ 8 := hvl_b.2
  have hfit_vl : idx.toInt.toNat + vl ≤ src.size := hfit
  have hvlen_cast : (Hiss.cast (quic_varint_len first) : Int64) = Int64.ofNat vl := by
    apply Int64.toBitVec_inj.mp
    change BitVec.ofInt 64 (vl : Int) = BitVec.ofNat 64 vl
    exact BitVec.ofInt_natCast 64 vl
  have hnext_to : (idx + Int64.ofNat vl).toInt = idx.toInt + vl :=
    int64_add_ofNat_toInt idx vl hlo (by omega)
  have hle : (idx + Int64.ofNat vl) <= Hiss.len src :=
    Int64.le_iff_toInt_le.mpr (by omega)
  unfold decode_varint_cursor
  simp only [hpos_ge, hpos_lt, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [Hiss.get_of_bounds src idx hlo hhi]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [show quic_varint_len src[idx.toInt.toNat] = quic_varint_len first from rfl, hvlen_cast]
  simp only [hle, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rcases quic_varint_len_cases first with h1 | h2 | h4 | h8
  · have hvl : vl = 1 := by simp [vl, h1]
    refine ⟨(Hiss.cast (first &&& 0x3F) : UInt64), idx + Int64.ofNat vl, ?_, ?_, hnext_to, by omega⟩
    · simp only [hvl, show (Int64.ofNat 1 == 1) = true by decide, ↓reduceIte]
      rfl
    · simp only [QUIC_VARINT_MAX, cast_u8_u64_eq]
      apply UInt64.le_iff_toNat_le.mpr
      change ((first &&& 0x3F).toBitVec.setWidth 64).toNat ≤ (0x3FFFFFFFFFFFFFFF : UInt64).toNat
      have hlt : (first &&& 0x3F).toNat < 256 := (first &&& 0x3F).toBitVec.isLt
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
      have hm : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 62 - 1 := by decide
      omega
  · have hvl : vl = 2 := by simp [vl, h2]
    obtain ⟨v, hv, hv_le⟩ := varint_read_2_ok src idx first hlo (by omega) (by omega)
    refine ⟨v, idx + Int64.ofNat vl, ?_,
      UInt64.le_iff_toNat_le.mpr (by
        have h1 := UInt64.le_iff_toNat_le.mp hv_le
        have h2 : (0x3FFF : UInt64).toNat = 0x3FFF := by decide
        have h3 : QUIC_VARINT_MAX.toNat = 0x3FFFFFFFFFFFFFFF := by decide
        omega), hnext_to, by omega⟩
    simp only [hvl, show (Int64.ofNat 2 == 1) = false by decide,
               show (Int64.ofNat 2 == 2) = true by decide, ↓reduceIte]
    rw [hv]
    rfl
  · have hvl : vl = 4 := by simp [vl, h4]
    obtain ⟨v, hv, hv_le⟩ := varint_read_4_ok src idx first hlo (by omega) (by omega)
    refine ⟨v, idx + Int64.ofNat vl, ?_,
      UInt64.le_iff_toNat_le.mpr (by
        have h1 := UInt64.le_iff_toNat_le.mp hv_le
        have h2 : (0x3FFFFFFF : UInt64).toNat = 0x3FFFFFFF := by decide
        have h3 : QUIC_VARINT_MAX.toNat = 0x3FFFFFFFFFFFFFFF := by decide
        omega), hnext_to, by omega⟩
    simp only [hvl, show (Int64.ofNat 4 == 1) = false by decide,
               show (Int64.ofNat 4 == 2) = false by decide,
               show (Int64.ofNat 4 == 4) = true by decide, ↓reduceIte]
    rw [hv]
    rfl
  · have hvl : vl = 8 := by simp [vl, h8]
    obtain ⟨v, hv, hv_le⟩ := varint_read_8_ok src idx first hlo (by omega) (by omega)
    refine ⟨v, idx + Int64.ofNat vl, ?_, hv_le, hnext_to, by omega⟩
    simp only [hvl, show (Int64.ofNat 8 == 1) = false by decide,
               show (Int64.ofNat 8 == 2) = false by decide,
               show (Int64.ofNat 8 == 4) = false by decide, ↓reduceIte]
    rw [hv]
    rfl

theorem decode_varint_empty_or_oob (src : Array UInt8) (offset : UInt64)
    (h : src.size ≤ offset.toNat) (hsz : src.size < 2 ^ 63) :
    decode_varint src offset = .ok (0, offset, false) := by
  have hlen := Hiss.int64_len_toInt src hsz
  have hcast : (Hiss.cast (Hiss.len src) : UInt64).toNat = src.size := by
    rw [cast_i64_u64_of_nonneg (Hiss.len src) (by omega)]
    rw [hlen]
    exact Int.toNat_natCast src.size
  have hnot_lt : ¬ (offset < (Hiss.cast (Hiss.len src) : UInt64)) := by
    intro hh; have := UInt64.lt_iff_toNat_lt.mp hh; omega
  unfold decode_varint
  simp only [hnot_lt, decide_false, Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem decode_varint_truncated (src : Array UInt8) (offset : UInt64)
    (hhi : offset.toNat < src.size) (hsz : src.size + 8 < 2 ^ 63)
    (htrunc : src.size < offset.toNat + (quic_varint_len src[offset.toNat]).toNat) :
    decode_varint src offset = .ok (0, offset, false) := by
  have hlen := Hiss.int64_len_toInt src (by omega)
  have hcast_len : (Hiss.cast (Hiss.len src) : UInt64).toNat = src.size := by
    rw [cast_i64_u64_of_nonneg (Hiss.len src) (by omega)]
    rw [hlen]
    exact Int.toNat_natCast src.size
  have hlt : offset < (Hiss.cast (Hiss.len src) : UInt64) :=
    UInt64.lt_iff_toNat_lt.mpr (by omega)
  have hoff_cast : (Hiss.cast offset : Int64).toInt = (offset.toNat : Int) :=
    cast_u64_i64_of_lt offset (by omega)
  have hoff_nat : (Hiss.cast offset : Int64).toInt.toNat = offset.toNat := by omega
  have hhi' : (Hiss.cast offset : Int64).toInt.toNat < src.size := by omega
  have hfirst_eq : src[(Hiss.cast offset : Int64).toInt.toNat]'hhi' = src[offset.toNat]'hhi := by
    congr 1
  have htrunc' : src.size < (Hiss.cast offset : Int64).toInt.toNat +
      (quic_varint_len (src[(Hiss.cast offset : Int64).toInt.toNat]'hhi')).toNat := by
    rw [hfirst_eq, hoff_nat]; exact htrunc
  have hdec := decode_varint_cursor_truncated src (Hiss.cast offset) (by omega) hhi' hsz htrunc'
  unfold decode_varint
  simp only [hlt, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hdec]
  simp [bind, Except.bind, pure, Except.pure]

theorem decode_varint_ok_spec (src : Array UInt8) (offset : UInt64)
    (hhi : offset.toNat < src.size) (hsz : src.size + 8 < 2 ^ 63)
    (hfit : offset.toNat + (quic_varint_len src[offset.toNat]).toNat ≤ src.size) :
    ∃ val next_offset,
      decode_varint src offset = .ok (val, next_offset, true) ∧
      val ≤ QUIC_VARINT_MAX ∧
      next_offset.toNat = offset.toNat + (quic_varint_len src[offset.toNat]).toNat ∧
      next_offset.toNat ≤ src.size := by
  have hlen := Hiss.int64_len_toInt src (by omega)
  have hcast_len : (Hiss.cast (Hiss.len src) : UInt64).toNat = src.size := by
    rw [cast_i64_u64_of_nonneg (Hiss.len src) (by omega)]
    rw [hlen]
    exact Int.toNat_natCast src.size
  have hlt : offset < (Hiss.cast (Hiss.len src) : UInt64) :=
    UInt64.lt_iff_toNat_lt.mpr (by omega)
  have hoff_cast : (Hiss.cast offset : Int64).toInt = (offset.toNat : Int) :=
    cast_u64_i64_of_lt offset (by omega)
  have hoff_nat : (Hiss.cast offset : Int64).toInt.toNat = offset.toNat := by omega
  have hhi' : (Hiss.cast offset : Int64).toInt.toNat < src.size := by omega
  have hfirst_eq : src[(Hiss.cast offset : Int64).toInt.toNat]'hhi' = src[offset.toNat]'hhi := by
    congr 1
  have hfit' : (Hiss.cast offset : Int64).toInt.toNat +
      (quic_varint_len (src[(Hiss.cast offset : Int64).toInt.toNat]'hhi')).toNat ≤ src.size := by
    rw [hfirst_eq, hoff_nat]; exact hfit
  obtain ⟨val, idx', hdec, hval_le, hidx_eq, hidx_le⟩ :=
    decode_varint_cursor_ok_spec src (Hiss.cast offset) (by omega) hhi' hsz hfit'
  have hidx_nonneg : 0 ≤ idx'.toInt := by omega
  have hnext_nat : (Hiss.cast idx' : UInt64).toNat = idx'.toInt.toNat :=
    cast_i64_u64_of_nonneg idx' hidx_nonneg
  have hstep : idx'.toInt = (offset.toNat : Int) + (quic_varint_len src[offset.toNat]).toNat := by
    calc
      idx'.toInt = (Hiss.cast offset : Int64).toInt + (quic_varint_len (src[(Hiss.cast offset : Int64).toInt.toNat]'hhi')).toNat := hidx_eq
      _ = (Hiss.cast offset : Int64).toInt + (quic_varint_len src[offset.toNat]).toNat := by rw [hfirst_eq]
      _ = (offset.toNat : Int) + (quic_varint_len src[offset.toNat]).toNat := by rw [hoff_cast]
  have hstep_n : idx'.toInt.toNat = offset.toNat + (quic_varint_len src[offset.toNat]).toNat := by
    omega
  have hle_sz : (Hiss.cast idx' : UInt64).toNat ≤ src.size := by
    rw [hnext_nat]; omega
  refine ⟨val, Hiss.cast idx', ?_, hval_le, by rw [hnext_nat, hstep_n], hle_sz⟩
  unfold decode_varint
  simp only [hlt, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hdec]
  simp [bind, Except.bind, pure, Except.pure]

/-- Soundness summary for `decode_varint`: never aborts when `src.size + 8 < 2^63`,
always produces `val ≤ 2^62 - 1`, and leaves `offset` unchanged on failure. -/
theorem decode_varint_sound (src : Array UInt8) (offset : UInt64)
    (hsz : src.size + 8 < 2 ^ 63) :
    ∃ val next_offset ok,
      decode_varint src offset = .ok (val, next_offset, ok) ∧
      val ≤ QUIC_VARINT_MAX ∧
      (ok = false → val = 0 ∧ next_offset = offset) ∧
      (ok = true → offset.toNat < next_offset.toNat ∧ next_offset.toNat ≤ src.size) := by
  by_cases hhi : offset.toNat < src.size
  · by_cases hfit : offset.toNat + (quic_varint_len src[offset.toNat]).toNat ≤ src.size
    · obtain ⟨val, next, hdec, hv, hstep, hle⟩ := decode_varint_ok_spec src offset hhi hsz hfit
      have hpos := (quic_varint_len_bounds src[offset.toNat]).1
      exact ⟨val, next, true, hdec, hv, (by intro h; cases h), (fun _ => ⟨by omega, hle⟩)⟩
    · have htr : src.size < offset.toNat + (quic_varint_len src[offset.toNat]).toNat := by omega
      exact ⟨0, offset, false, decode_varint_truncated src offset hhi hsz htr,
        by decide, (fun _ => ⟨rfl, rfl⟩), (by intro h; cases h)⟩
  · exact ⟨0, offset, false, decode_varint_empty_or_oob src offset (by omega) (by omega),
      by decide, (fun _ => ⟨rfl, rfl⟩), (by intro h; cases h)⟩

-- ---- GREASE & HTTP/3 stream frame partition (RFC 9114 §7.2 & §7.2.8) ----

theorem is_h3_grease_frame_spec (f : UInt64) :
    is_h3_grease_frame f =
      .ok (decide (0x21 ≤ f ∧ f ≤ QUIC_VARINT_MAX ∧ (f.toNat - 0x21) % 0x1F = 0)) := by
  unfold is_h3_grease_frame
  by_cases h : (f >= 0x21 && f <= QUIC_VARINT_MAX) = true
  · simp only [h, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [emod_u64_ok (f - 0x21) 0x1F (by decide)]
    simp only [bind, Except.bind, pure, Except.pure]
    congr 1
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    have hge : 0x21 ≤ f.toNat := by exact UInt64.le_iff_toNat_le.mp h.1
    have hsub : (f - 0x21).toNat = f.toNat - 0x21 := by
      have h21 : (0x21 : UInt64).toNat = 0x21 := by decide
      rw [UInt64.toNat_sub_of_le _ _ h.1, h21]
    have h31 : (0x1F : UInt64).toNat = 0x1F := by decide
    have hmod : ((f - 0x21) % 0x1F).toNat = (f.toNat - 0x21) % 0x1F := by
      rw [UInt64.toNat_mod, hsub, h31]
    by_cases hm : (f.toNat - 0x21) % 0x1F = 0
    · have hz : (f - 0x21) % 0x1F = 0 := by
        apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq; exact hmod.trans hm
      simp [h.1, h.2, hm, hz]
    · have hnz : (f - 0x21) % 0x1F ≠ 0 := by
        intro heq; apply hm; rw [← hmod, heq]; decide
      simp [h.1, h.2, hm, hnz]
  · simp only [h, Bool.not_false, ↓reduceIte, pure, Except.pure]
    congr 1
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    have hfalse : ¬ (0x21 ≤ f ∧ f ≤ QUIC_VARINT_MAX ∧ (f.toNat - 0x21) % 0x1F = 0) := by
      intro ⟨h1, h2, _⟩; exact h ⟨h1, h2⟩
    simp [hfalse]

theorem is_h3_grease_frame_formula (n : UInt64)
    (h : n.toNat * 0x1F + 0x21 ≤ QUIC_VARINT_MAX.toNat) :
    is_h3_grease_frame (0x1F * n + 0x21) = .ok true := by
  rw [is_h3_grease_frame_spec]
  have hmax : QUIC_VARINT_MAX.toNat = 0x3FFFFFFFFFFFFFFF := by decide
  have hval : (0x1F * n + 0x21).toNat = 0x1F * n.toNat + 0x21 := by
    have h31 : (0x1F : UInt64).toNat = 0x1F := by decide
    have h21 : (0x21 : UInt64).toNat = 0x21 := by decide
    have hm_lt : 0x1F * n.toNat < 2 ^ 64 := by
      have hc : 0x1F * n.toNat = n.toNat * 0x1F := Nat.mul_comm _ _
      omega
    have ha_lt : 0x1F * n.toNat + 0x21 < 2 ^ 64 := by
      have hc : 0x1F * n.toNat = n.toNat * 0x1F := Nat.mul_comm _ _
      omega
    rw [UInt64.toNat_add, UInt64.toNat_mul, h31, h21, Nat.mod_eq_of_lt hm_lt, Nat.mod_eq_of_lt ha_lt]
  have h1 : (0x21 : UInt64) ≤ 0x1F * n + 0x21 :=
    UInt64.le_iff_toNat_le.mpr (by
      rw [hval]
      have h21 : (0x21 : UInt64).toNat = 0x21 := by decide
      omega)
  have h2 : 0x1F * n + 0x21 ≤ QUIC_VARINT_MAX :=
    UInt64.le_iff_toNat_le.mpr (by
      rw [hval]
      have hc : 0x1F * n.toNat = n.toNat * 0x1F := Nat.mul_comm _ _
      omega)
  have h3 : ((0x1F * n + 0x21).toNat - 0x21) % 0x1F = 0 := by
    rw [hval]; omega
  exact congrArg Except.ok (decide_eq_true ⟨h1, h2, h3⟩)

theorem control_stream_rejects_request_only :
    is_allowed_on_control_stream H3_FRAME_DATA = false ∧
    is_allowed_on_control_stream H3_FRAME_HEADERS = false ∧
    is_allowed_on_control_stream H3_FRAME_PUSH_PROMISE = false ∧
    is_allowed_on_request_stream H3_FRAME_DATA = true ∧
    is_allowed_on_request_stream H3_FRAME_HEADERS = true ∧
    is_allowed_on_request_stream H3_FRAME_PUSH_PROMISE = true := by
  decide

theorem request_stream_rejects_control_only :
    is_allowed_on_request_stream H3_FRAME_SETTINGS = false ∧
    is_allowed_on_request_stream H3_FRAME_GOAWAY = false ∧
    is_allowed_on_request_stream H3_FRAME_CANCEL_PUSH = false ∧
    is_allowed_on_request_stream H3_FRAME_MAX_PUSH_ID = false ∧
    is_allowed_on_request_stream H3_FRAME_ORIGIN = false ∧
    is_allowed_on_request_stream H3_FRAME_PRIORITY_UPDATE_REQUEST = false ∧
    is_allowed_on_request_stream H3_FRAME_PRIORITY_UPDATE_PUSH = false ∧
    is_allowed_on_control_stream H3_FRAME_SETTINGS = true ∧
    is_allowed_on_control_stream H3_FRAME_GOAWAY = true ∧
    is_allowed_on_control_stream H3_FRAME_CANCEL_PUSH = true ∧
    is_allowed_on_control_stream H3_FRAME_MAX_PUSH_ID = true ∧
    is_allowed_on_control_stream H3_FRAME_ORIGIN = true ∧
    is_allowed_on_control_stream H3_FRAME_PRIORITY_UPDATE_REQUEST = true ∧
    is_allowed_on_control_stream H3_FRAME_PRIORITY_UPDATE_PUSH = true := by
  decide

theorem both_streams_reject_h2_reserved (f : UInt64)
    (h : is_h2_reserved_frame_in_h3 f = true) :
    is_allowed_on_control_stream f = false ∧ is_allowed_on_request_stream f = false := by
  simp [is_allowed_on_control_stream, is_allowed_on_request_stream, h, Id.run, pure, Pure.pure]

theorem both_streams_reject_gt_varint_max (f : UInt64)
    (h : QUIC_VARINT_MAX < f) :
    is_allowed_on_control_stream f = false ∧ is_allowed_on_request_stream f = false := by
  have hle : ¬ (f <= QUIC_VARINT_MAX) := by intro h'; exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (UInt64.lt_iff_toNat_lt.mp h) (UInt64.le_iff_toNat_le.mp h'))
  simp [is_allowed_on_control_stream, is_allowed_on_request_stream, hle, Id.run, pure, Pure.pure]

/-- Every valid non-HTTP/2-reserved frame type is allowed on at least one of the control
or request streams (the forbidden sets for control and request streams are disjoint). -/
theorem stream_frame_partition (f : UInt64)
    (hmax : f ≤ QUIC_VARINT_MAX) (hres : is_h2_reserved_frame_in_h3 f = false) :
    (is_allowed_on_control_stream f || is_allowed_on_request_stream f) = true := by
  by_cases hd : f = H3_FRAME_DATA
  · subst hd; decide
  by_cases hh : f = H3_FRAME_HEADERS
  · subst hh; decide
  by_cases hp : f = H3_FRAME_PUSH_PROMISE
  · subst hp; decide
  have hctrl : is_allowed_on_control_stream f = true := by
    simp [is_allowed_on_control_stream, hmax, hres, hd, hh, hp, Id.run, pure, Pure.pure]
  simp [hctrl]

/-- Every RFC 9114 §7.2.8 GREASE frame type is allowed on both control and request streams. -/
theorem grease_allowed_on_both_streams (f : UInt64)
    (h : is_h3_grease_frame f = .ok true) :
    is_allowed_on_control_stream f = true ∧ is_allowed_on_request_stream f = true := by
  rw [is_h3_grease_frame_spec] at h
  simp only [Except.ok.injEq, decide_eq_true_eq] at h
  obtain ⟨hge, hle, hmod⟩ := h
  have hge_n : 0x21 ≤ f.toNat := by
    have h21 : (0x21 : UInt64).toNat = 0x21 := by decide
    have htmp := UInt64.le_iff_toNat_le.mp hge
    omega
  have hne_val : ∀ c : UInt64, c.toNat < 0x21 → f ≠ c := by
    intro c hc heq; subst heq; omega
  have hnot_h2 : is_h2_reserved_frame_in_h3 f = false := by
    simp only [is_h2_reserved_frame_in_h3, Id.run, pure, Pure.pure,
               beq_eq_false_iff_ne, ne_eq, Bool.or_eq_false_iff]
    exact ⟨⟨⟨hne_val 0x02 (by decide), hne_val 0x06 (by decide)⟩,
             hne_val 0x08 (by decide)⟩, hne_val 0x09 (by decide)⟩
  have hne_data : f ≠ H3_FRAME_DATA := hne_val H3_FRAME_DATA (by decide)
  have hne_hdr : f ≠ H3_FRAME_HEADERS := hne_val H3_FRAME_HEADERS (by decide)
  have hne_push : f ≠ H3_FRAME_PUSH_PROMISE := hne_val H3_FRAME_PUSH_PROMISE (by decide)
  have hne_settings : f ≠ H3_FRAME_SETTINGS := hne_val H3_FRAME_SETTINGS (by decide)
  have hne_goaway : f ≠ H3_FRAME_GOAWAY := hne_val H3_FRAME_GOAWAY (by decide)
  have hne_cancel : f ≠ H3_FRAME_CANCEL_PUSH := hne_val H3_FRAME_CANCEL_PUSH (by decide)
  have hne_maxpush : f ≠ H3_FRAME_MAX_PUSH_ID := hne_val H3_FRAME_MAX_PUSH_ID (by decide)
  have hne_origin : f ≠ H3_FRAME_ORIGIN := hne_val H3_FRAME_ORIGIN (by decide)
  have hne_prio_req : f ≠ H3_FRAME_PRIORITY_UPDATE_REQUEST := by
    intro heq; subst heq; simp [H3_FRAME_PRIORITY_UPDATE_REQUEST] at hmod
  have hne_prio_push : f ≠ H3_FRAME_PRIORITY_UPDATE_PUSH := by
    intro heq; subst heq; simp [H3_FRAME_PRIORITY_UPDATE_PUSH] at hmod
  constructor
  · simp [is_allowed_on_control_stream, hle, hnot_h2, hne_data, hne_hdr, hne_push,
          Id.run, pure, Pure.pure]
  · simp [is_allowed_on_request_stream, hle, hnot_h2, hne_settings, hne_goaway, hne_cancel,
          hne_maxpush, hne_origin, hne_prio_req, hne_prio_push, Id.run, pure, Pure.pure]

theorem is_h2_reserved_setting_in_h3_spec (id : UInt64) :
    is_h2_reserved_setting_in_h3 id = decide (id = 0x00 ∨ (0x02 ≤ id ∧ id ≤ 0x05)) := by
  simp only [is_h2_reserved_setting_in_h3, Id.run, pure, Pure.pure]
  have eq_iff : ∀ a b : UInt64, a = b ↔ a.toNat = b.toNat := fun a b =>
    ⟨congrArg UInt64.toNat, fun h => UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)⟩
  apply Bool.eq_iff_iff.mpr
  simp only [Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq, UInt64.le_iff_toNat_le, eq_iff,
             show (0x00 : UInt64).toNat = 0 by decide,
             show (0x02 : UInt64).toNat = 2 by decide,
             show (0x03 : UInt64).toNat = 3 by decide,
             show (0x04 : UInt64).toNat = 4 by decide,
             show (0x05 : UInt64).toNat = 5 by decide]
  omega

end WingProofs.H3QuicProps

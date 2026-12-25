-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsRecordInternal`
-- (generated from tls/record_internal.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.TlsRecordInternal

namespace WingProofs.TlsRecordInternalProps

open Hiss
open WingProofs.Gen.TlsRecordInternal

#guard tls_be_u16_head #[0x12, 0x34] == .ok 0x1234
#guard tls_be_u16_head #[0x12] == .ok 0
#guard tls_be_u24_head #[0x12, 0x34, 0x56] == .ok 0x123456
#guard tls_be_u32_head #[0x12, 0x34, 0x56, 0x78] == .ok 0x12345678
#guard quic_crypto_offset_delta 100 40 == (60, true)
#guard quic_crypto_offset_delta 40 100 == (0, false)

theorem tls_be_u16_head_short (s : Array UInt8) (h : s.size < 2) :
    tls_be_u16_head s = .ok 0 := by
  have hlen := Hiss.int64_len_toInt s (by omega)
  have hlt : Hiss.len s < 2 := Int64.lt_iff_toInt_lt.mpr (by change _ < (2 : Int); omega)
  simp [tls_be_u16_head, hlt, pure, Except.pure]

theorem tls_be_u24_head_short (s : Array UInt8) (h : s.size < 3) :
    tls_be_u24_head s = .ok 0 := by
  have hlen := Hiss.int64_len_toInt s (by omega)
  have hlt : Hiss.len s < 3 := Int64.lt_iff_toInt_lt.mpr (by change _ < (3 : Int); omega)
  simp [tls_be_u24_head, hlt, pure, Except.pure]

theorem tls_be_u32_head_short (s : Array UInt8) (h : s.size < 4) :
    tls_be_u32_head s = .ok 0 := by
  have hlen := Hiss.int64_len_toInt s (by omega)
  have hlt : Hiss.len s < 4 := Int64.lt_iff_toInt_lt.mpr (by change _ < (4 : Int); omega)
  simp [tls_be_u32_head, hlt, pure, Except.pure]

theorem tls_be_u16_head_exact (b0 b1 : UInt8) :
    ∃ v, tls_be_u16_head #[b0, b1] = .ok v ∧ v.toNat = b0.toNat * 256 + b1.toNat := by
  have h0 : b0.toNat < 256 := b0.toBitVec.isLt
  have h1 : b1.toNat < 256 := b1.toBitVec.isLt
  have hc0 : (Hiss.cast b0 : UInt16).toNat = b0.toNat := by
    change (BitVec.ofInt 16 (b0.toNat : Int)).toNat = b0.toNat
    rw [BitVec.toNat_ofInt, ← Int.natCast_emod, Int.toNat_natCast]
    exact Nat.mod_eq_of_lt (by omega)
  have hc1 : (Hiss.cast b1 : UInt16).toNat = b1.toNat := by
    change (BitVec.ofInt 16 (b1.toNat : Int)).toNat = b1.toNat
    rw [BitVec.toNat_ofInt, ← Int.natCast_emod, Int.toNat_natCast]
    exact Nat.mod_eq_of_lt (by omega)
  unfold tls_be_u16_head
  have hg0 : Hiss.get #[b0, b1] 0 = .ok b0 := rfl
  have hg1 : Hiss.get #[b0, b1] 1 = .ok b1 := rfl
  have hlen2 : Hiss.len #[b0, b1] = 2 := rfl
  have hnot : ¬(Hiss.len #[b0, b1] < 2) := by rw [hlen2]; decide
  rw [ite_eq_right hnot, hg0, hg1]
  simp only [bind, Except.bind, pure, Except.pure]
  refine ⟨_, rfl, ?_⟩
  rw [Hiss.shl_u16_nat_eq]
  have hsh : ((Hiss.cast b0 : UInt16) <<< UInt16.ofNat (8 % 16)).toNat = b0.toNat * 256 := by
    rw [show UInt16.ofNat (8 % 16) = 8 from rfl, UInt16.toNat_shiftLeft, hc0,
      show (8 : UInt16).toNat = 8 from rfl, show 8 % 16 = 8 from rfl,
      Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by change b0.toNat * 2 ^ 8 < 2 ^ 16; omega)]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [UInt16.toNat_or, Nat.testBit_or, hsh, hc1]
  have hsplit : (b0.toNat * 256 + b1.toNat).testBit i =
      if i < 8 then b1.toNat.testBit i else b0.toNat.testBit (i - 8) := by
    have hdiv : (b1.toNat + b0.toNat * 2 ^ 8) / 2 ^ 8 = b0.toNat := by
      rw [Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt h1, Nat.zero_add]
    have hmod : (b1.toNat + b0.toNat * 2 ^ 8) % 2 ^ 8 = b1.toNat := by
      rw [Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt h1]
    rw [show b0.toNat * 256 + b1.toNat = b1.toNat + b0.toNat * 2 ^ 8 by omega]
    by_cases hi : i < 8
    · rw [ite_eq_left hi]
      have hm := Nat.testBit_mod_two_pow (b1.toNat + b0.toNat * 2 ^ 8) 8 i
      rw [hmod, decide_eq_true hi, Bool.true_and] at hm; exact hm.symm
    · rw [ite_eq_right hi, Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
      rw [show 2 ^ i = 2 ^ 8 * 2 ^ (i - 8) by rw [← Nat.pow_add]; congr 1; omega,
        ← Nat.div_div_eq_div_mul, hdiv]
  rw [hsplit, show b0.toNat * 256 = b0.toNat * 2 ^ 8 by omega, Nat.testBit_mul_two_pow]
  by_cases hi : i < 8
  · simp [hi, show ¬(8 ≤ i) by omega]
  · have hge : 8 ≤ i := by omega
    have hb1_hi : b1.toNat.testBit i = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (show b1.toNat < 2 ^ 8 from h1)
        (Nat.pow_le_pow_right (by decide) hge))
    simp [hi, hge, hb1_hi]

theorem quic_crypto_offset_delta_spec (hi lo : UInt64) :
    let (delta, ok) := quic_crypto_offset_delta hi lo
    (ok = true ↔ lo ≤ hi) ∧
    (ok = true → lo + delta = hi ∧ delta.toNat = hi.toNat - lo.toNat) ∧
    (ok = false → delta = 0) := by
  unfold quic_crypto_offset_delta
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hlt : hi < lo
  · have hnot : ¬(lo ≤ hi) := UInt64.not_le.mpr hlt
    simp [hlt, hnot]
  · have hle : lo ≤ hi := UInt64.not_lt.mp hlt
    have hsub := UInt64.toNat_sub_of_le hi lo hle
    have hle_n := UInt64.le_iff_toNat_le.mp hle
    have hhi_lt : hi.toNat < 2 ^ 64 := hi.toBitVec.isLt
    simp only [hlt, ↓reduceIte, hle, true_and, forall_const, Bool.true_eq_false, false_implies,
      and_true]
    refine ⟨?_, hsub⟩
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (lo + (hi - lo)).toNat = hi.toNat
    rw [UInt64.toNat_add, hsub, Nat.mod_eq_of_lt (by change lo.toNat + (hi.toNat - lo.toNat) < 2 ^ 64; omega)]
    omega

end WingProofs.TlsRecordInternalProps

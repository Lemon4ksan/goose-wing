-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.SparHpack`
-- (translated from goose-wing/spar/hpack.goose, RFC 9113 §8.3 & RFC 8441 Extended CONNECT).
import Hiss
import WingProofs.Gen.SparHpack

namespace WingProofs.SparHpackProps

open Hiss
open WingProofs.Gen.SparHpack

theorem hpack_check_mandatory_pseudos_trailers_iff (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.Trailers) :
    hpack_check_mandatory_pseudos st = ProtoError.None ↔ st.pseudo_mask = 0 := by
  unfold hpack_check_mandatory_pseudos
  simp only [Id.run, pure, Pure.pure, hk, beq_self_eq_true, ite_true]
  by_cases h0 : st.pseudo_mask = 0
  · simp [h0]
  · simp [beq_false_of_ne h0, h0]

theorem hpack_check_mandatory_pseudos_response_iff (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.ResponseHeaders) :
    hpack_check_mandatory_pseudos st = ProtoError.None ↔ st.pseudo_mask = HPACK_PSEUDO_STATUS := by
  unfold hpack_check_mandatory_pseudos
  have hne : (HpackBlockKind.ResponseHeaders == HpackBlockKind.Trailers) = false := rfl
  simp only [Id.run, pure, Pure.pure, hk, hne, Bool.false_eq_true, beq_self_eq_true, ite_true, ite_false]
  by_cases hs : st.pseudo_mask = HPACK_PSEUDO_STATUS
  · simp [hs]
  · simp [beq_false_of_ne hs, hs]

theorem hpack_check_mandatory_pseudos_req_rejects_status (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hs : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) ≠ 0) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  unfold hpack_check_mandatory_pseudos
  have hne1 : (HpackBlockKind.RequestHeaders == HpackBlockKind.Trailers) = false := rfl
  have hne2 : (HpackBlockKind.RequestHeaders == HpackBlockKind.ResponseHeaders) = false := rfl
  simp [Id.run, pure, Pure.pure, hk, hne1, hne2, beq_false_of_ne hs]

theorem hpack_check_mandatory_pseudos_req_requires_method (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hm : (st.pseudo_mask &&& HPACK_PSEUDO_METHOD) = 0) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  unfold hpack_check_mandatory_pseudos
  have hne1 : (HpackBlockKind.RequestHeaders == HpackBlockKind.Trailers) = false := rfl
  have hne2 : (HpackBlockKind.RequestHeaders == HpackBlockKind.ResponseHeaders) = false := rfl
  simp only [Id.run, pure, Pure.pure, hk, hne1, hne2, Bool.false_eq_true, ite_false, hm, bne_self_eq_false]
  split <;> rfl

theorem hpack_check_mandatory_pseudos_asterisk_requires_options (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hstar : st.seen_path_star = true) (hno : st.seen_options = false) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  unfold hpack_check_mandatory_pseudos
  have hne1 : (HpackBlockKind.RequestHeaders == HpackBlockKind.Trailers) = false := rfl
  have hne2 : (HpackBlockKind.RequestHeaders == HpackBlockKind.ResponseHeaders) = false := rfl
  simp only [Id.run, pure, Pure.pure, hk, hne1, hne2, Bool.false_eq_true, ite_false,
    hstar, hno, Bool.not_false, Bool.and_self]
  split
  · rfl
  · split
    · rfl
    · rfl

theorem hpack_check_mandatory_pseudos_protocol_requires_connect_and_auth (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hp : (st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) ≠ 0)
    (hbad : st.seen_connect = false ∨ (st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) = 0) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  unfold hpack_check_mandatory_pseudos
  have hne1 : (HpackBlockKind.RequestHeaders == HpackBlockKind.Trailers) = false := rfl
  have hne2 : (HpackBlockKind.RequestHeaders == HpackBlockKind.ResponseHeaders) = false := rfl
  have hp_bne : ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) != 0) = true := bne_iff_ne.mpr hp
  have hp_beq : ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) == 0) = false := beq_false_of_ne hp
  simp only [Id.run, pure, Pure.pure, hk, hne1, hne2, Bool.false_eq_true, ite_false,
    hp_beq, hp_bne, Bool.and_false, Bool.true_and]
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · split
        · rfl
        · rcases hbad with hc | ha
          · simp [hc]
          · simp [ha]

theorem hpack_bit_set_get_out_of_range (lo hi : UInt64) (idx : Int64)
    (hout : idx.toInt < 0 ∨ 128 ≤ idx.toInt) :
    hpack_bit_set lo hi idx = (lo, hi) ∧ hpack_bit_get lo hi idx = false := by
  unfold hpack_bit_set hpack_bit_get
  have hcond : ((idx >= 0) && (idx < 128)) = false := by
    rcases hout with h1 | h2
    · have hnot : ¬(idx ≥ 0) := fun h => by
        have := Int64.le_iff_toInt_le.mp h
        have h0 : (0 : Int64).toInt = 0 := rfl; omega
      simp [hnot]
    · have hnot : ¬(idx < 128) := fun h => by
        have := Int64.lt_iff_toInt_lt.mp h
        have h128 : (128 : Int64).toInt = 128 := rfl; omega
      simp [hnot]
  simp [Id.run, pure, Pure.pure, hcond]

theorem hpack_bit_set_get_self (lo hi : UInt64) (idx : Int64)
    (hlo : 0 ≤ idx.toInt) (hhi : idx.toInt < 128) :
    let (lo', hi') := hpack_bit_set lo hi idx
    hpack_bit_get lo' hi' idx = true := by
  unfold hpack_bit_set hpack_bit_get
  have hcond : ((idx >= 0) && (idx < 128)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, Int64.le_iff_toInt_le,
      Int64.lt_iff_toInt_lt]
    have h0 : (0 : Int64).toInt = 0 := rfl
    have h128 : (128 : Int64).toInt = 128 := rfl
    omega
  simp only [Id.run, pure, Pure.pure, hcond, Bool.not_true, Bool.false_eq_true, ite_false]
  have hbit_ne0 : ∀ (w m : UInt64), m ≠ 0 → ((w ||| m) &&& m) ≠ 0 := by
    intro w m hm hzero
    apply hm
    have h1 : (w ||| m) &&& m = m := by
      apply UInt64.eq_of_toBitVec_eq
      apply BitVec.eq_of_getLsbD_eq
      intro k hk
      simp only [UInt64.toBitVec_and, UInt64.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
      cases m.toBitVec.getLsbD k <;> simp
    rw [h1] at hzero; exact hzero
  have hshl_ne0 : ∀ (k : UInt64), k.toNat < 64 → Hiss.shl (1 : UInt64) k ≠ 0 := by
    intro k hk hzero
    have hnat := congrArg UInt64.toNat hzero
    rw [shl_u64_u64_eq, UInt64.toNat_shiftLeft] at hnat
    have hmod : (UInt64.ofNat (k.toNat % 64)).toNat % 64 = k.toNat := by
      rw [UInt64.toNat_ofNat']; omega
    rw [hmod, Nat.shiftLeft_eq] at hnat
    have h1 : (1 : UInt64).toNat = 1 := rfl
    have h0 : (0 : UInt64).toNat = 0 := rfl
    rw [h1, h0, Nat.one_mul] at hnat
    have hpow_lt : 2 ^ k.toNat < 2 ^ 64 := Nat.pow_lt_pow_right (by omega) hk
    have hpow_pos : 0 < 2 ^ k.toNat := Nat.two_pow_pos k.toNat
    rw [Nat.mod_eq_of_lt hpow_lt] at hnat
    omega
  by_cases hlt64 : idx < 64
  · simp only [hlt64, ite_true, bne_iff_ne]
    have hlt64' : idx.toInt < 64 := by
      have := Int64.lt_iff_toInt_lt.mp hlt64
      have h64 : (64 : Int64).toInt = 64 := rfl; omega
    have hcast : (Hiss.cast idx : UInt64).toNat = idx.toInt.toNat := by
      change (UInt64.ofBitVec (BitVec.ofInt 64 idx.toInt)).toNat = idx.toInt.toNat
      rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt]; omega
    exact hbit_ne0 lo _ (hshl_ne0 _ (by omega))
  · simp only [hlt64, ite_false, bne_iff_ne]
    have hge64 : 64 ≤ idx.toInt := by
      have := mt Int64.lt_iff_toInt_lt.mpr hlt64
      have h64 : (64 : Int64).toInt = 64 := rfl; omega
    have hsub : (idx - 64).toInt = idx.toInt - 64 := by
      rw [Int64.toInt_sub]
      have h64 : (64 : Int64).toInt = 64 := rfl
      rw [h64]; exact Int.bmod_eq_of_le (by omega) (by omega)
    have hcast : (Hiss.cast (idx - 64) : UInt64).toNat = (idx.toInt - 64).toNat := by
      change (UInt64.ofBitVec (BitVec.ofInt 64 (idx - 64).toInt)).toNat = _
      rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt, hsub]; omega
    exact hbit_ne0 hi _ (hshl_ne0 _ (by omega))

theorem hpack_is_volatile_vectors :
    hpack_is_volatile ":path".toUTF8.data = true ∧
    hpack_is_volatile "content-length".toUTF8.data = true ∧
    hpack_is_volatile "set-cookie".toUTF8.data = true ∧
    hpack_is_volatile "content-type".toUTF8.data = false := by
  decide

end WingProofs.SparHpackProps

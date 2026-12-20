-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.SparQuill` and `WingModels.SparHpack`
-- (generated from spar/quill.goose and spar/hpack.goose). Pure kernel proofs.
import WingModels.SparQuill
import WingModels.SparHpack

namespace WingVerify.SparQuillHpack

open Hiss
open WingModels.SparQuill
open WingModels.SparHpack

-- ---- SparQuill: authority validation (RFC 9113 Section 8.3.1) --------------

theorem is_forbidden_authority_byte_ctl_sp_del (b : UInt8)
    (h : b ≤ 0x20 ∨ b ≥ 0x7F) :
    is_forbidden_authority_byte b = true := by
  unfold is_forbidden_authority_byte
  dsimp only [Id.run, pure, Pure.pure]
  rcases h with h1 | h2
  · simp [h1]
  · simp [h2]

theorem is_forbidden_authority_byte_delims (b : UInt8)
    (h : b = 47 ∨ b = 63 ∨ b = 35 ∨ b = 64 ∨ b = 44 ∨ b = 92 ∨
         b = 34 ∨ b = 60 ∨ b = 62 ∨ b = 94 ∨ b = 96 ∨ b = 123 ∨ b = 124 ∨ b = 125) :
    is_forbidden_authority_byte b = true := by
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem is_valid_authority_empty : is_valid_authority #[] = false := by
  decide

#guard is_valid_authority #[101, 120, 97, 109, 112, 108, 101, 46, 99, 111, 109] == true
#guard is_valid_authority #[117, 64, 101, 120] == false -- "u@ex"
#guard is_valid_authority #[101, 120, 47, 97] == false -- "ex/a"

-- ---- SparHpack: RFC 7541 Section 5.1 integer decoding ----------------------

-- RFC 7541 Appendix C.1.1 / C.1.2 / C.1.3 test vectors
#guard hpack_decode_int #[0x0A] 0 5 == .ok (10, true, 1)
#guard hpack_decode_int #[0x1F, 0x9A, 0x0A] 0 5 == .ok (1337, true, 3)
#guard hpack_decode_int #[0x2A] 0 8 == .ok (42, true, 1)
-- Truncated continuation leaves idx unchanged
#guard hpack_decode_int #[0x1F, 0x9A] 0 5 == .ok (0, false, 0)
-- Shift overflow guard (FIND-401)
#guard hpack_decode_int #[0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0x10] 0 5 == .ok (0, false, 0)

theorem hpack_decode_int_bad_prefix (src : Array UInt8) (idx : Int64) (p : UInt8)
    (h : p < 1 ∨ p > 8) :
    hpack_decode_int src idx p = .ok (0, false, idx) := by
  unfold hpack_decode_int
  have hcond :
      ¬((((idx >= 0) && (idx < Hiss.len src)) && (p >= 1)) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨⟨_, h1⟩, h2⟩
    rcases h with hlt | hgt
    · exact absurd hlt (UInt8.not_lt.mpr h1)
    · exact absurd hgt (UInt8.not_lt.mpr h2)
  simp [hcond, pure, Except.pure]

theorem hpack_decode_int_out_of_bounds (src : Array UInt8) (idx : Int64) (p : UInt8)
    (h : idx < 0 ∨ idx ≥ Hiss.len src) :
    hpack_decode_int src idx p = .ok (0, false, idx) := by
  unfold hpack_decode_int
  have hcond :
      ¬((((idx >= 0) && (idx < Hiss.len src)) && (p >= 1)) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨⟨⟨h0, h1⟩, _⟩, _⟩
    rcases h with hneg | hge
    · exact absurd hneg (Int64.not_lt.mpr h0)
    · exact absurd h1 (Int64.not_lt.mpr hge)
  simp [hcond, pure, Except.pure]

-- ---- SparHpack: 128-bit skip bitset ----------------------------------------

private theorem u64_bit_get_set_same (lo : UInt64) (k : UInt64) (hk : k.toNat < 64) :
    ((lo ||| Hiss.shl 1 k) &&& Hiss.shl 1 k) ≠ 0 := by
  have hm : k.toNat % 64 = k.toNat := Nat.mod_eq_of_lt hk
  have hsh : Hiss.shl (1 : UInt64) k = (1 : UInt64) <<< (UInt64.ofNat (k.toNat % 64)) := by
    simpa [Hiss.shl, ShiftCount.toIntCount] using shl_u64_nat_eq (1 : UInt64) k.toNat
  rw [hsh, hm]
  have hne : (1 : UInt64) <<< UInt64.ofNat k.toNat ≠ 0 := by
    intro h0
    have ht := congrArg UInt64.toNat h0
    have hk_nat : (UInt64.ofNat k.toNat).toNat = k.toNat := by
      change (k.toNat % 2 ^ 64) = k.toNat
      exact Nat.mod_eq_of_lt (by omega)
    rw [UInt64.toNat_shiftLeft, show (1 : UInt64).toNat = 1 from rfl,
      hk_nat, Nat.mod_eq_of_lt hk, Nat.shiftLeft_eq, Nat.one_mul,
      Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hk)] at ht
    have hpos : 0 < 2 ^ k.toNat := Nat.pow_pos (by omega)
    change 2 ^ k.toNat = 0 at ht
    omega
  intro hzero
  have habs : (lo ||| ((1 : UInt64) <<< UInt64.ofNat k.toNat)) &&&
      ((1 : UInt64) <<< UInt64.ofNat k.toNat) =
      (1 : UInt64) <<< UInt64.ofNat k.toNat := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt64.toBitVec_and, UInt64.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
    cases (((1 : UInt64) <<< UInt64.ofNat k.toNat).toBitVec.getLsbD i) <;> simp
  rw [habs] at hzero
  exact hne hzero

private theorem u64_bit_get_set_other (lo : UInt64) (k j : UInt64)
    (hk : k.toNat < 64) (hj : j.toNat < 64) (hne : k ≠ j) :
    ((lo ||| Hiss.shl 1 k) &&& Hiss.shl 1 j) = (lo &&& Hiss.shl 1 j) := by
  have hk_sh : Hiss.shl (1 : UInt64) k = (1 : UInt64) <<< (UInt64.ofNat k.toNat) := by
    simpa [Hiss.shl, ShiftCount.toIntCount, Nat.mod_eq_of_lt hk] using
      shl_u64_nat_eq (1 : UInt64) k.toNat
  have hj_sh : Hiss.shl (1 : UInt64) j = (1 : UInt64) <<< (UInt64.ofNat j.toNat) := by
    simpa [Hiss.shl, ShiftCount.toIntCount, Nat.mod_eq_of_lt hj] using
      shl_u64_nat_eq (1 : UInt64) j.toNat
  rw [hk_sh, hj_sh]
  have hne_nat : k.toNat ≠ j.toNat := fun h =>
    hne (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
  have hdisj : ((1 : UInt64) <<< UInt64.ofNat k.toNat) &&&
      ((1 : UInt64) <<< UInt64.ofNat j.toNat) = 0 := by
    apply UInt64.eq_of_toBitVec_eq
    apply BitVec.eq_of_toNat_eq
    have hkn : (UInt64.ofNat k.toNat).toNat = k.toNat := by
      change k.toNat % 2 ^ 64 = k.toNat; exact Nat.mod_eq_of_lt (by omega)
    have hjn : (UInt64.ofNat j.toNat).toNat = j.toNat := by
      change j.toNat % 2 ^ 64 = j.toNat; exact Nat.mod_eq_of_lt (by omega)
    change (((1 : UInt64) <<< UInt64.ofNat k.toNat).toNat &&&
      ((1 : UInt64) <<< UInt64.ofNat j.toNat).toNat) = 0
    rw [UInt64.toNat_shiftLeft, UInt64.toNat_shiftLeft,
      show (1 : UInt64).toNat = 1 from rfl, hkn, hjn,
      Nat.mod_eq_of_lt hk, Nat.mod_eq_of_lt hj,
      Nat.shiftLeft_eq, Nat.shiftLeft_eq, Nat.one_mul, Nat.one_mul,
      Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hk),
      Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hj)]
    apply Nat.eq_of_testBit_eq
    intro i
    simp [Nat.testBit_and, Nat.testBit_two_pow]
    intro hi1 hi2
    exact absurd (hi1.trans hi2.symm) hne_nat
  calc
    (lo ||| ((1 : UInt64) <<< UInt64.ofNat k.toNat)) &&& ((1 : UInt64) <<< UInt64.ofNat j.toNat)
      = (lo &&& ((1 : UInt64) <<< UInt64.ofNat j.toNat)) |||
        (((1 : UInt64) <<< UInt64.ofNat k.toNat) &&& ((1 : UInt64) <<< UInt64.ofNat j.toNat)) := by
          apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
          simp only [UInt64.toBitVec_and, UInt64.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
          cases lo.toBitVec.getLsbD i <;>
            cases ((1 : UInt64) <<< UInt64.ofNat k.toNat).toBitVec.getLsbD i <;>
            cases ((1 : UInt64) <<< UInt64.ofNat j.toNat).toBitVec.getLsbD i <;> simp
    _ = (lo &&& ((1 : UInt64) <<< UInt64.ofNat j.toNat)) := by
          rw [hdisj]; apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp

private theorem cast_i64_u64_toNat_lt64 (x : Int64) (h0 : 0 ≤ x.toInt) (h1 : x.toInt < 64) :
    (Hiss.cast x : UInt64).toNat = x.toInt.toNat := by
  rw [cast_i64_u64_eq]
  change x.toBitVec.toNat = x.toBitVec.toInt.toNat
  rw [BitVec.toInt_eq_toNat_bmod]
  have hx := x.toBitVec.isLt
  have h0' : 0 ≤ x.toBitVec.toInt := h0
  have h1' : x.toBitVec.toInt < 64 := h1
  rw [BitVec.toInt_eq_toNat_bmod] at h0' h1'
  unfold Int.bmod at h0' h1' ⊢
  dsimp only at h0' h1' ⊢
  split at h0' <;> split at h1' <;> split <;> omega

theorem hpack_bit_set_out_of_range (lo hi : UInt64) (idx : Int64)
    (h : idx < 0 ∨ idx ≥ 128) :
    hpack_bit_set lo hi idx = (lo, hi) ∧ hpack_bit_get lo hi idx = false := by
  have hcond : ¬((idx >= 0) && (idx < 128)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨h0, h1⟩
    rcases h with hn | hg
    · exact absurd hn (Int64.not_lt.mpr h0)
    · exact absurd h1 (Int64.not_lt.mpr hg)
  simp [hpack_bit_set, hpack_bit_get, hcond, Id.run, pure, Pure.pure]

theorem hpack_bit_set_get_same (lo hi : UInt64) (idx : Int64)
    (h0 : idx ≥ 0) (h1 : idx < 128) :
    let (lo', hi') := hpack_bit_set lo hi idx
    hpack_bit_get lo' hi' idx = true := by
  have h0i : 0 ≤ idx.toInt := by
    have := Int64.le_iff_toInt_le.mp h0
    have hz : (0 : Int64).toInt = 0 := by decide
    omega
  have h1i : idx.toInt < 128 := by
    have := Int64.lt_iff_toInt_lt.mp h1
    have h128 : (128 : Int64).toInt = 128 := by decide
    omega
  have hcond : ((idx >= 0) && (idx < 128)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]; exact ⟨h0, h1⟩
  by_cases hlt : idx < 64
  · have h64i : idx.toInt < 64 := by
      have := Int64.lt_iff_toInt_lt.mp hlt
      have h64 : (64 : Int64).toInt = 64 := by decide
      omega
    have hk : (Hiss.cast idx : UInt64).toNat < 64 := by
      rw [cast_i64_u64_toNat_lt64 idx h0i h64i]; omega
    simp only [hpack_bit_set, hpack_bit_get, hcond, hlt, Id.run, pure, Pure.pure,
      Bool.not_true, Bool.false_eq_true, ↓reduceIte, bne_iff_ne]
    exact u64_bit_get_set_same lo (Hiss.cast idx : UInt64) hk
  · have hge64 : 64 ≤ idx.toInt := by
      have := Int64.not_lt.mp hlt
      have := Int64.le_iff_toInt_le.mp this
      have h64 : (64 : Int64).toInt = 64 := by decide
      omega
    have hsub_toInt : (idx - 64).toInt = idx.toInt - 64 := by
      have hsub_eq : (idx - 64).toBitVec = BitVec.ofInt 64 (idx.toInt - 64) := by
        apply BitVec.eq_of_toInt_eq
        rw [show (idx - 64).toBitVec = idx.toBitVec - (64 : Int64).toBitVec from rfl,
          BitVec.toInt_sub, BitVec.toInt_ofInt]
        have h64 : (64 : Int64).toBitVec.toInt = 64 := by decide
        rw [h64]
        rfl
      change (idx - 64).toBitVec.toInt = idx.toInt - 64
      rw [hsub_eq, BitVec.toInt_ofInt]
      unfold Int.bmod; dsimp only
      rw [Int.emod_eq_of_lt (by omega) (by omega)]
      split <;> omega
    have hk : (Hiss.cast (idx - 64) : UInt64).toNat < 64 := by
      rw [cast_i64_u64_toNat_lt64 (idx - 64) (by omega) (by omega)]; omega
    simp only [hpack_bit_set, hpack_bit_get, hcond, hlt, Id.run, pure, Pure.pure,
      Bool.not_true, Bool.false_eq_true, ↓reduceIte, bne_iff_ne]
    exact u64_bit_get_set_same hi (Hiss.cast (idx - 64) : UInt64) hk

-- ---- SparHpack: RFC 9113 Sections 8.1.3 & 8.3 pseudo-header role isolation -

theorem hpack_record_pseudo_rejects_trailers (st : HpackBlockState) (name val : Array UInt8)
    (hk : st.kind = HpackBlockKind.Trailers) :
    hpack_record_pseudo st name val = .ok (ProtoError.ProtocolError, st) := by
  simp [hpack_record_pseudo, hk, pure, Except.pure]

theorem hpack_record_pseudo_rejects_after_regular (st : HpackBlockState) (name val : Array UInt8)
    (hr : st.seen_regular = true) :
    hpack_record_pseudo st name val = .ok (ProtoError.ProtocolError, st) := by
  simp [hpack_record_pseudo, hr, pure, Except.pure]

theorem hpack_record_pseudo_rejects_empty_val (st : HpackBlockState) (name : Array UInt8) :
    hpack_record_pseudo st name #[] = .ok (ProtoError.ProtocolError, st) := by
  simp [hpack_record_pseudo, Hiss.len, pure, Except.pure]

theorem hpack_check_mandatory_pseudos_trailers (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.Trailers) :
    hpack_check_mandatory_pseudos st = ProtoError.None ↔ st.pseudo_mask = 0 := by
  simp [hpack_check_mandatory_pseudos, hk, Id.run, pure, Pure.pure]

theorem hpack_check_mandatory_pseudos_response (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.ResponseHeaders) :
    hpack_check_mandatory_pseudos st = ProtoError.None ↔
      st.pseudo_mask = HPACK_PSEUDO_STATUS := by
  simp [hpack_check_mandatory_pseudos, hk, Id.run, pure, Pure.pure]

theorem hpack_check_mandatory_pseudos_request_rejects_status (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hs : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) ≠ 0) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  simp [hpack_check_mandatory_pseudos, hk, hs, Id.run, pure, Pure.pure]

theorem hpack_check_mandatory_pseudos_request_requires_method (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hm : (st.pseudo_mask &&& HPACK_PSEUDO_METHOD) = 0) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  unfold hpack_check_mandatory_pseudos
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hk, reduceCtorEq, beq_iff_eq, ↓reduceIte]
  by_cases hs : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0 <;> simp [hs, hm]

theorem hpack_check_mandatory_pseudos_request_rejects_path_star_non_options (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hp : st.seen_path_star = true) (ho : st.seen_options = false) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  unfold hpack_check_mandatory_pseudos
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hk, reduceCtorEq, beq_iff_eq, ↓reduceIte, hp, ho, Bool.not_false, Bool.and_self]
  by_cases hs : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0 <;>
    by_cases hm : (st.pseudo_mask &&& HPACK_PSEUDO_METHOD) = 0 <;>
    simp [hs, hm]

#guard hpack_is_volatile #[58, 112, 97, 116, 104] == true -- ":path"
#guard hpack_is_volatile #[115, 101, 116, 45, 99, 111, 111, 107, 105, 101] == true -- "set-cookie"
#guard hpack_is_volatile #[99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101] == false -- "content-type"

end WingVerify.SparQuillHpack

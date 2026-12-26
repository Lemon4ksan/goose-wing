-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.QpackCodec`
-- (translated from goose-wing/http3/qpack_codec.goose).
-- Covers RFC 9204 §4.1.1 (prefix integers), §4.5.1.1 (RIC round-trip & bounds),
-- §4.5.1.2 (Base sign/delta round-trip & RIC=0/S=1 defense), and field-line syntax validation.
import WingProofs.Gen.QpackCodec

namespace WingProofs.QpackCodecProps

open Hiss
open WingProofs.Gen.QpackCodec

-- Ground-truth checks (RFC 9204 §4.1.1, §4.5.1).
#guard qpack_decode_int #[0x0A] 0 5 == .ok (10, 1, true)
#guard qpack_decode_int #[0x1F, 0x9A, 0x0A] 0 5 == .ok (1337, 3, true)
#guard qpack_decode_int #[0x1F] 0 5 == .ok (0, 0, false)
#guard qpack_decode_int #[0x0A] 0 0 == .ok (0, 0, false)
#guard qpack_decode_int #[0x0A] 0 9 == .ok (0, 0, false)
#guard decode_ric 0 0 4096 == .ok (0, .None)
#guard encode_ric 0 4096 == .ok 0
#guard encode_ric 1 4096 == .ok 2
#guard decode_ric 2 1 4096 == .ok (1, .None)
#guard decode_base 1 0 0 == (0, .DecompressionFailed)
#guard decode_base 0 5 0 == (5, .None)
#guard encode_base 10 7 == (0, 3)
#guard encode_base 5 7 == (1, 1)
#guard decode_base 0 3 7 == (10, .None)
#guard decode_base 1 1 7 == (5, .None)
#guard validate_qpack_field_name #[] == .ok false
#guard validate_qpack_field_name #[58] == .ok false
#guard validate_qpack_field_name #[58, 109, 101, 116, 104, 111, 100] == .ok true -- ":method"
#guard validate_qpack_field_name #[72, 111, 115, 116] == .ok false -- "Host"
#guard validate_qpack_field_val #[] == .ok true
#guard validate_qpack_field_val #[32, 97] == .ok false -- leading SP

private theorem uint64_div_32 (x : UInt64) :
    Hiss.div x 32 = .ok (UInt64.ofNat (x.toNat / 32)) := by
  unfold Hiss.div
  simp only [goose_int_toInt_u64, show GooseInt.signed UInt64 = false from rfl,
    Bool.false_and, Bool.false_eq_true, ↓reduceIte]
  have hne : ((32 : UInt64).toNat : Int) ≠ 0 := by decide
  simp only [beq_iff_eq, hne, ↓reduceIte]
  rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg _), ← Int.natCast_ediv]
  change Except.ok (UInt64.ofBitVec (BitVec.ofInt 64 ((x.toNat / 32 : Nat) : Int))) = _
  rw [BitVec.ofInt_natCast]
  rfl

private theorem uint64_emod_pos (x y : UInt64) (hy : y ≠ 0) :
    Hiss.emod x y = .ok (UInt64.ofNat (x.toNat % y.toNat)) := by
  unfold Hiss.emod
  have hne : (y.toNat : Int) ≠ 0 := by
    intro hz
    have h0 : y.toNat = 0 := by omega
    exact hy (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h0))
  simp only [goose_int_toInt_u64, beq_iff_eq, hne, ↓reduceIte]
  change Except.ok (UInt64.ofBitVec (BitVec.ofInt 64 ((x.toNat : Int) % (y.toNat : Int)))) = _
  rw [← Int.natCast_emod, BitVec.ofInt_natCast]
  rfl

/-- RFC 9204 §4.5.1.1: Encoded RIC `0` always decodes to `0`. -/
theorem decode_ric_zero (ti max_cap : UInt64) :
    decode_ric 0 ti max_cap = .ok (0, QpackError.None) := by
  simp [decode_ric, pure, Except.pure]

/-- RFC 9204 §4.5.1.1: RIC `0` always encodes to `0`. -/
theorem encode_ric_zero (max_cap : UInt64) :
    encode_ric 0 max_cap = .ok 0 := by
  simp [encode_ric, pure, Except.pure]

/-- RFC 9204 §4.5.1.1: Non-zero `encode_ric` lies in `[1, 2 * max_entries]`. -/
theorem encode_ric_bounds (ric max_cap : UInt64) (hpos : ric ≠ 0) (hcap : max_cap ≥ 32) :
    ∃ e, encode_ric ric max_cap = .ok e ∧
      1 ≤ e.toNat ∧ e.toNat ≤ 2 * (max_cap.toNat / 32) := by
  have h32 : (32 : UInt64).toNat = 32 := rfl
  have h2 : (2 : UInt64).toNat = 2 := rfl
  have h1 : (1 : UInt64).toNat = 1 := rfl
  have hcap_n : 32 ≤ max_cap.toNat := by
    have := UInt64.le_iff_toNat_le.mp hcap; omega
  have hmax_lt : max_cap.toNat < 2 ^ 64 := max_cap.toBitVec.isLt
  have hm_ge : 1 ≤ max_cap.toNat / 32 := by omega
  have hm_lt : max_cap.toNat / 32 < 2 ^ 59 := by omega
  have hfr_lt : 2 * (max_cap.toNat / 32) < 2 ^ 64 := by omega
  have hme_nat : (UInt64.ofNat (max_cap.toNat / 32)).toNat = max_cap.toNat / 32 := by
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]
  have hfr_nat : (2 * UInt64.ofNat (max_cap.toNat / 32)).toNat = 2 * (max_cap.toNat / 32) := by
    rw [UInt64.toNat_mul, h2, hme_nat, Nat.mod_eq_of_lt hfr_lt]
  have hfr_ne : (2 * UInt64.ofNat (max_cap.toNat / 32)) ≠ 0 := by
    intro h0
    have h0n : (2 * UInt64.ofNat (max_cap.toNat / 32)).toNat = 0 := congrArg UInt64.toNat h0
    rw [hfr_nat] at h0n; omega
  have hmod_lt : ric.toNat % (2 * (max_cap.toNat / 32)) < 2 * (max_cap.toNat / 32) :=
    Nat.mod_lt _ (by omega)
  have hmod_lt64 : ric.toNat % (2 * (max_cap.toNat / 32)) < 2 ^ 64 := by omega
  have he_nat : (UInt64.ofNat (ric.toNat % (2 * UInt64.ofNat (max_cap.toNat / 32)).toNat) + 1).toNat =
      ric.toNat % (2 * (max_cap.toNat / 32)) + 1 := by
    rw [UInt64.toNat_add, h1, hfr_nat, UInt64.toNat_ofNat',
      Nat.mod_eq_of_lt hmod_lt64, Nat.mod_eq_of_lt (by omega)]
  refine ⟨UInt64.ofNat (ric.toNat % (2 * UInt64.ofNat (max_cap.toNat / 32)).toNat) + 1, ?_,
    by omega, by omega⟩
  unfold encode_ric QPACK_ENTRY_OVERHEAD
  simp only [hpos, beq_iff_eq, ↓reduceIte, uint64_div_32, bind, Except.bind, hfr_ne,
    uint64_emod_pos _ _ hfr_ne, pure, Except.pure]

/-- RFC 9204 §4.5.1.1: Any successfully decoded RIC is `0` or within `[1, 2^62 - 1]`. -/
theorem decode_ric_range_bound (enc_ric ti max_cap r : UInt64)
    (h : decode_ric enc_ric ti max_cap = .ok (r, QpackError.None)) :
    r = 0 ∨ (1 ≤ r.toNat ∧ r ≤ 0x3FFFFFFFFFFFFFFF) := by
  unfold decode_ric at h
  by_cases hz : enc_ric = 0
  · simp [hz, pure, Except.pure] at h; left; exact h.symm
  · right
    simp only [hz, beq_iff_eq, ↓reduceIte, bind, Except.bind] at h
    cases hd1 : Hiss.div max_cap QPACK_ENTRY_OVERHEAD with
    | error e => simp [hd1] at h
    | ok max_entries =>
      simp only [hd1] at h
      split at h
      · simp [pure, Except.pure] at h
      split at h
      · simp [pure, Except.pure] at h
      cases hd2 : Hiss.div (ti + max_entries) (2 * max_entries) with
      | error e => simp [hd2] at h
      | ok q =>
        simp only [hd2] at h
        split at h
        · simp [pure, Except.pure] at h
        have htail : ∀ v : UInt64,
            (if (!((v != 0) && (v <= 0x3FFFFFFFFFFFFFFF))) = true then
              (Except.ok (0, QpackError.DecompressionFailed) : Res (UInt64 × QpackError))
            else Except.ok (v, QpackError.None)) = Except.ok (r, QpackError.None) →
            1 ≤ r.toNat ∧ r ≤ 0x3FFFFFFFFFFFFFFF := by
          intro v hv
          by_cases hok : ((v != 0) && (v <= 0x3FFFFFFFFFFFFFFF)) = true
          · simp only [hok, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
              Except.ok.injEq, Prod.mk.injEq] at hv
            obtain ⟨hv_eq, _⟩ := hv
            subst hv_eq
            simp only [Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq] at hok
            exact ⟨Nat.pos_of_ne_zero (fun hz => hok.1 (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hz))), hok.2⟩
          · simp [hok] at hv
        split at h
        · split at h
          · simp [pure, Except.pure] at h
          · exact htail _ (by simpa only [pure, Except.pure] using h)
        · exact htail _ (by simpa only [pure, Except.pure] using h)

/-- RFC 9204 §4.5.1.1: `decode_ric (encode_ric ric max_cap) ti max_cap = ric`
whenever `ric` lies within the decoder window `(max_value - full_range, max_value]`. -/
theorem decode_ric_encode_ric_roundtrip (ric ti max_cap : UInt64)
    (hcap : max_cap ≥ 32)
    (hric_pos : 1 ≤ ric.toNat) (hric_max : ric ≤ 0x3FFFFFFFFFFFFFFF)
    (hwin_no_ovf : ti.toNat + max_cap.toNat / 32 < 2 ^ 64)
    (hrel_lo : ric.toNat ≤ ti.toNat + max_cap.toNat / 32)
    (hrel_hi : ti.toNat + max_cap.toNat / 32 < ric.toNat + 2 * (max_cap.toNat / 32)) :
    ∃ e, encode_ric ric max_cap = .ok e ∧
      decode_ric e ti max_cap = .ok (ric, QpackError.None) := by
  have h32 : (32 : UInt64).toNat = 32 := rfl
  have h2 : (2 : UInt64).toNat = 2 := rfl
  have h1 : (1 : UInt64).toNat = 1 := rfl
  have hmax64 : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := rfl
  let me := max_cap.toNat / 32
  let fr := 2 * me
  let mv := ti.toNat + me
  have hme_ge : 1 ≤ me := by
    have hcap_n : 32 ≤ max_cap.toNat := UInt64.le_iff_toNat_le.mp hcap
    dsimp only [me]; omega
  have hfr_pos : 0 < fr := by dsimp only [fr]; omega
  have hfr_lt : fr < 2 ^ 64 := by
    have hml : max_cap.toNat < 2 ^ 64 := max_cap.toBitVec.isLt
    change 2 * (max_cap.toNat / 32) < 2 ^ 64; omega
  have hme_u : (UInt64.ofNat me).toNat = me := by
    have hme_lt : me < 2 ^ 64 := by
      have hml : max_cap.toNat < 2 ^ 64 := max_cap.toBitVec.isLt
      change max_cap.toNat / 32 < 2 ^ 64; omega
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hme_lt]
  have hfr_u : (2 * UInt64.ofNat me).toNat = fr := by
    rw [UInt64.toNat_mul, h2, hme_u, Nat.mod_eq_of_lt hfr_lt]
  have hfr_ne : (2 * UInt64.ofNat me) ≠ 0 := by
    intro h0; have h0n : (2 * UInt64.ofNat me).toNat = 0 := congrArg UInt64.toNat h0
    rw [hfr_u] at h0n; omega
  have hric_ne : ric ≠ 0 := by
    intro h0; have h0n : ric.toNat = 0 := congrArg UInt64.toNat h0; omega
  let e := UInt64.ofNat (ric.toNat % fr) + 1
  have he_nat : e.toNat = ric.toNat % fr + 1 := by
    have hm : ric.toNat % fr < fr := Nat.mod_lt _ hfr_pos
    rw [UInt64.toNat_add, h1, UInt64.toNat_ofNat',
      Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  have he_ne : e ≠ 0 := by
    intro h0; have h0n : e.toNat = 0 := congrArg UInt64.toNat h0
    rw [he_nat] at h0n; omega
  have he_le : e.toNat ≤ fr := by
    have := Nat.mod_lt ric.toNat hfr_pos; omega
  have henc : encode_ric ric max_cap = .ok e := by
    unfold encode_ric QPACK_ENTRY_OVERHEAD
    dsimp only [bind, Except.bind]
    rw [ite_eq_right (by rw [beq_iff_eq]; exact hric_ne), uint64_div_32]
    dsimp only
    rw [show UInt64.ofNat (max_cap.toNat / 32) = UInt64.ofNat me from rfl]
    rw [ite_eq_right (by rw [beq_iff_eq]; exact hfr_ne), uint64_emod_pos ric (2 * UInt64.ofNat me) hfr_ne]
    simp only [pure, Except.pure, hfr_u]
    rfl
  have hmv_u : (ti + UInt64.ofNat me).toNat = mv := by
    rw [UInt64.toNat_add, hme_u, Nat.mod_eq_of_lt hwin_no_ovf]
  have hdiv_mv : Hiss.div (ti + UInt64.ofNat me) (2 * UInt64.ofNat me) =
      .ok (UInt64.ofNat (mv / fr)) := by
    unfold Hiss.div
    simp only [goose_int_toInt_u64, show GooseInt.signed UInt64 = false from rfl,
      Bool.false_and, Bool.false_eq_true, ↓reduceIte, hfr_u, hmv_u]
    have hfr_nz : (fr : Int) ≠ 0 := by omega
    simp only [beq_iff_eq, hfr_nz, ↓reduceIte]
    rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg _), ← Int.natCast_ediv]
    change Except.ok (UInt64.ofBitVec (BitVec.ofInt 64 ((mv / fr : Nat) : Int))) = _
    rw [BitVec.ofInt_natCast]
    rfl
  let mw := (mv / fr) * fr
  have hmw_le_mv : mw ≤ mv := Nat.div_mul_le_self mv fr
  have hmw_u : (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)).toNat = mw := by
    have hq_lt : mv / fr < 2 ^ 64 := by
      have := Nat.div_le_self mv fr; omega
    rw [UInt64.toNat_mul, UInt64.toNat_ofNat', hfr_u, Nat.mod_eq_of_lt hq_lt,
      Nat.mod_eq_of_lt (by omega)]
  have hmw_ovf : mw + (e.toNat - 1) < 2 ^ 64 := by
    have h62 : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 62 - 1 := rfl
    have hrm : ric.toNat ≤ 2 ^ 62 - 1 := UInt64.le_iff_toNat_le.mp hric_max
    have hfr60 : fr < 2 ^ 60 := by
      have hml : max_cap.toNat < 2 ^ 64 := max_cap.toBitVec.isLt
      change 2 * (max_cap.toNat / 32) < 2 ^ 60; omega
    have he1 : e.toNat - 1 < fr := by
      have hm : ric.toNat % fr < fr := Nat.mod_lt _ hfr_pos
      omega
    omega
  have hcand_nat : mw + (e.toNat - 1) = ric.toNat ∨ mw + (e.toNat - 1) = ric.toNat + fr := by
    have hr_div : fr * (ric.toNat / fr) + ric.toNat % fr = ric.toNat := Nat.div_add_mod ric.toNat fr
    have he1 : e.toNat - 1 = ric.toNat % fr := by omega
    have hq_cases : mv / fr = ric.toNat / fr ∨ mv / fr = ric.toNat / fr + 1 := by
      have hlo : ric.toNat / fr ≤ mv / fr := Nat.div_le_div_right hrel_lo
      have hhi : mv / fr ≤ ric.toNat / fr + 1 := by
        have hlt_mv : mv < (ric.toNat / fr + 2) * fr := by
          have h1e : (ric.toNat / fr + 2) * fr = fr * (ric.toNat / fr) + fr + fr := by
            rw [Nat.add_mul, Nat.mul_comm (ric.toNat / fr) fr, Nat.two_mul, ← Nat.add_assoc]
          have hrem : ric.toNat % fr < fr := Nat.mod_lt _ hfr_pos
          omega
        have := (Nat.div_lt_iff_lt_mul hfr_pos).mpr hlt_mv
        omega
      omega
    change (mv / fr) * fr + (e.toNat - 1) = ric.toNat ∨ (mv / fr) * fr + (e.toNat - 1) = ric.toNat + fr
    rw [he1]
    rcases hq_cases with hq | hq
    · left; rw [hq, Nat.mul_comm]; exact hr_div
    · right; rw [hq, Nat.add_mul, Nat.one_mul, Nat.mul_comm (ric.toNat / fr) fr]; omega
  refine ⟨e, henc, ?_⟩
  unfold decode_ric QPACK_ENTRY_OVERHEAD
  simp only [he_ne, beq_iff_eq, ↓reduceIte, uint64_div_32, bind, Except.bind,
    pure, Except.pure]
  have hchk1 : ((2 * UInt64.ofNat me > 0) && (e <= 2 * UInt64.ofNat me)) = true := by
    have h0 : (0 : UInt64).toNat = 0 := rfl
    apply (Bool.and_eq_true _ _).mpr
    constructor
    · exact decide_eq_true (UInt64.lt_iff_toNat_lt.mpr (by rw [h0, hfr_u]; exact hfr_pos))
    · exact decide_eq_true (UInt64.le_iff_toNat_le.mpr (by rw [hfr_u]; exact he_le))
  have hchk2 : ((0xFFFFFFFFFFFFFFFF - ti) >= UInt64.ofNat me) = true := by
    have hle : UInt64.ofNat me ≤ 0xFFFFFFFFFFFFFFFF - ti := by
      apply UInt64.le_iff_toNat_le.mpr
      rw [hme_u,
        UInt64.toNat_sub_of_le 0xFFFFFFFFFFFFFFFF ti (UInt64.le_iff_toNat_le.mpr (by rw [hmax64]; have := ti.toBitVec.isLt; omega)),
        hmax64]
      omega
    simp [hle]
  have hchk3 : ((0xFFFFFFFFFFFFFFFF - (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me))) >= (e - 1)) = true := by
    have hle : e - 1 ≤ 0xFFFFFFFFFFFFFFFF - (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)) := by
      apply UInt64.le_iff_toNat_le.mpr
      rw [UInt64.toNat_sub_of_le e 1 (UInt64.le_iff_toNat_le.mpr (by rw [h1]; omega)),
        UInt64.toNat_sub_of_le 0xFFFFFFFFFFFFFFFF _ (UInt64.le_iff_toNat_le.mpr (by rw [hmax64, hmw_u]; omega)),
        h1, hmax64, hmw_u]
      omega
    simp [hle]
  have hsum_nat : (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me) + e).toNat = mw + e.toNat := by
    have he_pos : 1 ≤ e.toNat := by rw [he_nat]; omega
    have he_m1 : e.toNat = (e.toNat - 1) + 1 := by omega
    have hlt64 : mw + e.toNat < 2 ^ 64 := by
      have h62 : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 62 - 1 := rfl
      have hrm : ric.toNat ≤ 2 ^ 62 - 1 := UInt64.le_iff_toNat_le.mp hric_max
      have hfr60 : fr < 2 ^ 60 := by
        have hml : max_cap.toNat < 2 ^ 64 := max_cap.toBitVec.isLt
        change 2 * (max_cap.toNat / 32) < 2 ^ 60; omega
      have hmw_lt : mw < 2 ^ 63 := by omega
      omega
    rw [UInt64.toNat_add, hmw_u, Nat.mod_eq_of_lt hlt64]
  have hraw_u : ((UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)) + e - 1).toNat =
      mw + (e.toNat - 1) := by
    have he_pos : 1 ≤ e.toNat := by rw [he_nat]; omega
    have hge1 : (1 : UInt64) ≤ (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)) + e :=
      UInt64.le_iff_toNat_le.mpr (by rw [h1, hsum_nat]; omega)
    rw [UInt64.toNat_sub_of_le _ 1 hge1, h1, hsum_nat]
    omega
  simp only [show UInt64.ofNat (max_cap.toNat / 32) = UInt64.ofNat me from rfl,
    hchk1, hchk2, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [hdiv_mv]
  dsimp only
  simp only [hchk3, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  have hok : (!((ric != 0) && (ric <= 0x3FFFFFFFFFFFFFFF))) = false := by
    simp [hric_ne, hric_max]
  rcases hcand_nat with h_eq | h_hi
  · have hn_gt : ¬ ((UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)) + e - 1 >
        ti + UInt64.ofNat me) := by
      intro hgt; have hgt_n := UInt64.lt_iff_toNat_lt.mp hgt
      rw [hmv_u, hraw_u] at hgt_n; omega
    have hreq : (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)) + e - 1 = ric := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me) + e - 1).toNat = ric.toNat
      rw [hraw_u, h_eq]
    have hn_gt_ric : ¬ (ric > ti + UInt64.ofNat me) := by
      intro hgt; have hgt_n := UInt64.lt_iff_toNat_lt.mp hgt
      rw [hmv_u] at hgt_n; omega
    simp only [hn_gt_ric, ↓reduceIte, hreq, hok, Bool.false_eq_true]
  · have h_gt : (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)) + e - 1 >
        ti + UInt64.ofNat me := by
      apply UInt64.lt_iff_toNat_lt.mpr; rw [hmv_u, hraw_u]; omega
    have h_gt_fr : (UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)) + e - 1 >
        2 * UInt64.ofNat me := by
      apply UInt64.lt_iff_toNat_lt.mpr; rw [hfr_u, hraw_u]; omega
    have hsub : ((UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me)) + e - 1) -
        (2 * UInt64.ofNat me) = ric := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change ((UInt64.ofNat (mv / fr) * (2 * UInt64.ofNat me) + e - 1) - (2 * UInt64.ofNat me)).toNat = ric.toNat
      rw [UInt64.toNat_sub_of_le _ _ (by rw [UInt64.le_iff_toNat_le, hfr_u, hraw_u]; omega),
        hraw_u, hfr_u]; omega
    simp only [h_gt, h_gt_fr, hsub, hok, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]

/-- RFC 9204 §4.5.1.2: Any sign bit other than `0` or `1` is rejected. -/
theorem decode_base_invalid_sign (s : UInt8) (d r : UInt64) (h0 : s ≠ 0) (h1 : s ≠ 1) :
    decode_base s d r = (0, QpackError.DecompressionFailed) := by
  have hb0 : (s == 0) = false := beq_false_of_ne h0
  have hb1 : (s == 1) = false := beq_false_of_ne h1
  simp [decode_base, hb0, hb1]

/-- RFC 9204 §4.5.1.2 (Defense qpack-ric-base): `RIC = 0` with `sign_bit = 1` is rejected. -/
theorem decode_base_ric_zero_sign_one (d : UInt64) :
    decode_base 1 d 0 = (0, QpackError.DecompressionFailed) := by
  simp [decode_base]

/-- RFC 9204 §4.5.1.2: `encode_base` always emits a valid 1-bit sign (`0` or `1`). -/
theorem encode_base_sign_valid (base ric : UInt64) :
    (encode_base base ric).1 = 0 ∨ (encode_base base ric).1 = 1 := by
  unfold encode_base
  dsimp only [Id.run, pure, Pure.pure]
  split
  · left; rfl
  · split
    · left; rfl
    · right; rfl

/-- RFC 9204 §4.5.1.2: `decode_base (encode_base base ric) ric = base` for all valid 62-bit indices. -/
theorem decode_base_encode_base_roundtrip (base ric : UInt64)
    (hric_pos : ric ≠ 0) (hbmax : base ≤ 0x3FFFFFFFFFFFFFFF) (hrmax : ric ≤ 0x3FFFFFFFFFFFFFFF) :
    let (s, d) := encode_base base ric
    decode_base s d ric = (base, QpackError.None) := by
  have h1 : (1 : UInt64).toNat = 1 := rfl
  have hmax64 : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := rfl
  unfold encode_base decode_base
  dsimp only [Id.run, pure, Pure.pure]
  have hrz : (ric == 0) = false := beq_false_of_ne hric_pos
  rw [UInt64.le_iff_toNat_le] at hbmax hrmax
  by_cases hge : base >= ric
  · simp only [hrz, hge, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, Bool.true_or, Bool.not_true]
    have hge_n : ric.toNat ≤ base.toNat := UInt64.le_iff_toNat_le.mp hge
    have hd_n : (base - ric).toNat = base.toNat - ric.toNat :=
      UInt64.toNat_sub_of_le base ric hge
    have hsum : ric + (base - ric) = base := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (ric + (base - ric)).toNat = base.toNat
      have hblt : base.toNat < 2 ^ 64 := base.toBitVec.isLt
      rw [UInt64.toNat_add, hd_n, show ric.toNat + (base.toNat - ric.toNat) = base.toNat by omega,
        Nat.mod_eq_of_lt hblt]
    have hno_ovf_f : (!decide ((0xFFFFFFFFFFFFFFFF - ric) ≥ base - ric)) = false := by
      have h62 : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 62 - 1 := rfl
      have hle : base - ric ≤ 0xFFFFFFFFFFFFFFFF - ric := by
        apply UInt64.le_iff_toNat_le.mpr
        rw [hd_n,
          UInt64.toNat_sub_of_le 0xFFFFFFFFFFFFFFFF ric (UInt64.le_iff_toNat_le.mpr (by rw [hmax64]; rw [h62] at hrmax; omega)),
          hmax64]
        rw [h62] at hbmax hrmax
        omega
      have hge_dec : decide ((0xFFFFFFFFFFFFFFFF - ric) ≥ base - ric) = true := decide_eq_true hle
      rw [hge_dec]; rfl
    have hbmax_b : (!decide (base ≤ 0x3FFFFFFFFFFFFFFF)) = false := by
      rw [decide_eq_true (UInt64.le_iff_toNat_le.mpr hbmax)]; rfl
    rw [ite_eq_right (by rw [hno_ovf_f]; decide), hsum, ite_eq_right (by rw [hbmax_b]; decide)]
  · simp only [hrz, hge, Bool.false_eq_true, ↓reduceIte,
      show ((1 : UInt8) == 0) = false from rfl, show ((1 : UInt8) == 1) = true from rfl,
      Bool.false_or, Bool.not_true]
    have hlt_n : base.toNat < ric.toNat := by
      have : ¬ (ric.toNat ≤ base.toNat) := fun hh => hge (UInt64.le_iff_toNat_le.mpr hh)
      omega
    have hd_gt : ric > ric - base - 1 := by
      apply UInt64.lt_iff_toNat_lt.mpr
      rw [UInt64.toNat_sub_of_le (ric - base) 1 (by
          rw [UInt64.le_iff_toNat_le, h1, UInt64.toNat_sub_of_le ric base (by rw [UInt64.le_iff_toNat_le]; omega)]
          omega),
        h1, UInt64.toNat_sub_of_le ric base (by rw [UInt64.le_iff_toNat_le]; omega)]
      omega
    have hback : ric - (ric - base - 1) - 1 = base := by
      have hsub1 : (ric - base).toNat = ric.toNat - base.toNat :=
        UInt64.toNat_sub_of_le ric base (UInt64.le_iff_toNat_le.mpr (by omega))
      have hsub2 : (ric - base - 1).toNat = ric.toNat - base.toNat - 1 := by
        rw [UInt64.toNat_sub_of_le (ric - base) 1 (UInt64.le_iff_toNat_le.mpr (by rw [h1, hsub1]; omega)),
          h1, hsub1]
      have hsub3 : (ric - (ric - base - 1)).toNat = base.toNat + 1 := by
        rw [UInt64.toNat_sub_of_le ric (ric - base - 1) (UInt64.le_of_lt hd_gt), hsub2]; omega
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (ric - (ric - base - 1) - 1).toNat = base.toNat
      rw [UInt64.toNat_sub_of_le (ric - (ric - base - 1)) 1
          (UInt64.le_iff_toNat_le.mpr (by rw [h1, hsub3]; omega)),
        h1, hsub3]; omega
    simp [hd_gt, hback]

/-- RFC 9204 §4.5.1.2: Any successfully decoded Base fits in 62 bits (`≤ 2^62 - 1`)
when `ric ≤ 2^62 - 1`. (See `decode_base_sign_one_exceeds_62bit_bug` for `ric > 2^62 - 1`.) -/
theorem decode_base_bounds (s : UInt8) (d r b : UInt64)
    (hrmax : r ≤ 0x3FFFFFFFFFFFFFFF)
    (h : decode_base s d r = (b, QpackError.None)) :
    b ≤ 0x3FFFFFFFFFFFFFFF := by
  have h1 : (1 : UInt64).toNat = 1 := rfl
  have hm : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 62 - 1 := rfl
  unfold decode_base at h
  dsimp only [Id.run, pure, Pure.pure] at h
  by_cases hs : ((s == 0) || (s == 1)) = true
  · rw [ite_eq_right (by rw [hs]; decide)] at h
    by_cases hr0 : (r == 0) = true
    · rw [ite_eq_left hr0] at h
      by_cases hs0 : (s == 0) = true
      · rw [ite_eq_right (by simp [hs0])] at h
        by_cases hd : decide (d ≤ 0x3FFFFFFFFFFFFFFF) = true
        · rw [ite_eq_right (by simp [hd])] at h
          have heq := (Prod.mk.inj h).1; subst heq; exact of_decide_eq_true hd
        · rw [ite_eq_left (by simp [hd])] at h; cases h
      · rw [ite_eq_left (by simp [hs0])] at h; cases h
    · rw [ite_eq_right (by simp [hr0])] at h
      by_cases hs0 : (s == 0) = true
      · rw [ite_eq_left hs0] at h
        by_cases hovf : decide ((0xFFFFFFFFFFFFFFFF - r) ≥ d) = true
        · rw [ite_eq_right (by simp [hovf])] at h
          by_cases hbd : decide (r + d ≤ 0x3FFFFFFFFFFFFFFF) = true
          · rw [ite_eq_right (by simp [hbd])] at h
            have heq := (Prod.mk.inj h).1; subst heq; exact of_decide_eq_true hbd
          · rw [ite_eq_left (by simp [hbd])] at h; cases h
        · rw [ite_eq_left (by simp [hovf])] at h; cases h
      · rw [ite_eq_right (by simp [hs0])] at h
        by_cases hgt : decide (r > d) = true
        · rw [ite_eq_right (by simp [hgt])] at h
          have heq := (Prod.mk.inj h).1; subst heq
          have hgt_n : d.toNat < r.toNat := UInt64.lt_iff_toNat_lt.mp (of_decide_eq_true hgt)
          have hrm_n : r.toNat ≤ 2 ^ 62 - 1 := UInt64.le_iff_toNat_le.mp hrmax
          apply UInt64.le_iff_toNat_le.mpr
          have hsub1 : (r - d).toNat = r.toNat - d.toNat :=
            UInt64.toNat_sub_of_le r d (UInt64.le_iff_toNat_le.mpr (by omega))
          have hsub2 : (r - d - 1).toNat = (r - d).toNat - 1 :=
            UInt64.toNat_sub_of_le (r - d) 1 (UInt64.le_iff_toNat_le.mpr (by rw [h1, hsub1]; omega))
          rw [hsub2, hsub1, hm]; omega
        · rw [ite_eq_left (by simp [hgt])] at h; cases h
  · rw [ite_eq_left (by simp [hs])] at h; cases h

/-- Bug witness in `http3/qpack_codec.goose::decode_base`: on `sign_bit = 1`, `ric` is not
checked against `0x3FFFFFFFFFFFFFFF`, so `decode_base` can return a 63-bit Base with `QpackError.None`. -/
theorem decode_base_sign_one_exceeds_62bit_bug :
    decode_base 1 0 0x4000000000000001 = (0x4000000000000000, QpackError.None) ∧
    (0x4000000000000000 : UInt64) > 0x3FFFFFFFFFFFFFFF := by
  decide

theorem qpack_decode_int_empty (off : UInt64) :
    qpack_decode_int #[] off 5 = .ok (0, off, false) := by
  unfold qpack_decode_int Hiss.len
  have hnot : ((Hiss.cast off : Int64) >= 0 && (Hiss.cast off : Int64) < Int64.ofNat (#[] : Array UInt8).size) = false := by
    apply Bool.eq_false_iff.mpr
    intro ht
    simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
    have h0' : (0 : Int) ≤ (Hiss.cast off : Int64).toInt := by
      have := Int64.le_iff_toInt_le.mp ht.1
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h1' : (Hiss.cast off : Int64).toInt < 0 := by
      have := Int64.lt_iff_toInt_lt.mp ht.2
      have hz : (Int64.ofNat (#[] : Array UInt8).size).toInt = 0 := by decide
      omega
    omega
  rw [ite_eq_left (by rw [hnot]; decide)]
  rfl

/-- RFC 9204 §4.1.1: Prefix bit width outside `1..8` is rejected without advancing offset. -/
theorem qpack_decode_int_bad_prefix (src : Array UInt8) (off : UInt64) (p : UInt8)
    (hp : p = 0 ∨ p > 8) :
    qpack_decode_int src off p = .ok (0, off, false) := by
  unfold qpack_decode_int
  have hnp : (p >= 1 && p <= 8) = false := by
    rcases hp with rfl | hgt
    · decide
    · apply Bool.eq_false_iff.mpr; intro ht
      simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
      have h1 := UInt8.le_iff_toNat_le.mp ht.2
      have h2 := UInt8.lt_iff_toNat_lt.mp hgt
      omega
  by_cases hok : ((Hiss.cast off : Int64) >= 0 && (Hiss.cast off : Int64) < Hiss.len src) = true
  · rw [ite_eq_right (by rw [hok]; decide), ite_eq_left (by rw [hnp]; decide)]; rfl
  · have hokf : ((Hiss.cast off : Int64) >= 0 && (Hiss.cast off : Int64) < Hiss.len src) = false :=
      Bool.eq_false_iff.mpr hok
    rw [ite_eq_left (by rw [hokf]; decide)]; rfl

/-- RFC 9204 §4.2 / RFC 9114: Uppercase ASCII letters are forbidden in QPACK token field names. -/
theorem is_qpack_token_char_rejects_upper (c : UInt8) (h1 : 65 ≤ c) (h2 : c ≤ 90) :
    is_qpack_token_char c = false := by
  unfold is_qpack_token_char is_ascii_digit
  dsimp only [Id.run, pure, Pure.pure]
  have h1' : 65 ≤ c.toNat := UInt8.le_iff_toNat_le.mp h1
  have h2' : c.toNat ≤ 90 := UInt8.le_iff_toNat_le.mp h2
  have hn_az : ¬ (c >= 97 && c <= 122) = true := by
    intro ht; simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
    have ha : 97 ≤ c.toNat := UInt8.le_iff_toNat_le.mp ht.1; omega
  have hn_09 : ¬ (c >= 48 && c <= 57) = true := by
    intro ht; simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
    have h0 : c.toNat ≤ 57 := UInt8.le_iff_toNat_le.mp ht.2; omega
  have hne : ∀ k : UInt8, c.toNat ≠ k.toNat → (c == k) = false :=
    fun k hk => beq_false_of_ne (fun heq => hk (congrArg UInt8.toNat heq))
  rw [ite_eq_right hn_az, ite_eq_right hn_09]
  simp only [hne 33 (by change c.toNat ≠ 33; omega), hne 35 (by change c.toNat ≠ 35; omega),
    hne 36 (by change c.toNat ≠ 36; omega), hne 37 (by change c.toNat ≠ 37; omega),
    hne 38 (by change c.toNat ≠ 38; omega), hne 39 (by change c.toNat ≠ 39; omega),
    hne 42 (by change c.toNat ≠ 42; omega), hne 43 (by change c.toNat ≠ 43; omega),
    hne 45 (by change c.toNat ≠ 45; omega), hne 46 (by change c.toNat ≠ 46; omega),
    hne 94 (by change c.toNat ≠ 94; omega), hne 95 (by change c.toNat ≠ 95; omega),
    hne 96 (by change c.toNat ≠ 96; omega), hne 124 (by change c.toNat ≠ 124; omega),
    hne 126 (by change c.toNat ≠ 126; omega), Bool.or_self]

/-- RFC 9204 §4.2: Control bytes (`< 0x20` and `0x7F`) are forbidden in QPACK token field names. -/
theorem is_qpack_token_char_rejects_ctl (c : UInt8) (h : c < 0x20 ∨ c = 0x7F) :
    is_qpack_token_char c = false := by
  unfold is_qpack_token_char is_ascii_digit
  dsimp only [Id.run, pure, Pure.pure]
  have h' : c.toNat < 32 ∨ c.toNat = 127 := by
    rcases h with hlt | heq
    · left; exact UInt8.lt_iff_toNat_lt.mp hlt
    · right; exact congrArg UInt8.toNat heq
  have hn_az : ¬ (c >= 97 && c <= 122) = true := by
    intro ht; simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
    have ha1 : 97 ≤ c.toNat := UInt8.le_iff_toNat_le.mp ht.1
    have ha2 : c.toNat ≤ 122 := UInt8.le_iff_toNat_le.mp ht.2
    omega
  have hn_09 : ¬ (c >= 48 && c <= 57) = true := by
    intro ht; simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
    have h01 : 48 ≤ c.toNat := UInt8.le_iff_toNat_le.mp ht.1
    have h02 : c.toNat ≤ 57 := UInt8.le_iff_toNat_le.mp ht.2
    omega
  have hne : ∀ k : UInt8, c.toNat ≠ k.toNat → (c == k) = false :=
    fun k hk => beq_false_of_ne (fun heq => hk (congrArg UInt8.toNat heq))
  rw [ite_eq_right hn_az, ite_eq_right hn_09]
  simp only [hne 33 (by change c.toNat ≠ 33; omega), hne 35 (by change c.toNat ≠ 35; omega),
    hne 36 (by change c.toNat ≠ 36; omega), hne 37 (by change c.toNat ≠ 37; omega),
    hne 38 (by change c.toNat ≠ 38; omega), hne 39 (by change c.toNat ≠ 39; omega),
    hne 42 (by change c.toNat ≠ 42; omega), hne 43 (by change c.toNat ≠ 43; omega),
    hne 45 (by change c.toNat ≠ 45; omega), hne 46 (by change c.toNat ≠ 46; omega),
    hne 94 (by change c.toNat ≠ 94; omega), hne 95 (by change c.toNat ≠ 95; omega),
    hne 96 (by change c.toNat ≠ 96; omega), hne 124 (by change c.toNat ≠ 124; omega),
    hne 126 (by change c.toNat ≠ 126; omega), Bool.or_self]

theorem validate_qpack_field_name_empty_and_colon :
    validate_qpack_field_name #[] = .ok false ∧
    validate_qpack_field_name #[58] = .ok false := by
  decide

theorem validate_qpack_field_val_empty :
    validate_qpack_field_val #[] = .ok true := by
  decide

end WingProofs.QpackCodecProps

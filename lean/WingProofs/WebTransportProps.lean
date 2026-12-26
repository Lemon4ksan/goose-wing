-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.WebTransport

namespace WingProofs.WebTransportProps

open Hiss
open WingProofs.Gen.WebTransport

theorem is_webtransport_negotiated_iff (loc peer : H3Settings) (qdg : Bool) :
    is_webtransport_negotiated loc peer qdg = true ↔
      qdg = true ∧
      loc.enable_connect_protocol > 0 ∧
      peer.enable_connect_protocol > 0 ∧
      loc.h3_datagram > 0 ∧
      peer.h3_datagram > 0 ∧
      loc.enable_webtransport > 0 ∧
      peer.enable_webtransport > 0 := by
  unfold is_webtransport_negotiated
  simp only [Id.run, pure, Pure.pure, Bool.and_eq_true, decide_eq_true_eq]
  exact ⟨fun ⟨⟨⟨⟨⟨⟨a, b⟩, c⟩, d⟩, e⟩, f⟩, g⟩ => ⟨a, b, c, d, e, f, g⟩,
    fun ⟨a, b, c, d, e, f, g⟩ => ⟨⟨⟨⟨⟨⟨a, b⟩, c⟩, d⟩, e⟩, f⟩, g⟩⟩

theorem effective_webtransport_max_sessions_unnegotiated
    (loc peer : H3Settings) (qdg : Bool)
    (h : is_webtransport_negotiated loc peer qdg = false) :
    effective_webtransport_max_sessions loc peer qdg = 0 := by
  unfold effective_webtransport_max_sessions
  simp [Id.run, pure, Pure.pure, h]

theorem effective_webtransport_max_sessions_negotiated_pos
    (loc peer : H3Settings) (qdg : Bool)
    (h : is_webtransport_negotiated loc peer qdg = true) :
    effective_webtransport_max_sessions loc peer qdg ≥ 1 := by
  unfold effective_webtransport_max_sessions
  simp only [Id.run, pure, Pure.pure, h, Bool.not_true, Bool.false_eq_true, ite_false]
  have hpos : ∀ a : UInt64, (if a > 0 then a else 1) ≥ 1 := by
    intro a
    by_cases ha : a > 0
    · simp only [ha, ite_true]
      rw [ge_iff_le, UInt64.le_iff_toNat_le]
      have := UInt64.lt_iff_toNat_lt.mp ha
      change 1 ≤ a.toNat
      have h0 : (0 : UInt64).toNat = 0 := rfl
      rw [h0] at this; omega
    · simp only [ha, ite_false]; decide
  let lcap := if loc.webtransport_max_sessions > 0 then loc.webtransport_max_sessions else 1
  let pcap := if peer.webtransport_max_sessions > 0 then peer.webtransport_max_sessions else 1
  change Hiss.min lcap pcap ≥ 1
  unfold Hiss.min
  by_cases hlt : pcap < lcap
  · simp only [hlt, ite_true]; exact hpos peer.webtransport_max_sessions
  · simp only [hlt, ite_false]; exact hpos loc.webtransport_max_sessions

theorem is_valid_webtransport_session_id_iff (sid : UInt64) :
    is_valid_webtransport_session_id sid = true ↔
      sid ≤ QUIC_VARINT_MAX ∧ (sid &&& 0x03) = 0 := by
  unfold is_valid_webtransport_session_id
  simp [Id.run, pure, Pure.pure]

theorem decode_webtransport_drain_session_iff (payload : Array UInt8) (hlen : payload.size < 2 ^ 63) :
    decode_webtransport_drain_session payload = true ↔ payload.size = 0 := by
  unfold decode_webtransport_drain_session
  simp only [Id.run, pure, Pure.pure, beq_iff_eq]
  constructor
  · intro h
    have := congrArg Int64.toInt h
    rw [Hiss.int64_len_toInt payload hlen] at this
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [h0] at this; omega
  · intro h
    apply Int64.toInt_inj.mp
    rw [Hiss.int64_len_toInt payload hlen, h]; rfl

theorem webtransport_code_to_http_code_spec (app_err : UInt32) :
    ∃ h3_err, webtransport_code_to_http_code app_err = .ok h3_err ∧
      h3_err.toNat = WEBTRANSPORT_ERROR_FIRST.toNat + app_err.toNat + app_err.toNat / 30 ∧
      WEBTRANSPORT_ERROR_FIRST ≤ h3_err ∧
      h3_err ≤ WEBTRANSPORT_ERROR_LAST ∧
      (h3_err.toNat - 0x21) % 0x1F ≠ 0 := by
  unfold webtransport_code_to_http_code
  have hcast : (Hiss.cast app_err : UInt64).toNat = app_err.toNat := by
    rw [Hiss.cast_u32_u64_eq]
    simp only [UInt64.toNat_ofBitVec, BitVec.toNat_setWidth]
    have hlt : app_err.toNat < 2 ^ 32 := app_err.toBitVec.isLt
    change app_err.toNat % 2 ^ 64 = app_err.toNat
    omega
  have hdiv : Hiss.div (Hiss.cast app_err : UInt64) (0x1E : UInt64) =
      .ok (GooseInt.ofIntWrap (Int.tdiv (GooseInt.toInt (Hiss.cast app_err : UInt64)) (GooseInt.toInt (0x1E : UInt64)))) :=
    Hiss.div_of_ne_zero_uint (Hiss.cast app_err : UInt64) (0x1E : UInt64) rfl (by decide)
  dsimp only
  rw [hdiv]
  simp only [Hiss.bind_ok, pure, Except.pure]
  let q : UInt64 := GooseInt.ofIntWrap (Int.tdiv (GooseInt.toInt (Hiss.cast app_err : UInt64)) (GooseInt.toInt (0x1E : UInt64)))
  have hq : q.toNat = app_err.toNat / 30 := by
    change (UInt64.ofBitVec (BitVec.ofInt 64 (Int.tdiv ((Hiss.cast app_err : UInt64).toNat : Int) (30 : Int)))).toNat = _
    rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt, hcast]
    have hlt : app_err.toNat < 2 ^ 32 := app_err.toBitVec.isLt
    have htdiv : Int.tdiv (app_err.toNat : Int) (30 : Int) = ((app_err.toNat / 30 : Nat) : Int) := by
      rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg _)]; rfl
    rw [htdiv]
    change (((app_err.toNat / 30 : Nat) : Int) % (2 ^ 64 : Int)).toNat = app_err.toNat / 30
    rw [Int.emod_eq_of_lt (by omega) (by omega)]
    rfl
  have hn_lt : app_err.toNat < 2 ^ 32 := app_err.toBitVec.isLt
  have hfirst : WEBTRANSPORT_ERROR_FIRST.toNat = 0x52e4a40fa8db := rfl
  have hlast : WEBTRANSPORT_ERROR_LAST.toNat = 0x52e5ac983162 := rfl
  have hadd1 : (WEBTRANSPORT_ERROR_FIRST + (Hiss.cast app_err : UInt64)).toNat =
      0x52e4a40fa8db + app_err.toNat := by
    have := UInt64.toNat_add WEBTRANSPORT_ERROR_FIRST (Hiss.cast app_err : UInt64)
    rw [hfirst, hcast] at this; omega
  have hadd2 : ((WEBTRANSPORT_ERROR_FIRST + (Hiss.cast app_err : UInt64)) + q).toNat =
      0x52e4a40fa8db + app_err.toNat + app_err.toNat / 30 := by
    have := UInt64.toNat_add (WEBTRANSPORT_ERROR_FIRST + (Hiss.cast app_err : UInt64)) q
    rw [hadd1, hq] at this; omega
  refine ⟨(WEBTRANSPORT_ERROR_FIRST + (Hiss.cast app_err : UInt64)) + q, rfl, ?_, ?_, ?_, ?_⟩
  · rw [hadd2, hfirst]
  · rw [UInt64.le_iff_toNat_le, hadd2, hfirst]; omega
  · rw [UInt64.le_iff_toNat_le, hadd2, hlast]; omega
  · rw [hadd2]; omega

private theorem u64_sub_toNat_ge (a b : UInt64) (hle : b.toNat ≤ a.toNat) :
    (a - b).toNat = a.toNat - b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  change (a.toBitVec - b.toBitVec).toNat = _
  rw [BitVec.toNat_sub]
  have hna : a.toBitVec.toNat = a.toNat := rfl
  have hnb : b.toBitVec.toNat = b.toNat := rfl
  rw [hna, hnb]
  by_cases hb0 : b.toNat = 0
  · rw [hb0]; omega
  · omega

theorem webtransport_error_code_roundtrip (app_err : UInt32) :
    (do
      let h3 ← webtransport_code_to_http_code app_err
      http_code_to_webtransport_code h3) = .ok (app_err, true) := by
  rcases webtransport_code_to_http_code_spec app_err with ⟨h3, hh3, hnat, hge, hle, hnogrease⟩
  rw [hh3]
  simp only [Hiss.bind_ok]
  unfold http_code_to_webtransport_code
  have hfirst : WEBTRANSPORT_ERROR_FIRST.toNat = 0x52e4a40fa8db := rfl
  have hge21 : h3 ≥ 0x21 := by
    rw [ge_iff_le, UInt64.le_iff_toNat_le]
    have h21 : (0x21 : UInt64).toNat = 33 := rfl
    rw [h21]; omega
  have hsub21 : (h3 - 0x21).toNat = h3.toNat - 0x21 :=
    u64_sub_toNat_ge h3 0x21 (by change 33 ≤ h3.toNat; omega)
  have hemd := Hiss.emod_of_ne_zero_uint (h3 - 0x21) (0x1F : UInt64) (by decide)
  have hne0 : (GooseInt.ofIntWrap (Int.emod (GooseInt.toInt (h3 - 0x21)) (GooseInt.toInt (0x1F : UInt64))) : UInt64) ≠ 0 := by
    intro heq
    have h0 := congrArg UInt64.toNat heq
    change (UInt64.ofBitVec (BitVec.ofInt 64 (Int.emod ((h3 - 0x21).toNat : Int) (31 : Int)))).toNat = 0 at h0
    rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt, hsub21] at h0
    have hemd_nat : Int.emod ((h3.toNat - 33 : Nat) : Int) (31 : Int) = (((h3.toNat - 33) % 31 : Nat) : Int) := rfl
    change (Int.emod ((h3.toNat - 33 : Nat) : Int) (31 : Int) % (2 ^ 64 : Int)).toNat = 0 at h0
    rw [hemd_nat, Int.emod_eq_of_lt (by omega) (by omega)] at h0
    omega
  have hbeq0 : ((GooseInt.ofIntWrap (Int.emod (GooseInt.toInt (h3 - 0x21)) (GooseInt.toInt (0x1F : UInt64))) : UInt64) == 0) = false :=
    beq_false_of_ne hne0
  simp only [hge, hle, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false,
    hge21, ite_true, hemd, Hiss.bind_ok, hbeq0, pure, Except.pure]
  have hdiv31 := Hiss.div_of_ne_zero_uint (h3 - WEBTRANSPORT_ERROR_FIRST) (0x1F : UInt64) rfl (by decide)
  rw [hdiv31]
  simp only [Hiss.bind_ok, Except.ok.injEq, Prod.mk.injEq, and_true]
  have hshifted : (h3 - WEBTRANSPORT_ERROR_FIRST).toNat = app_err.toNat + app_err.toNat / 30 := by
    rw [u64_sub_toNat_ge h3 WEBTRANSPORT_ERROR_FIRST (UInt64.le_iff_toNat_le.mp hge)]
    omega
  let q31 : UInt64 := GooseInt.ofIntWrap (Int.tdiv (GooseInt.toInt (h3 - WEBTRANSPORT_ERROR_FIRST)) (GooseInt.toInt (0x1F : UInt64)))
  have hq31 : q31.toNat = app_err.toNat / 30 := by
    change (UInt64.ofBitVec (BitVec.ofInt 64 (Int.tdiv ((h3 - WEBTRANSPORT_ERROR_FIRST).toNat : Int) (31 : Int)))).toNat = _
    rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt, hshifted]
    have hn_lt : app_err.toNat < 2 ^ 32 := app_err.toBitVec.isLt
    have htdiv : Int.tdiv ((app_err.toNat + app_err.toNat / 30 : Nat) : Int) (31 : Int) =
        (((app_err.toNat + app_err.toNat / 30) / 31 : Nat) : Int) := by
      rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg _)]; rfl
    rw [htdiv]
    change ((((app_err.toNat + app_err.toNat / 30) / 31 : Nat) : Int) % (2 ^ 64 : Int)).toNat = app_err.toNat / 30
    rw [Int.emod_eq_of_lt (by omega) (by omega)]
    omega
  apply UInt32.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  rw [Hiss.cast_u64_u32_eq]
  simp only [BitVec.toNat_setWidth]
  have hdiff : ((h3 - WEBTRANSPORT_ERROR_FIRST) - q31).toNat = app_err.toNat := by
    rw [u64_sub_toNat_ge (h3 - WEBTRANSPORT_ERROR_FIRST) q31 (by rw [hshifted, hq31]; omega)]
    rw [hshifted, hq31]; omega
  change ((h3 - WEBTRANSPORT_ERROR_FIRST) - q31).toNat % 2 ^ 32 = app_err.toBitVec.toNat
  have hna : app_err.toBitVec.toNat = app_err.toNat := rfl
  have hn_lt : app_err.toNat < 2 ^ 32 := app_err.toBitVec.isLt
  rw [hdiff, hna]
  omega

private theorem wt_shift_mod_ne_30 (x : Nat) (hge : 0x52e4a40fa8db ≤ x)
    (hnogrease : (x - 0x21) % 0x1F ≠ 0) :
    (x - 0x52e4a40fa8db) % 31 ≠ 30 := by
  omega

private theorem wt_div30_eq_div31 (d : Nat) (hmod : d % 31 ≠ 30) :
    (d - d / 31) / 30 = d / 31 := by
  omega

private theorem wt_shift_lt_2p32 (d : Nat) (hle : d ≤ 0x52e5ac983162 - 0x52e4a40fa8db) :
    d - d / 31 < 2 ^ 32 := by
  omega

private theorem emod31_toNat (x : UInt64) :
    (GooseInt.ofIntWrap (Int.emod (GooseInt.toInt x) (GooseInt.toInt (0x1F : UInt64))) : UInt64).toNat =
      x.toNat % 31 := by
  change (UInt64.ofBitVec (BitVec.ofInt 64 (Int.emod (x.toNat : Int) (31 : Int)))).toNat = x.toNat % 31
  rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt]
  have hemd_nat : Int.emod (x.toNat : Int) (31 : Int) = ((x.toNat % 31 : Nat) : Int) := rfl
  change (Int.emod (x.toNat : Int) (31 : Int) % (2 ^ 64 : Int)).toNat = x.toNat % 31
  rw [hemd_nat, Int.emod_eq_of_lt (by omega) (by omega)]
  rfl

private theorem tdiv31_toNat (x : UInt64) :
    (GooseInt.ofIntWrap (Int.tdiv (GooseInt.toInt x) (GooseInt.toInt (0x1F : UInt64))) : UInt64).toNat =
      x.toNat / 31 := by
  have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  change (UInt64.ofBitVec (BitVec.ofInt 64 (Int.tdiv (x.toNat : Int) (31 : Int)))).toNat = x.toNat / 31
  rw [UInt64.toNat_ofBitVec, BitVec.toNat_ofInt]
  have htdiv : Int.tdiv (x.toNat : Int) (31 : Int) = ((x.toNat / 31 : Nat) : Int) := by
    rw [Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg _)]; rfl
  rw [htdiv]
  change (((x.toNat / 31 : Nat) : Int) % (2 ^ 64 : Int)).toNat = x.toNat / 31
  rw [Int.emod_eq_of_lt (by omega) (by omega)]
  rfl

theorem http_code_to_webtransport_roundtrip (h3_err : UInt64) (app_err : UInt32)
    (hok : http_code_to_webtransport_code h3_err = .ok (app_err, true)) :
    webtransport_code_to_http_code app_err = .ok h3_err := by
  unfold http_code_to_webtransport_code at hok
  cases hrange : !((h3_err >= WEBTRANSPORT_ERROR_FIRST) && (h3_err <= WEBTRANSPORT_ERROR_LAST))
  · simp only [hrange, Bool.false_eq_true, ite_false] at hok
    have hge : WEBTRANSPORT_ERROR_FIRST.toNat ≤ h3_err.toNat := by
      cases hc : decide (h3_err ≥ WEBTRANSPORT_ERROR_FIRST)
      · simp [hc] at hrange
      · exact UInt64.le_iff_toNat_le.mp (of_decide_eq_true hc)
    have hle : h3_err.toNat ≤ WEBTRANSPORT_ERROR_LAST.toNat := by
      cases hc : decide (h3_err ≤ WEBTRANSPORT_ERROR_LAST)
      · simp [hc] at hrange
      · exact UInt64.le_iff_toNat_le.mp (of_decide_eq_true hc)
    have hfirst : WEBTRANSPORT_ERROR_FIRST.toNat = 0x52e4a40fa8db := rfl
    have hlast : WEBTRANSPORT_ERROR_LAST.toNat = 0x52e5ac983162 := rfl
    have hge21 : h3_err ≥ 0x21 := by
      rw [ge_iff_le, UInt64.le_iff_toNat_le]
      have h21 : (0x21 : UInt64).toNat = 33 := rfl
      rw [h21]; omega
    have hemd := Hiss.emod_of_ne_zero_uint (h3_err - 0x21) (0x1F : UInt64) (by decide)
    simp only [hge21, ite_true, hemd, Hiss.bind_ok] at hok
    generalize hrem_eq : (GooseInt.ofIntWrap (Int.emod (GooseInt.toInt (h3_err - 0x21)) (GooseInt.toInt (0x1F : UInt64))) : UInt64) = rem at hok
    cases hgr : (rem == 0)
    · simp only [hgr, pure, Except.pure, Hiss.bind_ok, Bool.false_eq_true, ite_false] at hok
      have hnogrease : (h3_err.toNat - 0x21) % 0x1F ≠ 0 := by
        intro hzero
        have hsub21 : (h3_err - 0x21).toNat = h3_err.toNat - 0x21 :=
          u64_sub_toNat_ge h3_err 0x21 (by change 33 ≤ h3_err.toNat; omega)
        have hrem_nat : rem.toNat = (h3_err.toNat - 0x21) % 31 := by
          rw [← hrem_eq, emod31_toNat, hsub21]
        have hrem0 : rem = 0 := by
          apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
          change rem.toNat = 0; omega
        rw [hrem0] at hgr; cases hgr
      have hdiv31 := Hiss.div_of_ne_zero_uint (h3_err - WEBTRANSPORT_ERROR_FIRST) (0x1F : UInt64) rfl (by decide)
      rw [hdiv31] at hok
      generalize hq_eq : (GooseInt.ofIntWrap (Int.tdiv (GooseInt.toInt (h3_err - WEBTRANSPORT_ERROR_FIRST)) (GooseInt.toInt (0x1F : UInt64))) : UInt64) = q31 at hok
      simp only [Hiss.bind_ok, Except.ok.injEq, Prod.mk.injEq] at hok
      rcases hok with ⟨rapp, _⟩
      have hshifted : (h3_err - WEBTRANSPORT_ERROR_FIRST).toNat = h3_err.toNat - 0x52e4a40fa8db := by
        rw [u64_sub_toNat_ge h3_err WEBTRANSPORT_ERROR_FIRST (by omega), hfirst]
      have hq31 : q31.toNat = (h3_err.toNat - 0x52e4a40fa8db) / 31 := by
        rw [← hq_eq, tdiv31_toNat, hshifted]
      have hd_le : h3_err.toNat - 0x52e4a40fa8db ≤ 0x52e5ac983162 - 0x52e4a40fa8db := by omega
      have hlt32 : (h3_err.toNat - 0x52e4a40fa8db) - (h3_err.toNat - 0x52e4a40fa8db) / 31 < 2 ^ 32 :=
        wt_shift_lt_2p32 _ hd_le
      have happ_nat : app_err.toNat = (h3_err.toNat - 0x52e4a40fa8db) - (h3_err.toNat - 0x52e4a40fa8db) / 31 := by
        rw [← rapp, Hiss.cast_u64_u32_eq]
        simp only [UInt32.toNat_ofBitVec, BitVec.toNat_setWidth]
        have hdiff : ((h3_err - WEBTRANSPORT_ERROR_FIRST) - q31).toNat =
            (h3_err.toNat - 0x52e4a40fa8db) - (h3_err.toNat - 0x52e4a40fa8db) / 31 := by
          rw [u64_sub_toNat_ge (h3_err - WEBTRANSPORT_ERROR_FIRST) q31 (by rw [hshifted, hq31]; omega)]
          rw [hshifted, hq31]
        change ((h3_err - WEBTRANSPORT_ERROR_FIRST) - q31).toNat % 2 ^ 32 = _
        rw [hdiff, Nat.mod_eq_of_lt hlt32]
      rcases webtransport_code_to_http_code_spec app_err with ⟨h3', hh3', hnat', _, _, _⟩
      rw [hh3']
      congr 1
      apply UInt64.eq_of_toBitVec_eq
      apply BitVec.eq_of_toNat_eq
      change h3'.toNat = h3_err.toNat
      have hs_mod : (h3_err.toNat - 0x52e4a40fa8db) % 31 ≠ 30 :=
        wt_shift_mod_ne_30 h3_err.toNat (by omega) hnogrease
      have hdiv_eq : ((h3_err.toNat - 0x52e4a40fa8db) - (h3_err.toNat - 0x52e4a40fa8db) / 31) / 30 =
          (h3_err.toNat - 0x52e4a40fa8db) / 31 :=
        wt_div30_eq_div31 _ hs_mod
      rw [hnat', hfirst, happ_nat, hdiv_eq]
      omega
    · simp only [hgr, pure, Except.pure, Hiss.bind_ok, ite_true, Except.ok.injEq, Prod.mk.injEq] at hok
      exact Bool.noConfusion hok.2
  · simp only [hrange, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
    exact Bool.noConfusion hok.2

theorem http_code_to_webtransport_rejects_grease (k : UInt64)
    (h1 : WEBTRANSPORT_ERROR_FIRST.toNat ≤ 33 + 31 * k.toNat)
    (h2 : 33 + 31 * k.toNat ≤ WEBTRANSPORT_ERROR_LAST.toNat) :
    http_code_to_webtransport_code (UInt64.ofNat (33 + 31 * k.toNat)) = .ok (0, false) := by
  unfold http_code_to_webtransport_code
  have hfirst : WEBTRANSPORT_ERROR_FIRST.toNat = 0x52e4a40fa8db := rfl
  have hlast : WEBTRANSPORT_ERROR_LAST.toNat = 0x52e5ac983162 := rfl
  let h := UInt64.ofNat (33 + 31 * k.toNat)
  have hnat : h.toNat = 33 + 31 * k.toNat := by
    change (33 + 31 * k.toNat) % 2 ^ 64 = 33 + 31 * k.toNat
    omega
  have hge : h ≥ WEBTRANSPORT_ERROR_FIRST := by rw [ge_iff_le, UInt64.le_iff_toNat_le, hnat]; exact h1
  have hle : h ≤ WEBTRANSPORT_ERROR_LAST := by rw [UInt64.le_iff_toNat_le, hnat]; exact h2
  have hge21 : h ≥ 0x21 := by
    rw [ge_iff_le, UInt64.le_iff_toNat_le, hnat]
    have h21 : (0x21 : UInt64).toNat = 33 := rfl
    rw [h21]; omega
  have hemd := Hiss.emod_of_ne_zero_uint (h - 0x21) (0x1F : UInt64) (by decide)
  have hsub21 : (h - 0x21).toNat = 31 * k.toNat := by
    rw [u64_sub_toNat_ge h 0x21 (by change 33 ≤ h.toNat; omega), hnat]
    have h21 : (0x21 : UInt64).toNat = 33 := rfl
    rw [h21]; omega
  have hrem0 : (GooseInt.ofIntWrap (Int.emod (GooseInt.toInt (h - 0x21)) (GooseInt.toInt (0x1F : UInt64))) : UInt64) = 0 := by
    apply UInt64.eq_of_toBitVec_eq
    apply BitVec.eq_of_toNat_eq
    change (BitVec.ofInt 64 (Int.emod ((h - 0x21).toNat : Int) (31 : Int))).toNat = 0
    rw [BitVec.toNat_ofInt, hsub21]
    have hemd_nat : Int.emod ((31 * k.toNat : Nat) : Int) (31 : Int) = (((31 * k.toNat) % 31 : Nat) : Int) := rfl
    change (Int.emod ((31 * k.toNat : Nat) : Int) (31 : Int) % (2 ^ 64 : Int)).toNat = 0
    rw [hemd_nat, Int.emod_eq_of_lt (by omega) (by omega)]
    omega
  change (do
    if !((h >= WEBTRANSPORT_ERROR_FIRST) && (h <= WEBTRANSPORT_ERROR_LAST)) then return (0, false)
    let _h0 ← if h >= 0x21 then do
      let _h1 ← Hiss.emod (h - 0x21) 0x1F
      pure ((_h1 == 0) : Bool)
    else pure false
    if _h0 then return (0, false)
    let shifted := h - WEBTRANSPORT_ERROR_FIRST
    let app_err := shifted - (← Hiss.div shifted 0x1F)
    return ((Hiss.cast app_err : UInt32), true)) = .ok (0, false)
  simp only [hge, hle, decide_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false,
    hge21, ite_true, hemd, Hiss.bind_ok, hrem0, beq_self_eq_true]
  rfl

end WingProofs.WebTransportProps

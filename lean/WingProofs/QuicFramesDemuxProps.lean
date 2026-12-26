-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.QuicFramesDemux

namespace WingProofs.QuicFramesDemuxProps

open Hiss
open WingProofs.Gen.QuicFramesDemux

theorem is_nat_discovery_iff_spec_ok (ftype : UInt64) :
    is_nat_discovery_frame_type ftype = (nat_discovery_frame_spec ftype).2.2 := by
  unfold is_nat_discovery_frame_type nat_discovery_frame_spec
  unfold QUIC_FRAME_OBSERVED_ADDRESS_V4 QUIC_FRAME_OBSERVED_ADDRESS_V6
    QUIC_FRAME_ADD_ADDRESS_V4 QUIC_FRAME_ADD_ADDRESS_V6
    QUIC_FRAME_REACH_OUT_V4 QUIC_FRAME_REACH_OUT_V6 QUIC_FRAME_REMOVE_ADDRESS
  simp only [Id.run, pure, Pure.pure]
  by_cases h1 : ftype = 0x9F81A6
  · subst h1; decide
  by_cases h2 : ftype = 0x9F81A7
  · subst h2; decide
  by_cases h3 : ftype = 0x3D7F90
  · subst h3; decide
  by_cases h4 : ftype = 0x3D7F91
  · subst h4; decide
  by_cases h5 : ftype = 0x3D7F92
  · subst h5; decide
  by_cases h6 : ftype = 0x3D7F93
  · subst h6; decide
  by_cases h7 : ftype = 0x3D7F94
  · subst h7; decide
  have hnot_range : ¬(ftype ≥ 0x3D7F90 ∧ ftype ≤ 0x3D7F94) := by
    intro ⟨hge, hle⟩
    have hge' := UInt64.le_iff_toNat_le.mp hge
    have hle' := UInt64.le_iff_toNat_le.mp hle
    have c0 : (0x3D7F90 : UInt64).toNat = 0x3D7F90 := rfl
    have c4 : (0x3D7F94 : UInt64).toNat = 0x3D7F94 := rfl
    rw [c0] at hge'; rw [c4] at hle'
    have hcases : ftype.toNat = 0x3D7F90 ∨ ftype.toNat = 0x3D7F91 ∨ ftype.toNat = 0x3D7F92 ∨
        ftype.toNat = 0x3D7F93 ∨ ftype.toNat = 0x3D7F94 := by omega
    rcases hcases with he | he | he | he | he
    · exact h3 (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq he))
    · exact h4 (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq he))
    · exact h5 (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq he))
    · exact h6 (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq he))
    · exact h7 (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq he))
  have hb_range : ((ftype >= 0x3D7F90) && (ftype <= 0x3D7F94)) = false := by
    cases h : ((ftype >= 0x3D7F90) && (ftype <= 0x3D7F94))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hnot_range h
  simp [beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3, beq_false_of_ne h4,
    beq_false_of_ne h5, beq_false_of_ne h6, beq_false_of_ne h7, hb_range]

theorem nat_discovery_frame_spec_addr_lens :
    nat_discovery_frame_spec QUIC_FRAME_OBSERVED_ADDRESS_V4 = (QuicFrameType.ObservedAddress, 4, true) ∧
    nat_discovery_frame_spec QUIC_FRAME_OBSERVED_ADDRESS_V6 = (QuicFrameType.ObservedAddress, 16, true) ∧
    nat_discovery_frame_spec QUIC_FRAME_ADD_ADDRESS_V4 = (QuicFrameType.AddAddress, 4, true) ∧
    nat_discovery_frame_spec QUIC_FRAME_ADD_ADDRESS_V6 = (QuicFrameType.AddAddress, 16, true) ∧
    nat_discovery_frame_spec QUIC_FRAME_REACH_OUT_V4 = (QuicFrameType.ReachOut, 4, true) ∧
    nat_discovery_frame_spec QUIC_FRAME_REACH_OUT_V6 = (QuicFrameType.ReachOut, 16, true) ∧
    nat_discovery_frame_spec QUIC_FRAME_REMOVE_ADDRESS = (QuicFrameType.RemoveAddress, 0, true) := by
  decide

theorem is_multipath_frame_type_iff (ftype : UInt64) :
    is_multipath_frame_type ftype = true ↔
      ftype = QUIC_FRAME_PATH_ACK ∨ ftype = QUIC_FRAME_PATH_ACK_ECN ∨
      (QUIC_FRAME_PATH_ABANDON ≤ ftype ∧ ftype ≤ QUIC_FRAME_PATH_CIDS_BLOCKED) := by
  unfold is_multipath_frame_type
  simp [Id.run, pure, Pure.pure, or_assoc]

theorem demux_streams_limit_frame_ok_bounds (src : Array UInt8) (idx idx' : Int64)
    (ftype : UInt64) (f : QuicFrame)
    (hok : demux_streams_limit_frame src idx ftype = .ok (f, true, idx')) :
    f.max_data ≤ QUIC_MAX_STREAMS_LIMIT := by
  unfold demux_streams_limit_frame at hok
  dsimp only at hok
  cases h1 : ((ftype == QUIC_FRAME_MAX_STREAMS_BIDI) || (ftype == QUIC_FRAME_MAX_STREAMS_UNI))
  · simp only [h1, Bool.false_eq_true, ite_false] at hok
    cases h2 : ((ftype == QUIC_FRAME_STREAMS_BLOCKED_BIDI) || (ftype == QUIC_FRAME_STREAMS_BLOCKED_UNI))
    · simp only [h2, Bool.false_eq_true, ite_false, Bool.not_false, ite_true, pure, Except.pure,
        Except.ok.injEq, Prod.mk.injEq] at hok
      exact False.elim hok.2.1
    · simp only [h2, ite_true] at hok
      cases hd : decode_varint_cursor src idx with
      | error e => rw [hd] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
      | ok res =>
        rcases res with ⟨lim, ok, i1⟩
        rw [hd] at hok; simp only [Hiss.bind_ok] at hok
        cases hc : !(ok && (lim <= QUIC_MAX_STREAMS_LIMIT))
        · simp only [hc, Bool.false_eq_true, ite_false, Bool.not_true, pure, Except.pure,
            Except.ok.injEq, Prod.mk.injEq] at hok
          rcases hok with ⟨rfl, _, _⟩
          cases hle : decide (lim ≤ QUIC_MAX_STREAMS_LIMIT)
          · simp [hle] at hc
          · exact of_decide_eq_true hle
        · simp only [hc, ite_true, Bool.not_false, pure, Except.pure, Except.ok.injEq,
            Prod.mk.injEq] at hok
          exact Bool.noConfusion hok.2.1
  · simp only [h1, ite_true] at hok
    cases hd : decode_varint_cursor src idx with
    | error e => rw [hd] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
    | ok res =>
      rcases res with ⟨lim, ok, i1⟩
      rw [hd] at hok; simp only [Hiss.bind_ok] at hok
      cases hc : !(ok && (lim <= QUIC_MAX_STREAMS_LIMIT))
      · simp only [hc, Bool.false_eq_true, ite_false, Bool.not_true, pure, Except.pure,
          Except.ok.injEq, Prod.mk.injEq] at hok
        rcases hok with ⟨rfl, _, _⟩
        cases hle : decide (lim ≤ QUIC_MAX_STREAMS_LIMIT)
        · simp [hle] at hc
        · exact of_decide_eq_true hle
      · simp only [hc, ite_true, Bool.not_false, pure, Except.pure, Except.ok.injEq,
          Prod.mk.injEq] at hok
        exact Bool.noConfusion hok.2.1

theorem demux_streams_limit_frame_transactional (src : Array UInt8) (idx idx' : Int64)
    (ftype : UInt64) (f : QuicFrame)
    (hfail : demux_streams_limit_frame src idx ftype = .ok (f, false, idx')) :
    idx' = idx := by
  unfold demux_streams_limit_frame at hfail
  dsimp only at hfail
  cases h1 : ((ftype == QUIC_FRAME_MAX_STREAMS_BIDI) || (ftype == QUIC_FRAME_MAX_STREAMS_UNI))
  · simp only [h1, Bool.false_eq_true, ite_false] at hfail
    cases h2 : ((ftype == QUIC_FRAME_STREAMS_BLOCKED_BIDI) || (ftype == QUIC_FRAME_STREAMS_BLOCKED_UNI))
    · simp only [h2, Bool.false_eq_true, ite_false, Bool.not_false, ite_true, pure, Except.pure,
        Except.ok.injEq, Prod.mk.injEq] at hfail
      exact hfail.2.2.symm
    · simp only [h2, ite_true] at hfail
      cases hd : decode_varint_cursor src idx with
      | error e => rw [hd] at hfail; simp only [Bind.bind, Except.bind] at hfail; cases hfail
      | ok res =>
        rcases res with ⟨lim, ok, i1⟩
        rw [hd] at hfail; simp only [Hiss.bind_ok] at hfail
        cases hc : !(ok && (lim <= QUIC_MAX_STREAMS_LIMIT))
        · simp only [hc, Bool.false_eq_true, ite_false, Bool.not_true, pure, Except.pure,
            Except.ok.injEq, Prod.mk.injEq] at hfail
          exact Bool.noConfusion hfail.2.1
        · simp only [hc, ite_true, Bool.not_false, pure, Except.pure, Except.ok.injEq,
            Prod.mk.injEq] at hfail
          exact hfail.2.2.symm
  · simp only [h1, ite_true] at hfail
    cases hd : decode_varint_cursor src idx with
    | error e => rw [hd] at hfail; simp only [Bind.bind, Except.bind] at hfail; cases hfail
    | ok res =>
      rcases res with ⟨lim, ok, i1⟩
      rw [hd] at hfail; simp only [Hiss.bind_ok] at hfail
      cases hc : !(ok && (lim <= QUIC_MAX_STREAMS_LIMIT))
      · simp only [hc, Bool.false_eq_true, ite_false, Bool.not_true, pure, Except.pure,
          Except.ok.injEq, Prod.mk.injEq] at hfail
        exact Bool.noConfusion hfail.2.1
      · simp only [hc, ite_true, Bool.not_false, pure, Except.pure, Except.ok.injEq,
          Prod.mk.injEq] at hfail
        exact hfail.2.2.symm

theorem demux_blocked_frame_transactional (src : Array UInt8) (idx idx' : Int64)
    (ftype : UInt64) (f : QuicFrame)
    (hfail : demux_blocked_frame src idx ftype = .ok (f, false, idx')) :
    idx' = idx := by
  unfold demux_blocked_frame at hfail
  dsimp only at hfail
  cases h1 : (ftype == QUIC_FRAME_DATA_BLOCKED)
  · simp only [h1, Bool.false_eq_true, ite_false] at hfail
    cases h2 : (ftype == QUIC_FRAME_STREAM_DATA_BLOCKED)
    · simp only [h2, Bool.false_eq_true, ite_false, Bool.not_false, ite_true, pure, Except.pure,
        Except.ok.injEq, Prod.mk.injEq] at hfail
      exact hfail.2.2.symm
    · simp only [h2, ite_true] at hfail
      cases hd1 : decode_varint_cursor src idx with
      | error e => rw [hd1] at hfail; simp only [Bind.bind, Except.bind] at hfail; cases hfail
      | ok r1 =>
        rcases r1 with ⟨sid, ok1, i1⟩
        rw [hd1] at hfail; simp only [Hiss.bind_ok] at hfail
        cases hd2 : decode_varint_cursor src i1 with
        | error e => rw [hd2] at hfail; simp only [Bind.bind, Except.bind] at hfail; cases hfail
        | ok r2 =>
          rcases r2 with ⟨lim, ok2, i2⟩
          rw [hd2] at hfail; simp only [Hiss.bind_ok] at hfail
          cases hc : !(ok1 && ok2)
          · simp only [hc, Bool.false_eq_true, ite_false, Bool.not_true, pure, Except.pure,
              Except.ok.injEq, Prod.mk.injEq] at hfail
            exact Bool.noConfusion hfail.2.1
          · simp only [hc, ite_true, Bool.not_false, pure, Except.pure, Except.ok.injEq,
              Prod.mk.injEq] at hfail
            exact hfail.2.2.symm
  · simp only [h1, ite_true] at hfail
    cases hd : decode_varint_cursor src idx with
    | error e => rw [hd] at hfail; simp only [Bind.bind, Except.bind] at hfail; cases hfail
    | ok r1 =>
      rcases r1 with ⟨lim, ok1, i1⟩
      rw [hd] at hfail; simp only [Hiss.bind_ok] at hfail
      cases ok1
      · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq,
          Prod.mk.injEq] at hfail
        exact hfail.2.2.symm
      · simp only [Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
          Except.ok.injEq, Prod.mk.injEq] at hfail
        exact Bool.noConfusion hfail.2.1

theorem demux_mp_ctrl_frame_ok_path_id_bounded (src : Array UInt8) (idx idx' : Int64)
    (ftype : UInt64) (f : QuicFrame)
    (hok : demux_mp_ctrl_frame src idx ftype = .ok (f, true, idx')) :
    f.path_id ≤ QUIC_MAX_PATH_ID := by
  unfold demux_mp_ctrl_frame at hok
  dsimp only at hok
  cases hd0 : decode_varint_cursor src idx with
  | error e => rw [hd0] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
  | ok r0 =>
    rcases r0 with ⟨v0, ok0, i1⟩
    rw [hd0] at hok; simp only [Hiss.bind_ok] at hok
    cases hc0 : !(ok0 && (v0 <= QUIC_MAX_PATH_ID))
    · have hv0 : v0 ≤ QUIC_MAX_PATH_ID := by
        cases hle : decide (v0 ≤ QUIC_MAX_PATH_ID)
        · simp [hle] at hc0
        · exact of_decide_eq_true hle
      simp only [hc0, Bool.false_eq_true, ite_false] at hok
      cases hm : ((ftype == QUIC_FRAME_MAX_PATH_ID) || (ftype == QUIC_FRAME_PATHS_BLOCKED))
      · simp only [hm, Bool.false_eq_true, ite_false] at hok
        cases hd1 : decode_varint_cursor src i1 with
        | error e => rw [hd1] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
        | ok r1 =>
          rcases r1 with ⟨v1, ok1, i2⟩
          rw [hd1] at hok; simp only [Hiss.bind_ok] at hok
          cases ok1
          · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq,
              Prod.mk.injEq] at hok
            exact Bool.noConfusion hok.2.1
          · simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hok
            cases ha : (ftype == QUIC_FRAME_PATH_ABANDON)
            · simp only [ha, Bool.false_eq_true, ite_false, pure, Except.pure,
                Except.ok.injEq, Prod.mk.injEq] at hok
              rcases hok with ⟨rfl, _, _⟩; exact hv0
            · simp only [ha, ite_true, pure,
                Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
              rcases hok with ⟨rfl, _, _⟩; exact hv0
      · simp only [hm, ite_true, Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
          Except.ok.injEq, Prod.mk.injEq] at hok
        rcases hok with ⟨rfl, _, _⟩; exact hv0
    · simp only [hc0, ite_true, Bool.not_false, pure, Except.pure, Except.ok.injEq,
        Prod.mk.injEq] at hok
      exact Bool.noConfusion hok.2.1

theorem demux_mp_ctrl_frame_transactional (src : Array UInt8) (idx idx' : Int64)
    (ftype : UInt64) (f : QuicFrame)
    (hfail : demux_mp_ctrl_frame src idx ftype = .ok (f, false, idx')) :
    idx' = idx := by
  unfold demux_mp_ctrl_frame at hfail
  dsimp only at hfail
  cases hd0 : decode_varint_cursor src idx with
  | error e => rw [hd0] at hfail; simp only [Bind.bind, Except.bind] at hfail; cases hfail
  | ok r0 =>
    rcases r0 with ⟨v0, ok0, i1⟩
    rw [hd0] at hfail; simp only [Hiss.bind_ok] at hfail
    cases hc0 : !(ok0 && (v0 <= QUIC_MAX_PATH_ID))
    · simp only [hc0, Bool.false_eq_true, ite_false] at hfail
      cases hm : ((ftype == QUIC_FRAME_MAX_PATH_ID) || (ftype == QUIC_FRAME_PATHS_BLOCKED))
      · simp only [hm, Bool.false_eq_true, ite_false] at hfail
        cases hd1 : decode_varint_cursor src i1 with
        | error e => rw [hd1] at hfail; simp only [Bind.bind, Except.bind] at hfail; cases hfail
        | ok r1 =>
          rcases r1 with ⟨v1, ok1, i2⟩
          rw [hd1] at hfail; simp only [Hiss.bind_ok] at hfail
          cases ok1
          · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq,
              Prod.mk.injEq] at hfail
            exact hfail.2.2.symm
          · simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hfail
            cases ha : (ftype == QUIC_FRAME_PATH_ABANDON)
            · simp only [ha, Bool.false_eq_true, ite_false, pure, Except.pure,
                Except.ok.injEq, Prod.mk.injEq] at hfail
              exact Bool.noConfusion hfail.2.1
            · simp only [ha, ite_true, pure,
                Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
              exact Bool.noConfusion hfail.2.1
      · simp only [hm, ite_true, Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
          Except.ok.injEq, Prod.mk.injEq] at hfail
        cases hfail.2.1
    · simp only [hc0, ite_true, Bool.not_false, pure, Except.pure, Except.ok.injEq,
        Prod.mk.injEq] at hfail
      exact hfail.2.2.symm

theorem demux_path_frame_ok_payload_len8 (src : Array UInt8) (idx idx' : Int64)
    (ftype : UInt64) (f : QuicFrame)
    (hok : demux_path_frame src idx ftype = .ok (f, true, idx')) :
    f.length = 8 ∧ f.payload.size = 8 := by
  unfold demux_path_frame at hok
  dsimp only at hok
  cases hc : !((idx >= 0) && (idx <= Hiss.len src))
  · simp only [hc, Bool.false_eq_true, ite_false] at hok
    cases hs : Hiss.slice src idx (Hiss.len src) with
    | error e => rw [hs] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
    | ok tail =>
      rw [hs] at hok; simp only [Hiss.bind_ok] at hok
      cases hge : !(Hiss.len tail >= 8)
      · simp only [hge, Bool.false_eq_true, ite_false] at hok
        cases hs8 : Hiss.slice tail 0 8 with
        | error e => rw [hs8] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
        | ok pay =>
          rw [hs8] at hok
          simp only [Hiss.bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
          rcases hok with ⟨rfl, _, _⟩
          refine ⟨rfl, ?_⟩
          unfold Hiss.slice at hs8
          have h0 : (0 : Int64).toInt = 0 := rfl
          have h8 : (8 : Int64).toInt = 8 := rfl
          simp only [h0, h8] at hs8
          split at hs8
          · split at hs8
            · split at hs8
              · rename_i _ _ hle
                injection hs8 with hpay; subst hpay
                simp only [Array.size_extract]; omega
              · cases hs8
            · cases hs8
          · cases hs8
      · simp only [hge, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
        exact Bool.noConfusion hok.2.1
  · simp only [hc, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
    exact Bool.noConfusion hok.2.1

end WingProofs.QuicFramesDemuxProps

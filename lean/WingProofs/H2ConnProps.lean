-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.H2Conn`
-- (translated from goose-wing/http2/connection.goose, RFC 9113 §6.1 & RFC 9110 §15).
import Hiss
import WingProofs.Gen.H2Conn

namespace WingProofs.H2ConnProps

open Hiss
open WingProofs.Gen.H2Conn

theorem validate_data_stream_state_idle_or_reserved_protocol_error (st : Stream) (len : Int32)
    (hs : st.state = StreamState.Idle ∨ st.state = StreamState.ReservedRemote) :
    validate_data_stream_state st len = H2_ERR_PROTOCOL_ERROR := by
  unfold validate_data_stream_state
  rcases hs with h | h <;> simp [h]

theorem validate_data_stream_state_closed_or_trailers_stream_closed (st : Stream) (len : Int32)
    (hopen : st.state ≠ StreamState.Idle ∧ st.state ≠ StreamState.ReservedRemote)
    (hcl : st.state = StreamState.HalfClosedRemote ∨ st.state = StreamState.Closed ∨ st.trailers_received = true) :
    validate_data_stream_state st len = H2_ERR_STREAM_CLOSED := by
  unfold validate_data_stream_state
  have h1 : (st.state == StreamState.Idle) = false := beq_false_of_ne hopen.1
  have h2 : (st.state == StreamState.ReservedRemote) = false := beq_false_of_ne hopen.2
  rcases hcl with h | h | h <;> simp [h1, h2, h]

theorem validate_data_stream_state_bodiless_status_rejected (st : Stream) (len : Int32)
    (hopen : st.state = StreamState.Open ∨ st.state = StreamState.HalfClosedLocal)
    (htr : st.trailers_received = false)
    (hsc : st.status_code = 204 ∨ st.status_code = 304 ∨ (100 ≤ st.status_code.toInt ∧ st.status_code.toInt < 200)) :
    validate_data_stream_state st len = H2_ERR_PROTOCOL_ERROR := by
  unfold validate_data_stream_state
  have hst_cond : (st.state == StreamState.Idle) = false ∧
      (st.state == StreamState.ReservedRemote) = false ∧
      (st.state == StreamState.HalfClosedRemote) = false ∧
      (st.state == StreamState.Closed) = false := by
    rcases hopen with h | h <;> simp [h]
  simp only [Id.run, pure, Pure.pure, hst_cond.1, hst_cond.2.1, hst_cond.2.2.1, hst_cond.2.2.2,
    htr, Bool.or_self, Bool.false_eq_true, ite_false]
  rcases hsc with h204 | h304 | ⟨h100, h200⟩
  · simp [h204]
  · simp [h304]
  · have hge : st.status_code ≥ 100 := by
      rw [ge_iff_le, Int32.le_iff_toInt_le]; exact h100
    have hlt : st.status_code < 200 := by
      rw [Int32.lt_iff_toInt_lt]; exact h200
    simp [hge, hlt]

theorem validate_data_stream_state_205_nonempty_rejected (st : Stream) (len : Int32)
    (hopen : st.state = StreamState.Open ∨ st.state = StreamState.HalfClosedLocal)
    (htr : st.trailers_received = false)
    (h205 : st.status_code = 205) (hlen : len > 0) :
    validate_data_stream_state st len = H2_ERR_PROTOCOL_ERROR := by
  unfold validate_data_stream_state
  rcases hopen with h | h <;> simp [h, htr, h205, hlen]

theorem validate_data_stream_state_205_empty_allowed (st : Stream)
    (hopen : st.state = StreamState.Open ∨ st.state = StreamState.HalfClosedLocal)
    (htr : st.trailers_received = false)
    (h205 : st.status_code = 205) :
    validate_data_stream_state st 0 = H2_ERR_NO_ERROR := by
  unfold validate_data_stream_state
  rcases hopen with h | h <;> simp [h, htr, h205]

theorem ack_control_frame_flushed_no_underflow (s : Connection) :
    (ack_control_frame_flushed s).pending_control_frames.toNat =
      s.pending_control_frames.toNat - 1 := by
  unfold ack_control_frame_flushed
  simp only [Id.run, pure, Pure.pure]
  by_cases h : s.pending_control_frames > 0
  · simp only [h, ite_true]
    have hpos := UInt32.lt_iff_toNat_lt.mp h
    have h0 : (0 : UInt32).toNat = 0 := rfl
    have h1 : (1 : UInt32).toNat = 1 := rfl
    have hlt : s.pending_control_frames.toNat < 2 ^ 32 := s.pending_control_frames.toBitVec.isLt
    change (s.pending_control_frames.toBitVec - (1 : UInt32).toBitVec).toNat = _
    rw [BitVec.toNat_sub]
    have hsn : s.pending_control_frames.toBitVec.toNat = s.pending_control_frames.toNat := rfl
    have h1n : (1 : UInt32).toBitVec.toNat = 1 := rfl
    rw [hsn, h1n]; omega
  · simp only [h, ite_false]
    have h0 : s.pending_control_frames.toNat = 0 := by
      have := mt UInt32.lt_iff_toNat_lt.mpr h
      change ¬(0 < s.pending_control_frames.toNat) at this; omega
    omega

end WingProofs.H2ConnProps

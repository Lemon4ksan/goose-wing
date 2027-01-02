-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.SparH2

namespace WingProofs.SparH2Props

open Hiss
open WingProofs.Gen.SparH2

theorem h2_is_idle_stream_server_spec (s : H2Conn) (sid : UInt32) (hr : s.role = Role.Server) :
    h2_is_idle_stream s sid =
      if (sid &&& 1) == 1 then decide (sid > s.last_peer_sid)
      else decide (sid > s.last_local_sid) := by
  unfold h2_is_idle_stream
  simp [hr, Id.run, pure, Pure.pure]

theorem h2_is_idle_stream_client_spec (s : H2Conn) (sid : UInt32) (hr : s.role = Role.Client) :
    h2_is_idle_stream s sid =
      if (sid &&& 1) == 0 then decide (sid > s.last_peer_sid)
      else decide (sid > s.last_local_sid) := by
  unfold h2_is_idle_stream
  simp [hr, Id.run, pure, Pure.pure]

theorem h2_mark_end_half_closes_open (st : H2Stream) (hopen : st.state = H2StreamState.Open) :
    (h2_mark_end st true).state = H2StreamState.HalfClosedLocal ∧
    (h2_mark_end st false).state = H2StreamState.HalfClosedRemote := by
  unfold h2_mark_end
  simp [hopen, Id.run, pure, Pure.pure]

theorem h2_mark_end_closes_when_other_half_closed (st : H2Stream) :
    (st.state = H2StreamState.HalfClosedRemote → (h2_mark_end st true).state = H2StreamState.Closed) ∧
    (st.state = H2StreamState.HalfClosedLocal → (h2_mark_end st false).state = H2StreamState.Closed) := by
  constructor <;> (intro h; unfold h2_mark_end; simp [h, Id.run, pure, Pure.pure])

theorem h2_mark_end_from_open_idempotent (st : H2Stream) (is_local : Bool)
    (hopen : st.state = H2StreamState.Open) :
    (h2_mark_end (h2_mark_end st is_local) is_local).state = (h2_mark_end st is_local).state := by
  unfold h2_mark_end
  cases is_local <;> simp [hopen, Id.run, pure, Pure.pure]

theorem h2_mark_end_both_sides_closes (st : H2Stream) (hopen : st.state = H2StreamState.Open) :
    (h2_mark_end (h2_mark_end st true) false).state = H2StreamState.Closed ∧
    (h2_mark_end (h2_mark_end st false) true).state = H2StreamState.Closed := by
  unfold h2_mark_end
  simp [hopen, Id.run, pure, Pure.pure]

theorem h2_status_is_interim_iff (s : H2Conn) :
    h2_status_is_interim s = true ↔
      s.role = Role.Client ∧ s.quill.status_code ≥ 100 ∧ s.quill.status_code < 200 := by
  unfold h2_status_is_interim
  simp [Id.run, pure, Pure.pure, and_assoc]

theorem h2_response_has_no_body_server_false (s : H2Conn) (st : H2Stream) (hr : s.role = Role.Server) :
    h2_response_has_no_body s st false = false := by
  unfold h2_response_has_no_body
  simp [hr, Id.run, pure, Pure.pure]

theorem h2_response_has_no_body_interim_true (s : H2Conn) (st : H2Stream) :
    h2_response_has_no_body s st true = true := by
  unfold h2_response_has_no_body
  simp [Id.run, pure, Pure.pure]

theorem h2_response_has_no_body_client_304_or_head (s : H2Conn) (st : H2Stream)
    (hr : s.role = Role.Client)
    (hconn : (st.flags &&& H2_SF_REQ_CONNECT) = 0)
    (h : (st.flags &&& H2_SF_REQ_HEAD) ≠ 0 ∨ s.quill.status_code = 304) :
    h2_response_has_no_body s st false = true := by
  unfold h2_response_has_no_body
  have hc : ((st.flags &&& H2_SF_REQ_CONNECT) != 0) = false := by rw [hconn]; rfl
  rcases h with hhead | h304
  · have hb : ((st.flags &&& H2_SF_REQ_HEAD) != 0) = true := bne_iff_ne.mpr hhead
    simp [hr, hc, hb, Id.run, pure, Pure.pure]
  · simp [hr, hc, h304, Id.run, pure, Pure.pure]

theorem h2_validate_headers_body_state_trailer_cl_mismatch (s : H2Conn) (st : H2Stream)
    (hdr_flags : UInt8) (htr : (hdr_flags &&& H2_HF_TRAILER) ≠ 0) (hcl : st.cl_rem > 0) :
    (h2_validate_headers_body_state s st hdr_flags).1 = ProtoError.ProtocolError := by
  unfold h2_validate_headers_body_state
  have hb : ((hdr_flags &&& H2_HF_TRAILER) != 0) = true := bne_iff_ne.mpr htr
  simp [hb, hcl, Id.run, pure, Pure.pure]

theorem h2_validate_headers_body_state_interim_end_stream_rejected (s : H2Conn) (st : H2Stream)
    (hdr_flags : UInt8)
    (hntr : (hdr_flags &&& H2_HF_TRAILER) = 0)
    (hend : (hdr_flags &&& H2_FLAG_END_STREAM) ≠ 0)
    (hint : h2_status_is_interim s = true) :
    (h2_validate_headers_body_state s st hdr_flags).1 = ProtoError.ProtocolError := by
  unfold h2_validate_headers_body_state
  have hb1 : ((hdr_flags &&& H2_HF_TRAILER) != 0) = false := by rw [hntr]; rfl
  have hb2 : ((hdr_flags &&& H2_FLAG_END_STREAM) != 0) = true := bne_iff_ne.mpr hend
  simp [hb1, hb2, hint, Id.run, pure, Pure.pure]

theorem h2_validate_headers_body_state_end_stream_positive_cl_rejected (s : H2Conn) (st : H2Stream)
    (hdr_flags : UInt8)
    (hntr : (hdr_flags &&& H2_HF_TRAILER) = 0)
    (hend : (hdr_flags &&& H2_FLAG_END_STREAM) ≠ 0)
    (hnint : h2_status_is_interim s = false)
    (hbody : h2_response_has_no_body s st false = false)
    (hcl : s.quill.cl_val > 0) :
    (h2_validate_headers_body_state s st hdr_flags).1 = ProtoError.ProtocolError := by
  unfold h2_validate_headers_body_state
  have hb1 : ((hdr_flags &&& H2_HF_TRAILER) != 0) = false := by rw [hntr]; rfl
  have hb2 : ((hdr_flags &&& H2_FLAG_END_STREAM) != 0) = true := bne_iff_ne.mpr hend
  have hge0 : s.quill.cl_val ≥ 0 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le]
    have := Int64.lt_iff_toInt_lt.mp hcl
    omega
  simp [hb1, hb2, hnint, hbody, hge0, hcl, Id.run, pure, Pure.pure]

theorem h2_validate_headers_body_state_bodyless_zeros_cl_rem (s : H2Conn) (st : H2Stream)
    (hdr_flags : UInt8)
    (hntr : (hdr_flags &&& H2_HF_TRAILER) = 0)
    (hnint : h2_status_is_interim s = false)
    (hbody : h2_response_has_no_body s st false = true)
    (hcl : s.quill.cl_val ≥ 0) :
    let (err, st') := h2_validate_headers_body_state s st hdr_flags
    err = ProtoError.None ∧ st'.cl_rem = 0 := by
  unfold h2_validate_headers_body_state
  have hb1 : ((hdr_flags &&& H2_HF_TRAILER) != 0) = false := by rw [hntr]; rfl
  have h0ng : ¬((0 : Int64) > 0) := by decide
  simp [hb1, hnint, hbody, hcl, h0ng, Id.run, pure, Pure.pure]

theorem h2_strip_headers_prefix_padded_empty_fails (f : H2FrameHeader)
    (hpad : (f.flags &&& H2_FLAG_PADDED) ≠ 0) :
    h2_strip_headers_prefix f #[] = .ok (#[], false) := by
  unfold h2_strip_headers_prefix
  have hb : ((f.flags &&& H2_FLAG_PADDED) != 0) = true := bne_iff_ne.mpr hpad
  have h0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [hb, h0, pure, Except.pure]

theorem h2_strip_headers_prefix_priority_short_fails (f : H2FrameHeader) (payload : Array UInt8)
    (hnpad : (f.flags &&& H2_FLAG_PADDED) = 0)
    (hprio : (f.flags &&& H2_FLAG_PRIORITY) ≠ 0)
    (hshort : payload.size < 5) :
    h2_strip_headers_prefix f payload = .ok (#[], false) := by
  unfold h2_strip_headers_prefix
  have hb1 : ((f.flags &&& H2_FLAG_PADDED) != 0) = false := by rw [hnpad]; rfl
  have hb2 : ((f.flags &&& H2_FLAG_PRIORITY) != 0) = true := bne_iff_ne.mpr hprio
  have hsub : (Hiss.len payload - 0).toInt = (payload.size : Int) := by
    rw [Int64.sub_zero, Hiss.int64_len_toInt payload (by omega)]
  have hnotge5 : ¬((Hiss.len payload - 0) ≥ 5) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, hsub]
    have h5 : (5 : Int64).toInt = 5 := rfl; rw [h5]; omega
  simp only [hb1, hb2, Bool.false_eq_true, ite_false, ite_true, hnotge5, decide_false,
    Bool.not_false, pure, Except.pure]

theorem h2_strip_headers_prefix_plain_identity (f : H2FrameHeader) (payload : Array UInt8)
    (hnpad : (f.flags &&& H2_FLAG_PADDED) = 0)
    (hnprio : (f.flags &&& H2_FLAG_PRIORITY) = 0)
    (hlen : payload.size < 2 ^ 63) :
    h2_strip_headers_prefix f payload = .ok (payload, true) := by
  unfold h2_strip_headers_prefix
  have hb1 : ((f.flags &&& H2_FLAG_PADDED) != 0) = false := by rw [hnpad]; rfl
  have hb2 : ((f.flags &&& H2_FLAG_PRIORITY) != 0) = false := by rw [hnprio]; rfl
  have hle : (0 : Int64) ≤ Hiss.len payload := by
    rw [Int64.le_iff_toInt_le, Hiss.int64_len_toInt payload hlen]
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
  have hslice : Hiss.slice payload 0 (Hiss.len payload) = .ok payload := by
    unfold Hiss.slice
    have h0i : (0 : Int64).toInt = 0 := rfl
    have hli : (Hiss.len payload).toInt = (payload.size : Int) := Hiss.int64_len_toInt payload hlen
    simp [h0i, hli]
  simp only [hb1, hb2, Bool.false_eq_true, ite_false, hle, Int64.le_refl, decide_true,
    Bool.and_self, Bool.not_true, hslice, Hiss.bind_ok, pure, Except.pure]

end WingProofs.SparH2Props

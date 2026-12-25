-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.RfcH2` (translated from goose-wing/rfc/h2.goose).
-- Covers RFC 9113 §4.1 (stream-ID/frame-type association) and §6.8 (GOAWAY Last-Stream-ID parity).
import Std.Tactic.BVDecide
import WingProofs.Gen.RfcH2

namespace WingProofs.RfcH2Props

open Hiss
open WingProofs.Gen.RfcH2

-- Ground-truth checks (RFC 9113 §4.1, §6.8).
#guard validate_stream_id_association 0 H2_FRAME_DATA == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 0 H2_FRAME_HEADERS == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 0 H2_FRAME_PRIORITY == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 0 H2_FRAME_RST_STREAM == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 0 H2_FRAME_CONTINUATION == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 0 H2_FRAME_PUSH_PROMISE == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 0 H2_FRAME_SETTINGS == H2_ERR_NO_ERROR
#guard validate_stream_id_association 0 H2_FRAME_PING == H2_ERR_NO_ERROR
#guard validate_stream_id_association 0 H2_FRAME_GOAWAY == H2_ERR_NO_ERROR
#guard validate_stream_id_association 0 H2_FRAME_PRIORITY_UPDATE == H2_ERR_NO_ERROR
#guard validate_stream_id_association 1 H2_FRAME_SETTINGS == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 1 H2_FRAME_PING == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 1 H2_FRAME_GOAWAY == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 1 H2_FRAME_PRIORITY_UPDATE == H2_ERR_PROTOCOL_ERROR
#guard validate_stream_id_association 1 H2_FRAME_DATA == H2_ERR_NO_ERROR
#guard validate_stream_id_association 0x80000000 H2_FRAME_DATA == H2_ERR_PROTOCOL_ERROR
#guard validate_goaway_last_stream_id 0 true == true
#guard validate_goaway_last_stream_id 0 false == true
#guard validate_goaway_last_stream_id H2_MAX_STREAM_ID true == true
#guard validate_goaway_last_stream_id H2_MAX_STREAM_ID false == true
#guard validate_goaway_last_stream_id 2 true == true
#guard validate_goaway_last_stream_id 3 true == false
#guard validate_goaway_last_stream_id 3 false == true
#guard validate_goaway_last_stream_id 2 false == false
#guard validate_goaway_last_stream_id 0x80000002 true == true
#guard validate_goaway_last_stream_id 0x80000001 false == true

/-- RFC 9113 §4.1: The reserved high bit (R) of Stream Identifier MUST be ignored. -/
theorem validate_stream_id_ignores_r_bit (sid : UInt32) (ft : UInt8) :
    validate_stream_id_association (sid ||| 0x80000000) ft =
    validate_stream_id_association sid ft := by
  have hmask : (sid ||| 0x80000000) &&& H2_MAX_STREAM_ID = sid &&& H2_MAX_STREAM_ID := by
    simp only [H2_MAX_STREAM_ID]
    bv_decide
  simp only [validate_stream_id_association, hmask]

/-- RFC 9113 §4.1: Stream-associated frames are forbidden on stream 0 (including R-bit set). -/
theorem validate_stream_id_zero_forbids (sid : UInt32) (ft : UInt8)
    (hsid : (sid &&& H2_MAX_STREAM_ID) = 0)
    (hft : ft = H2_FRAME_DATA ∨ ft = H2_FRAME_HEADERS ∨ ft = H2_FRAME_PRIORITY ∨
           ft = H2_FRAME_RST_STREAM ∨ ft = H2_FRAME_CONTINUATION ∨ ft = H2_FRAME_PUSH_PROMISE) :
    validate_stream_id_association sid ft = H2_ERR_PROTOCOL_ERROR := by
  rcases hft with rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [validate_stream_id_association, hsid, H2_FRAME_DATA, H2_FRAME_HEADERS,
      H2_FRAME_PRIORITY, H2_FRAME_RST_STREAM, H2_FRAME_CONTINUATION, H2_FRAME_PUSH_PROMISE,
      H2_ERR_PROTOCOL_ERROR]

/-- RFC 9113 §4.1: Connection-level frames are forbidden on any non-zero stream. -/
theorem validate_stream_id_nonzero_forbids (sid : UInt32) (ft : UInt8)
    (hsid : (sid &&& H2_MAX_STREAM_ID) ≠ 0)
    (hft : ft = H2_FRAME_SETTINGS ∨ ft = H2_FRAME_PING ∨
           ft = H2_FRAME_GOAWAY ∨ ft = H2_FRAME_PRIORITY_UPDATE) :
    validate_stream_id_association sid ft = H2_ERR_PROTOCOL_ERROR := by
  have hne : ((sid &&& H2_MAX_STREAM_ID) == 0) = false := beq_false_of_ne hsid
  rcases hft with rfl | rfl | rfl | rfl <;>
    simp [validate_stream_id_association, hne, H2_FRAME_SETTINGS, H2_FRAME_PING,
      H2_FRAME_GOAWAY, H2_FRAME_PRIORITY_UPDATE, H2_ERR_PROTOCOL_ERROR]

/-- `validate_stream_id_association` returns only `NO_ERROR` or `PROTOCOL_ERROR`. -/
theorem validate_stream_id_result_range (sid : UInt32) (ft : UInt8) :
    validate_stream_id_association sid ft = H2_ERR_NO_ERROR ∨
    validate_stream_id_association sid ft = H2_ERR_PROTOCOL_ERROR := by
  unfold validate_stream_id_association
  dsimp only [Id.run, pure, Pure.pure]
  split <;> (try split) <;> simp

/-- RFC 9113 §6.8: `validate_goaway_last_stream_id` ignores the reserved R bit. -/
theorem validate_goaway_ignores_r_bit (sid : UInt32) (isClient : Bool) :
    validate_goaway_last_stream_id (sid ||| 0x80000000) isClient =
    validate_goaway_last_stream_id sid isClient := by
  have hmask : (sid ||| 0x80000000) &&& H2_MAX_STREAM_ID = sid &&& H2_MAX_STREAM_ID := by
    simp only [H2_MAX_STREAM_ID]
    bv_decide
  simp only [validate_goaway_last_stream_id, hmask]

/-- RFC 9113 §6.8: `0` and `2^31 - 1` (graceful shutdown) are accepted for both roles. -/
theorem validate_goaway_special_ids (isClient : Bool) :
    validate_goaway_last_stream_id 0 isClient = true ∧
    validate_goaway_last_stream_id H2_MAX_STREAM_ID isClient = true := by
  cases isClient <;> decide

/-- RFC 9113 §6.8: Clients may only acknowledge server-initiated (even) peer streams. -/
theorem validate_goaway_client_parity (sid : UInt32)
    (h0 : (sid &&& H2_MAX_STREAM_ID) ≠ 0)
    (hmax : (sid &&& H2_MAX_STREAM_ID) ≠ H2_MAX_STREAM_ID) :
    validate_goaway_last_stream_id sid true = ((sid &&& 1) == 0) := by
  have hb0 : ((sid &&& H2_MAX_STREAM_ID) == 0) = false := beq_false_of_ne h0
  have hbmax : ((sid &&& H2_MAX_STREAM_ID) == H2_MAX_STREAM_ID) = false := beq_false_of_ne hmax
  have hlsb : ((sid &&& H2_MAX_STREAM_ID) &&& 1) = (sid &&& 1) := by
    simp only [H2_MAX_STREAM_ID]
    bv_decide
  simp [validate_goaway_last_stream_id, hb0, hbmax, hlsb]

/-- RFC 9113 §6.8: Servers may only acknowledge client-initiated (odd) peer streams. -/
theorem validate_goaway_server_parity (sid : UInt32)
    (h0 : (sid &&& H2_MAX_STREAM_ID) ≠ 0)
    (hmax : (sid &&& H2_MAX_STREAM_ID) ≠ H2_MAX_STREAM_ID) :
    validate_goaway_last_stream_id sid false = ((sid &&& 1) != 0) := by
  have hb0 : ((sid &&& H2_MAX_STREAM_ID) == 0) = false := beq_false_of_ne h0
  have hbmax : ((sid &&& H2_MAX_STREAM_ID) == H2_MAX_STREAM_ID) = false := beq_false_of_ne hmax
  have hlsb : ((sid &&& H2_MAX_STREAM_ID) &&& 1) = (sid &&& 1) := by
    simp only [H2_MAX_STREAM_ID]
    bv_decide
  simp [validate_goaway_last_stream_id, hb0, hbmax, hlsb]

/-- Client and server GOAWAY parity rules are exact complements for interior stream IDs. -/
theorem validate_goaway_opposite_parity (sid : UInt32)
    (h0 : (sid &&& H2_MAX_STREAM_ID) ≠ 0)
    (hmax : (sid &&& H2_MAX_STREAM_ID) ≠ H2_MAX_STREAM_ID) :
    validate_goaway_last_stream_id sid true = !(validate_goaway_last_stream_id sid false) := by
  rw [validate_goaway_client_parity sid h0 hmax, validate_goaway_server_parity sid h0 hmax]
  simp [bne]

end WingProofs.RfcH2Props

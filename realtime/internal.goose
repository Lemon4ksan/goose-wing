// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === WebSocket Framing & Transport Internal Helpers ===
//
// Module map:
//   frame wire -> calc_ws_frame_len / try_encode_ws_{header,frame} / ws_next_mask_key
//   session    -> receive_view_into / consume_frame_view_into / on_ws_message
//   transport  -> transport_from_fd / flush_ws_transport / ws_drain_and_close_transport
//
// Usage:
//   let n = realtime_internal::calc_ws_frame_len(payload.len as u64, true);
//   let ok = realtime_internal::try_encode_ws_frame(out, opcode, payload);

// Native shims and WebSocket framing and session core internal helpers.
namespace wing_realtime_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.ws;
import net.tcp;
import net.transport;
import .websocket;

namespace core = wing_core;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

// ---- Shared Buffer Capacity Helpers --------------------------------------

inline fn ws_buf_cap<B>(b: const B&) -> i64 {
    return b.cap;
}

inline fn ws_buf_cap(b: const u8[>..]&) -> i64 {
    return 0x7FFFFFFF;
}

// ---- WebSocket Framing & Session Internal Helpers ------------------------

// Packs the first byte of an RFC 6455 Section 5.2 frame header (`FIN | RSV1..3 | Opcode`).
//
// Example:
//   hdr = WsFrameHeader { fin: true, opcode: 1, .. }, eff_fin = true
//   returns: 0x81
inline fn pack_ws_frame_b0(hdr: const realtime::WsFrameHeader&, eff_fin: bool) -> u8 {
    var b0: u8 = hdr.opcode & rfc::WS_OPCODE_MASK;
    if eff_fin { b0 |= rfc::WS_FIN_BIT; }
    if hdr.rsv1 { b0 |= rfc::WS_RSV1_BIT; }
    if hdr.rsv2 { b0 |= rfc::WS_RSV2_BIT; }
    if hdr.rsv3 { b0 |= rfc::WS_RSV3_BIT; }
    return b0;
}

// Encodes an RFC 6455 frame header into `out`, rolling back on insufficient capacity.
fn try_encode_ws_header<B>(hdr: const realtime::WsFrameHeader&, out: B&) -> bool {
    var hdr_buf: u8[..14] = [];
    let eff_fin = if rfc::is_ws_control_opcode(hdr.opcode) { true } else { hdr.fin };
    hdr_buf.push(pack_ws_frame_b0(hdr, eff_fin));

    let mask_bit: u8 = if hdr.masked { rfc::WS_MASK_BIT } else { 0x00 };

    // RFC 6455 §5.5 & uWS #1407: Control frames MUST NOT exceed 125 bytes and MUST NEVER use extended length
    let eff_len = if rfc::is_ws_control_opcode(hdr.opcode) {
        min(hdr.payload_len, rfc::WS_MAX_CONTROL_LEN)
    } else {
        hdr.payload_len
    };

    if eff_len <= rfc::WS_MAX_CONTROL_LEN {
        hdr_buf.push(mask_bit | (eff_len as u8));
    } else if eff_len <= 65535 {
        hdr_buf.push(mask_bit | (rfc::WS_LEN16_SENTINEL as u8));
        hdr_buf.append_u16_be(eff_len as u16);
    } else {
        hdr_buf.push(mask_bit | 127);
        hdr_buf.append_u64_be(eff_len);
    }

    if hdr.masked {
        hdr_buf.append(hdr.mask_key[..]);
    }
    return out.try_append(hdr_buf[..]);
}

// Serializes an RFC 6455 frame (header + optional masked payload) with atomic rollback on overflow.
fn try_encode_ws_frame<B>(
    out:       B&,
    opcode:    u8,
    payload:   const u8[:],
    is_client: bool        = true,
    mask_key:  const u8[4] = [0 as u8; 4],
    fin:       bool        = true,
) -> bool {
    let eff_payload = if rfc::is_ws_control_opcode(opcode) && payload.len > 125 { payload[..125] } else { payload };
    let eff_fin = if rfc::is_ws_control_opcode(opcode) { true } else { fin };

    let hdr = realtime::WsFrameHeader {
        fin:         eff_fin,
        opcode:      opcode,
        masked:      is_client,
        mask_key:    mask_key,
        payload_len: eff_payload.len as u64,
        ..
    };
    let saved_len = out.len;
    guard try_encode_ws_header(hdr, out) else { return false; }

    let payload_start = out.len;
    guard out.try_append(eff_payload) else {
        out.resize(saved_len);
        return false;
    }
    if is_client {
        let payload_end = out.len;
        guard payload_start >= 0 && payload_start <= payload_end && payload_end <= out.len else {
            out.resize(saved_len);
            return false;
        }
        realtime::mask_websocket_payload(out[payload_start..payload_end], mask_key);
    }
    return true;
}

// Generates cryptographically secure 4-byte masking key for client frames per RFC 6455 Section 5.3.
// Returns `([0; 4], true)` for server sessions; fails closed `([0; 4], false)` on CSPRNG error.
fn ws_next_mask_key(ws: const realtime::WebSocketSession&) -> u8[4], bool {
    guard ws.is_client else { return [0, 0, 0, 0], true; }
    var mask: u8[4] = [0; 4];
    if core::sim_rng_is_active() {
        return mask, core::sim_rng_fill(mask[..]);
    }
    return mask, core::csprng_fill(mask[..]);
}

inline fn has_ws_header_ctl(s: const u8[:]) -> bool {
    for b in s {
        if b < 0x20 || b == 0x7F {
            return true;
        }
    }
    return false;
}

// Dispatches incoming raw frame wire bytes using zero-copy non-owning payload views:
inline fn reset_ws_frag_state<F>(ws: realtime::WebSocketSession&, frag_buf: F&) {
    ws.frag_opcode = 0;
    ws.frag_compressed = false;
    ws.frag_utf8_offset = 0;
    ws.utf8_dfa_state = 0;
    ws.inframe_utf8_active = false;
    ws.inframe_utf8_offset = 0;
    ws.inframe_utf8_state = 0;
    frag_buf.clear();
}

inline fn fail_ws_session<B, F>(
    ws:        realtime::WebSocketSession&,
    code:      u16,
    reason:    const u8[:],
    frag_buf:  F&,
    out_reply: B&,
) {
    ws.close(code, reason, out_reply);
    ws.is_closed = true;
    ws.close_code = code;
    reset_ws_frag_state(ws, frag_buf);
}

fn check_ws_opcode_and_frag_error(ws: const realtime::WebSocketSession&, b0: u8, b1: u8) -> const u8[:] {
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let raw_len = b1 & 0x7F;
    if !rfc::is_valid_ws_opcode(opcode) { return "unknown opcode"; }
    if rfc::is_ws_control_opcode(opcode) && (!fin || raw_len > 125) {
        return if !fin { "fragmented control frame" } else { "control frame payload > 125" };
    }
    if (opcode == rfc::WS_OPCODE_TEXT || opcode == rfc::WS_OPCODE_BINARY) && ws.frag_opcode != 0 {
        return "interleaved data frame during fragmentation";
    }
    if opcode == rfc::WS_OPCODE_CONTINUATION && ws.frag_opcode == 0 {
        return "continuation frame without starting fragment";
    }
    return "";
}

fn check_ws_mask_and_rsv_error(ws: const realtime::WebSocketSession&, b0: u8, b1: u8) -> const u8[:] {
    let opcode = b0 & 0x0F;
    let role = if ws.is_client { realtime::WsRole.Client } else { realtime::WsRole.Server };
    if !realtime::is_ws_masking_valid(role, (b1 & 0x80) != 0) {
        return if ws.is_client { "masked frame received by client" } else { "unmasked frame received by server" };
    }
    let rsv1_allowed = ws.permessage_deflate && (opcode == rfc::WS_OPCODE_TEXT || opcode == rfc::WS_OPCODE_BINARY);
    if (((b0 & 0x40) != 0) && !rsv1_allowed) || (b0 & 0x30) != 0 {
        return "RSV bits set without extension or on non-initial data frame";
    }
    return "";
}

fn check_ws_ext_len_error(wire: const u8[:], raw_len: u8) -> const u8[:] {
    if raw_len == 126 && wire.len >= 4 && goose_core::read_be_u16(wire, 2) < 126 {
        return "non-minimal 16-bit length encoding";
    }
    if raw_len == 127 && wire.len >= 10 {
        if (wire[2] & 0x80) != 0 { return "high bit set in 64-bit length"; }
        if goose_core::read_be_u64(wire, 2) <= 65535 { return "non-minimal 64-bit length encoding"; }
    }
    return "";
}

// RFC 6455 §5.1-§5.5 & Autobahn 3.1..3.4: fast-fail fatal header violations before full payload arrives.
// Defense(ws-rsv-mask): Fails connection with 1002 on non-zero RSV bits or invalid client/server
// mask bit (RFC 6455 Section 5.1).
fn validate_ws_raw_header_invariants<B, F>(
    ws:        realtime::WebSocketSession&,
    wire:      const u8[:],
    frag_buf:  F&,
    out_reply: B&,
) -> bool {
    guard wire.len >= 2 else { return true; }
    var err = check_ws_opcode_and_frag_error(ws, wire[0], wire[1]);
    if err.len == 0 {
        err = check_ws_mask_and_rsv_error(ws, wire[0], wire[1]);
    }
    if err.len == 0 {
        err = check_ws_ext_len_error(wire, wire[1] & 0x7F);
    }
    if err.len > 0 {
        fail_ws_session(ws, rfc::WS_STATUS_PROTOCOL_ERROR, err, frag_buf, out_reply);
        return false;
    }
    return true;
}

fn dispatch_ws_control_frame<B, F>(
    ws:        realtime::WebSocketSession&,
    opcode:    u8,
    payload:   const u8[:],
    frag_buf:  F&,
    out_reply: B&,
) -> realtime::WsMessageView, bool {
    var out_view = realtime::WsMessageView { .. };
    if opcode == rfc::WS_OPCODE_PING {
        ws.send_pong(payload, out_reply);
        out_view.opcode = rfc::WS_OPCODE_PING;
        out_view.payload = payload;
        out_view.is_valid = true;
        return out_view, true;
    }
    if opcode == rfc::WS_OPCODE_PONG {
        ws.pongs_received += 1;
        out_view.opcode = rfc::WS_OPCODE_PONG;
        out_view.payload = payload;
        out_view.is_valid = true;
        return out_view, true;
    }
    guard opcode == rfc::WS_OPCODE_CLOSE && !ws.close_received else {
        return out_view, false;
    }
    ws.close_received = true;
    let code, reason, ok_close = realtime::parse_close_payload(payload);
    if !ok_close {
        fail_ws_session(ws, rfc::WS_STATUS_PROTOCOL_ERROR, "invalid close frame payload", frag_buf, out_reply);
        return out_view, true;
    }
    if reason.len > 0 && !reason.validate_utf8() {
        fail_ws_session(ws, rfc::WS_STATUS_INVALID_PAYLOAD, "invalid UTF-8 in close reason", frag_buf, out_reply);
        return out_view, true;
    }
    out_view.opcode = rfc::WS_OPCODE_CLOSE;
    out_view.close_code = code;
    out_view.close_reason = reason;
    out_view.is_valid = true;
    if !ws.is_closed && !ws.close_sent {
        ws.close(code, reason, out_reply);
    }
    ws.is_closed = true;
    ws.close_code = code;
    reset_ws_frag_state(ws, frag_buf);
    return out_view, true;
}

inline fn clear_inframe_utf8_state(ws: realtime::WebSocketSession&) {
    ws.inframe_utf8_active = false;
    ws.inframe_utf8_offset = 0;
    ws.inframe_utf8_state = 0;
}

// Position of a completed WebSocket text frame within a message (used by
// `validate_complete_frame_text_utf8` to finalize or carry over incremental UTF-8 DFA state).
enum WsTextFramePhase {
    // First frame (`FIN = 0`) of a fragmented text message; leaves DFA state open.
    FragStart,
    // Unfragmented text frame (`FIN = 1`, no active fragment); finalizes UTF-8 check.
    SingleFin,
    // Middle continuation frame (`FIN = 0`); updates DFA state without requiring codepoint end.
    ContNonFin,
    // Final continuation frame (`FIN = 1`); finalizes UTF-8 DFA and rejects truncated sequences.
    ContFin,
}

// Validates the tail of an unmasked completed frame's UTF-8 payload, resuming any partial in-frame DFA state.
inline fn validate_complete_frame_text_utf8(
    ws:      realtime::WebSocketSession&,
    payload: const u8[:],
    phase:   WsTextFramePhase,
) -> bool {
    let is_frag_start = phase == WsTextFramePhase.FragStart;
    let is_fin = phase == WsTextFramePhase.SingleFin || phase == WsTextFramePhase.ContFin;
    if ws.inframe_utf8_active {
        let off = ws.inframe_utf8_offset;
        var st = ws.inframe_utf8_state;
        clear_inframe_utf8_state(ws);
        guard off >= 0 && off <= payload.len else { return false; }
        let ok = goose_core::validate_utf8_dfa_chunk(payload[off..], st, is_fin);
        if is_frag_start || !is_fin {
            ws.utf8_dfa_state = st;
        }
        return ok;
    }
    if is_frag_start {
        return goose_core::validate_utf8_dfa_chunk(payload, ws.utf8_dfa_state, false);
    }
    if ws.frag_opcode == 0 && is_fin {
        return payload.validate_utf8();
    }
    return goose_core::validate_utf8_dfa_chunk(payload, ws.utf8_dfa_state, is_fin);
}

fn start_ws_fragmented_message<B, F>(
    ws:           realtime::WebSocketSession&,
    hdr:          const realtime::WsFrameHeader&,
    payload:      const u8[:],
    frag_buf:     F&,
    max_frag_cap: i64,
    out_reply:    B&,
) {
    let saved_inframe = ws.inframe_utf8_active;
    let saved_off = ws.inframe_utf8_offset;
    let saved_st = ws.inframe_utf8_state;
    reset_ws_frag_state(ws, frag_buf);
    ws.inframe_utf8_active = saved_inframe;
    ws.inframe_utf8_offset = saved_off;
    ws.inframe_utf8_state = saved_st;
    ws.frag_opcode = hdr.opcode;
    ws.frag_compressed = hdr.rsv1;
    let max_len_i64 = min(ws.max_payload_length, 0x7FFFFFFFFFFFFFFF) as i64;
    let eff_cap = if ws.max_payload_length > 0 { min(max_len_i64, max_frag_cap) } else { max_frag_cap };
    if eff_cap <= 0 || payload.len > eff_cap {
        clear_inframe_utf8_state(ws);
        fail_ws_session(ws, rfc::WS_STATUS_MESSAGE_TOO_BIG, "fragment exceeds capacity", frag_buf, out_reply);
        return;
    }
    frag_buf.append(payload);
    if ws.frag_opcode == rfc::WS_OPCODE_TEXT && !ws.frag_compressed {
        if !validate_complete_frame_text_utf8(ws, payload, WsTextFramePhase.FragStart) {
            fail_ws_session(
                ws, rfc::WS_STATUS_INVALID_PAYLOAD, "invalid UTF-8 in initial fragment", frag_buf, out_reply,
            );
            return;
        }
        ws.frag_utf8_offset = frag_buf.len;
    }
    clear_inframe_utf8_state(ws);
}

fn dispatch_ws_initial_data_frame<B, F>(
    ws:           realtime::WebSocketSession&,
    hdr:          const realtime::WsFrameHeader&,
    payload:      const u8[:],
    frag_buf:     F&,
    max_frag_cap: i64,
    out_reply:    B&,
) -> realtime::WsMessageView, bool {
    var out_view = realtime::WsMessageView { .. };
    if ws.frag_opcode != 0 {
        fail_ws_session(
            ws, rfc::WS_STATUS_PROTOCOL_ERROR, "interleaved data frame during fragmentation", frag_buf, out_reply,
        );
        return out_view, true;
    }
    if !hdr.fin {
        start_ws_fragmented_message(ws, hdr, payload, frag_buf, max_frag_cap, out_reply);
        return out_view, true;
    }
    if ws.max_payload_length > 0 && (payload.len as u64) > ws.max_payload_length {
        clear_inframe_utf8_state(ws);
        fail_ws_session(ws, rfc::WS_STATUS_MESSAGE_TOO_BIG, "payload exceeds capacity", frag_buf, out_reply);
        return out_view, true;
    }
    if hdr.opcode == rfc::WS_OPCODE_TEXT && !hdr.rsv1 &&
        !validate_complete_frame_text_utf8(ws, payload, WsTextFramePhase.SingleFin) {
        fail_ws_session(ws, rfc::WS_STATUS_INVALID_PAYLOAD, "invalid UTF-8 in text frame", frag_buf, out_reply);
        return out_view, true;
    }
    clear_inframe_utf8_state(ws);
    out_view.opcode = hdr.opcode;
    out_view.payload = payload;
    out_view.is_valid = true;
    out_view.is_compressed = hdr.rsv1;
    return out_view, true;
}

fn dispatch_ws_continuation_frame<B, F>(
    ws:           realtime::WebSocketSession&,
    hdr:          const realtime::WsFrameHeader&,
    payload:      const u8[:],
    frag_buf:     F&,
    max_frag_cap: i64,
    out_reply:    B&,
) -> realtime::WsMessageView, bool {
    var out_view = realtime::WsMessageView { .. };
    if ws.frag_opcode == 0 {
        clear_inframe_utf8_state(ws);
        fail_ws_session(ws, rfc::WS_STATUS_PROTOCOL_ERROR, "continuation frame without starting fragment", frag_buf, out_reply);
        return out_view, true;
    }
    let max_len_i64 = min(ws.max_payload_length, 0x7FFFFFFFFFFFFFFF) as i64;
    let eff_cap = if ws.max_payload_length > 0 { min(max_len_i64, max_frag_cap) } else { max_frag_cap };
    if eff_cap <= 0 || payload.len > goose_core::sub_sat_i64(eff_cap, frag_buf.len) {
        clear_inframe_utf8_state(ws);
        fail_ws_session(ws, rfc::WS_STATUS_MESSAGE_TOO_BIG, "assembled payload exceeds capacity", frag_buf, out_reply);
        return out_view, true;
    }
    frag_buf.append(payload);
    if ws.frag_opcode == rfc::WS_OPCODE_TEXT && !ws.frag_compressed {
        let cont_phase = if hdr.fin { WsTextFramePhase.ContFin } else { WsTextFramePhase.ContNonFin };
        if !validate_complete_frame_text_utf8(ws, payload, cont_phase) {
            let err_msg = if hdr.fin { "invalid UTF-8 in assembled message" } else { "invalid UTF-8 in fragment" };
            fail_ws_session(ws, rfc::WS_STATUS_INVALID_PAYLOAD, err_msg, frag_buf, out_reply);
            return out_view, true;
        }
        ws.frag_utf8_offset = frag_buf.len;
    }
    clear_inframe_utf8_state(ws);
    if hdr.fin {
        out_view.opcode = ws.frag_opcode;
        out_view.payload = frag_buf[..];
        out_view.is_valid = true;
        out_view.is_compressed = ws.frag_compressed;
        ws.frag_opcode = 0;
        ws.frag_compressed = false;
        ws.frag_utf8_offset = 0;
        ws.utf8_dfa_state = 0;
    }
    return out_view, true;
}

// Validates already-received payload bytes of an incomplete uncompressed Text or Text-Continuation frame
// so malformed UTF-8 (Autobahn 6.4.3 / 6.4.4) fails fast before the remaining frame bytes arrive.
fn validate_incomplete_ws_frame_utf8<B, F>(
    ws:          realtime::WebSocketSession&,
    hdr:         const realtime::WsFrameHeader&,
    partial_raw: const u8[:],
    frag_buf:    F&,
    out_reply:   B&,
) -> bool {
    let is_text_msg = hdr.opcode == rfc::WS_OPCODE_TEXT ||
        (hdr.opcode == rfc::WS_OPCODE_CONTINUATION && ws.frag_opcode == rfc::WS_OPCODE_TEXT);
    guard is_text_msg && !hdr.rsv1 && !ws.frag_compressed && partial_raw.len > 0 else {
        return true;
    }
    if !ws.inframe_utf8_active {
        ws.inframe_utf8_active = true;
        ws.inframe_utf8_offset = 0;
        ws.inframe_utf8_state = if hdr.opcode == rfc::WS_OPCODE_CONTINUATION {
            ws.utf8_dfa_state
        } else {
            0
        };
    }
    var pos = ws.inframe_utf8_offset;
    guard pos >= 0 && pos <= partial_raw.len else {
        fail_ws_session(ws, rfc::WS_STATUS_INVALID_PAYLOAD, "invalid UTF-8 frame state", frag_buf, out_reply);
        return false;
    }
    var chunk: u8[512] = [0; 512];
    let raw_n = partial_raw.len;
    while pos >= 0 && pos < raw_n {
        let rem = partial_raw[pos..];
        let take = min(rem.len, chunk.len);
        guard take > 0 && take <= rem.len && take <= chunk.len else { break; }
        for i in take {
            let mk_i = (pos + i) & 3;
            guard i >= 0 && i < rem.len && i < chunk.len && mk_i >= 0 && mk_i < 4 else { break; }
            chunk[i] = if hdr.masked { rem[i] ^ hdr.mask_key[mk_i] } else { rem[i] };
        }
        if !goose_core::validate_utf8_dfa_chunk(chunk[..take], ws.inframe_utf8_state, false) {
            fail_ws_session(
                ws, rfc::WS_STATUS_INVALID_PAYLOAD, "invalid UTF-8 in partial frame", frag_buf, out_reply,
            );
            return false;
        }
        pos += take;
        ws.inframe_utf8_offset = pos;
    }
    return true;
}

// unmasks payload in-place, handles Ping/Pong and Close echoes, validates strict streaming UTF-8,
// and returns (view, handled) with a direct slice of the wire ingress buffer into view without copying.
fn receive_view_into<B, F>(
    ws:           realtime::WebSocketSession&,
    wire:         u8[:],
    frag_buf:     F&,
    max_frag_cap: i64,
    out_reply:    B&,
) -> realtime::WsMessageView, bool {
    var out_view = realtime::WsMessageView { .. };
    guard validate_ws_raw_header_invariants(ws, wire, frag_buf, out_reply) else {
        return out_view, true;
    }
    let hdr, ok = realtime::parse_ws_frame_header(wire);
    guard ok else { return out_view, false; }

    let is_ctrl = rfc::is_ws_control_opcode(hdr.opcode);
    if (ws.is_closed || ws.close_received) && !is_ctrl {
        return out_view, false;
    }
    if !is_ctrl && ws.max_payload_length > 0 && hdr.payload_len > ws.max_payload_length {
        fail_ws_session(ws, rfc::WS_STATUS_MESSAGE_TOO_BIG, "payload length exceeds max_payload_length", frag_buf, out_reply);
        return out_view, true;
    }
    let wire_len = wire.len as u64;
    let p_start_u = hdr.header_len as u64;
    if !(p_start_u <= wire_len && hdr.payload_len <= (wire_len - p_start_u)) {
        if !is_ctrl && !(ws.is_closed || ws.close_received) && p_start_u <= wire_len {
            let p_off = hdr.header_len as i64;
            if p_off >= 0 && p_off < wire.len &&
                !validate_incomplete_ws_frame_utf8(ws, hdr, wire[p_off..], frag_buf, out_reply) {
                return out_view, true;
            }
        }
        return out_view, false;
    }
    guard hdr.payload_len <= 0x7FFFFFFFFFFFFFFF else { return out_view, false; }
    let p_start: i64 = hdr.header_len;
    let p_end = goose_core::add_sat_i64(p_start, hdr.payload_len as i64);
    guard p_start >= 0 && p_start <= p_end && p_end <= wire.len else { return out_view, false; }
    let payload = wire[p_start..p_end];
    if hdr.masked {
        realtime::mask_websocket_payload(payload, hdr.mask_key);
    }
    if is_ctrl {
        return dispatch_ws_control_frame(ws, hdr.opcode, payload, frag_buf, out_reply);
    }
    if hdr.opcode == rfc::WS_OPCODE_TEXT || hdr.opcode == rfc::WS_OPCODE_BINARY {
        return dispatch_ws_initial_data_frame(ws, hdr, payload, frag_buf, max_frag_cap, out_reply);
    }
    if hdr.opcode == rfc::WS_OPCODE_CONTINUATION {
        return dispatch_ws_continuation_frame(ws, hdr, payload, frag_buf, max_frag_cap, out_reply);
    }
    return out_view, true;
}

// Streams and dispatches a single WebSocket frame from the front of `wire` into `frag_buf`.
// Returns `(0, false, view)` when `wire` contains an incomplete frame header or payload.
fn consume_frame_view_into<B, F>(
    ws:           realtime::WebSocketSession&,
    wire:         u8[:],
    frag_buf:     F&,
    max_frag_cap: i64,
    out_reply:    B&,
) -> i64, bool, realtime::WsMessageView {
    guard !ws.is_closed && wire.len >= 2 else { return 0, false, realtime::WsMessageView { .. }; }

    let hdr, ok_hdr = realtime::parse_ws_frame_header(wire);
    if ok_hdr {
        let hdr_len = hdr.header_len as u64;
        let wire_len = wire.len as u64;
        if hdr_len <= wire_len && hdr.payload_len <= (wire_len - hdr_len) {
            let sum_u = hdr_len + hdr.payload_len;
            guard sum_u <= 0x7FFFFFFFFFFFFFFF else { return 0, false, realtime::WsMessageView { .. }; }
            let total_len = sum_u as i64;
            guard total_len >= 0 && total_len <= wire.len else { return 0, false, realtime::WsMessageView { .. }; }
            let view, handled = receive_view_into(ws, wire[..total_len], frag_buf, max_frag_cap, out_reply);
            return total_len, handled || ws.is_closed, view;
        }
    }

    let view, handled = receive_view_into(ws, wire, frag_buf, max_frag_cap, out_reply);
    if handled || ws.is_closed {
        return wire.len, true, view;
    }
    return 0, false, view;
}

// Default WebSocket message stage hook (RFC 6455 echo).
fn on_ws_message<Stage, B>(
    _stage:   Stage&,
    ws:       realtime::WebSocketSession&,
    view:     const realtime::WsMessageView&,
    out_wire: B&,
) {
    if view.opcode == rfc::WS_OPCODE_TEXT {
        ws.send_text(view.payload, out_wire);
    } else if view.opcode == rfc::WS_OPCODE_BINARY {
        ws.send_binary(view.payload, out_wire);
    }
}

inline fn transport_from_fd(conn_fd: i64) -> net::Transport {
    if conn_fd > 0 {
        return net::Transport.Tcp { fd: conn_fd };
    }
    return net::Transport.Disconnected;
}

// Drains trailing transport bytes after sending a Close frame so the peer receives
// the Close frame instead of an immediate TCP RST (RFC 6455 §7.1.1).
fn ws_drain_and_close_transport(tr: net::Transport&, close_on_exit: bool = true) {
    match tr {
        Tcp t => {
            if t.fd > 0 && !net::is_virtual_pipe_fd(t.fd) && !net::is_tunnel_fd(t.fd) {
                let _ = net::tcp_shutdown(t.fd, net::SHUT_WR);
            }
        },
        Unix u => {
            if u.fd > 0 {
                let _ = net::tcp_shutdown(u.fd, net::SHUT_WR);
            }
        },
        _ => {},
    };
    var drain_buf: u8[4096] = [0; 4096];
    for _ in 10 {
        let dn = tr.recv_slice(drain_buf[..], 20);
        if dn <= 0 {
            break;
        }
    }
    if close_on_exit {
        tr.close();
    }
}

inline fn is_ws_data_message(view: const realtime::WsMessageView&) -> bool {
    return view.is_valid && (view.opcode == rfc::WS_OPCODE_TEXT || view.opcode == rfc::WS_OPCODE_BINARY);
}

fn flush_ws_transport(tr: net::Transport, wire: const u8[:], timeout_ms: u32 = 2000) -> bool {
    guard wire.len > 0 && net::is_connected(tr) else { return true; }
    var off: i64 = 0;
    var last_progress = core::monotonic_now();
    let wire_n = wire.len;
    let lim_ms = max(timeout_ms as i64, 1);
    while off < wire_n {
        let n = tr.send(wire[off..]);
        if n > 0 && n <= wire.len - off {
            off += n;
            last_progress = core::monotonic_now();
            continue;
        }
        guard n == -2 else { return false; }
        let stalled_ms = core::as_millis(core::duration_since(core::monotonic_now(), last_progress));
        guard stalled_ms < lim_ms else { return false; }
        sleep_ms(1);
    }
    return true;
}

// Session-scoped RFC 7692 permessage-deflate scratch and sliding-window state.
// Allocated once per WebSocket session outside the frame loop (0B per-frame allocation).

// Computes exact WebSocket frame wire length including header, extended length, mask key, and payload.
fn calc_ws_frame_len(payload_len: u64, is_client: bool) -> u64 {
    let ext_len:  u64 = if payload_len > 65535 { 8 } else if payload_len > 125 { 2 } else { 0 };
    let mask_len: u64 = if is_client { 4 } else { 0 };
    return goose_core::add_sat_u64(goose_core::add_sat_u64(2, ext_len), goose_core::add_sat_u64(mask_len, payload_len));
}

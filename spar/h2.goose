// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Module map:
//   Input.Bytes -> parse_h2_frame_header -> h2_handle_* -> H2Conn.streams
//               -> Effect.{NeedBytes, Send, Deliver, Timer, Close}
//   Input.{SendHead, SendData, SendDataHeader, ResetStream, GoAway, Flush}
//               -> hpack_encode_block / frame writer -> Effect.Send
//
// State diagram:
//   NeedClientPreface --(24B PRI preface)--> NeedInitialSettings
//                     --(peer SETTINGS)---> Ready
//                     --(GOAWAY / err)----> GoAwaySent -> Closed
//
// Frame header layout (RFC 9113 Section 4.1, 9 bytes big-endian):
//   +------------------+------+-------+---+-----------------------+
//   |    Length (24)   | Type | Flags | R | Stream Identifier(31) |
//   +------------------+------+-------+---+-----------------------+
//
// Usage:
//   var h2 = H2Conn { role: Role.Server, .. };
//   var consumed: i64 = 0;
//   let eff = h2_step(h2, Input.Bytes { data: wire, eof: false }, consumed, out[..], now_ns);
//
// Non-goals: server push, RFC 7540 priorities, TLS, socket I/O.
// ============================================================================
namespace wing_spar;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.io.cursor;
import core.time.airbrake;
import .quill;
import .effect;
import .airbrake;
import .hpack;

namespace core = wing_core;

const MAX_H2_STREAMS:          i64 = 16;
const H2_DEFAULT_WINDOW:       i64 = 65535;
const H2_MAX_WINDOW:           i64 = 0x7FFFFFFF;
const H2_WINDOW_UPDATE_THRESH: i64 = 32768;
const H2_DEFAULT_MAX_FRAME:    u32 = 16384;
const H2_MAX_FRAME_LIMIT:      u32 = 16777215;
const H2_MAX_HEADER_LIST_SIZE: u32 = 16384;
const H2_HEADER_ACCUM_CAP:     i64 = 16384;
const H2_MAX_STREAM_ID:        u32 = 0x7FFFFFFF;
const H2_FRAME_HEADER_LEN:     i64 = 9;
const H2_PREFACE_LEN:          i64 = 24;

// RFC 9113 Section 7: Error Codes (stream-level codes absent from effect.goose).
const H2_ERR_STREAM_CLOSED:  u32 = 0x05;
const H2_ERR_REFUSED_STREAM: u32 = 0x07;
const H2_ERR_CANCEL:         u32 = 0x08;

// RFC 9113 Section 6: Frame Definitions.
const H2_FRAME_DATA:          u8 = 0x00;
const H2_FRAME_HEADERS:       u8 = 0x01;
const H2_FRAME_PRIORITY:      u8 = 0x02;
const H2_FRAME_RST_STREAM:    u8 = 0x03;
const H2_FRAME_SETTINGS:      u8 = 0x04;
const H2_FRAME_PUSH_PROMISE:  u8 = 0x05;
const H2_FRAME_PING:          u8 = 0x06;
const H2_FRAME_GOAWAY:        u8 = 0x07;
const H2_FRAME_WINDOW_UPDATE: u8 = 0x08;
const H2_FRAME_CONTINUATION:  u8 = 0x09;

// RFC 9113 Section 4.1: Frame Format - frame flags and internal header flag.
const H2_FLAG_NONE:        u8 = 0x00;
const H2_FLAG_END_STREAM:  u8 = 0x01;
const H2_FLAG_ACK:         u8 = 0x01;
const H2_FLAG_END_HEADERS: u8 = 0x04;
const H2_FLAG_PADDED:      u8 = 0x08;
const H2_FLAG_PRIORITY:    u8 = 0x20;
const H2_HF_TRAILER:       u8 = 0x80; // internal marker paired with H2_FLAG_END_STREAM

// RFC 9113 Section 6.5.2: Defined Settings.
const H2_SET_HEADER_TABLE_SIZE: u16 = 0x01;
const H2_SET_ENABLE_PUSH:       u16 = 0x02;
const H2_SET_MAX_CONCURRENT:    u16 = 0x03;
const H2_SET_INITIAL_WINDOW:    u16 = 0x04;
const H2_SET_MAX_FRAME_SIZE:    u16 = 0x05;
const H2_SET_MAX_HEADER_LIST:   u16 = 0x06;

// Per-stream internal flags.
const H2_SF_RECV_HEAD:   u8 = 1 << 0;
const H2_SF_LOCAL_RST:   u8 = 1 << 1;
const H2_SF_REQ_HEAD:    u8 = 1 << 2;
const H2_SF_REQ_CONNECT: u8 = 1 << 3;

// RFC 9113 Section 3.4: HTTP/2 Connection Preface.
const H2_CLIENT_PREFACE: const u8[24] = [
    'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2', '.', '0',
    '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
];

// Connection-level preface and shutdown state for `H2Conn`.
// Defaults to `NeedClientPreface`. For `Role.Client`, the first `h2_step` call automatically
// advances `NeedClientPreface` to `NeedInitialSettings` (clients send, not read, the PRI preface).
enum H2PrefaceState {
    // Server is waiting for the 24-byte RFC 9113 client connection preface (`PRI * HTTP/2.0...`).
    NeedClientPreface,
    // Waiting for the peer's initial non-ACK SETTINGS frame before normal frame exchange.
    NeedInitialSettings,
    // Initial SETTINGS received; connection is open for normal HTTP/2 framing.
    Ready,
    // Entered when sending OR receiving a GOAWAY frame; rejects new `SendHead`/`SendData` calls.
    GoAwaySent,
    // Terminal state after preface mismatch or fatal failure when GOAWAY could not be written.
    Closed,
}

// Per-stream lifecycle state stored in `H2Conn.streams` (RFC 9113 Section 5.1 subset).
// Defaults to `Idle`. `reserved (local)` and `reserved (remote)` are omitted because server push
// is disabled (`SETTINGS_ENABLE_PUSH = 0`).
enum H2StreamState {
    // Slot is unused or not yet opened.
    Idle,
    // Both local and remote sides may send HEADERS/DATA frames.
    Open,
    // Local side sent END_STREAM; no further outbound HEADERS/DATA frames, though control
    // frames such as WINDOW_UPDATE are still sent and accepted.
    HalfClosedLocal,
    // Peer sent END_STREAM; no further inbound HEADERS/DATA frames, though control
    // frames such as WINDOW_UPDATE are still accepted.
    HalfClosedRemote,
    // Stream completed or reset; slot may be recycled (lowest ID first) when all slots are used.
    Closed,
}

struct H2FrameHeader {
    len:       u32 = 0,
    ftype:     u8  = 0,
    flags:     u8  = 0,
    stream_id: u32 = 0,
}

struct H2Stream {
    id:            u32           = 0,
    send_win:      i64           = 65535,
    recv_win:      i64           = 65535,
    recv_consumed: i64           = 0,
    cl_rem:        i64           = -1,
    state:         H2StreamState = H2StreamState.Idle,
    flags:         u8            = 0,
}

// Invariant(Lifetime): `H2Conn` owns fixed-size stream slots, HPACK tables,
//   `hdr_accum`, `quill`, and `scratch`. Delivered `QuillView` slices expire on
//   the next `h2_step()` call on this connection.
struct H2Conn {
    role:               Role           = Role.Server,
    preface:            H2PrefaceState = H2PrefaceState.NeedClientPreface,
    streams:            H2Stream[16]   = [H2Stream { .. }; 16],
    conn_send_win:      i64            = 65535,
    conn_recv_win:      i64            = 65535,
    conn_recv_consumed: i64            = 0,
    peer_init_win:      i64            = 65535,
    peer_max_frame:     u32            = 16384,
    last_peer_sid:      u32            = 0,
    last_local_sid:     u32            = 0,
    cont_stream_id:     u32            = 0,
    cont_hdr_flags:     u8             = 0,
    airbrake:           core::Airbrake = core::Airbrake { .. },
    hdr_accum:          u8[..16384]    = [],
    scratch:            u8[..16384]    = [],
    quill:              Quill          = Quill { .. },
    hpack_enc:          HpackDynTable  = HpackDynTable { .. },
    hpack_dec:          HpackDynTable  = HpackDynTable { .. },
    pending_close:      ProtoError     = ProtoError.None,
    pending_wire_code:  u32            = 0,
    settings_sent:      bool           = false,
    preface_sent:       bool           = false,
}

// RFC 9113 Section 4.1: Frame Format - Parses a 9-byte HTTP/2 frame header.
// Transactional: `idx` is unchanged when fewer than 9 bytes remain.
//
// Example:
//   src = [0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00], idx = 0
//   returns: H2FrameHeader { len: 4, ftype: 8, flags: 0, stream_id: 0 }, true, idx = 9
checkfree fn parse_h2_frame_header(src: const u8[:], idx: i64&) -> H2FrameHeader, bool {
    let start = idx;
    guard start >= 0 && start <= src.len - H2_FRAME_HEADER_LEN else {
        return H2FrameHeader { .. }, false;
    }
    let b = src[start..start + H2_FRAME_HEADER_LEN];
    guard b.len == H2_FRAME_HEADER_LEN else { return H2FrameHeader { .. }, false; }
    let len = goose_core::read_be_u24(b, 0);
    let sid = goose_core::read_be_u32(b, 5) & H2_MAX_STREAM_ID;
    idx = start + H2_FRAME_HEADER_LEN;
    return H2FrameHeader { len: len, ftype: b[3], flags: b[4], stream_id: sid }, true;
}

checkfree fn h2_write_frame_hdr(
    out:   u8[:],
    off:   i64,
    len:   u32,
    ftype: u8,
    flags: u8,
    sid:   u32,
) -> bool {
    guard off >= 0 && off <= out.len - H2_FRAME_HEADER_LEN && len <= H2_MAX_FRAME_LIMIT else {
        return false;
    }
    let b = out[off..off + H2_FRAME_HEADER_LEN];
    b[0] = ((len >> 16) & 0xFF) as! u8;
    b[1] = ((len >> 8) & 0xFF) as! u8;
    b[2] = (len & 0xFF) as! u8;
    b[3] = ftype;
    b[4] = flags;
    goose_core::write_be_u32_at(b, 5, sid & H2_MAX_STREAM_ID);
    return true;
}

checkfree fn h2_write_u32_frame(out: u8[:], off: i64, ftype: u8, sid: u32, val: u32) -> i64, bool {
    let total = H2_FRAME_HEADER_LEN + 4;
    guard off >= 0 && off <= out.len - total else { return 0, false; }
    guard h2_write_frame_hdr(out, off, 4, ftype, H2_FLAG_NONE, sid) else { return 0, false; }
    goose_core::write_be_u32_at(out, off + H2_FRAME_HEADER_LEN, val);
    return off + total, true;
}

checkfree fn h2_write_setting(out: u8[:], off: i64, id: u16, val: u32) -> bool {
    guard off >= 0 && off <= out.len - 6 else { return false; }
    goose_core::write_be_u16_at(out, off, id);
    goose_core::write_be_u32_at(out, off + 2, val);
    return true;
}

checkfree fn h2_write_settings_frame(out: u8[:], off: i64) -> i64, bool {
    let total = H2_FRAME_HEADER_LEN + 30;
    guard off >= 0 && off <= out.len - total else { return 0, false; }
    guard h2_write_frame_hdr(out, off, 30, H2_FRAME_SETTINGS, H2_FLAG_NONE, 0) else {
        return 0, false;
    }
    let p = off + H2_FRAME_HEADER_LEN;
    let ok = h2_write_setting(out, p, H2_SET_ENABLE_PUSH, 0) &&
        h2_write_setting(out, p + 6, H2_SET_MAX_CONCURRENT, MAX_H2_STREAMS as u32) &&
        h2_write_setting(out, p + 12, H2_SET_INITIAL_WINDOW, H2_DEFAULT_WINDOW as u32) &&
        h2_write_setting(out, p + 18, H2_SET_MAX_FRAME_SIZE, H2_DEFAULT_MAX_FRAME) &&
        h2_write_setting(out, p + 24, H2_SET_MAX_HEADER_LIST, H2_MAX_HEADER_LIST_SIZE);
    guard ok else { return 0, false; }
    return off + total, true;
}

checkfree fn h2_write_client_preface(out: u8[:], pos: i64&) -> bool {
    let start = pos;
    guard start >= 0 && start <= out.len - H2_PREFACE_LEN else { return false; }
    out[start..start + H2_PREFACE_LEN].copy_from(H2_CLIENT_PREFACE[..]);
    let next_pos, ok = h2_write_settings_frame(out, start + H2_PREFACE_LEN);
    guard ok else { return false; }
    pos = next_pos;
    return true;
}

fn h2_send_goaway(s: H2Conn&, last_sid: u32, code: u32, out: u8[:]) -> Effect {
    s.preface = H2PrefaceState.GoAwaySent;
    let total = H2_FRAME_HEADER_LEN + 8;
    guard out.len >= total && h2_write_frame_hdr(out, 0, 8, H2_FRAME_GOAWAY, H2_FLAG_NONE, 0) else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    goose_core::write_be_u32_at(out, H2_FRAME_HEADER_LEN, last_sid & H2_MAX_STREAM_ID);
    goose_core::write_be_u32_at(out, H2_FRAME_HEADER_LEN + 4, code);
    return Effect.Send { data: out[..total] };
}

fn h2_fail_conn(s: H2Conn&, err: ProtoError, code: u32, out: u8[:]) -> Effect {
    let eff = h2_send_goaway(s, s.last_peer_sid, code, out);
    let sent = match eff {
        Send _ => true,
        _ => false,
    };
    guard sent else {
        s.preface = H2PrefaceState.Closed;
        return Effect.Close { err: err, wire_code: code };
    }
    s.pending_close = err;
    s.pending_wire_code = code;
    return eff;
}

checkfree fn h2_find_stream(s: const H2Conn&, sid: u32) -> i64 {
    guard sid != 0 else { return -1; }
    for i in MAX_H2_STREAMS {
        if s.streams[i].id == sid && s.streams[i].state != H2StreamState.Idle { return i; }
    }
    return -1;
}

checkfree fn h2_has_free_stream(s: const H2Conn&) -> bool {
    for i in MAX_H2_STREAMS {
        let st = s.streams[i].state;
        if st == H2StreamState.Idle || st == H2StreamState.Closed { return true; }
    }
    return false;
}

checkfree fn h2_is_idle_stream(s: const H2Conn&, sid: u32) -> bool {
    let peer_odd: u32 = if s.role == Role.Server { 1 } else { 0 };
    return if (sid & 1) == peer_odd { sid > s.last_peer_sid } else { sid > s.last_local_sid };
}

checkfree fn h2_alloc_stream(s: H2Conn&, sid: u32, end_remote: bool) -> i64 {
    var closed_idx: i64 = -1;
    var closed_id:  u32 = 0xFFFFFFFF;
    var pick:       i64 = -1;
    for i in MAX_H2_STREAMS {
        if s.streams[i].state == H2StreamState.Idle { pick = i; break; }
        if s.streams[i].state == H2StreamState.Closed && s.streams[i].id < closed_id {
            closed_idx = i;
            closed_id = s.streams[i].id;
        }
    }
    if pick < 0 { pick = closed_idx; }
    guard pick >= 0 && pick < MAX_H2_STREAMS else { return -1; }
    s.streams[pick] = H2Stream {
        id:       sid,
        send_win: s.peer_init_win,
        recv_win: H2_DEFAULT_WINDOW,
        state:    if end_remote { H2StreamState.HalfClosedRemote } else { H2StreamState.Open },
        ..
    };
    return pick;
}

fn h2_send_rst(s: H2Conn&, sid: u32, code: u32, out: u8[:]) -> Effect {
    let n, ok = h2_write_u32_frame(out, 0, H2_FRAME_RST_STREAM, sid, code);
    guard ok && n >= 0 && n <= out.len else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    let idx = h2_find_stream(s, sid);
    if idx >= 0 && idx < MAX_H2_STREAMS {
        s.streams[idx].state = H2StreamState.Closed;
        s.streams[idx].flags = H2_SF_LOCAL_RST;
    }
    return Effect.Send { data: out[..n] };
}

// Defense(CVE-2025-8671 MadeYouReset): peer-triggered stream rejects share `rst_rule` with
//   inbound RST_STREAM so forced server resets cannot bypass the Rapid Reset GCRA budget.
fn h2_reject_stream(s: H2Conn&, sid: u32, code: u32, out: u8[:], now_ns: u64) -> Effect {
    guard core::airbrake_check_rst(s.airbrake, SPAR_AIRBRAKE_POLICY, now_ns) else {
        return h2_fail_conn(s, ProtoError.RapidReset, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    return h2_send_rst(s, sid, code, out);
}

checkfree inline fn h2_mark_end(st: H2Stream&, is_local: bool) {
    let other_closed = if is_local { H2StreamState.HalfClosedRemote } else {
        H2StreamState.HalfClosedLocal
    };
    let half_self = if is_local { H2StreamState.HalfClosedLocal } else {
        H2StreamState.HalfClosedRemote
    };
    st.state = if st.state == other_closed { H2StreamState.Closed } else { half_self };
}

fn h2_handle_preface(
    s:        H2Conn&,
    data:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
) -> Effect {
    let check_len = min(data.len, H2_PREFACE_LEN);
    for i in check_len {
        if data[i] != H2_CLIENT_PREFACE[i] {
            s.preface = H2PrefaceState.Closed;
            return Effect.Close { err: ProtoError.ProtocolError, wire_code: H2_ERR_PROTOCOL_ERROR };
        }
    }
    if data.len < H2_PREFACE_LEN {
        if eof { return Effect.Close { err: ProtoError.PeerClosed, wire_code: H2_ERR_NO_ERROR }; }
        return Effect.NeedBytes { min_bytes: H2_PREFACE_LEN };
    }
    let n, ok = h2_write_settings_frame(out, 0);
    guard ok && n >= 0 && n <= out.len else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    s.preface = H2PrefaceState.NeedInitialSettings;
    s.settings_sent = true;
    consumed = H2_PREFACE_LEN;
    return Effect.Send { data: out[..n] };
}

fn h2_apply_init_window(s: H2Conn&, new_win: i64) -> ProtoError {
    let delta = goose_core::sub_sat_i64(new_win, s.peer_init_win);
    for i in MAX_H2_STREAMS {
        let st = s.streams[i].state;
        guard st == H2StreamState.Open || st == H2StreamState.HalfClosedRemote else { continue; }
        if delta > 0 && s.streams[i].send_win > H2_MAX_WINDOW - delta {
            return ProtoError.FlowControl;
        }
    }
    s.peer_init_win = new_win;
    for i in MAX_H2_STREAMS {
        let st = s.streams[i].state;
        guard st == H2StreamState.Open || st == H2StreamState.HalfClosedRemote else { continue; }
        s.streams[i].send_win = goose_core::add_sat_i64(s.streams[i].send_win, delta);
    }
    return ProtoError.None;
}

// RFC 9113 Section 6.5.2: Defined Settings - Validates and applies one setting entry.
fn h2_apply_setting(s: H2Conn&, id: u16, val: u32) -> ProtoError {
    return match id {
        H2_SET_HEADER_TABLE_SIZE => {
            hpack_dyn_set_max(s.hpack_enc, val);
            ProtoError.None
        },
        H2_SET_ENABLE_PUSH => {
            if val > 1 || (s.role == Role.Client && val == 1) { ProtoError.ProtocolError }
            else { ProtoError.None }
        },
        H2_SET_INITIAL_WINDOW => {
            if val > (H2_MAX_WINDOW as u32) { ProtoError.FlowControl }
            else { h2_apply_init_window(s, val) }
        },
        H2_SET_MAX_FRAME_SIZE => {
            if val < H2_DEFAULT_MAX_FRAME || val > H2_MAX_FRAME_LIMIT { ProtoError.ProtocolError }
            else { s.peer_max_frame = val; ProtoError.None }
        },
        _ => ProtoError.None,
    };
}

fn h2_handle_settings(
    s:       H2Conn&,
    f:       H2FrameHeader,
    payload: const u8[:],
    out:     u8[:],
    now_ns:  u64,
) -> Effect {
    guard f.stream_id == 0 else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    if (f.flags & H2_FLAG_ACK) != 0 {
        guard payload.len == 0 else {
            return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
        }
        guard s.preface != H2PrefaceState.NeedInitialSettings else {
            return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
        }
        return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
    }
    // Defense(CVE-2019-9515 Settings Flood): GCRA cap on inbound non-ACK SETTINGS frames.
    guard core::airbrake_check_settings(s.airbrake, SPAR_AIRBRAKE_POLICY, now_ns) else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    guard payload.len % 6 == 0 else {
        return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
    }
    var cur = core::cursor_from(payload);
    while core::cursor_len(cur) >= 6 {
        let id, ok_id = core::read_u16(cur);
        let val, ok_val = core::read_u32(cur);
        guard ok_id && ok_val else {
            return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
        }
        let err = h2_apply_setting(s, id, val);
        guard err == ProtoError.None else {
            return h2_fail_conn(s, err, proto_err_to_h2_code(err), out);
        }
    }
    guard out.len >= H2_FRAME_HEADER_LEN &&
          h2_write_frame_hdr(out, 0, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0) else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    if s.preface == H2PrefaceState.NeedInitialSettings { s.preface = H2PrefaceState.Ready; }
    return Effect.Send { data: out[..H2_FRAME_HEADER_LEN] };
}

inline fn h2_status_is_interim(s: const H2Conn&) -> bool {
    return s.role == Role.Client && s.quill.status_code >= 100 && s.quill.status_code < 200;
}

inline fn h2_response_has_no_body(s: const H2Conn&, st: const H2Stream&, is_interim: bool) -> bool {
    if is_interim { return true; }
    if s.role != Role.Client { return false; }
    let sc = s.quill.status_code;
    // RFC 9110 Section 9.3.6: any 2xx response to CONNECT opens a tunnel.
    if (st.flags & H2_SF_REQ_CONNECT) != 0 && sc >= 200 && sc < 300 {
        return false;
    }
    return (st.flags & H2_SF_REQ_HEAD) != 0 || sc == 204 || sc == 205 || sc == 304;
}

// Defense(h2-head-no-body): RFC 9113 Section 8.1 and RFC 9112 Section 6.3 rule 1
// forbid a response body for HEAD/204/205/304/1xx; keep Content-Length metadata but expect zero bytes.
inline fn h2_validate_headers_body_state(
    s:         const H2Conn&,
    st:        H2Stream&,
    hdr_flags: u8,
) -> ProtoError {
    let is_trailer = (hdr_flags & H2_HF_TRAILER) != 0;
    let end_s = (hdr_flags & H2_FLAG_END_STREAM) != 0;
    if is_trailer {
        return if st.cl_rem > 0 { ProtoError.ProtocolError } else { ProtoError.None };
    }
    let is_interim = h2_status_is_interim(s);
    guard !(is_interim && end_s) else { return ProtoError.ProtocolError; }
    let bodyless = h2_response_has_no_body(s, st, is_interim);
    if bodyless {
        st.cl_rem = 0;
    } else {
        st.cl_rem = s.quill.cl_val;
    }
    guard !(end_s && st.cl_rem > 0) else { return ProtoError.ProtocolError; }
    if !is_interim { st.flags |= H2_SF_RECV_HEAD; }
    return ProtoError.None;
}

fn h2_finish_headers(
    s:         H2Conn&,
    sid:       u32,
    src:       const u8[:],
    hdr_flags: u8,
    out:       u8[:],
    now_ns:    u64,
) -> Effect {
    let end_s = (hdr_flags & H2_FLAG_END_STREAM) != 0;
    let is_trailer = (hdr_flags & H2_HF_TRAILER) != 0;
    let kind = if is_trailer {
        HpackBlockKind.Trailers
    } else if s.role == Role.Server {
        HpackBlockKind.RequestHeaders
    } else {
        HpackBlockKind.ResponseHeaders
    };
    // RFC 9113 Section 8.1: HTTP Message Framing - Trailers omit pseudo-headers and reject
    //   disallowed fields while still advancing `hpack_dec` to stay synchronized on stream errors.
    let err = hpack_decode_block(
        s.hpack_dec, src, s.quill, s.scratch, H2_MAX_HEADER_LIST_SIZE, kind,
    );
    if err == ProtoError.CompressionError || err == ProtoError.HeadersTooLarge {
        return h2_fail_conn(s, err, proto_err_to_h2_code(err), out);
    }
    guard err == ProtoError.None else {
        return h2_reject_stream(s, sid, H2_ERR_PROTOCOL_ERROR, out, now_ns);
    }
    let idx = h2_find_stream(s, sid);
    guard idx >= 0 && idx < MAX_H2_STREAMS else {
        return h2_reject_stream(s, sid, H2_ERR_REFUSED_STREAM, out, now_ns);
    }
    let st .= s.streams[idx];
    let body_err = h2_validate_headers_body_state(s, st, hdr_flags);
    guard body_err == ProtoError.None else {
        return h2_reject_stream(s, sid, H2_ERR_PROTOCOL_ERROR, out, now_ns);
    }
    let _ = core::airbrake_note_empty(s.airbrake, false, SPAR_AIRBRAKE_POLICY.max_empty_streak);
    let view = quill_view(s.quill, "", s.scratch[..]);
    if is_trailer {
        return Effect.Deliver { ev: HttpEvent.Trailers { stream_id: sid, trailers: view } };
    }
    return Effect.Deliver {
        ev: HttpEvent.Headers { stream_id: sid, head: view, end_stream: end_s },
    };
}

fn h2_strip_headers_prefix(f: H2FrameHeader, payload: const u8[:]) -> const u8[:], bool {
    var off: i64 = 0;
    var end = payload.len;
    if (f.flags & H2_FLAG_PADDED) != 0 {
        guard end > 0 else { return "", false; }
        let pad_len = payload[0] as i64;
        guard pad_len < end else { return "", false; }
        off = 1;
        end -= pad_len;
    }
    if (f.flags & H2_FLAG_PRIORITY) != 0 {
        guard end - off >= 5 else { return "", false; }
        let dep = goose_core::read_be_u32(payload, off) & H2_MAX_STREAM_ID;
        guard dep != f.stream_id else { return "", false; }
        off += 5;
    }
    guard off >= 0 && off <= end && end <= payload.len else { return "", false; }
    return payload[off..end], true;
}

fn h2_open_peer_stream(s: H2Conn&, sid: u32, end_s: bool) -> bool, bool, u32 {
    let idx = h2_find_stream(s, sid);
    if idx >= 0 && idx < MAX_H2_STREAMS {
        let st .= s.streams[idx];
        if st.state == H2StreamState.Closed || st.state == H2StreamState.HalfClosedRemote {
            return false, false, H2_ERR_STREAM_CLOSED;
        }
        let is_trailer = (st.flags & H2_SF_RECV_HEAD) != 0;
        if is_trailer && !end_s { return false, true, H2_ERR_PROTOCOL_ERROR; }
        if end_s { h2_mark_end(st, false); }
        return true, is_trailer, H2_ERR_NO_ERROR;
    }
    if s.role != Role.Server || (sid & 1) == 0 || sid <= s.last_peer_sid {
        return false, false, H2_ERR_PROTOCOL_ERROR;
    }
    s.last_peer_sid = sid;
    return h2_alloc_stream(s, sid, end_s) >= 0, false, H2_ERR_REFUSED_STREAM;
}

fn h2_handle_headers(
    s:       H2Conn&,
    f:       H2FrameHeader,
    payload: const u8[:],
    out:     u8[:],
    now_ns:  u64,
) -> Effect {
    guard f.stream_id != 0 else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    let frag, ok_p = h2_strip_headers_prefix(f, payload);
    guard ok_p else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    let end_s = (f.flags & H2_FLAG_END_STREAM) != 0;
    let end_h = (f.flags & H2_FLAG_END_HEADERS) != 0;
    let opened, is_trailer, err_code = h2_open_peer_stream(s, f.stream_id, end_s);
    if !opened {
        // RFC 9113 Section 4.3: Skipping HPACK decode on invalid trailers requires closing
        // the connection with PROTOCOL_ERROR so `s.hpack_dec` cannot desynchronize.
        if is_trailer {
            return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
        }
        if err_code != H2_ERR_REFUSED_STREAM {
            return h2_fail_conn(s, ProtoError.ProtocolError, err_code, out);
        }
        guard end_h else {
            return h2_fail_conn(s, ProtoError.HeadersTooLarge, H2_ERR_ENHANCE_YOUR_CALM, out);
        }
        let derr = hpack_decode_block(
            s.hpack_dec, frag, s.quill, s.scratch, H2_MAX_HEADER_LIST_SIZE,
            HpackBlockKind.RequestHeaders,
        );
        if derr == ProtoError.CompressionError || derr == ProtoError.HeadersTooLarge {
            return h2_fail_conn(s, derr, proto_err_to_h2_code(derr), out);
        }
        return h2_reject_stream(s, f.stream_id, H2_ERR_REFUSED_STREAM, out, now_ns);
    }
    let hdr_flags = (if end_s { H2_FLAG_END_STREAM } else { 0 }) |
        (if is_trailer { H2_HF_TRAILER } else { 0 });
    if end_h { return h2_finish_headers(s, f.stream_id, frag, hdr_flags, out, now_ns); }
    guard frag.len <= H2_HEADER_ACCUM_CAP else {
        return h2_fail_conn(s, ProtoError.HeadersTooLarge, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    s.hdr_accum.clear();
    if frag.len > 0 { s.hdr_accum.append(frag); }
    s.cont_stream_id = f.stream_id;
    s.cont_hdr_flags = hdr_flags;
    let deadline = core::airbrake_arm_header(
        s.airbrake, now_ns, SPAR_AIRBRAKE_POLICY.header_timeout_ns,
    );
    return Effect.Timer { deadline_ns: deadline };
}

fn h2_handle_continuation(
    s:       H2Conn&,
    f:       H2FrameHeader,
    payload: const u8[:],
    out:     u8[:],
    now_ns:  u64,
) -> Effect {
    // RFC 9113 Section 6.10: CONTINUATION MUST follow an open HEADERS block on the same stream.
    guard s.cont_stream_id != 0 && f.stream_id == s.cont_stream_id else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    // Defense(CONTINUATION Flood): cap consecutive CONTINUATION frames per header block.
    guard core::airbrake_note_cont(s.airbrake, SPAR_AIRBRAKE_POLICY.max_cont_frames) else {
        return h2_fail_conn(s, ProtoError.ContinuationFlood, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    guard payload.len <= H2_HEADER_ACCUM_CAP - s.hdr_accum.len else {
        return h2_fail_conn(s, ProtoError.HeadersTooLarge, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    if payload.len > 0 { s.hdr_accum.append(payload); }
    if (f.flags & H2_FLAG_END_HEADERS) == 0 {
        return Effect.Timer { deadline_ns: s.airbrake.header_deadline_ns };
    }
    let sid = s.cont_stream_id;
    let hdr_flags = s.cont_hdr_flags;
    s.cont_stream_id = 0;
    s.cont_hdr_flags = 0;
    core::airbrake_disarm_header(s.airbrake);
    let eff = h2_finish_headers(s, sid, s.hdr_accum[..], hdr_flags, out, now_ns);
    s.hdr_accum.clear();
    return eff;
}

fn h2_refund_conn_window(s: H2Conn&, out: u8[:]) -> Effect {
    let inc = min(s.conn_recv_consumed, goose_core::sub_sat_i64(H2_MAX_WINDOW, s.conn_recv_win));
    guard inc > 0 else { return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN }; }
    let n, ok = h2_write_u32_frame(out, 0, H2_FRAME_WINDOW_UPDATE, 0, inc as u32);
    guard ok && n >= 0 && n <= out.len else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    s.conn_recv_consumed = goose_core::sub_sat_i64(s.conn_recv_consumed, inc);
    s.conn_recv_win = goose_core::add_sat_i64(s.conn_recv_win, inc);
    return Effect.Send { data: out[..n] };
}

fn h2_handle_data(
    s:       H2Conn&,
    f:       H2FrameHeader,
    payload: const u8[:],
    out:     u8[:],
    now_ns:  u64,
) -> Effect {
    guard f.stream_id != 0 && !h2_is_idle_stream(s, f.stream_id) else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    let frame_len = payload.len;
    // Invariant(RFC 9113 Section 6.9.1): Flow control counts full DATA payload incl. padding.
    guard frame_len <= s.conn_recv_win else {
        return h2_fail_conn(s, ProtoError.FlowControl, H2_ERR_FLOW_CONTROL_ERROR, out);
    }
    s.conn_recv_win = goose_core::sub_sat_i64(s.conn_recv_win, frame_len);
    s.conn_recv_consumed = goose_core::add_sat_i64(s.conn_recv_consumed, frame_len);
    var app = payload;
    if (f.flags & H2_FLAG_PADDED) != 0 {
        guard payload.len > 0 && payload[0] < payload.len else {
            return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
        }
        let app_end = payload.len - payload[0];
        guard app_end >= 1 && app_end <= payload.len else {
            return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
        }
        app = payload[1..app_end];
    }
    let end_s = (f.flags & H2_FLAG_END_STREAM) != 0;
    // Defense(CVE-2019-9518 Empty Frames): cap consecutive empty non-FIN DATA frames.
    let is_empty = app.len == 0 && !end_s;
    let max_emp = SPAR_AIRBRAKE_POLICY.max_empty_streak;
    guard core::airbrake_note_empty(s.airbrake, is_empty, max_emp) else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    // Defense(Tiny-DATA Flood): GCRA cap on non-FIN DATA frames smaller than threshold.
    guard core::airbrake_check_tiny_data(
        s.airbrake, SPAR_AIRBRAKE_POLICY, app.len as! u32, end_s, now_ns,
    ) else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    let idx = h2_find_stream(s, f.stream_id);
    let local_rst = idx >= 0 && idx < MAX_H2_STREAMS &&
        s.streams[idx].state == H2StreamState.Closed &&
        (s.streams[idx].flags & H2_SF_LOCAL_RST) != 0;
    if idx < 0 || idx >= MAX_H2_STREAMS || local_rst {
        if s.conn_recv_consumed >= H2_WINDOW_UPDATE_THRESH { return h2_refund_conn_window(s, out); }
        return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
    }
    let st .= s.streams[idx];
    guard st.state == H2StreamState.Open || st.state == H2StreamState.HalfClosedLocal else {
        return h2_reject_stream(s, f.stream_id, H2_ERR_STREAM_CLOSED, out, now_ns);
    }
    guard frame_len <= st.recv_win else {
        return h2_reject_stream(s, f.stream_id, H2_ERR_FLOW_CONTROL_ERROR, out, now_ns);
    }
    st.recv_win = goose_core::sub_sat_i64(st.recv_win, frame_len);
    st.recv_consumed = goose_core::add_sat_i64(st.recv_consumed, frame_len);
    if st.cl_rem >= 0 {
        guard app.len <= st.cl_rem else {
            return h2_reject_stream(s, f.stream_id, H2_ERR_PROTOCOL_ERROR, out, now_ns);
        }
        st.cl_rem = goose_core::sub_sat_i64(st.cl_rem, app.len);
        if end_s && st.cl_rem != 0 {
            return h2_reject_stream(s, f.stream_id, H2_ERR_PROTOCOL_ERROR, out, now_ns);
        }
    }
    if end_s { h2_mark_end(st, false); }
    return Effect.Deliver {
        ev: HttpEvent.Data { stream_id: f.stream_id, chunk: app, end_stream: end_s },
    };
}

fn h2_handle_rst(
    s:       H2Conn&,
    f:       H2FrameHeader,
    payload: const u8[:],
    out:     u8[:],
    now_ns:  u64,
) -> Effect {
    guard f.stream_id != 0 else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    guard payload.len == 4 else {
        return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
    }
    // Defense(CVE-2023-44487 Rapid Reset): continuous GCRA cap on inbound RST_STREAM frames.
    guard core::airbrake_check_rst(s.airbrake, SPAR_AIRBRAKE_POLICY, now_ns) else {
        return h2_fail_conn(s, ProtoError.RapidReset, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    guard !h2_is_idle_stream(s, f.stream_id) else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    let idx = h2_find_stream(s, f.stream_id);
    if idx < 0 || idx >= MAX_H2_STREAMS || s.streams[idx].state == H2StreamState.Closed {
        return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
    }
    s.streams[idx].state = H2StreamState.Closed;
    s.streams[idx].flags = 0;
    let code = goose_core::read_be_u32(payload, 0);
    return Effect.Deliver { ev: HttpEvent.StreamReset { stream_id: f.stream_id, code: code } };
}

fn h2_handle_window_update(
    s:       H2Conn&,
    f:       H2FrameHeader,
    payload: const u8[:],
    out:     u8[:],
    now_ns:  u64,
) -> Effect {
    guard payload.len == 4 else {
        return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
    }
    let inc = (goose_core::read_be_u32(payload, 0) & H2_MAX_STREAM_ID) as i64;
    if f.stream_id == 0 {
        guard inc > 0 else {
            return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
        }
        guard s.conn_send_win <= H2_MAX_WINDOW - inc else {
            return h2_fail_conn(s, ProtoError.FlowControl, H2_ERR_FLOW_CONTROL_ERROR, out);
        }
        s.conn_send_win = goose_core::add_sat_i64(s.conn_send_win, inc);
        return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
    }
    guard !h2_is_idle_stream(s, f.stream_id) else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    guard inc > 0 else {
        return h2_reject_stream(s, f.stream_id, H2_ERR_PROTOCOL_ERROR, out, now_ns);
    }
    let idx = h2_find_stream(s, f.stream_id);
    if idx < 0 || idx >= MAX_H2_STREAMS || s.streams[idx].state == H2StreamState.Closed {
        return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
    }
    if s.streams[idx].send_win > 0 && inc > H2_MAX_WINDOW - s.streams[idx].send_win {
        return h2_reject_stream(s, f.stream_id, H2_ERR_FLOW_CONTROL_ERROR, out, now_ns);
    }
    s.streams[idx].send_win = goose_core::add_sat_i64(s.streams[idx].send_win, inc);
    return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
}

fn h2_handle_ping(
    s:       H2Conn&,
    f:       H2FrameHeader,
    payload: const u8[:],
    out:     u8[:],
    now_ns:  u64,
) -> Effect {
    guard f.stream_id == 0 else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    guard payload.len == 8 else {
        return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
    }
    if (f.flags & H2_FLAG_ACK) != 0 {
        return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
    }
    // Defense(CVE-2019-9512 Ping Flood): GCRA rate/burst cap on inbound non-ACK PING frames.
    guard core::airbrake_check_ping(s.airbrake, SPAR_AIRBRAKE_POLICY, now_ns) else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    let total = H2_FRAME_HEADER_LEN + 8;
    guard out.len >= total && h2_write_frame_hdr(out, 0, 8, H2_FRAME_PING, H2_FLAG_ACK, 0) else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    out[H2_FRAME_HEADER_LEN..total].copy_from(payload);
    return Effect.Send { data: out[..total] };
}

fn h2_handle_priority(
    s:       H2Conn&,
    f:       H2FrameHeader,
    payload: const u8[:],
    out:     u8[:],
    now_ns:  u64,
) -> Effect {
    guard f.stream_id != 0 else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    guard payload.len == 5 else {
        return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
    }
    // Defense(PRIORITY Flood): GCRA rate/burst cap on inbound PRIORITY frames.
    guard core::airbrake_check_prio_update(s.airbrake, SPAR_AIRBRAKE_POLICY, now_ns) else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_ENHANCE_YOUR_CALM, out);
    }
    return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
}

fn h2_handle_goaway(s: H2Conn&, f: H2FrameHeader, payload: const u8[:], out: u8[:]) -> Effect {
    guard f.stream_id == 0 else {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    guard payload.len >= 8 else {
        return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
    }
    s.preface = H2PrefaceState.GoAwaySent;
    return Effect.Deliver {
        ev: HttpEvent.GoAway {
            last_stream_id: goose_core::read_be_u32(payload, 0) & H2_MAX_STREAM_ID,
            code:           goose_core::read_be_u32(payload, 4),
        },
    };
}

fn h2_handle_bytes(
    s:        H2Conn&,
    data:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> Effect {
    if s.role == Role.Server && s.preface == H2PrefaceState.NeedClientPreface {
        return h2_handle_preface(s, data, eof, consumed, out);
    }
    if data.len < H2_FRAME_HEADER_LEN {
        if eof {
            let err = if data.len == 0 { ProtoError.PeerClosed } else { ProtoError.Incomplete };
            return Effect.Close { err: err, wire_code: H2_ERR_NO_ERROR };
        }
        return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
    }
    var cur: i64 = 0;
    let f, ok_hdr = parse_h2_frame_header(data, cur);
    guard ok_hdr else { return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN }; }
    guard f.len <= H2_DEFAULT_MAX_FRAME else {
        return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
    }
    let total = H2_FRAME_HEADER_LEN + f.len;
    if data.len < total {
        if eof { return Effect.Close { err: ProtoError.Incomplete, wire_code: H2_ERR_NO_ERROR }; }
        return Effect.NeedBytes { min_bytes: total };
    }
    if s.preface == H2PrefaceState.NeedInitialSettings &&
       (f.ftype != H2_FRAME_SETTINGS || (f.flags & H2_FLAG_ACK) != 0 || f.stream_id != 0) {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    if s.cont_stream_id != 0 &&
       (f.ftype != H2_FRAME_CONTINUATION || f.stream_id != s.cont_stream_id) {
        return h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out);
    }
    guard total >= H2_FRAME_HEADER_LEN && total <= data.len else {
        return h2_fail_conn(s, ProtoError.FrameSize, H2_ERR_FRAME_SIZE_ERROR, out);
    }
    let payload = data[H2_FRAME_HEADER_LEN..total];
    let eff: Effect = match f.ftype {
        H2_FRAME_DATA => h2_handle_data(s, f, payload, out, now_ns),
        H2_FRAME_HEADERS => h2_handle_headers(s, f, payload, out, now_ns),
        H2_FRAME_CONTINUATION => h2_handle_continuation(s, f, payload, out, now_ns),
        H2_FRAME_SETTINGS => h2_handle_settings(s, f, payload, out, now_ns),
        H2_FRAME_RST_STREAM => h2_handle_rst(s, f, payload, out, now_ns),
        H2_FRAME_WINDOW_UPDATE => h2_handle_window_update(s, f, payload, out, now_ns),
        H2_FRAME_PING => h2_handle_ping(s, f, payload, out, now_ns),
        H2_FRAME_GOAWAY => h2_handle_goaway(s, f, payload, out),
        H2_FRAME_PRIORITY => h2_handle_priority(s, f, payload, out, now_ns),
        H2_FRAME_PUSH_PROMISE => {
            h2_fail_conn(s, ProtoError.ProtocolError, H2_ERR_PROTOCOL_ERROR, out)
        },
        _ => Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN },
    };
    let is_out_full = match eff {
        Close c => c.err == ProtoError.OutputFull,
        _ => false,
    };
    if !is_out_full && s.pending_close == ProtoError.None { consumed = total; }
    return eff;
}

checkfree fn h2_emit_header_frames(
    s:       const H2Conn&,
    sid:     u32,
    encoded: const u8[:],
    end_s:   bool,
    out:     u8[:],
    pos:     i64&,
) -> bool {
    let saved = pos;
    let max_f = if s.peer_max_frame > 0 {
        min(s.peer_max_frame, H2_MAX_FRAME_LIMIT) as i64
    } else {
        H2_DEFAULT_MAX_FRAME as i64
    };
    var cur = pos;
    var off: i64 = 0;
    var first = true;
    while first || off < encoded.len {
        guard off >= 0 && off <= encoded.len else { pos = saved; return false; }
        let take = min(encoded.len - off, max_f);
        guard take >= 0 && take <= encoded.len - off else { pos = saved; return false; }
        let is_last = off + take == encoded.len;
        let ftype = if first { H2_FRAME_HEADERS } else { H2_FRAME_CONTINUATION };
        var flags: u8 = if is_last { H2_FLAG_END_HEADERS } else { H2_FLAG_NONE };
        if first && end_s { flags |= H2_FLAG_END_STREAM; }
        let frame_total = H2_FRAME_HEADER_LEN + take;
        guard cur >= 0 && cur <= out.len - frame_total &&
              h2_write_frame_hdr(out, cur, take as u32, ftype, flags, sid) else {
            pos = saved;
            return false;
        }
        if take > 0 {
            let d_lo = cur + H2_FRAME_HEADER_LEN;
            let d_hi = cur + frame_total;
            let s_hi = off + take;
            guard d_lo >= 0 && d_hi >= d_lo && d_hi <= out.len &&
                  off >= 0 && s_hi >= off && s_hi <= encoded.len else {
                pos = saved;
                return false;
            }
            let d = out[d_lo..d_hi];
            let sr = encoded[off..s_hi];
            guard d.len == sr.len else {
                pos = saved;
                return false;
            }
            d.copy_from(sr);
        }
        cur += frame_total;
        off += take;
        first = false;
    }
    pos = cur;
    return true;
}

inline fn h2_view_method_is(view: const QuillView&, method: const u8[:]) -> bool {
    let m_idx = quill_find_id(view, KnownId.Method);
    return m_idx >= 0 && m_idx < view.entries.len &&
        goose_core::equal_short(quill_val(view, view.entries[m_idx]), method);
}

fn h2_send_head(s: H2Conn&, sid: u32, view: const QuillView&, end_s: bool, out: u8[:]) -> Effect {
    if s.preface == H2PrefaceState.GoAwaySent || s.preface == H2PrefaceState.Closed {
        return Effect.Close { err: ProtoError.PeerClosed, wire_code: H2_ERR_NO_ERROR };
    }
    let is_trailer = (view.msg_flags & QUILL_MSG_IS_TRAILER) != 0;
    var slot = h2_find_stream(s, sid);
    if is_trailer || s.role == Role.Server {
        let ok_st = slot >= 0 && slot < MAX_H2_STREAMS && (!is_trailer || end_s) &&
            (s.streams[slot].state == H2StreamState.Open ||
             s.streams[slot].state == H2StreamState.HalfClosedRemote);
        guard ok_st else {
            return Effect.Close { err: ProtoError.ProtocolError, wire_code: H2_ERR_PROTOCOL_ERROR };
        }
    } else {
        guard sid != 0 && (sid & 1) == 1 && sid > s.last_local_sid && sid <= H2_MAX_STREAM_ID else {
            return Effect.Close { err: ProtoError.ProtocolError, wire_code: H2_ERR_PROTOCOL_ERROR };
        }
        guard h2_has_free_stream(s) else {
            return Effect.Close { err: ProtoError.HeadersTooLarge, wire_code: H2_ERR_CANCEL };
        }
    }
    let is_req = !is_trailer && s.role == Role.Client;
    let is_head_req = is_req && h2_view_method_is(view, "HEAD");
    let is_connect_req = is_req && h2_view_method_is(view, "CONNECT");
    var enc_buf: u8[16384] = [0; 16384];
    let enc_len, enc_err = hpack_encode_block(s.hpack_enc, view, s.role, enc_buf[..]);
    guard enc_err == ProtoError.None && enc_len >= 0 && enc_len <= enc_buf.len else {
        return Effect.Close { err: enc_err, wire_code: proto_err_to_h2_code(enc_err) };
    }
    var pos: i64 = 0;
    let send_pref = s.role == Role.Client && !s.preface_sent;
    if send_pref && !h2_write_client_preface(out, pos) {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    guard h2_emit_header_frames(s, sid, enc_buf[..enc_len], end_s, out, pos) else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    if send_pref { s.preface_sent = true; s.settings_sent = true; }
    if !is_trailer && s.role == Role.Client {
        s.last_local_sid = sid;
        slot = h2_alloc_stream(s, sid, false);
        if slot >= 0 && slot < MAX_H2_STREAMS {
            if is_head_req { s.streams[slot].flags |= H2_SF_REQ_HEAD; }
            if is_connect_req { s.streams[slot].flags |= H2_SF_REQ_CONNECT; }
        }
    }
    if end_s && slot >= 0 && slot < MAX_H2_STREAMS { h2_mark_end(s.streams[slot], true); }
    let p = pos;
    guard p >= 0 && p <= out.len else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    return Effect.Send { data: out[..p] };
}

fn h2_send_data(
    s:        H2Conn&,
    sid:      u32,
    data:     const u8[:],
    end_s:    bool,
    consumed: i64&,
    out:      u8[:],
) -> Effect {
    if s.preface == H2PrefaceState.GoAwaySent || s.preface == H2PrefaceState.Closed {
        return Effect.Close { err: ProtoError.PeerClosed, wire_code: H2_ERR_NO_ERROR };
    }
    let slot = h2_find_stream(s, sid);
    guard slot >= 0 && slot < MAX_H2_STREAMS else {
        return Effect.Close { err: ProtoError.ProtocolError, wire_code: H2_ERR_PROTOCOL_ERROR };
    }
    let st .= s.streams[slot];
    guard st.state == H2StreamState.Open || st.state == H2StreamState.HalfClosedRemote else {
        return Effect.Close { err: ProtoError.ProtocolError, wire_code: H2_ERR_PROTOCOL_ERROR };
    }
    let win = min(s.conn_send_win, st.send_win);
    if data.len > 0 && win <= 0 { return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN }; }
    let take = if data.len == 0 { 0 } else { min(data.len, min(s.peer_max_frame as i64, win)) };
    let total = H2_FRAME_HEADER_LEN + take;
    let send_end = end_s && take == data.len;
    let flags = if send_end { H2_FLAG_END_STREAM } else { H2_FLAG_NONE };
    guard take >= 0 && total >= H2_FRAME_HEADER_LEN && out.len >= total &&
          h2_write_frame_hdr(out, 0, take as u32, H2_FRAME_DATA, flags, sid) else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    if take > 0 { out[H2_FRAME_HEADER_LEN..total].copy_from(data[..take]); }
    s.conn_send_win = goose_core::sub_sat_i64(s.conn_send_win, take);
    st.send_win = goose_core::sub_sat_i64(st.send_win, take);
    if send_end { h2_mark_end(st, true); }
    consumed = take;
    return Effect.Send { data: out[..total] };
}

fn h2_emit_data_header(
    s:           H2Conn&,
    sid:         u32,
    payload_len: u32,
    end_s:       bool,
    out:         u8[:],
    out_take:    i64&,
) -> Effect {
    out_take = 0;
    if s.preface == H2PrefaceState.GoAwaySent || s.preface == H2PrefaceState.Closed {
        return Effect.Close { err: ProtoError.PeerClosed, wire_code: H2_ERR_NO_ERROR };
    }
    let slot = h2_find_stream(s, sid);
    guard slot >= 0 && slot < MAX_H2_STREAMS else {
        return Effect.Close { err: ProtoError.ProtocolError, wire_code: H2_ERR_PROTOCOL_ERROR };
    }
    let st .= s.streams[slot];
    guard st.state == H2StreamState.Open || st.state == H2StreamState.HalfClosedRemote else {
        return Effect.Close { err: ProtoError.ProtocolError, wire_code: H2_ERR_PROTOCOL_ERROR };
    }
    let win = min(s.conn_send_win, st.send_win);
    if payload_len > 0 && win <= 0 { return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN }; }
    let want = payload_len as i64;
    let take = if want == 0 { 0 } else { min(want, min(s.peer_max_frame as i64, win)) };
    guard take >= 0 && take <= want && out.len >= H2_FRAME_HEADER_LEN else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    let send_end = end_s && take == want;
    let flags = if send_end { H2_FLAG_END_STREAM } else { H2_FLAG_NONE };
    guard h2_write_frame_hdr(out, 0, take as u32, H2_FRAME_DATA, flags, sid) else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
    }
    s.conn_send_win = goose_core::sub_sat_i64(s.conn_send_win, take);
    st.send_win = goose_core::sub_sat_i64(st.send_win, take);
    if send_end { h2_mark_end(st, true); }
    out_take = take;
    return Effect.Send { data: out[..H2_FRAME_HEADER_LEN] };
}

// Header-only DATA step for scatter-gather sends: debits stream and connection windows,
// writes the 9-byte DATA frame header into `out`, and returns the permitted payload length.
fn h2_prepare_data_frame(
    s:           H2Conn&,
    stream_id:   u32,
    payload_len: u32,
    end_stream:  bool,
    out:         u8[:],
) -> i64, Effect {
    var take: i64 = 0;
    let eff = h2_emit_data_header(s, stream_id, payload_len, end_stream, out, take);
    return take, eff;
}

fn h2_send_data_header(
    s:           H2Conn&,
    sid:         u32,
    payload_len: u32,
    end_s:       bool,
    consumed:    i64&,
    out:         u8[:],
) -> Effect {
    var take: i64 = 0;
    let eff = h2_emit_data_header(s, sid, payload_len, end_s, out, take);
    consumed = take;
    return eff;
}

fn h2_flush_pending(s: H2Conn&, out: u8[:]) -> Effect {
    if s.role == Role.Client && !s.preface_sent {
        var pos: i64 = 0;
        guard h2_write_client_preface(out, pos) else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
        }
        let p = pos;
        guard p >= 0 && p <= out.len else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
        }
        s.preface_sent = true;
        s.settings_sent = true;
        return Effect.Send { data: out[..p] };
    }
    if s.role == Role.Server && s.preface != H2PrefaceState.NeedClientPreface && !s.settings_sent {
        let n, ok = h2_write_settings_frame(out, 0);
        guard ok && n >= 0 && n <= out.len else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
        }
        s.settings_sent = true;
        return Effect.Send { data: out[..n] };
    }
    if s.conn_recv_consumed >= H2_WINDOW_UPDATE_THRESH { return h2_refund_conn_window(s, out); }
    for i in MAX_H2_STREAMS {
        let st .= s.streams[i];
        let open_r = st.state == H2StreamState.Open || st.state == H2StreamState.HalfClosedLocal;
        guard open_r && st.recv_consumed >= H2_WINDOW_UPDATE_THRESH else { continue; }
        let inc = min(st.recv_consumed, goose_core::sub_sat_i64(H2_MAX_WINDOW, st.recv_win));
        guard inc > 0 else { continue; }
        let n, ok = h2_write_u32_frame(out, 0, H2_FRAME_WINDOW_UPDATE, st.id, inc as u32);
        guard ok && n >= 0 && n <= out.len else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: H2_ERR_INTERNAL_ERROR };
        }
        st.recv_consumed = goose_core::sub_sat_i64(st.recv_consumed, inc);
        st.recv_win = goose_core::add_sat_i64(st.recv_win, inc);
        return Effect.Send { data: out[..n] };
    }
    let need = if s.role == Role.Server && s.preface == H2PrefaceState.NeedClientPreface {
        H2_PREFACE_LEN
    } else { H2_FRAME_HEADER_LEN };
    return Effect.NeedBytes { min_bytes: need };
}

fn h2_handle_tick(s: H2Conn&, now_ns: u64, out: u8[:]) -> Effect {
    if s.cont_stream_id != 0 && core::airbrake_header_expired(s.airbrake, now_ns) {
        return h2_fail_conn(s, ProtoError.Timeout, H2_ERR_SETTINGS_TIMEOUT, out);
    }
    return Effect.NeedBytes { min_bytes: H2_FRAME_HEADER_LEN };
}

// Advances the HTTP/2 Sans-IO state machine by one `Input` and emits one `Effect`.
// Client emits its 24-byte preface and initial SETTINGS on the first `Flush` or `SendHead`.
// `consumed` advances strictly by decoded wire bytes (or framed `SendData` bytes; for
// `SendDataHeader`, `consumed` is the permitted payload length accepted by flow control).
//
// Example:
//   input = Input.Flush (fresh Role.Client H2Conn)
//   returns: Effect.Send { data: out[..63] } (24B PRI preface + 39B SETTINGS)
fn h2_step(s: H2Conn&, input: Input, consumed: i64&, out: u8[:], now_ns: u64) -> Effect {
    consumed = 0;
    if s.role == Role.Client && s.preface == H2PrefaceState.NeedClientPreface {
        s.preface = H2PrefaceState.NeedInitialSettings;
    }
    if s.pending_close != ProtoError.None {
        return effect_close_pending(s.pending_close, s.pending_wire_code);
    }
    return match input {
        Bytes b => h2_handle_bytes(s, b.data, b.eof, consumed, out, now_ns),
        Tick t => h2_handle_tick(s, t.now_ns, out),
        SendHead h => h2_send_head(s, h.stream_id, h.view, h.end_stream, out),
        SendData d => h2_send_data(s, d.stream_id, d.data, d.end_stream, consumed, out),
        SendDataHeader h => h2_send_data_header(
            s, h.stream_id, h.payload_len, h.end_stream, consumed, out,
        ),
        ResetStream r => h2_send_rst(s, r.stream_id, r.code, out),
        GoAway g => h2_send_goaway(s, g.last_stream_id, g.code, out),
        Flush => h2_flush_pending(s, out),
    };
}

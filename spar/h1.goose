// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Module map:
//   wire bytes -> h1_step -> {StartLine, FixedBody, ChunkSize/Data/Crlf/Trailer} -> Effect
//   QuillView  -> h1_on_send_head / h1_on_send_data -> out[..n] -> Effect.Send
//
// ============================================================================
// HTTP/1.1 Sans-IO State Machine (zero globals, zero [>..], ~1.7 KiB H1Conn)
// ----------------------------------------------------------------------------
//   Inbound:
//     StartLine --(CL == 0 / no req body / 1xx,204,304)--> keep_alive ? StartLine : Done
//     StartLine --(CL > 0 or close-delim resp)-----------> FixedBody --(done)--> StartLine/Done
//     StartLine --(TE: chunked)--------------------------> ChunkSize <-> ChunkData -> ChunkCrlf
//                                                             |
//                                                          (size==0)
//                                                             v
//                                                         ChunkTrailer -(CRLFCRLF)-> StartLine/Done
//   Error-then-close (Role.Server):
//     any phase --(syntax/smuggle/limit/timeout)--> write 4xx -> pending_close -> Flush -> Close
//
//   Outbound (orthogonal tx_chunked / tx_body_rem):
//     SendHead -> optional auto Host + CL/TE framing -> SendData (raw or chunked) -> 0\r\n\r\n
// ============================================================================
// Usage:
//   var h1 = H1Conn { role: Role.Server, .. };
//   var consumed: i64 = 0;
//   let eff = h1_step(h1, Input.Bytes { data: wire, eof: false }, consumed, out[..], now_ns);
//
// Non-goals: pipelined response buffering, HTTP/1.1 Upgrade tunnels, Expect: 100-continue.
namespace wing_spar;

import std;
import core.bytes.case;
import core.bytes.trim;
import core.bytes.search;
import core.bytes.split;
import core.bytes.parse;
import core.bytes.format;
import core.math.bits;
import core.time.airbrake;
import .quill;
import .effect;
import .airbrake;

namespace core = wing_core;

const H1_STREAM_ID:         u32 = 1;                  // Single logical stream on an H1 wire
const H1_MAX_HEAD_BYTES:    i64 = 16384;              // RFC 9112 Section 5: Field Syntax cap
const H1_MAX_CHUNK_SIZE:    u64 = 0x0000FFFFFFFFFFFF; // 48-bit cap prevents i64 cast overflow
const H1_MAX_CHUNK_HEX_LEN: i64 = 64;                 // Raw hex token cap (incl. leading zeros)
const H1_MAX_CHUNK_EXT:     i64 = 1024;               // Per-chunk extension byte ceiling
const H1_MAX_TRAILER_BYTES: i64 = 4096;               // RFC 9112 Section 7.1.2 trailer block cap
const H1_CRLF_LE:           u16 = 0x0A0D;             // "\r\n" in little-endian

enum H1Phase {
    StartLine,
    FixedBody,
    ChunkSize,
    ChunkData,
    ChunkCrlf,
    ChunkTrailer,
    Done,
    Failed,
}

// Per-connection HTTP/1.1 state (~1.7 KiB; H1 uses QUILL_SRC_WIRE with no scratch buffer).
// Invariant(Lifetime): Delivered QuillView slices borrow caller input.data and s.quill.entries;
//   both expire on the next h1_step() call on the same H1Conn.
// Quirk(Quill Scratch): quill_reset() requires u8[..16384]&, so H1Conn clears s.quill fields
//   directly instead of embedding an unused 16 KiB scratch buffer.
struct H1SendMode {
    no_body_st:     bool = false,
    forbid_cl_st:   bool = false,
    is_connect_req: bool = false,
    end_stream:     bool = false,
}

struct H1Conn {
    role:               Role           = Role.Server,
    phase:              H1Phase        = H1Phase.StartLine,
    quill:              Quill          = Quill { .. },
    body_rem:           i64            = 0,
    max_data_cap:       i64            = 0,
    tx_body_rem:        i64            = -1,
    airbrake:           core::Airbrake = core::Airbrake { .. },
    pending_wire_code:  u32            = 0,
    chunk_ext_bytes:    u16            = 0,
    trailer_bytes:      u16            = 0,
    pending_close:      ProtoError     = ProtoError.None,
    strip_hop_by_hop:   bool           = false,
    keep_alive:         bool           = true,
    tx_chunked:         bool           = false,
    active_req_head:    bool           = false,
    active_req_connect: bool           = false,
    http_minor:         u8             = 1,
}

inline fn h1_reset_quill(q: Quill&) {
    q.entries.clear();
    q.known_mask = 0;
    q.bloom = 0;
    q.cl_val = -1;
    q.status_code = 0;
    q.msg_flags = 0;
    q.method_idx = -1;
    q.path_idx = -1;
    q.auth_idx = -1;
    q.scheme_idx = -1;
}

// Resets an H1Conn for reuse on a new TCP connection.
fn h1_reset(s: H1Conn&, role: Role, strip_hop_by_hop: bool) {
    s.role = role;
    s.phase = H1Phase.StartLine;
    h1_reset_quill(s.quill);
    s.body_rem = 0;
    s.max_data_cap = 0;
    s.tx_body_rem = -1;
    core::airbrake_reset(s.airbrake);
    s.pending_wire_code = 0;
    s.chunk_ext_bytes = 0;
    s.trailer_bytes = 0;
    s.pending_close = ProtoError.None;
    s.strip_hop_by_hop = strip_hop_by_hop;
    s.keep_alive = true;
    s.tx_chunked = false;
    s.active_req_head = false;
    s.active_req_connect = false;
    s.http_minor = 1;
}

inline fn h1_finish_msg(s: H1Conn&) {
    s.body_rem = 0;
    s.chunk_ext_bytes = 0;
    s.trailer_bytes = 0;
    core::airbrake_disarm_header(s.airbrake);
    s.phase = if s.keep_alive { H1Phase.StartLine } else { H1Phase.Done };
}

inline fn h1_close_eof(s: H1Conn&) -> Effect {
    s.phase = H1Phase.Failed;
    core::airbrake_disarm_header(s.airbrake);
    return Effect.Close { err: ProtoError.PeerClosed, wire_code: 0 };
}

inline fn h1_has_bad_field_val_byte(s: const u8[:]) -> bool {
    for b in s {
        if (b < 0x20 && b != '\t') || b == 0x7F { return true; }
    }
    return false;
}

inline fn h1_view_method_is(view: const QuillView&, method: const u8[:]) -> bool {
    let idx = quill_find_id(view, KnownId.Method);
    guard idx >= 0 && idx < view.entries.len else { return false; }
    return core::equal_short(quill_val(view, view.entries[idx]), method);
}

// Appends `src` into `out` at `pos` without truncation; leaves `pos` unchanged on false.
//
// Example:
//   out = [0; 8], pos = 2, src = "ab"
//   returns: true, pos = 4 (out[2..4] == "ab")
inline fn h1_write_bytes(out: u8[:], pos: i64&, src: const u8[:]) -> bool {
    let p = pos;
    guard p >= 0 && p <= out.len && src.len >= 0 && src.len <= out.len - p else {
        return false;
    }
    let end = p + src.len;
    guard end >= p && end <= out.len else { return false; }
    if src.len > 0 { out[p..end].copy_from(src); }
    pos = end;
    return true;
}

// Formats `val` as ASCII decimal into `out` at `pos`; leaves `pos` unchanged on false.
//
// Example:
//   out = [0; 8], pos = 0, val = 200
//   returns: true, pos = 3 (out[0..3] == "200")
inline fn h1_write_u64_dec(out: u8[:], pos: i64&, val: u64) -> bool {
    let p = pos;
    guard p >= 0 && p < out.len else { return false; }
    let written = core::fast_u64toa(val, out[p..]);
    guard written > 0 else { return false; }
    pos = p + written;
    return true;
}

inline fn h1_reason_phrase(code: i32) -> const u8[:] {
    return match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    };
}

// Defense(Error-Then-Close): On Role.Server, writes an HTTP/1.1 4xx/5xx diagnostic reply and
//   latches pending_close so Effect.Close fires on the next Flush/step. Drops directly if Client
//   or if `out` cannot hold the full error reply without truncation.
fn h1_fail(s: H1Conn&, err: ProtoError, out: u8[:]) -> Effect {
    s.phase = H1Phase.Failed;
    core::airbrake_disarm_header(s.airbrake);
    let status = if s.role == Role.Server { proto_err_to_http_status(err) } else { 0 };
    guard status > 0 else { return Effect.Close { err: err, wire_code: 0 }; }
    var pos: i64 = 0;
    let ok = h1_write_bytes(out, pos, "HTTP/1.1 ") &&
        h1_write_u64_dec(out, pos, status as! u64) &&
        h1_write_bytes(out, pos, " ") &&
        h1_write_bytes(out, pos, h1_reason_phrase(status)) &&
        h1_write_bytes(out, pos, "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let p = pos;
    guard ok && p >= 0 && p <= out.len else {
        return Effect.Close { err: err, wire_code: status as! u32 };
    }
    s.pending_close = err;
    s.pending_wire_code = status as! u32;
    return Effect.Send { data: out[..p] };
}

// Defense(Slowloris): Arms airbrake.header_deadline_ns once on byte 1 of an incomplete head or
//   trailer block, emitting Effect.Timer; later partial reads check timeout and return NeedBytes.
fn h1_wait_head_bytes(
    s:      H1Conn&,
    rem:    const u8[:],
    eof:    bool,
    cap:    i64,
    out:    u8[:],
    now_ns: u64,
) -> Effect {
    let lf = core::index_of_byte(rem, '\n');
    if lf >= 0 && lf < rem.len && (lf == 0 || rem[lf - 1] != '\r') {
        return h1_fail(s, ProtoError.InvalidHeader, out);
    }
    if rem.len >= cap { return h1_fail(s, ProtoError.HeadersTooLarge, out); }
    if eof { return h1_close_eof(s); }
    if core::airbrake_header_expired(s.airbrake, now_ns) {
        return h1_fail(s, ProtoError.Timeout, out);
    }
    if s.airbrake.header_deadline_ns == 0 {
        let deadline = core::airbrake_arm_header(
            s.airbrake, now_ns, SPAR_AIRBRAKE_POLICY.header_timeout_ns,
        );
        return Effect.Timer { deadline_ns: deadline };
    }
    return Effect.NeedBytes { min_bytes: rem.len + 1 };
}

inline fn h1_is_valid_target(target: const u8[:]) -> bool {
    guard target.len > 0 && core::swar_find_ctl(target) == target.len else { return false; }
    for b in target {
        if b == ' ' || b == 0x7F { return false; }
    }
    return true;
}

inline fn h1_parse_version(ver: const u8[:]) -> u8, bool {
    if core::equal_short(ver, "HTTP/1.1") { return 1, true; }
    if core::equal_short(ver, "HTTP/1.0") { return 0, true; }
    return 0, false;
}

// Parses an HTTP/1.x request-line into `s.quill` pseudo slots and `s.http_minor`.
// Quirk(Quill Wire Pseudo): QUILL_SRC_STATIC_NAME reads val from scratch, not wire, so H1 pushes
//   `:method` and `:path`/`:authority` with QUILL_SRC_WIRE and name_len = 0 (quill_find_id works;
//   quill_name returns ""). Uses is_h2=true solely for those two start-line slots.
//
// Example:
//   line = "GET /index.html HTTP/1.1"
//   returns: ProtoError.None (s.http_minor = 1, :method = "GET", :path = "/index.html")
fn parse_h1_request_line(s: H1Conn&, line: const u8[:]) -> ProtoError {
    guard line.len > 0 && core::swar_find_ctl(line) == line.len else {
        return ProtoError.InvalidHeader;
    }
    let method, rest, ok1 = core::split_once_byte(line, ' ');
    guard ok1 && method.len > 0 else { return ProtoError.InvalidHeader; }
    for b in method {
        guard core::is_tchar(b) else { return ProtoError.InvalidHeader; }
    }
    let target, ver, ok2 = core::split_once_byte(rest, ' ');
    guard ok2 && h1_is_valid_target(target) else { return ProtoError.InvalidHeader; }
    let minor, ok_v = h1_parse_version(ver);
    guard ok_v else { return ProtoError.InvalidHeader; }
    s.http_minor = minor;
    let me = QuillEntry { val_len: method.len as! u16, src_kind: QUILL_SRC_WIRE, .. };
    guard quill_push_validated(s.quill, me, ":method", method, true) == ProtoError.None else {
        return ProtoError.InvalidHeader;
    }
    let p_name = if core::equal_short(method, "CONNECT") { ":authority" } else { ":path" };
    let te = QuillEntry {
        val_off:  (method.len + 1) as! u16,
        val_len:  target.len as! u16,
        src_kind: QUILL_SRC_WIRE,
        ..
    };
    guard quill_push_validated(s.quill, te, p_name, target, true) == ProtoError.None else {
        return ProtoError.InvalidHeader;
    }
    return ProtoError.None;
}

// Parses an HTTP/1.x status-line (`HTTP/1.x SP 3DIGIT [SP reason]`) into `s.quill.status_code`.
//
// Example:
//   line = "HTTP/1.1 200 OK"
//   returns: ProtoError.None (s.http_minor = 1, s.quill.status_code = 200)
fn parse_h1_status_line(s: H1Conn&, line: const u8[:]) -> ProtoError {
    guard line.len >= 12 else { return ProtoError.InvalidHeader; }
    let ver, rest, ok1 = core::split_once_byte(line, ' ');
    guard ok1 else { return ProtoError.InvalidHeader; }
    let minor, ok_v = h1_parse_version(ver);
    guard ok_v else { return ProtoError.InvalidHeader; }
    let code_s, reason, has_sp = core::split_once_byte(rest, ' ');
    guard code_s.len == 3 else { return ProtoError.InvalidHeader; }
    for b in code_s {
        guard core::is_ascii_digit(b) else { return ProtoError.InvalidHeader; }
    }
    if has_sp && h1_has_bad_field_val_byte(reason) { return ProtoError.InvalidHeader; }
    let code, ok_c = core::parse_u64_dec(code_s);
    guard ok_c && code >= 100 && code <= 999 else { return ProtoError.InvalidHeader; }
    s.http_minor = minor;
    s.quill.status_code = code as! i32;
    return ProtoError.None;
}

// RFC 9112 Section 5: Field Syntax - parses CRLF-terminated field lines zero-copy into `q`.
// Rejects obs-fold, bare CR/LF, missing colon, and delegates validation to quill_push_validated.
//
// Example:
//   wire = "Host: a.local\r\n", start_off = 0
//   returns: ProtoError.None (q has Host = "a.local")
fn parse_h1_hdr_lines(q: Quill&, wire: const u8[:], start_off: i64) -> ProtoError {
    var off = start_off;
    while off < wire.len {
        let rest = wire[off..];
        let rel_lf = core::index_of_byte(rest, '\n');
        guard rel_lf > 0 && rel_lf < rest.len && rest[rel_lf - 1] == '\r' else {
            return ProtoError.InvalidHeader;
        }
        let line = rest[..rel_lf - 1];
        guard core::index_of_byte(line, '\r') < 0 else { return ProtoError.InvalidHeader; }
        guard line.len > 0 && !core::is_lws(line[0]) else { return ProtoError.InvalidHeader; }
        let colon = core::index_of_byte(line, ':');
        guard colon > 0 && colon < line.len else { return ProtoError.InvalidHeader; }
        let name = line[..colon];
        let raw_val = line[colon + 1..];
        let after_lws = core::trim_lws_start(raw_val);
        let val_off = off + colon + 1 + (raw_val.len - after_lws.len);
        let val = core::trim_lws_end(after_lws);
        guard off <= MAX_QUILL_WIRE_BYTES && name.len <= MAX_QUILL_WIRE_BYTES &&
              val_off <= MAX_QUILL_WIRE_BYTES && val.len <= MAX_QUILL_WIRE_BYTES else {
            return ProtoError.HeadersTooLarge;
        }
        let e = QuillEntry {
            name_off: off as! u16,
            name_len: name.len as! u16,
            val_off:  val_off as! u16,
            val_len:  val.len as! u16,
            src_kind: QUILL_SRC_WIRE,
            ..
        };
        let err = quill_push_validated(q, e, name, val, false);
        guard err == ProtoError.None else { return err; }
        off += rel_lf + 1;
    }
    return ProtoError.None;
}

inline fn h1_val_has_token(val: const u8[:], token: const u8[:]) -> bool {
    var tok = core::make_byte_tokenizer(val, ',');
    while true {
        let part, ok = core::token_next(tok);
        guard ok else { break; }
        if core::eq_ascii_fold(core::trim_lws(part), token) { return true; }
    }
    return false;
}

inline fn h1_has_conn_token(v: const QuillView&, token: const u8[:]) -> bool {
    let conn_slot = known_id_slot(KnownId.Connection);
    guard (v.known_mask & ((1 as u64) << conn_slot)) != 0 else { return false; }
    for e in v.entries {
        if e.name_id == conn_slot && h1_val_has_token(quill_val(v, e), token) { return true; }
    }
    return false;
}

// RFC 9112 Section 3.2, 6.1, 6.3 & 9.3: finalizes Host, persistence, and inbound body framing.
fn h1_finalize_head(s: H1Conn&, view: const QuillView&) -> bool, ProtoError {
    let is_chunked = (s.quill.msg_flags & QUILL_MSG_TE_CHUNKED) != 0;
    guard !(s.http_minor == 0 && is_chunked) else { return false, ProtoError.InvalidHeader; }
    if s.role == Role.Server && s.http_minor == 1 {
        let h_idx = quill_find_id(view, KnownId.Host);
        guard h_idx >= 0 && h_idx < view.entries.len else {
            return false, ProtoError.InvalidHeader;
        }
        let h_val = quill_val(view, view.entries[h_idx]);
        guard core::index_of_byte(h_val, ' ') < 0 && core::index_of_byte(h_val, '\t') < 0 else {
            return false, ProtoError.InvalidHeader;
        }
    }
    let st = s.quill.status_code;
    if s.role == Role.Server {
        s.active_req_connect = h1_view_method_is(view, "CONNECT");
        guard !s.active_req_connect || (!is_chunked && s.quill.cl_val <= 0) else {
            return false, ProtoError.InvalidHeader;
        }
    }
    if s.role == Role.Client && st >= 100 && st <= 199 {
        // Defense(1xx Desync): RFC 9110 Section 15.2 & RFC 9112 Section 6.3 forbid bodies and
        //   101 on H2-forwarded interim 1xx; keep_alive and active stream must stay intact.
        guard st != 101 && !is_chunked && s.quill.cl_val < 0 else {
            return false, ProtoError.InvalidHeader;
        }
        s.phase = H1Phase.StartLine;
        return false, ProtoError.None;
    }
    // RFC 9110 Section 9.3.6: any 2xx response to CONNECT opens a tunnel; ignore framing
    // headers and pass subsequent raw tunnel bytes through until EOF.
    if s.role == Role.Client && s.active_req_connect {
        s.active_req_connect = false;
        if st >= 200 && st < 300 {
            s.keep_alive = false;
            s.phase = H1Phase.FixedBody;
            s.body_rem = -1;
            return false, ProtoError.None;
        }
    }
    if (s.quill.msg_flags & QUILL_MSG_CONN_CLOSE) != 0 {
        s.keep_alive = false;
    } else if s.http_minor == 0 {
        s.keep_alive = h1_has_conn_token(view, "keep-alive");
    } else {
        s.keep_alive = true;
    }
    // Defense(h1-head-no-body): RFC 9112 Section 6.3 rule 1 forbids response bodies for HEAD;
    // consuming Content-Length or chunk bytes would desync the next keep-alive response.
    let no_body_resp = s.role == Role.Client &&
        (st == 204 || st == 304 || s.active_req_head);
    if no_body_resp {
        s.active_req_head = false;
        h1_finish_msg(s);
        return true, ProtoError.None;
    }
    if is_chunked {
        s.phase = H1Phase.ChunkSize;
        s.body_rem = 0;
        s.chunk_ext_bytes = 0;
        return false, ProtoError.None;
    }
    if s.quill.cl_val > 0 {
        s.phase = H1Phase.FixedBody;
        s.body_rem = s.quill.cl_val;
        return false, ProtoError.None;
    }
    if s.quill.cl_val == 0 || s.role == Role.Server {
        h1_finish_msg(s);
        return true, ProtoError.None;
    }
    s.phase = H1Phase.FixedBody;
    s.body_rem = -1;
    s.keep_alive = false;
    return false, ProtoError.None;
}

fn h1_on_start_line(
    s:        H1Conn&,
    data:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> Effect {
    if data.len == 0 {
        if eof {
            s.phase = if s.airbrake.header_deadline_ns == 0 {
                H1Phase.Done
            } else {
                H1Phase.Failed
            };
            core::airbrake_disarm_header(s.airbrake);
            return Effect.Close { err: ProtoError.PeerClosed, wire_code: 0 };
        }
        return Effect.NeedBytes { min_bytes: 1 };
    }
    let hdr_pos = core::fast_find_crlfcrlf(data);
    if hdr_pos < 0 { return h1_wait_head_bytes(s, data, eof, H1_MAX_HEAD_BYTES, out, now_ns); }
    let head_end = hdr_pos + 4;
    let wire_end = hdr_pos + 2;
    guard hdr_pos >= 0 && head_end <= H1_MAX_HEAD_BYTES && head_end <= data.len &&
          wire_end >= 0 && wire_end <= data.len else {
        return h1_fail(s, ProtoError.HeadersTooLarge, out);
    }
    core::airbrake_disarm_header(s.airbrake);
    let head_wire = data[..wire_end];
    let rel_lf = core::index_of_byte(head_wire, '\n');
    guard rel_lf > 0 && rel_lf < head_wire.len && head_wire[rel_lf - 1] == '\r' else {
        return h1_fail(s, ProtoError.InvalidHeader, out);
    }
    let start_line = head_wire[..rel_lf - 1];
    guard core::index_of_byte(start_line, '\r') < 0 else {
        return h1_fail(s, ProtoError.InvalidHeader, out);
    }
    h1_reset_quill(s.quill);
    let s_err = match s.role {
        Server => parse_h1_request_line(s, start_line),
        Client => parse_h1_status_line(s, start_line),
    };
    guard s_err == ProtoError.None else { return h1_fail(s, s_err, out); }
    let h_err = parse_h1_hdr_lines(s.quill, head_wire, rel_lf + 1);
    guard h_err == ProtoError.None else { return h1_fail(s, h_err, out); }
    let view = quill_view(s.quill, head_wire, "");
    let end_stream, f_err = h1_finalize_head(s, view);
    guard f_err == ProtoError.None else { return h1_fail(s, f_err, out); }
    consumed = head_end;
    let ev = HttpEvent.Headers { stream_id: H1_STREAM_ID, head: view, end_stream: end_stream };
    return Effect.Deliver { ev: ev };
}

fn h1_on_fixed_body(s: H1Conn&, rest: const u8[:], eof: bool, consumed: i64&) -> Effect {
    if rest.len == 0 {
        if !eof { return Effect.NeedBytes { min_bytes: 1 }; }
        if s.body_rem < 0 {
            s.phase = H1Phase.Done;
            s.keep_alive = false;
            let ev = HttpEvent.Data { stream_id: H1_STREAM_ID, chunk: "", end_stream: true };
            return Effect.Deliver { ev: ev };
        }
        return h1_close_eof(s);
    }
    if s.max_data_cap < 0 { return Effect.NeedBytes { min_bytes: 1 }; }
    let max_r = if s.max_data_cap > 0 { min(rest.len, s.max_data_cap) } else { rest.len };
    if s.body_rem < 0 {
        guard max_r >= 0 && max_r <= rest.len else { return h1_close_eof(s); }
        let done = eof && max_r == rest.len;
        consumed += max_r;
        if done { s.phase = H1Phase.Done; s.keep_alive = false; }
        let ev = HttpEvent.Data { stream_id: H1_STREAM_ID, chunk: rest[..max_r], end_stream: done };
        return Effect.Deliver { ev: ev };
    }
    let take = min(max_r, s.body_rem);
    guard take >= 0 && take <= rest.len else { return h1_close_eof(s); }
    s.body_rem -= take;
    consumed += take;
    let done = s.body_rem == 0;
    if done { h1_finish_msg(s); }
    let ev = HttpEvent.Data { stream_id: H1_STREAM_ID, chunk: rest[..take], end_stream: done };
    return Effect.Deliver { ev: ev };
}

checkfree inline fn h1_skip_bws(s: const u8[:], pos: i64&) {
    guard pos >= 0 && pos <= s.len else { pos = s.len; return; }
    var p = pos;
    while p < s.len {
        guard p >= 0 && p < s.len else { break; }
        if !core::is_lws(s[p]) { break; }
        p += 1;
    }
    pos = p;
}

// Example:
//   s = "\"a\\\"b\"", pos = 0
//   returns: true, pos = 6
checkfree fn h1_scan_chunk_ext_quoted(s: const u8[:], pos: i64&) -> bool {
    let start = pos;
    guard start >= 0 && start < s.len else { return false; }
    if s[start] != '"' { return false; }
    var p = start + 1;
    var escaped = false;
    while p >= 0 && p < s.len {
        let b = s[p];
        p += 1;
        guard b == '\t' || (b >= 0x20 && b != 0x7F) else { pos = start; return false; }
        if escaped { escaped = false; }
        else if b == '\\' { escaped = true; }
        else if b == '"' { pos = p; return true; }
    }
    pos = start;
    return false;
}

// RFC 9112 Section 7.1.1 chunk-ext ABNF after the first ';':
//   BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] *( BWS ";" BWS chunk-ext-name ... )
// where name = token and val = token / quoted-string.
checkfree fn h1_is_valid_chunk_ext(ext: const u8[:]) -> bool {
    let n = ext.len;
    guard n > 0 else { return false; }
    var pos: i64 = 0;
    while pos >= 0 && pos < n {
        h1_skip_bws(ext, pos);
        guard pos >= 0 && pos < n else { return false; }
        let name_start = pos;
        while pos >= 0 && pos < n && core::is_tchar(ext[pos]) { pos += 1; }
        guard pos > name_start else { return false; }
        let after_name = pos;
        h1_skip_bws(ext, pos);
        guard pos >= 0 && pos <= n else { return false; }
        if pos >= n { return after_name == n; }
        guard ext[pos] == '=' || ext[pos] == ';' else { return false; }
        if ext[pos] == '=' {
            pos += 1;
            h1_skip_bws(ext, pos);
            guard pos >= 0 && pos < n else { return false; }
            if ext[pos] == '"' {
                guard h1_scan_chunk_ext_quoted(ext, pos) else { return false; }
            } else {
                let val_start = pos;
                while pos >= 0 && pos < n && core::is_tchar(ext[pos]) { pos += 1; }
                guard pos > val_start else { return false; }
            }
            let after_val = pos;
            h1_skip_bws(ext, pos);
            guard pos >= 0 && pos <= n else { return false; }
            if pos >= n { return after_val == n; }
            guard ext[pos] == ';' else { return false; }
        }
        pos += 1;
        guard pos >= 0 && pos < n else { return false; }
    }
    return false;
}

// RFC 9112 Section 7.1: Chunked Transfer Coding - strict hex size (rejects 0x prefix/signs)
//   and bounded optional chunk extension.
//
// Example:
//   line = "1a;ext=1"
//   returns: size = 26, ext_len = 5, err = ProtoError.None
fn parse_h1_chunk_size(line: const u8[:]) -> u64, u16, ProtoError {
    let raw_sz, ext, has_ext = core::split_once_byte(line, ';');
    if has_ext {
        guard ext.len <= H1_MAX_CHUNK_EXT && h1_is_valid_chunk_ext(ext) else {
            return 0, 0, ProtoError.BadFrame;
        }
    }
    let sz_part = if has_ext { core::trim_lws_end(raw_sz) } else { raw_sz };
    guard sz_part.len > 0 && sz_part.len <= H1_MAX_CHUNK_HEX_LEN else {
        return 0, 0, ProtoError.BadFrame;
    }
    var val: u64 = 0;
    for b in sz_part {
        let d = core::hex_digit_to_val(b);
        guard d >= 0 && d <= 15 && val <= (H1_MAX_CHUNK_SIZE >> 4) else {
            return 0, 0, ProtoError.BadFrame;
        }
        val = (val << 4) | (d as! u64);
    }
    return val, ext.len as! u16, ProtoError.None;
}

fn h1_on_chunk_size(
    s:        H1Conn&,
    rest:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
) -> bool, Effect {
    if rest.len == 0 {
        if eof { return false, h1_close_eof(s); }
        return false, Effect.NeedBytes { min_bytes: 1 };
    }
    let lf = core::index_of_byte(rest, '\n');
    if lf < 0 {
        let cr = core::index_of_byte(rest, '\r');
        if cr >= 0 && cr < rest.len - 1 { return false, h1_fail(s, ProtoError.BadFrame, out); }
        let semi = core::index_of_byte(rest, ';');
        let too_long = if semi >= 0 {
            rest.len - (semi + 1) > H1_MAX_CHUNK_EXT
        } else {
            rest.len > H1_MAX_CHUNK_HEX_LEN
        };
        if too_long { return false, h1_fail(s, ProtoError.BadFrame, out); }
        if eof { return false, h1_close_eof(s); }
        return false, Effect.NeedBytes { min_bytes: rest.len + 1 };
    }
    guard lf > 0 && lf < rest.len && rest[lf - 1] == '\r' else {
        return false, h1_fail(s, ProtoError.BadFrame, out);
    }
    let line = rest[..lf - 1];
    guard core::index_of_byte(line, '\r') < 0 else {
        return false, h1_fail(s, ProtoError.BadFrame, out);
    }
    let sz, ext_len, err = parse_h1_chunk_size(line);
    guard err == ProtoError.None else { return false, h1_fail(s, err, out); }
    consumed += lf + 1;
    s.chunk_ext_bytes = ext_len;
    if sz == 0 {
        s.phase = H1Phase.ChunkTrailer;
        s.trailer_bytes = 0;
    } else {
        s.phase = H1Phase.ChunkData;
        s.body_rem = sz as! i64;
    }
    return true, Effect.NeedBytes { min_bytes: 0 };
}

fn h1_on_chunk_crlf(
    s:        H1Conn&,
    rest:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
) -> bool, Effect {
    if rest.len < 2 {
        if rest.len == 1 && rest[0] != '\r' {
            return false, h1_fail(s, ProtoError.BadFrame, out);
        }
        if eof { return false, h1_close_eof(s); }
        return false, Effect.NeedBytes { min_bytes: 2 };
    }
    guard core::read_le_u16(rest, 0) == H1_CRLF_LE else {
        return false, h1_fail(s, ProtoError.BadFrame, out);
    }
    consumed += 2;
    s.phase = H1Phase.ChunkSize;
    return true, Effect.NeedBytes { min_bytes: 0 };
}

fn h1_on_chunk_trailer(
    s:        H1Conn&,
    rest:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> Effect {
    if rest.len == 0 {
        if eof { return h1_close_eof(s); }
        return Effect.NeedBytes { min_bytes: 2 };
    }
    if rest.len >= 2 && core::read_le_u16(rest, 0) == H1_CRLF_LE {
        consumed += 2;
        h1_finish_msg(s);
        let ev = HttpEvent.Data { stream_id: H1_STREAM_ID, chunk: "", end_stream: true };
        return Effect.Deliver { ev: ev };
    }
    if rest.len == 1 && rest[0] == '\r' {
        return h1_wait_head_bytes(s, rest, eof, H1_MAX_TRAILER_BYTES, out, now_ns);
    }
    let tr_pos = core::fast_find_crlfcrlf(rest);
    if tr_pos < 0 { return h1_wait_head_bytes(s, rest, eof, H1_MAX_TRAILER_BYTES, out, now_ns); }
    let tr_end = tr_pos + 4;
    let wire_end = tr_pos + 2;
    guard tr_pos >= 0 && tr_end <= H1_MAX_TRAILER_BYTES && tr_end <= rest.len &&
          wire_end >= 0 && wire_end <= rest.len else {
        return h1_fail(s, ProtoError.HeadersTooLarge, out);
    }
    core::airbrake_disarm_header(s.airbrake);
    s.trailer_bytes = tr_end as! u16;
    let tr_wire = rest[..wire_end];
    h1_reset_quill(s.quill);
    s.quill.msg_flags = QUILL_MSG_IS_TRAILER;
    let err = parse_h1_hdr_lines(s.quill, tr_wire, 0);
    guard err == ProtoError.None else { return h1_fail(s, err, out); }
    consumed += tr_end;
    h1_finish_msg(s);
    let ev = HttpEvent.Trailers {
        stream_id: H1_STREAM_ID,
        trailers:  quill_view(s.quill, tr_wire, ""),
    };
    return Effect.Deliver { ev: ev };
}

fn h1_on_chunk_data(s: H1Conn&, rest: const u8[:], eof: bool, consumed: i64&) -> Effect {
    if rest.len == 0 {
        if eof { return h1_close_eof(s); }
        return Effect.NeedBytes { min_bytes: 1 };
    }
    if s.max_data_cap < 0 { return Effect.NeedBytes { min_bytes: 1 }; }
    let max_r = if s.max_data_cap > 0 { min(rest.len, s.max_data_cap) } else { rest.len };
    let take = min(max_r, s.body_rem);
    guard take >= 0 && take <= rest.len else { return h1_close_eof(s); }
    s.body_rem -= take;
    consumed += take;
    if s.body_rem == 0 { s.phase = H1Phase.ChunkCrlf; }
    let ev = HttpEvent.Data { stream_id: H1_STREAM_ID, chunk: rest[..take], end_stream: false };
    return Effect.Deliver { ev: ev };
}

fn h1_on_bytes(
    s:        H1Conn&,
    data:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> Effect {
    if s.phase == H1Phase.StartLine {
        return h1_on_start_line(s, data, eof, consumed, out, now_ns);
    }
    if s.phase == H1Phase.FixedBody { return h1_on_fixed_body(s, data, eof, consumed); }
    if s.phase == H1Phase.Done || s.phase == H1Phase.Failed {
        return Effect.Close { err: ProtoError.PeerClosed, wire_code: 0 };
    }
    var off: i64 = 0;
    while true {
        guard off >= 0 && off <= data.len else {
            return h1_fail(s, ProtoError.BadFrame, out);
        }
        let rest = data[off..];
        if s.phase == H1Phase.ChunkSize {
            let adv, eff = h1_on_chunk_size(s, rest, eof, off, out);
            if !adv { consumed = off; return eff; }
        } else if s.phase == H1Phase.ChunkCrlf {
            let adv, eff = h1_on_chunk_crlf(s, rest, eof, off, out);
            if !adv { consumed = off; return eff; }
        } else if s.phase == H1Phase.ChunkData {
            let eff = h1_on_chunk_data(s, rest, eof, off);
            consumed = off;
            return eff;
        } else {
            let eff = h1_on_chunk_trailer(s, rest, eof, off, out, now_ns);
            consumed = off;
            return eff;
        }
    }
    return Effect.NeedBytes { min_bytes: 1 };
}

// Writes `<name>: <val>\r\n` into `out` at `pos`, validating name tchar and value CTL absence.
// Leaves `pos` unchanged on error.
//
// Example:
//   out = [0; 32], pos = 0, name = "Host", val = "a.local"
//   returns: true, ProtoError.None, pos = 15 ("Host: a.local\r\n")
fn h1_write_hdr_line(
    out:  u8[:],
    pos:  i64&,
    name: const u8[:],
    val:  const u8[:],
) -> bool, ProtoError {
    guard name.len > 0 && !h1_has_bad_field_val_byte(val) else {
        return false, ProtoError.InvalidHeader;
    }
    for b in name {
        guard core::is_tchar(b) else { return false, ProtoError.InvalidHeader; }
    }
    let saved = pos;
    let ok = h1_write_bytes(out, pos, name) &&
        h1_write_bytes(out, pos, ": ") &&
        h1_write_bytes(out, pos, val) &&
        h1_write_bytes(out, pos, "\r\n");
    guard ok else {
        pos = saved;
        return false, ProtoError.OutputFull;
    }
    return true, ProtoError.None;
}

checkfree inline fn h1_is_valid_authority_form(target: const u8[:]) -> bool {
    guard target.len >= 3 else { return false; }
    for b in target {
        guard b > 0x20 && b < 0x7F && b != '/' && b != '?' && b != '#' && b != '\\' &&
              b != '@' && b != ',' && b != ';' && b != '=' && b != '"' && b != '<' &&
              b != '>' else {
            return false;
        }
    }
    var port_off: i64 = 0;
    if target[0] == '[' {
        let close_idx = core::index_of_byte(target, ']');
        guard close_idx > 1 && close_idx < target.len - 2 else { return false; }
        let rest = target[close_idx + 1..];
        guard rest.len >= 2 && rest[0] == ':' else { return false; }
        port_off = target.len - rest.len + 1;
    } else {
        let col = core::index_of_byte(target, ':');
        guard col > 0 && col < target.len - 1 else { return false; }
        port_off = col + 1;
    }
    guard port_off > 0 && port_off < target.len else { return false; }
    var port_val: i64 = 0;
    for b in target[port_off..] {
        guard core::is_ascii_digit(b) else { return false; }
        port_val = port_val * 10 + (b - '0');
        guard port_val <= 65535 else { return false; }
    }
    return port_val > 0;
}

// Writes an HTTP/1.1 request-line (and auto Host from :authority if absent) into `out`.
// Leaves `pos` unchanged on error.
//
// Example:
//   view has :method="GET", :path="/", :authority="a.local"; out = [0; 64], pos = 0
//   returns: true, ProtoError.None, pos = 31 ("GET / HTTP/1.1\r\nHost: a.local\r\n")
fn h1_encode_req_start(view: const QuillView&, out: u8[:], pos: i64&) -> bool, ProtoError {
    let m_idx = quill_find_id(view, KnownId.Method);
    guard m_idx >= 0 && m_idx < view.entries.len else { return false, ProtoError.InvalidHeader; }
    let method = quill_val(view, view.entries[m_idx]);
    guard method.len > 0 else { return false, ProtoError.InvalidHeader; }
    for b in method {
        guard core::is_tchar(b) else { return false, ProtoError.InvalidHeader; }
    }
    let is_connect = core::equal_short(method, "CONNECT");
    let a_idx = quill_find_id(view, KnownId.Authority);
    let p_idx = quill_find_id(view, KnownId.Path);
    let t_idx = if is_connect { a_idx } else { p_idx };
    guard t_idx >= 0 && t_idx < view.entries.len else { return false, ProtoError.InvalidHeader; }
    let target = quill_val(view, view.entries[t_idx]);
    guard h1_is_valid_target(target) &&
          (!is_connect || h1_is_valid_authority_form(target)) else {
        return false, ProtoError.InvalidHeader;
    }
    let saved = pos;
    let ok = h1_write_bytes(out, pos, method) &&
        h1_write_bytes(out, pos, " ") &&
        h1_write_bytes(out, pos, target) &&
        h1_write_bytes(out, pos, " HTTP/1.1\r\n");
    guard ok else { pos = saved; return false, ProtoError.OutputFull; }
    if quill_find_id(view, KnownId.Host) < 0 {
        guard a_idx >= 0 && a_idx < view.entries.len else {
            pos = saved;
            return false, ProtoError.InvalidHeader;
        }
        let host_val = quill_val(view, view.entries[a_idx]);
        let ok_h, h_err = h1_write_hdr_line(out, pos, "Host", host_val);
        guard ok_h else { pos = saved; return false, h_err; }
    }
    return true, ProtoError.None;
}

// Writes an HTTP/1.1 status-line into `out` from `view.status_code` (or `:status` entry).
// Leaves `pos` unchanged on error.
//
// Example:
//   view.status_code = 200; out = [0; 32], pos = 0
//   returns: 200, true, ProtoError.None, pos = 17 ("HTTP/1.1 200 OK\r\n")
fn h1_encode_resp_start(view: const QuillView&, out: u8[:], pos: i64&) -> i32, bool, ProtoError {
    var code = view.status_code;
    if code == 0 {
        let st_idx = quill_find_id(view, KnownId.Status);
        guard st_idx >= 0 && st_idx < view.entries.len else {
            return 0, false, ProtoError.InvalidHeader;
        }
        let parsed, ok_p = core::parse_u64_dec(quill_val(view, view.entries[st_idx]));
        guard ok_p && parsed >= 100 && parsed <= 999 else {
            return 0, false, ProtoError.InvalidHeader;
        }
        code = parsed as! i32;
    }
    guard code >= 100 && code <= 999 else { return 0, false, ProtoError.InvalidHeader; }
    let saved = pos;
    let ok = h1_write_bytes(out, pos, "HTTP/1.1 ") &&
        h1_write_u64_dec(out, pos, code as! u64) &&
        h1_write_bytes(out, pos, " ") &&
        h1_write_bytes(out, pos, h1_reason_phrase(code)) &&
        h1_write_bytes(out, pos, "\r\n");
    guard ok else { pos = saved; return 0, false, ProtoError.OutputFull; }
    return code, true, ProtoError.None;
}

// Example:
//   view has Host: a.local; out = [0; 32], pos = 0
//   returns: (emitted_cl = false, emitted_te = false, ProtoError.None), pos = 17
fn h1_emit_send_headers(
    s:    const H1Conn&,
    view: const QuillView&,
    mode: const H1SendMode&,
    out:  u8[:],
    pos:  i64&,
) -> bool, bool, ProtoError {
    let host_slot = known_id_slot(KnownId.Host);
    let cl_slot = known_id_slot(KnownId.ContentLength);
    let te_slot = known_id_slot(KnownId.TransferEncoding);
    var emitted_cl = false;
    var emitted_te = false;
    for e in view.entries {
        if e.name_id < 6 { continue; }
        if e.name_id == te_slot {
            guard !mode.is_connect_req else { return false, false, ProtoError.InvalidHeader; }
            if mode.no_body_st || mode.end_stream { continue; }
        }
        if e.name_id == cl_slot && (mode.forbid_cl_st || mode.is_connect_req) { continue; }
        let name = quill_name(view, e);
        if name.len == 0 || name[0] == ':' { continue; }
        let is_protected = e.name_id == host_slot || e.name_id == cl_slot;
        if s.strip_hop_by_hop &&
           ((e.flags & QUILL_FLAG_HOP_BY_HOP) != 0 ||
            (!is_protected && h1_has_conn_token(view, name))) {
               continue;
           }
        let ok_h, h_err = h1_write_hdr_line(out, pos, name, quill_val(view, e));
        guard ok_h else { return false, false, h_err; }
        if e.name_id == cl_slot { emitted_cl = true; }
        if e.name_id == te_slot { emitted_te = true; }
    }
    return emitted_cl, emitted_te, ProtoError.None;
}

fn h1_on_send_head(s: H1Conn&, view: QuillView, end_stream: bool, out: u8[:]) -> Effect {
    guard !(view.cl_val >= 0 && (view.msg_flags & QUILL_MSG_TE_CHUNKED) != 0) else {
        return Effect.Close { err: ProtoError.SmuggleClTe, wire_code: 0 };
    }
    var pos:    i64 = 0;
    var status: i32 = 0;
    let is_connect_req = s.role == Role.Client && h1_view_method_is(view, "CONNECT");
    if s.role == Role.Client {
        let ok_s, s_err = h1_encode_req_start(view, out, pos);
        guard ok_s else { return Effect.Close { err: s_err, wire_code: 0 }; }
        s.active_req_head = h1_view_method_is(view, "HEAD");
        s.active_req_connect = is_connect_req;
    } else {
        let st, ok_s, s_err = h1_encode_resp_start(view, out, pos);
        guard ok_s else { return Effect.Close { err: s_err, wire_code: 0 }; }
        status = st;
    }
    guard !(is_connect_req && view.cl_val > 0) else {
        return Effect.Close { err: ProtoError.InvalidHeader, wire_code: 0 };
    }
    let connect_tunnel_resp = s.role == Role.Server && s.active_req_connect &&
        status >= 200 && status < 300;
    let no_body_st = s.role == Role.Server &&
        ((status >= 100 && status <= 199) || status == 204 || status == 304 || connect_tunnel_resp);
    let forbid_cl_st = s.role == Role.Server &&
        ((status >= 100 && status <= 199) || status == 204 || connect_tunnel_resp);
    let mode = H1SendMode {
        no_body_st:     no_body_st,
        forbid_cl_st:   forbid_cl_st,
        is_connect_req: is_connect_req,
        end_stream:     end_stream,
    };
    let emitted_cl, emitted_te, hdr_err = h1_emit_send_headers(s, view, mode, out, pos);
    guard hdr_err == ProtoError.None else {
        return Effect.Close { err: hdr_err, wire_code: 0 };
    }
    var next_chunked = false;
    var next_rem: i64 = -1;
    if !no_body_st && !is_connect_req && view.cl_val >= 0 {
        let cl_ok = emitted_cl || (h1_write_bytes(out, pos, "Content-Length: ") &&
            h1_write_u64_dec(out, pos, view.cl_val as! u64) && h1_write_bytes(out, pos, "\r\n"));
        guard cl_ok else { return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 }; }
        next_rem = view.cl_val;
    } else if !no_body_st && !is_connect_req && !end_stream {
        let te_ok = emitted_te || h1_write_bytes(out, pos, "Transfer-Encoding: chunked\r\n");
        guard te_ok else { return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 }; }
        next_chunked = true;
    } else if !no_body_st && !is_connect_req && s.role == Role.Server {
        guard h1_write_bytes(out, pos, "Content-Length: 0\r\n") else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
        }
    }
    guard h1_write_bytes(out, pos, "\r\n") else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
    }
    s.tx_chunked = next_chunked;
    s.tx_body_rem = next_rem;
    if s.role == Role.Server && status >= 200 { s.active_req_connect = false; }
    let p = pos;
    guard p >= 0 && p <= out.len else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
    }
    return Effect.Send { data: out[..p] };
}

fn h1_on_send_data(s: H1Conn&, data: const u8[:], end_stream: bool, out: u8[:]) -> Effect {
    if s.tx_chunked {
        var pos: i64 = 0;
        if data.len > 0 {
            var hex_buf: u8[..24] = [];
            core::format_u64_hex(data.len as! u64, hex_buf, false);
            let ok = h1_write_bytes(out, pos, hex_buf[..]) &&
                h1_write_bytes(out, pos, "\r\n") &&
                h1_write_bytes(out, pos, data) &&
                h1_write_bytes(out, pos, "\r\n");
            guard ok else { return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 }; }
        }
        if end_stream {
            guard h1_write_bytes(out, pos, "0\r\n\r\n") else {
                return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
            }
            s.tx_chunked = false;
        }
        let p = pos;
        guard p >= 0 && p <= out.len else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
        }
        return Effect.Send { data: out[..p] };
    }
    if s.tx_body_rem >= 0 {
        guard data.len <= s.tx_body_rem else {
            return Effect.Close { err: ProtoError.BodyTooLarge, wire_code: 0 };
        }
        guard !end_stream || data.len == s.tx_body_rem else {
            return Effect.Close { err: ProtoError.ProtocolError, wire_code: 0 };
        }
        var pos: i64 = 0;
        guard h1_write_bytes(out, pos, data) else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
        }
        s.tx_body_rem -= data.len;
        if end_stream || s.tx_body_rem == 0 { s.tx_body_rem = -1; }
        let p = pos;
        guard p >= 0 && p <= out.len else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
        }
        return Effect.Send { data: out[..p] };
    }
    if data.len == 0 && end_stream { return Effect.Send { data: out[..0] }; }
    return Effect.Close { err: ProtoError.ProtocolError, wire_code: 0 };
}

// Advances the HTTP/1.1 Sans-IO state machine for one Input event.
// Sets `consumed` strictly to the bytes decoded for the emitted Effect.
//
// Example:
//   input = Input.Bytes { data: "GET / HTTP/1.1\r\nHost: a\r\n\r\n", eof: false }
//   returns: Effect.Deliver { ev: HttpEvent.Headers { ... } }, consumed = 27
fn h1_step(
    s:        H1Conn&,
    input:    Input,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> Effect {
    consumed = 0;
    if s.pending_close != ProtoError.None {
        s.phase = H1Phase.Failed;
        return effect_close_pending(s.pending_close, s.pending_wire_code);
    }
    match input {
        Bytes b => { return h1_on_bytes(s, b.data, b.eof, consumed, out, now_ns); },
        Tick t => {
            if core::airbrake_header_expired(s.airbrake, t.now_ns) {
                return h1_fail(s, ProtoError.Timeout, out);
            }
            if s.phase == H1Phase.Failed {
                return Effect.Close { err: ProtoError.PeerClosed, wire_code: 0 };
            }
            return Effect.NeedBytes { min_bytes: 1 };
        },
        SendHead h => { return h1_on_send_head(s, h.view, h.end_stream, out); },
        SendData d => { return h1_on_send_data(s, d.data, d.end_stream, out); },
        ResetStream _ => {
            s.keep_alive = false;
            s.phase = H1Phase.Failed;
            return Effect.Close { err: ProtoError.PeerClosed, wire_code: 0 };
        },
        GoAway _ => {
            s.keep_alive = false;
            if s.phase == H1Phase.StartLine || s.phase == H1Phase.Done {
                s.phase = H1Phase.Done;
                return Effect.Close { err: ProtoError.None, wire_code: 0 };
            }
            return Effect.NeedBytes { min_bytes: 1 };
        },
        Flush => { return Effect.NeedBytes { min_bytes: 0 }; },
    };
}

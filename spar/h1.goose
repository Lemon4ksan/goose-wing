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
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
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
const H1_HTTP11_LE:         u64 = 0x312E312F50545448; // "HTTP/1.1" in little-endian
const H1_HTTP10_LE:         u64 = 0x302E312F50545448; // "HTTP/1.0" in little-endian
const H1_GET_SP_LE:         u32 = 0x20544547;         // "GET " in little-endian
const H1_POST_LE:           u32 = 0x54534F50;         // "POST" in little-endian
const H1_HEAD_LE:           u32 = 0x44414548;         // "HEAD" in little-endian
const H1_CONN_KEEP_ALIVE:   u8  = 0;                  // No custom Connection tokens to strip
const H1_CONN_ONLY_CLOSE:   u8  = 1;                  // Only "close" (plus optional "keep-alive")
const H1_CONN_CUSTOM_TOKS:  u8  = 2;                  // Arbitrary Connection field-name tokens

// Inbound parsing phase for `H1Conn`. Defaults to `StartLine`.
// Outbound send framing is tracked separately via `tx_chunked` and `tx_body_rem`.
enum H1Phase {
    // Expecting the next request-line or status-line and header block terminated by CRLFCRLF.
    StartLine,
    // Reading Content-Length bytes (`body_rem >= 0`) or raw close-delimited/CONNECT tunnel bytes
    // (`body_rem == -1`) until EOF.
    FixedBody,
    // Reading a chunk-size hex line (and optional chunk extensions) in chunked transfer decoding.
    ChunkSize,
    // Reading `body_rem` payload bytes for the current non-empty chunk.
    ChunkData,
    // Expecting the trailing CRLF that follows a chunk's payload bytes.
    ChunkCrlf,
    // Reading optional trailer header lines terminated by an empty CRLF line after the `0` chunk.
    ChunkTrailer,
    // Current message finished with `keep_alive == false`; no further requests/responses expected.
    Done,
    // Terminal error or EOF state for inbound parsing. `Tick`, `ResetStream`, and calls with
    // `pending_close` set return `Effect.Close`; `Flush` still returns `NeedBytes { min_bytes: 0 }`
    // when no close is pending, and `SendHead`/`SendData` bypass phase checks.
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
    q.hop_mask_lo = 0;
    q.hop_mask_hi = 0;
    q.cl_val = -1;
    q.status_code = 0;
    q.msg_flags = 0;
    q.method_idx = -1;
    q.path_idx = -1;
    q.auth_idx = -1;
    q.scheme_idx = -1;
}

// Resets an H1Conn for reuse on a new TCP connection.
inline fn h1_reset(s: H1Conn&, role: Role, strip_hop_by_hop: bool) {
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

checkfree inline fn h1_has_bad_field_val_byte(s: const u8[:]) -> bool {
    let n = s.len;
    var i: i64 = 0;
    while i <= n - 8 {
        let w = goose_core::read_le_u64(s, i);
        let lt20 = (w - 0x2020202020202020) & ~w & 0x8080808080808080;
        let d7f = w ^ 0x7F7F7F7F7F7F7F7F;
        let eq7f = (d7f - 0x0101010101010101) & ~d7f & 0x8080808080808080;
        if (lt20 | eq7f) != 0 { break; }
        i += 8;
    }
    while i < n {
        let b = s[i];
        if (b < 0x20 && b != '\t') || b == 0x7F { return true; }
        i += 1;
    }
    return false;
}

inline fn h1_view_method_is(view: const QuillView&, method: const u8[:]) -> bool {
    let idx = quill_find_id(view, KnownId.Method);
    guard idx >= 0 && idx < view.entries.len else { return false; }
    return goose_core::equal_short(quill_val(view, view.entries[idx]), method);
}

// Non-aliasing 32B/8B block copy via hoisted stack bounce so GCC SROA lowers slice copies
// to SSE2 16B movdqu/movups instead of byte-at-a-time loops on aliasing u8[:] pointers.
checkfree fn h1_copy_span(dst: u8[:], src: const u8[:]) {
    let n = src.len;
    guard n > 0 && dst.len >= n else { return; }
    var i: i64 = 0;
    if n >= 32 {
        var blk: u8[32] = [0; 32];
        let lim = n - 32;
        while i >= 0 && i <= lim {
            blk[..].copy_from(src[i..i + 32]);
            dst[i..i + 32].copy_from(blk[..]);
            i += 32;
        }
        if i < n {
            blk[..].copy_from(src[lim..n]);
            dst[lim..n].copy_from(blk[..]);
        }
        return;
    }
    var blk8: u8[8] = [0; 8];
    let lim8 = n - 8;
    while i >= 0 && i <= lim8 {
        blk8[..].copy_from(src[i..i + 8]);
        dst[i..i + 8].copy_from(blk8[..]);
        i += 8;
    }
    if i < n {
        let d = dst[i..n];
        let s = src[i..n];
        guard d.len == s.len else { return; }
        d.copy_from(s);
    }
}

// Appends `src` into `out` at `pos` without truncation; leaves `pos` unchanged on false.
//
// Example:
//   out = [0; 8], pos = 2, src = "ab"
//   returns: true, pos = 4 (out[2..4] == "ab")
checkfree inline fn h1_write_bytes(out: u8[:], pos: i64&, src: const u8[:]) -> bool {
    let p = pos;
    guard p >= 0 && p <= out.len && src.len >= 0 && src.len <= out.len - p else {
        return false;
    }
    let end = p + src.len;
    guard end >= p && end <= out.len else { return false; }
    if src.len >= 8 {
        h1_copy_span(out[p..end], src);
    } else if src.len > 0 {
        let d = out[p..end];
        guard d.len == src.len else { return false; }
        d.copy_from(src);
    }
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
    let written = goose_core::fast_u64toa(val, out[p..]);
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
    let lf = goose_core::index_of_byte(rem, '\n');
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

checkfree inline fn h1_is_valid_target(target: const u8[:]) -> bool {
    let n = target.len;
    guard n > 0 else { return false; }
    var i: i64 = 0;
    while i <= n - 8 {
        let w = goose_core::read_le_u64(target, i);
        let le20 = (w - 0x2121212121212121) & ~w & 0x8080808080808080;
        let d7f = w ^ 0x7F7F7F7F7F7F7F7F;
        let eq7f = (d7f - 0x0101010101010101) & ~d7f & 0x8080808080808080;
        guard (le20 | eq7f) == 0 else { return false; }
        i += 8;
    }
    while i < n {
        let b = target[i];
        guard b > 0x20 && b != 0x7F else { return false; }
        i += 1;
    }
    return true;
}

checkfree inline fn h1_parse_version(ver: const u8[:]) -> u8, bool {
    guard ver.len == 8 else { return 0, false; }
    let w = goose_core::read_le_u64(ver, 0);
    if w == H1_HTTP11_LE { return 1, true; }
    if w == H1_HTTP10_LE { return 0, true; }
    return 0, false;
}

// Scans an HTTP/1.x request method token up to its delimiting SP.
//
// Example:
//   line = "GET / HTTP/1.1", limit = 5 -> 3
checkfree inline fn h1_scan_req_method(line: const u8[:], limit: i64) -> i64 {
    guard limit >= 1 && limit <= line.len else { return -1; }
    let w0 = goose_core::read_le_u32(line, 0);
    if w0 == H1_GET_SP_LE { return 3; }
    if limit > 4 && w0 == H1_POST_LE && line[4] == ' ' { return 4; }
    var mlen: i64 = 0;
    while mlen < limit && line[mlen] != ' ' {
        guard goose_core::is_tchar(line[mlen]) else { return -1; }
        mlen += 1;
    }
    guard mlen > 0 && mlen < limit && line[mlen] == ' ' else { return -1; }
    return mlen;
}

inline fn h1_push_req_pseudos(
    q:          Quill&,
    mlen:       i64,
    t_start:    i64,
    t_len:      i64,
    is_connect: bool,
) {
    let t_slot = if is_connect { QUILL_SLOT_AUTHORITY } else { QUILL_SLOT_PATH };
    let t_sidx: u8 = if is_connect { 1 } else { 4 };
    let m_idx = q.entries.len as! i16;
    q.entries.push(QuillEntry {
        val_len:    mlen as! u16,
        name_id:    QUILL_SLOT_METHOD,
        static_idx: 2,
        src_kind:   QUILL_SRC_WIRE,
        ..
    });
    q.entries.push(QuillEntry {
        val_off:    t_start as! u16,
        val_len:    t_len as! u16,
        name_id:    t_slot,
        static_idx: t_sidx,
        src_kind:   QUILL_SRC_WIRE,
        ..
    });
    q.method_idx = m_idx;
    if is_connect { q.auth_idx = m_idx + 1; } else { q.path_idx = m_idx + 1; }
    q.known_mask |= ((1 as u64) << QUILL_SLOT_METHOD) | ((1 as u64) << t_slot);
    q.bloom |= QUILL_KNOWN_BLOOM_LUT[QUILL_SLOT_METHOD as i64] |
        QUILL_KNOWN_BLOOM_LUT[t_slot as i64];
}

// Parses an HTTP/1.x request-line into `s.quill` pseudo slots and `s.http_minor`.
// Quirk(Quill Wire Pseudo): QUILL_SRC_STATIC_NAME reads val from scratch, not wire, so H1 pushes
//   `:method` and `:path`/`:authority` with QUILL_SRC_WIRE and name_len = 0 (quill_find_id works;
//   quill_name returns "").
//
// Example:
//   line = "GET /index.html HTTP/1.1"
//   returns: ProtoError.None (s.http_minor = 1, :method = "GET", :path = "/index.html")
fn parse_h1_request_line(s: H1Conn&, line: const u8[:]) -> ProtoError {
    let n = line.len;
    guard n >= 12 && n <= MAX_QUILL_WIRE_BYTES else { return ProtoError.InvalidHeader; }
    let t_end = n - 9;
    guard line[t_end] == ' ' else { return ProtoError.InvalidHeader; }
    let minor, ok_v = h1_parse_version(line[t_end + 1..]);
    guard ok_v else { return ProtoError.InvalidHeader; }
    let mlen = h1_scan_req_method(line, t_end);
    guard mlen > 0 && mlen < t_end - 1 && s.quill.entries.len <= MAX_QUILL_HEADERS - 2 else {
        return ProtoError.InvalidHeader;
    }
    let t_start = mlen + 1;
    let target = line[t_start..t_end];
    let is_connect = mlen == 7 && goose_core::equal_short(line[..mlen], "CONNECT");
    let is_head = mlen == 4 && goose_core::read_le_u32(line, 0) == H1_HEAD_LE;
    let target_ok = if is_connect { is_valid_authority(target) } else { h1_is_valid_target(target) };
    guard target_ok else { return ProtoError.InvalidHeader; }
    s.http_minor = minor;
    if is_connect { s.quill.msg_flags |= QUILL_MSG_METHOD_CONNECT; }
    if is_head { s.quill.msg_flags |= QUILL_MSG_METHOD_HEAD; }
    h1_push_req_pseudos(s.quill, mlen, t_start, target.len, is_connect);
    return ProtoError.None;
}

// Parses an HTTP/1.x status-line (`HTTP/1.x SP 3DIGIT [SP reason]`) into `s.quill.status_code`.
//
// Example:
//   line = "HTTP/1.1 200 OK"
//   returns: ProtoError.None (s.http_minor = 1, s.quill.status_code = 200)
fn parse_h1_status_line(s: H1Conn&, line: const u8[:]) -> ProtoError {
    guard line.len >= 12 && line[8] == ' ' else { return ProtoError.InvalidHeader; }
    let minor, ok_v = h1_parse_version(line[..8]);
    guard ok_v else { return ProtoError.InvalidHeader; }
    let d0 = line[9];
    let d1 = line[10];
    let d2 = line[11];
    guard goose_core::is_ascii_digit(d0) && goose_core::is_ascii_digit(d1) &&
          goose_core::is_ascii_digit(d2) else {
        return ProtoError.InvalidHeader;
    }
    if line.len > 12 {
        guard line[12] == ' ' && !h1_has_bad_field_val_byte(line[13..]) else {
            return ProtoError.InvalidHeader;
        }
    }
    let u0: u32 = d0 - '0';
    let u1: u32 = d1 - '0';
    let u2: u32 = d2 - '0';
    let code = (u0 * 100 + u1 * 10 + u2) as! i32;
    guard code >= 100 && code <= 999 else { return ProtoError.InvalidHeader; }
    s.http_minor = minor;
    s.quill.status_code = code;
    return ProtoError.None;
}

// Scans from `start` to the first CRLF using 8-byte SWAR + CTZ; rejects bare CR/LF.
// Returns (cr_pos, err) where err is None, Incomplete, or InvalidHeader.
//
// Example:
//   wire = "GET / HTTP/1.1\r\nHost: a\r\n", start = 0 -> (14, ProtoError.None)
checkfree inline fn h1_scan_crlf_line(wire: const u8[:], start: i64) -> i64, ProtoError {
    let n = wire.len;
    var p = start;
    while p <= n - 8 {
        let w = goose_core::read_le_u64(wire, p);
        let lt20 = (w - 0x2020202020202020) & ~w & 0x8080808080808080;
        if lt20 != 0 {
            let off = p + (ctz(lt20) >> 3);
            guard off >= 0 && off < n else { return 0, ProtoError.Incomplete; }
            let b = wire[off];
            if b == '\r' {
                let lf = off + 1;
                guard lf < n else { return 0, ProtoError.Incomplete; }
                guard wire[lf] == '\n' else { return 0, ProtoError.InvalidHeader; }
                return off, ProtoError.None;
            }
            guard b != '\n' else { return 0, ProtoError.InvalidHeader; }
            p = off + 1;
            continue;
        }
        p += 8;
    }
    while p < n && wire[p] != '\r' {
        guard wire[p] != '\n' else { return 0, ProtoError.InvalidHeader; }
        p += 1;
    }
    guard p < n else { return 0, ProtoError.Incomplete; }
    let lf = p + 1;
    guard lf < n else { return 0, ProtoError.Incomplete; }
    guard wire[lf] == '\n' else { return 0, ProtoError.InvalidHeader; }
    return p, ProtoError.None;
}

// Single-pass 8-byte SWAR scanner that finds the header value CRLF terminator while
// simultaneously rejecting all RFC 9110 Section 5.5 invalid CTL/DEL bytes (< 0x20 except HTAB, 0x7F).
//
// Example:
//   wire = "api.example.com\r\n", start = 0 -> (15, ProtoError.None)
checkfree inline fn h1_scan_hdr_val_crlf(wire: const u8[:], start: i64) -> i64, ProtoError {
    let n = wire.len;
    var p = start;
    let limit = n - 8;
    while p >= 0 && p <= limit {
        let w = goose_core::read_le_u64(wire, p);
        let hit = ((w - 0x2020202020202020) |
            ((w & 0x7F7F7F7F7F7F7F7F) + 0x0101010101010101)) & ~w & 0x8080808080808080;
        if hit != 0 {
            let off = p + (ctz(hit) >> 3);
            guard off >= 0 && off < n else { return 0, ProtoError.Incomplete; }
            let b = wire[off];
            if b == '\r' {
                let lf = off + 1;
                guard lf < n else { return 0, ProtoError.Incomplete; }
                guard wire[lf] == '\n' else { return 0, ProtoError.InvalidHeader; }
                return off, ProtoError.None;
            }
            guard b == '\t' else { return 0, ProtoError.InvalidHeader; }
            p = off + 1;
            continue;
        }
        p += 8;
    }
    while p >= 0 && p < n {
        let b = wire[p];
        if b == '\r' {
            let lf = p + 1;
            guard lf < n else { return 0, ProtoError.Incomplete; }
            guard wire[lf] == '\n' else { return 0, ProtoError.InvalidHeader; }
            return p, ProtoError.None;
        }
        guard (b >= 0x20 && b != 0x7F) || b == '\t' else { return 0, ProtoError.InvalidHeader; }
        p += 1;
    }
    return 0, ProtoError.Incomplete;
}

// Single-pass 8-byte SWAR scanner finding ':' while rejecting any byte <= 0x20 before ':'.
//
// Example:
//   wire = "Host: a.local\r\n", off = 0 -> (4, ProtoError.None)
checkfree inline fn h1_scan_hdr_colon(wire: const u8[:], off: i64) -> i64, ProtoError {
    let n = wire.len;
    var p = off;
    let limit = n - 8;
    while p >= 0 && p <= limit {
        let w = goose_core::read_le_u64(wire, p);
        let d3a = w ^ 0x3A3A3A3A3A3A3A3A;
        let eq3a = (d3a - 0x0101010101010101) & ~d3a & 0x8080808080808080;
        let le20 = (w - 0x2121212121212121) & ~w & 0x8080808080808080;
        let hit = eq3a | le20;
        if hit != 0 {
            let pos = p + (ctz(hit) >> 3);
            guard pos >= 0 && pos < n else { return off, ProtoError.Incomplete; }
            guard wire[pos] == ':' else { return off, ProtoError.InvalidHeader; }
            return pos, ProtoError.None;
        }
        p += 8;
    }
    while p >= 0 && p < n && wire[p] != ':' {
        guard wire[p] > 0x20 else { return off, ProtoError.InvalidHeader; }
        p += 1;
    }
    guard p >= 0 && p < n else { return off, ProtoError.Incomplete; }
    return p, ProtoError.None;
}

// Single-pass SWAR fast path for HTTP/1.x GET/POST request lines.
// Validates target bytes (>0x20, !=0x7F), HTTP/1.x version, and CRLF in one scan.
// Returns (hdr_start_off, true) on hit, or (0, false) to defer to the general parser.
//
// Example:
//   wire = "GET /api HTTP/1.1\r\nHost: a\r\n" -> (19, true)
checkfree inline fn h1_fast_req_line(s: H1Conn&, wire: const u8[:]) -> i64, bool {
    let n = wire.len;
    guard n >= 16 && n <= MAX_QUILL_WIRE_BYTES else { return 0, false; }
    let w0 = goose_core::read_le_u32(wire, 0);
    let mlen: i64 = if w0 == H1_GET_SP_LE {
        3
    } else if w0 == H1_POST_LE && wire[4] == ' ' {
        4
    } else {
        return 0, false;
    };
    let t_start = mlen + 1;
    var p = t_start;
    let limit = n - 8;
    var sp_pos: i64 = -1;
    while p >= 0 && p <= limit {
        let w = goose_core::read_le_u64(wire, p);
        let hit = ((w - 0x2121212121212121) |
            ((w & 0x7F7F7F7F7F7F7F7F) + 0x0101010101010101)) & ~w & 0x8080808080808080;
        if hit != 0 {
            let off = p + (ctz(hit) >> 3);
            guard off >= 0 && off < n && wire[off] == ' ' else { return 0, false; }
            sp_pos = off;
            break;
        }
        p += 8;
    }
    if sp_pos < 0 {
        while p >= 0 && p < n {
            let b = wire[p];
            if b <= 0x20 || b == 0x7F {
                guard b == ' ' else { return 0, false; }
                sp_pos = p;
                break;
            }
            p += 1;
        }
    }
    guard sp_pos > t_start && sp_pos + 11 <= n else { return 0, false; }
    let ver_w = goose_core::read_le_u64(wire, sp_pos + 1);
    let minor: u8 = if ver_w == H1_HTTP11_LE {
        1
    } else if ver_w == H1_HTTP10_LE {
        0
    } else {
        return 0, false;
    };
    guard goose_core::read_le_u16(wire, sp_pos + 9) == H1_CRLF_LE else { return 0, false; }
    guard s.quill.entries.len <= MAX_QUILL_HEADERS - 2 else { return 0, false; }
    s.http_minor = minor;
    h1_push_req_pseudos(s.quill, mlen, t_start, sp_pos - t_start, false);
    return sp_pos + 11, true;
}

// Parses one CRLF-terminated header line at `off` into `entries`/`acc`, returning `(next_off, err)`.
//
// Example:
//   wire = "Host: a.local\r\n", off = 0 -> (15, ProtoError.None)
inline fn h1_parse_one_hdr_line(
    entries: QuillEntry[..128]&,
    acc:     QuillH1Acc&,
    wire:    const u8[:],
    off:     i64,
) -> i64, ProtoError {
    let n = wire.len;
    let colon, c_err = h1_scan_hdr_colon(wire, off);
    guard c_err == ProtoError.None else { return off, c_err; }
    guard colon > off && colon < n else { return off, ProtoError.InvalidHeader; }
    let name = wire[off..colon];
    var p = colon + 1;
    if p < n && wire[p] == ' ' { p += 1; }
    while p < n && (wire[p] == ' ' || wire[p] == '\t') { p += 1; }
    let val_start = p;
    let cr, l_err = h1_scan_hdr_val_crlf(wire, val_start);
    guard l_err == ProtoError.None else { return off, l_err; }
    guard cr >= val_start && cr <= n else { return off, ProtoError.InvalidHeader; }
    let raw_val = wire[val_start..cr];
    var vlen = raw_val.len;
    while vlen > 0 && (raw_val[vlen - 1] == ' ' || raw_val[vlen - 1] == '\t') {
        vlen -= 1;
    }
    let val = raw_val[..vlen];
    guard off <= MAX_QUILL_WIRE_BYTES && name.len <= MAX_QUILL_WIRE_BYTES &&
          val_start <= MAX_QUILL_WIRE_BYTES && val.len <= MAX_QUILL_WIRE_BYTES else {
        return off, ProtoError.HeadersTooLarge;
    }
    let e = QuillEntry {
        name_off: off as! u16,
        name_len: name.len as! u16,
        val_off:  val_start as! u16,
        val_len:  val.len as! u16,
        src_kind: QUILL_SRC_WIRE,
        ..
    };
    let err = quill_push_h1_wire(entries, acc, e, name, val);
    guard err == ProtoError.None else { return off, err; }
    return cr + 2, ProtoError.None;
}

// RFC 9112 Section 5: Field Syntax - parses CRLF-terminated field lines up to the terminating
// empty CRLF line into `q`. Sets `end_off` to the byte after the blank line on success.
//
// Example:
//   wire = "Host: a.local\r\n\r\n", start_off = 0
//   returns: ProtoError.None, end_off = 17 (q has Host = "a.local")
fn parse_h1_hdr_lines(q: Quill&, wire: const u8[:], start_off: i64, end_off: i64&) -> ProtoError {
    let n = wire.len;
    var off = start_off;
    var acc = QuillH1Acc {
        known_mask:  q.known_mask,
        bloom:       q.bloom,
        hop_mask_lo: q.hop_mask_lo,
        hop_mask_hi: q.hop_mask_hi,
        cl_val:      q.cl_val,
        msg_flags:   q.msg_flags,
    };
    while off >= 0 && off < n {
        if wire[off] == '\r' {
            let lf = off + 1;
            guard lf < n else { return ProtoError.Incomplete; }
            guard wire[lf] == '\n' else { return ProtoError.InvalidHeader; }
            q.known_mask = acc.known_mask;
            q.bloom = acc.bloom;
            q.hop_mask_lo = acc.hop_mask_lo;
            q.hop_mask_hi = acc.hop_mask_hi;
            q.cl_val = acc.cl_val;
            q.msg_flags = acc.msg_flags;
            end_off = lf + 1;
            return ProtoError.None;
        }
        let next_off, err = h1_parse_one_hdr_line(q.entries, acc, wire, off);
        guard err == ProtoError.None else { return err; }
        off = next_off;
    }
    return ProtoError.Incomplete;
}

inline fn h1_val_has_token(val: const u8[:], token: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(val, ',');
    while true {
        let part, ok = goose_core::token_next(tok);
        guard ok else { break; }
        if goose_core::eq_ascii_fold(goose_core::trim_lws(part), token) { return true; }
    }
    return false;
}

inline fn h1_has_conn_token(v: const QuillView&, token: const u8[:]) -> bool {
    guard (v.known_mask & ((1 as u64) << QUILL_SLOT_CONN)) != 0 else { return false; }
    for e in v.entries {
        if e.name_id == QUILL_SLOT_CONN && h1_val_has_token(quill_val(v, e), token) { return true; }
    }
    return false;
}

inline fn h1_conn_val_mode(val: const u8[:]) -> u8 {
    if goose_core::eq_ascii_fold(val, "keep-alive") { return H1_CONN_KEEP_ALIVE; }
    if goose_core::eq_ascii_fold(val, "close") { return H1_CONN_ONLY_CLOSE; }
    var mode = H1_CONN_KEEP_ALIVE;
    var tok = goose_core::make_byte_tokenizer(val, ',');
    while true {
        let part, ok = goose_core::token_next(tok);
        guard ok else { break; }
        let t = goose_core::trim_lws(part);
        if t.len == 0 || goose_core::eq_ascii_fold(t, "keep-alive") { continue; }
        if goose_core::eq_ascii_fold(t, "close") { mode = H1_CONN_ONLY_CLOSE; continue; }
        return H1_CONN_CUSTOM_TOKS;
    }
    return mode;
}

inline fn h1_classify_conn_tokens(v: const QuillView&, strip_hop: bool) -> u8 {
    guard strip_hop && (v.known_mask & ((1 as u64) << QUILL_SLOT_CONN)) != 0 else {
        return H1_CONN_KEEP_ALIVE;
    }
    var mode = H1_CONN_KEEP_ALIVE;
    for e in v.entries {
        if e.name_id != QUILL_SLOT_CONN { continue; }
        let m = h1_conn_val_mode(quill_val(v, e));
        if m == H1_CONN_CUSTOM_TOKS { return H1_CONN_CUSTOM_TOKS; }
        if m == H1_CONN_ONLY_CLOSE { mode = H1_CONN_ONLY_CLOSE; }
    }
    return mode;
}

// RFC 9112 Section 3.2, 6.1, 6.3 & 9.3: finalizes Host, persistence, and inbound body framing.
fn h1_finalize_head(s: H1Conn&, view: const QuillView&) -> bool, ProtoError {
    let is_chunked = (s.quill.msg_flags & QUILL_MSG_TE_CHUNKED) != 0;
    guard !(s.http_minor == 0 && is_chunked) else { return false, ProtoError.InvalidHeader; }
    if s.role == Role.Server && s.http_minor == 1 {
        let host_bit = (1 as u64) << known_id_slot(KnownId.Host);
        guard (view.known_mask & host_bit) != 0 else {
            return false, ProtoError.InvalidHeader;
        }
    }
    let st = s.quill.status_code;
    if s.role == Role.Server {
        s.active_req_connect = (s.quill.msg_flags & QUILL_MSG_METHOD_CONNECT) != 0;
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

fn h1_on_start_line_slow(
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
    let cap_len = min(data.len, H1_MAX_HEAD_BYTES);
    let head_buf = data[..cap_len];
    let rel_cr, l_err = h1_scan_crlf_line(head_buf, 0);
    if l_err == ProtoError.Incomplete {
        return h1_wait_head_bytes(s, data, eof, H1_MAX_HEAD_BYTES, out, now_ns);
    }
    guard l_err == ProtoError.None && rel_cr > 0 && rel_cr < head_buf.len else {
        return h1_fail(s, ProtoError.InvalidHeader, out);
    }
    h1_reset_quill(s.quill);
    let start_line = head_buf[..rel_cr];
    let s_err = match s.role {
        Server => parse_h1_request_line(s, start_line),
        Client => parse_h1_status_line(s, start_line),
    };
    guard s_err == ProtoError.None else { return h1_fail(s, s_err, out); }
    var head_end: i64 = 0;
    let h_err = parse_h1_hdr_lines(s.quill, head_buf, rel_cr + 2, head_end);
    if h_err == ProtoError.Incomplete {
        return h1_wait_head_bytes(s, data, eof, H1_MAX_HEAD_BYTES, out, now_ns);
    }
    guard h_err == ProtoError.None && head_end >= 4 && head_end <= data.len else {
        return h1_fail(s, h_err, out);
    }
    core::airbrake_disarm_header(s.airbrake);
    s.quill.msg_flags |= QUILL_MSG_H1_WIRE | (if s.http_minor == 1 { QUILL_MSG_H1_VER11 } else { 0 });
    let view = quill_view(s.quill, data[..head_end - 2], "");
    let end_stream, f_err = h1_finalize_head(s, view);
    guard f_err == ProtoError.None else { return h1_fail(s, f_err, out); }
    consumed = head_end;
    let ev = HttpEvent.Headers { stream_id: H1_STREAM_ID, head: view, end_stream: end_stream };
    return Effect.Deliver { ev: ev };
}

fn h1_on_start_line(
    s:        H1Conn&,
    data:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> Effect {
    guard s.role == Role.Server && data.len >= 16 else {
        return h1_on_start_line_slow(s, data, eof, consumed, out, now_ns);
    }
    let cap_len = min(data.len, H1_MAX_HEAD_BYTES);
    let head_buf = data[..cap_len];
    if s.quill.entries.len != 0 || s.quill.msg_flags != 0 || s.quill.status_code != 0 {
        h1_reset_quill(s.quill);
    }
    let hdr_start, ok_fast = h1_fast_req_line(s, head_buf);
    guard ok_fast else { return h1_on_start_line_slow(s, data, eof, consumed, out, now_ns); }
    var head_end: i64 = 0;
    let h_err = parse_h1_hdr_lines(s.quill, head_buf, hdr_start, head_end);
    if h_err == ProtoError.Incomplete {
        return h1_wait_head_bytes(s, data, eof, H1_MAX_HEAD_BYTES, out, now_ns);
    }
    guard h_err == ProtoError.None && head_end >= 4 && head_end <= data.len else {
        return h1_fail(s, h_err, out);
    }
    if s.airbrake.header_deadline_ns != 0 { core::airbrake_disarm_header(s.airbrake); }
    s.quill.msg_flags |= QUILL_MSG_H1_WIRE | (if s.http_minor == 1 { QUILL_MSG_H1_VER11 } else { 0 });
    let view = quill_view(s.quill, data[..head_end - 2], "");
    let srv_fast = s.http_minor == 1 &&
        (s.quill.msg_flags & (QUILL_MSG_TE_CHUNKED | QUILL_MSG_METHOD_CONNECT | QUILL_MSG_CONN_CLOSE)) == 0 &&
        s.quill.cl_val <= 0 &&
        (s.quill.known_mask & ((1 as u64) << QUILL_SLOT_HOST)) != 0;
    var end_stream = true;
    if srv_fast {
        s.active_req_connect = false;
        s.keep_alive = true;
        s.body_rem = 0;
        s.phase = H1Phase.StartLine;
    } else {
        let es, f_err = h1_finalize_head(s, view);
        guard f_err == ProtoError.None else { return h1_fail(s, f_err, out); }
        end_stream = es;
    }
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
        if !goose_core::is_lws(s[p]) { break; }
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
        while pos >= 0 && pos < n && goose_core::is_tchar(ext[pos]) { pos += 1; }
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
                while pos >= 0 && pos < n && goose_core::is_tchar(ext[pos]) { pos += 1; }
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
    let raw_sz, ext, has_ext = goose_core::split_once_byte(line, ';');
    if has_ext {
        guard ext.len <= H1_MAX_CHUNK_EXT && h1_is_valid_chunk_ext(ext) else {
            return 0, 0, ProtoError.BadFrame;
        }
    }
    let sz_part = if has_ext { goose_core::trim_lws_end(raw_sz) } else { raw_sz };
    guard sz_part.len > 0 && sz_part.len <= H1_MAX_CHUNK_HEX_LEN else {
        return 0, 0, ProtoError.BadFrame;
    }
    var val: u64 = 0;
    for b in sz_part {
        let d = goose_core::hex_digit_to_val(b);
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
    let lf = goose_core::index_of_byte(rest, '\n');
    if lf < 0 {
        let cr = goose_core::index_of_byte(rest, '\r');
        if cr >= 0 && cr < rest.len - 1 { return false, h1_fail(s, ProtoError.BadFrame, out); }
        let semi = goose_core::index_of_byte(rest, ';');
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
    guard goose_core::index_of_byte(line, '\r') < 0 else {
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
    guard goose_core::read_le_u16(rest, 0) == H1_CRLF_LE else {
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
    if rest.len >= 2 && goose_core::read_le_u16(rest, 0) == H1_CRLF_LE {
        consumed += 2;
        h1_finish_msg(s);
        let ev = HttpEvent.Data { stream_id: H1_STREAM_ID, chunk: "", end_stream: true };
        return Effect.Deliver { ev: ev };
    }
    if rest.len == 1 && rest[0] == '\r' {
        return h1_wait_head_bytes(s, rest, eof, H1_MAX_TRAILER_BYTES, out, now_ns);
    }
    let tr_cap = min(rest.len, H1_MAX_TRAILER_BYTES);
    let tr_buf = rest[..tr_cap];
    h1_reset_quill(s.quill);
    s.quill.msg_flags = QUILL_MSG_IS_TRAILER;
    var tr_end: i64 = 0;
    let err = parse_h1_hdr_lines(s.quill, tr_buf, 0, tr_end);
    if err == ProtoError.Incomplete {
        return h1_wait_head_bytes(s, rest, eof, H1_MAX_TRAILER_BYTES, out, now_ns);
    }
    guard err == ProtoError.None && tr_end >= 4 && tr_end <= rest.len else {
        return h1_fail(s, err, out);
    }
    let tr_cut = tr_end - 2;
    guard tr_cut >= 0 && tr_cut <= rest.len else { return h1_fail(s, ProtoError.BadFrame, out); }
    core::airbrake_disarm_header(s.airbrake);
    s.trailer_bytes = tr_end as! u16;
    consumed += tr_end;
    h1_finish_msg(s);
    let ev = HttpEvent.Trailers {
        stream_id: H1_STREAM_ID,
        trailers:  quill_view(s.quill, rest[..tr_cut], ""),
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

fn h1_on_chunk_bytes(
    s:        H1Conn&,
    data:     const u8[:],
    eof:      bool,
    consumed: i64&,
    out:      u8[:],
    now_ns:   u64,
) -> Effect {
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

inline fn h1_on_bytes(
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
    return h1_on_chunk_bytes(s, data, eof, consumed, out, now_ns);
}

// Writes `<name>: <val>\r\n` into `out` at `pos`, validating name tchar and value CTL absence.
// Leaves `pos` unchanged on error.
//
// Example:
//   out = [0; 32], pos = 0, name = "Host", val = "a.local"
//   returns: true, ProtoError.None, pos = 15 ("Host: a.local\r\n")
inline fn h1_write_hdr_line(
    out:  u8[:],
    pos:  i64&,
    name: const u8[:],
    val:  const u8[:],
) -> bool, ProtoError {
    let nl = name.len;
    let vl = val.len;
    guard nl > 0 && !h1_has_bad_field_val_byte(val) else {
        return false, ProtoError.InvalidHeader;
    }
    for b in name {
        guard goose_core::is_tchar(b) else { return false, ProtoError.InvalidHeader; }
    }
    let p = pos;
    let max_part = out.len - p;
    guard p >= 0 && p <= out.len && max_part >= 4 && nl <= max_part - 4 &&
          vl <= max_part - 4 - nl else {
        return false, ProtoError.OutputFull;
    }
    let n_end = p + nl;
    let v_start = n_end + 2;
    let v_end = v_start + vl;
    guard n_end >= p && n_end <= v_start - 2 && v_start <= v_end && v_end <= out.len - 2 else {
        return false, ProtoError.OutputFull;
    }
    out[p..n_end].copy_from(name);
    out[n_end] = ':';
    out[n_end + 1] = ' ';
    if vl > 0 { out[v_start..v_end].copy_from(val); }
    out[v_end] = '\r';
    out[v_end + 1] = '\n';
    pos = v_end + 2;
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
        let close_idx = goose_core::index_of_byte(target, ']');
        guard close_idx > 1 && close_idx < target.len - 2 else { return false; }
        let rest = target[close_idx + 1..];
        guard rest.len >= 2 && rest[0] == ':' else { return false; }
        port_off = target.len - rest.len + 1;
    } else {
        let col = goose_core::index_of_byte(target, ':');
        guard col > 0 && col < target.len - 1 else { return false; }
        port_off = col + 1;
    }
    guard port_off > 0 && port_off < target.len else { return false; }
    var port_val: i64 = 0;
    for b in target[port_off..] {
        guard goose_core::is_ascii_digit(b) else { return false; }
        port_val = port_val * 10 + (b - '0');
        guard port_val <= 65535 else { return false; }
    }
    return port_val > 0;
}

// Appends an auto-generated `Host` header from `:authority` when no explicit `Host` exists.
//
// Example:
//   view has :authority="a.local" and no Host; out = [0; 32], pos = 0
//   returns: true, ProtoError.None, pos = 15 ("Host: a.local\r\n")
inline fn h1_emit_auto_host(
    view:       const QuillView&,
    is_connect: bool,
    t_idx:      i64,
    out:        u8[:],
    pos:        i64&,
) -> bool, ProtoError {
    if (view.known_mask & ((1 as u64) << QUILL_SLOT_HOST)) != 0 { return true, ProtoError.None; }
    let a_idx = if is_connect { t_idx } else { quill_find_id(view, KnownId.Authority) };
    guard a_idx >= 0 && a_idx < view.entries.len else { return false, ProtoError.InvalidHeader; }
    return h1_write_hdr_line(out, pos, "Host", quill_val(view, view.entries[a_idx]));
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
        guard goose_core::is_tchar(b) else { return false, ProtoError.InvalidHeader; }
    }
    let is_connect = goose_core::equal_short(method, "CONNECT");
    let t_idx = quill_find_id(view, if is_connect { KnownId.Authority } else { KnownId.Path });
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
    let ok_h, h_err = h1_emit_auto_host(view, is_connect, t_idx, out, pos);
    guard ok_h else { pos = saved; return false, h_err; }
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
        let parsed, ok_p = goose_core::parse_u64_dec(quill_val(view, view.entries[st_idx]));
        guard ok_p && parsed >= 100 && parsed <= 999 else {
            return 0, false, ProtoError.InvalidHeader;
        }
        code = parsed as! i32;
    }
    guard code >= 100 && code <= 999 else { return 0, false, ProtoError.InvalidHeader; }
    if code == 200 {
        guard h1_write_bytes(out, pos, "HTTP/1.1 200 OK\r\n") else {
            return 0, false, ProtoError.OutputFull;
        }
        return 200, true, ProtoError.None;
    }
    let saved = pos;
    let ok = h1_write_bytes(out, pos, "HTTP/1.1 ") &&
        h1_write_u64_dec(out, pos, code as! u64) &&
        h1_write_bytes(out, pos, " ") &&
        h1_write_bytes(out, pos, h1_reason_phrase(code)) &&
        h1_write_bytes(out, pos, "\r\n");
    guard ok else { pos = saved; return 0, false, ProtoError.OutputFull; }
    return code, true, ProtoError.None;
}

inline fn h1_should_strip_hdr(
    view:      const QuillView&,
    e:         QuillEntry,
    name:      const u8[:],
    conn_mode: u8,
    strip_hop: bool,
) -> bool {
    guard strip_hop else { return false; }
    if (e.flags & QUILL_FLAG_HOP_BY_HOP) != 0 { return true; }
    let is_prot = e.name_id == QUILL_SLOT_HOST || e.name_id == QUILL_SLOT_CL;
    guard conn_mode != H1_CONN_KEEP_ALIVE && !is_prot else { return false; }
    if conn_mode == H1_CONN_ONLY_CLOSE {
        return name.len == 5 && goose_core::eq_ascii_fold(name, "close");
    }
    return h1_has_conn_token(view, name);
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
    let conn_mode = h1_classify_conn_tokens(view, s.strip_hop_by_hop);
    var emitted_cl = false;
    var emitted_te = false;
    for e in view.entries {
        if e.name_id < 6 { continue; }
        if e.name_id == QUILL_SLOT_TE {
            guard !mode.is_connect_req else { return false, false, ProtoError.InvalidHeader; }
            if mode.no_body_st || mode.end_stream { continue; }
        }
        if e.name_id == QUILL_SLOT_CL && (mode.forbid_cl_st || mode.is_connect_req) { continue; }
        let name = quill_name(view, e);
        if name.len == 0 || name[0] == ':' { continue; }
        if h1_should_strip_hdr(view, e, name, conn_mode, s.strip_hop_by_hop) { continue; }
        let ok_h, h_err = h1_write_hdr_line(out, pos, name, quill_val(view, e));
        guard ok_h else { return false, false, h_err; }
        if e.name_id == QUILL_SLOT_CL { emitted_cl = true; }
        if e.name_id == QUILL_SLOT_TE { emitted_te = true; }
    }
    return emitted_cl, emitted_te, ProtoError.None;
}

inline fn h1_mark_strip_bit(strip_lo: u64&, idx: i64) {
    if idx >= 0 && idx < 64 { strip_lo |= (1 as u64) << (idx as u64); }
}

// Marks any dynamic strip bits (custom Connection tokens, conditional CL/TE) into `strip_lo`.
inline fn h1_finalize_coalesce_mask(
    s:         const H1Conn&,
    view:      const QuillView&,
    mode:      const H1SendMode&,
    first_reg: i64,
    n:         i64,
) -> u64 {
    var strip_lo: u64 = if s.strip_hop_by_hop { view.hop_mask_lo } else { 0 };
    let need_te_strip = !s.strip_hop_by_hop && (mode.no_body_st || mode.end_stream) &&
        (view.known_mask & ((1 as u64) << QUILL_SLOT_TE)) != 0;
    let need_cl_strip = mode.forbid_cl_st &&
        (view.known_mask & ((1 as u64) << QUILL_SLOT_CL)) != 0;
    let need_conn_scan = s.strip_hop_by_hop &&
        (view.msg_flags & (QUILL_MSG_CONN_CLOSE | QUILL_MSG_CONN_CUSTOM)) != 0;
    if !need_te_strip && !need_cl_strip && !need_conn_scan { return strip_lo; }
    let has_custom = (view.msg_flags & QUILL_MSG_CONN_CUSTOM) != 0;
    let entries = view.entries;
    guard first_reg >= 0 && first_reg <= n && n <= entries.len else { return strip_lo; }
    for i in first_reg..n {
        let e = entries[i];
        if (strip_lo & ((1 as u64) << (i as u64))) != 0 { continue; }
        if need_te_strip && e.name_id == QUILL_SLOT_TE { h1_mark_strip_bit(strip_lo, i); continue; }
        if need_cl_strip && e.name_id == QUILL_SLOT_CL { h1_mark_strip_bit(strip_lo, i); continue; }
        if need_conn_scan && e.name_id != QUILL_SLOT_HOST && e.name_id != QUILL_SLOT_CL {
            let name = quill_name(view, e);
            let drop = if has_custom {
                h1_has_conn_token(view, name)
            } else {
                name.len == 5 && goose_core::eq_ascii_fold(name, "close")
            };
            if drop { h1_mark_strip_bit(strip_lo, i); }
        }
    }
    return strip_lo;
}

// Coalesces maximal contiguous kept header runs from `view.wire` into `out` via bitmask CTZ,
// replacing per-header formatting and validation re-scans with 1-2 bulk slice copies.
//
// Example:
//   view has 9 H1 headers with only Connection (bit 10) stripped -> 1 bulk copy_from of wire[0..298]
checkfree inline fn h1_coalesce_wire_spans(
    view:               const QuillView&,
    first_reg:          i64,
    n:                  i64,
    strip_lo:           u64,
    include_start_line: bool,
    out:                u8[:],
    pos:                i64&,
) -> bool {
    guard first_reg >= 0 && first_reg <= n && n <= 64 && n <= view.entries.len else { return false; }
    let wlen = view.wire.len;
    let valid_mask: u64 = if n == 64 {
        0xFFFFFFFFFFFFFFFF
    } else {
        ((1 as u64) << (n as u64)) - 1
    };
    let eff_strip = strip_lo & valid_mask;
    if first_reg == n {
        if include_start_line && wlen > 0 { return h1_write_bytes(out, pos, view.wire); }
        return true;
    }
    var cur_idx = first_reg;
    var run_start: i64 = if include_start_line {
        0
    } else {
        view.entries[first_reg].name_off
    };
    while cur_idx >= 0 && cur_idx < n {
        let sbits = eff_strip & (0xFFFFFFFFFFFFFFFF << (cur_idx as u64));
        if sbits == 0 {
            guard run_start >= 0 && run_start <= wlen else { return false; }
            return h1_write_bytes(out, pos, view.wire[run_start..wlen]);
        }
        let stop_idx = ctz(sbits);
        guard stop_idx >= 0 && stop_idx >= cur_idx && stop_idx < n else { return false; }
        let stop_off: i64 = view.entries[stop_idx].name_off;
        guard run_start >= 0 && run_start <= stop_off && stop_off <= wlen else { return false; }
        if stop_off > run_start {
            guard h1_write_bytes(out, pos, view.wire[run_start..stop_off]) else { return false; }
        }
        let keep_bits = (~eff_strip) >> (stop_idx as u64);
        let skip_cnt = if keep_bits == 0 { n - stop_idx } else { ctz(keep_bits) };
        let next_idx = stop_idx + skip_cnt;
        cur_idx = next_idx;
        if next_idx >= 0 && next_idx < n {
            run_start = view.entries[next_idx].name_off;
        }
    }
    return true;
}

struct H1SendPlan {
    mode:       H1SendMode = H1SendMode { .. },
    status:     i32        = 0,
    emitted_cl: bool       = false,
    emitted_te: bool       = false,
}

// Fast-path H1 -> H1 forwarding: coalesces start-line + untouched headers directly from RX wire.
//
// Example:
//   view has 9 H1 wire headers + Connection: keep-alive; pos = 0 -> fast_used = true, pos = 298
fn h1_try_send_coalesced(
    s:          H1Conn&,
    view:       const QuillView&,
    end_stream: bool,
    out:        u8[:],
    pos:        i64&,
) -> H1SendPlan, bool, ProtoError {
    var plan = H1SendPlan { .. };
    let n = view.entries.len;
    let is_h1_wire = (view.msg_flags & QUILL_MSG_H1_WIRE) != 0 &&
        (view.msg_flags & QUILL_MSG_IS_TRAILER) == 0 &&
        n <= 64 && view.wire.len > 0;
    guard is_h1_wire else { return plan, false, ProtoError.None; }
    let is_connect_req = s.role == Role.Client && (view.msg_flags & QUILL_MSG_METHOD_CONNECT) != 0;
    guard !is_connect_req else { return plan, false, ProtoError.None; }

    var first_reg: i64 = 0;
    var inc_start = false;
    if s.role == Role.Client {
        guard (view.known_mask & ((1 as u64) << QUILL_SLOT_HOST)) != 0 && n >= 3 else {
            return plan, false, ProtoError.None;
        }
        first_reg = 2;
        if (view.msg_flags & QUILL_MSG_H1_VER11) != 0 {
            inc_start = true;
        } else {
            let ok_s, s_err = h1_encode_req_start(view, out, pos);
            guard ok_s else { return plan, true, s_err; }
        }
        s.active_req_head = (view.msg_flags & QUILL_MSG_METHOD_HEAD) != 0;
        s.active_req_connect = false;
    } else {
        let st, ok_s, s_err = h1_encode_resp_start(view, out, pos);
        guard ok_s else { return plan, true, s_err; }
        plan.status = st;
    }

    let status = plan.status;
    let connect_tunnel_resp = s.role == Role.Server && s.active_req_connect &&
        status >= 200 && status < 300;
    let no_body_st = s.role == Role.Server &&
        ((status >= 100 && status <= 199) || status == 204 || status == 304 || connect_tunnel_resp);
    let forbid_cl_st = s.role == Role.Server &&
        ((status >= 100 && status <= 199) || status == 204 || connect_tunnel_resp);
    plan.mode = H1SendMode {
        no_body_st:     no_body_st,
        forbid_cl_st:   forbid_cl_st,
        is_connect_req: false,
        end_stream:     end_stream,
    };
    let strip_lo = h1_finalize_coalesce_mask(s, view, plan.mode, first_reg, n);
    guard h1_coalesce_wire_spans(view, first_reg, n, strip_lo, inc_start, out, pos) else {
        return plan, true, ProtoError.OutputFull;
    }
    plan.emitted_cl = (view.known_mask & ((1 as u64) << QUILL_SLOT_CL)) != 0 && !forbid_cl_st;
    plan.emitted_te = !s.strip_hop_by_hop && !no_body_st && !end_stream &&
        (view.known_mask & ((1 as u64) << QUILL_SLOT_TE)) != 0;
    return plan, true, ProtoError.None;
}

// Finalizes outbound H1 head framing (auto CL/TE + final CRLF) and returns Effect.Send.
//
// Example:
//   plan = { emitted_cl: false, mode.end_stream: true }, pos = 298 -> Effect.Send(out[..300])
fn h1_finish_send_head(
    s:    H1Conn&,
    view: const QuillView&,
    plan: const H1SendPlan&,
    out:  u8[:],
    pos:  i64&,
) -> Effect {
    let no_body_st = plan.mode.no_body_st;
    let is_connect_req = plan.mode.is_connect_req;
    var next_chunked = false;
    var next_rem: i64 = -1;
    if !no_body_st && !is_connect_req && view.cl_val >= 0 {
        let cl_ok = plan.emitted_cl || (h1_write_bytes(out, pos, "Content-Length: ") &&
            h1_write_u64_dec(out, pos, view.cl_val as! u64) && h1_write_bytes(out, pos, "\r\n"));
        guard cl_ok else { return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 }; }
        next_rem = view.cl_val;
    } else if !no_body_st && !is_connect_req && !plan.mode.end_stream {
        let te_ok = plan.emitted_te || h1_write_bytes(out, pos, "Transfer-Encoding: chunked\r\n");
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
    if s.role == Role.Server && plan.status >= 200 { s.active_req_connect = false; }
    let p = pos;
    guard p >= 0 && p <= out.len else {
        return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
    }
    return Effect.Send { data: out[..p] };
}

fn h1_on_send_head_slow(
    s:          H1Conn&,
    view:       const QuillView&,
    end_stream: bool,
    out:        u8[:],
) -> Effect {
    var pos: i64 = 0;
    let f_plan, fast_used, f_err = h1_try_send_coalesced(s, view, end_stream, out, pos);
    if fast_used {
        guard f_err == ProtoError.None else { return Effect.Close { err: f_err, wire_code: 0 }; }
        return h1_finish_send_head(s, view, f_plan, out, pos);
    }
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
    let plan = H1SendPlan {
        mode:       mode,
        status:     status,
        emitted_cl: emitted_cl,
        emitted_te: emitted_te,
    };
    return h1_finish_send_head(s, view, plan, out, pos);
}

const H1_FAST_REQ_MASK: u16 = QUILL_MSG_H1_WIRE | QUILL_MSG_H1_VER11 | QUILL_MSG_IS_TRAILER |
    QUILL_MSG_METHOD_CONNECT | QUILL_MSG_TE_CHUNKED | QUILL_MSG_CONN_CLOSE | QUILL_MSG_CONN_CUSTOM;
const H1_FAST_REQ_EXPECT: u16 = QUILL_MSG_H1_WIRE | QUILL_MSG_H1_VER11;

inline fn h1_on_send_head(s: H1Conn&, view: const QuillView&, end_stream: bool, out: u8[:]) -> Effect {
    guard !(view.cl_val >= 0 && (view.msg_flags & QUILL_MSG_TE_CHUNKED) != 0) else {
        return Effect.Close { err: ProtoError.SmuggleClTe, wire_code: 0 };
    }
    let n = view.entries.len;
    let fast_req = s.role == Role.Client &&
        (view.msg_flags & H1_FAST_REQ_MASK) == H1_FAST_REQ_EXPECT &&
        view.cl_val < 0 && end_stream && n >= 3 && n <= 64 &&
        (view.known_mask & ((1 as u64) << QUILL_SLOT_HOST)) != 0 && view.wire.len > 0;
    if fast_req {
        var pos: i64 = 0;
        let strip_lo = if s.strip_hop_by_hop { view.hop_mask_lo } else { 0 };
        guard h1_coalesce_wire_spans(view, 2, n, strip_lo, true, out, pos) &&
              h1_write_bytes(out, pos, "\r\n") else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
        }
        s.active_req_head = (view.msg_flags & QUILL_MSG_METHOD_HEAD) != 0;
        s.active_req_connect = false;
        s.tx_chunked = false;
        s.tx_body_rem = -1;
        let p = pos;
        guard p >= 0 && p <= out.len else {
            return Effect.Close { err: ProtoError.OutputFull, wire_code: 0 };
        }
        return Effect.Send { data: out[..p] };
    }
    return h1_on_send_head_slow(s, view, end_stream, out);
}

fn h1_on_send_data(s: H1Conn&, data: const u8[:], end_stream: bool, out: u8[:]) -> Effect {
    if s.tx_chunked {
        var pos: i64 = 0;
        if data.len > 0 {
            var hex_buf: u8[..24] = [];
            goose_core::format_u64_hex(data.len as! u64, hex_buf, false);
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
// Unlike `h2_step`: `Input.Flush` returns `NeedBytes { min_bytes: 0 }` (after any `pending_close`),
// `Input.ResetStream` closes immediately with `PeerClosed`, and `Input.GoAway` disables keep-alive
// (closing immediately only when idle in `StartLine` or `Done`).
//
// Example:
//   input = Input.Bytes { data: "GET / HTTP/1.1\r\nHost: a\r\n\r\n", eof: false }
//   returns: Effect.Deliver { ev: HttpEvent.Headers { ... } }, consumed = 27
inline fn h1_step(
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
        SendDataHeader _ => { return Effect.Close { err: ProtoError.ProtocolError, wire_code: 0 }; },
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

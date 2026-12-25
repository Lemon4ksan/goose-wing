// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Fast Zero-Copy HTTP/1.1 Codec & Batch Handler (RFC 9112) ===
//
// Module map:
//   wire bytes   -> parse_fast_request (single-pass + optional 256 B H1FieldsMemo)
//                -> H1Req (96 B borrowed view, zero HeaderSlice[..64], zero HeaderMap)
//   H1DateCache  -> fast_update_date (RFC 9110 IMF-fixdate cached 1/sec, zero globals)
//   H1Reply      -> fast_reply_static / fast_reply_{begin,header,end} (64 B, direct to TX)
//   batch driver -> fast_serve_batch / on_conn_data (contract for h1/event_loop.goose)
//
// Usage:
//   var ctx = wing_h1::init_fast_ctx(my_handler, "Server: wing\r\n", 0);
//   let consumed, tx_len, should_close, need_more_tx =
//       wing_h1::on_conn_data(ctx, rx, tx, now_sec);

namespace wing_h1;

import std;
import core.bytes.case;
import core.bytes.trim;
import core.bytes.search;
import core.bytes.split;
import core.bytes.format;
import core.math.arithmetic;
import core.math.bits;
import core.url.ip;
import .wire;

namespace core = wing_core;

// Bounded per-worker header-block memo capacity (exact byte match, framing-free only).
const H1_MEMO_CAP: i64 = 256;

// Method identifiers stored inside H1Req.method_id for single-cycle dispatch.
const H1_METH_OTHER:   u8 = 0;
const H1_METH_GET:     u8 = 1;
const H1_METH_HEAD:    u8 = 2;
const H1_METH_POST:    u8 = 3;
const H1_METH_PUT:     u8 = 4;
const H1_METH_DELETE:  u8 = 5;
const H1_METH_OPTIONS: u8 = 6;
const H1_METH_PATCH:   u8 = 7;
const H1_METH_CONNECT: u8 = 8;

// Reply flag bitmask stored on H1Reply.flags.
const H1_REP_CLOSE:    u16 = 1 << 0;
const H1_REP_HEAD:     u16 = 1 << 1;
const H1_REP_EMIT_KA:  u16 = 1 << 2;
const H1_REP_FAILED:   u16 = 1 << 3;
const H1_REP_OVERFLOW: u16 = 1 << 4;
const H1_REP_SPILLED:  u16 = 1 << 5;
const H1_REP_NO_SPILL: u16 = 1 << 6;
const H1_MAX_SPILL_TX: i64 = 16777216;

// Little-endian wire constants for single-compare method/version/CRLF checks.
const H1_GET_SP_LE: u32 = 0x20544547;         // "GET "
const H1_VER_11_LE: u64 = 0x312E312F50545448; // "HTTP/1.1"
const H1_VER_10_LE: u64 = 0x302E312F50545448; // "HTTP/1.0"
const H1_CRLF_LE:   u16 = 0x0A0D;             // "\r\n"

// Request-target origin-form character classes: 0=invalid/SP, 1=plain, 2='%', 3='?'.
// Rejects CTL, SP, '#', '\\', DEL, and non-ASCII bytes in one table lookup.
const TARGET_CHAR_CLS: const u8[256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 0, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

// RFC 9110 Section 5.5 field-value byte table: permits HTAB, SP, VCHAR, obs-text (0x80..0xFF).
const FIELD_VAL_OK: const bool[256] = [
    false, false, false, false, false, false, false, false, false, true, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, false,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
];

const HTTP_DAYS: const u8[3][7] = [
    ['S', 'u', 'n'], ['M', 'o', 'n'], ['T', 'u', 'e'], ['W', 'e', 'd'],
    ['T', 'h', 'u'], ['F', 'r', 'i'], ['S', 'a', 't'],
];

const HTTP_MONTHS: const u8[3][12] = [
    ['J', 'a', 'n'], ['F', 'e', 'b'], ['M', 'a', 'r'], ['A', 'p', 'r'],
    ['M', 'a', 'y'], ['J', 'u', 'n'], ['J', 'u', 'l'], ['A', 'u', 'g'],
    ['S', 'e', 'p'], ['O', 'c', 't'], ['N', 'o', 'v'], ['D', 'e', 'c'],
];

// 96-byte zero-copy HTTP/1.1 request view. Borrows directly from caller wire slice.
struct H1Req {
    method:         const u8[:] = "",
    path:           const u8[:] = "",
    query:          const u8[:] = "",
    headers_raw:    const u8[:] = "",
    body:           const u8[:] = "",
    content_length: i64         = 0,
    flags:          u16         = 0,
    host_off:       u16         = 0,
    host_len:       u16         = 0,
    host_override:  const u8[:] = "",
    method_id:      u8          = H1_METH_OTHER,
    hdr_count:      u8          = 0,
}

// 64-byte direct-to-TX HTTP/1.1 reply writer. Rolls back `pos` to `start` on failure.
// `common_200` holds pre-joined `"HTTP/1.1 200 OK\r\n" + server_hdr + date_hdr` for 1-copy writes.
struct H1Reply {
    tx:           u8[:],
    common_200:   const u8[:] = "",
    server_extra: const u8[:] = "",
    start:        u32         = 0,
    pos:          u32         = 0,
    status:       u16         = 200,
    flags:        u16         = 0,
    reserved:     u32         = 0,
    spill:        u8[>..]     = [],
}

const H1_OK200_LINE: const u8[17] = [
    'H', 'T', 'T', 'P', '/', '1', '.', '1', ' ', '2', '0', '0', ' ', 'O', 'K', '\r', '\n',
];
const H1_CT_TEXT_CL: const u8[42] = [
    'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'T', 'y', 'p', 'e', ':', ' ',
    't', 'e', 'x', 't', '/', 'p', 'l', 'a', 'i', 'n', '\r', '\n',
    'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ',
];
const H1_CT_JSON_CL: const u8[48] = [
    'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'T', 'y', 'p', 'e', ':', ' ',
    'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/', 'j', 's', 'o', 'n', '\r', '\n',
    'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ',
];
const H1_COMMON_MAX_SRV: i64 = 74;

// Per-worker RFC 9110 Section 5.6.7 IMF-fixdate + common 200 OK header cache (zero globals).
struct H1DateCache {
    last_sec:   i64     = -1,
    srv_len:    i64     = 0,
    common_len: i64     = 0,
    common_200: u8[128] = [0; 128],
}

// Per-worker bounded 256 B memo for framing-free validated header blocks.
// Defense(MemoSmuggle): Never stores CL or TE blocks; matches exact bytes plus trailing CRLF;
//   always re-parses the request line and re-checks HTTP/1.1 Host and max_head_bytes.
struct H1FieldsMemo {
    buf:       u8[256] = [0; 256],
    len:       u16     = 0,
    flags:     u16     = 0,
    host_off:  u16     = 0,
    host_len:  u16     = 0,
    hdr_count: u8      = 0,
    enabled:   bool    = false,
    valid:     bool    = false,
}

// Per-worker execution context owned by one event-loop thread (zero shared mutable state).
struct H1FastCtx<Handler> {
    handler:         Handler,
    date:            H1DateCache  = H1DateCache { .. },
    memo:            H1FieldsMemo = H1FieldsMemo { .. },
    server_hdr:      const u8[:]  = "",
    max_head_bytes:  i64          = MAX_H1_HEAD_BYTES,
    max_body_bytes:  i64          = MAX_H1_BODY_BYTES,
    emit_keep_alive: bool         = false,
    pending_step:    i64          = 0,
    pending_close:   bool         = false,
    pending_reply:   u8[>..]      = [],
}

// Fast context option bitmask (`H1FastCtx` / `init_fast_ctx`).
const H1_CTX_MEMO:            u32 = 1 << 0;
const H1_CTX_EMIT_KEEP_ALIVE: u32 = 1 << 1;

// Initializes a per-worker `H1FastCtx`. Rejects invalid `server_hdr` containing bare CR/LF or CTL.
fn init_fast_ctx<Handler>(
    handler:    Handler,
    server_hdr: const u8[:] = "",
    opts:       u32         = 0,
) -> H1FastCtx<Handler> {
    let srv_valid = server_hdr.len >= 9 &&
        core::starts_with_fold(server_hdr, "server:") &&
        server_hdr[server_hdr.len - 2] == '\r' &&
        server_hdr[server_hdr.len - 1] == '\n' &&
        is_valid_field_value(server_hdr[7..server_hdr.len - 2]);
    let safe_srv = if srv_valid { server_hdr } else { server_hdr[..0] };
    var date = H1DateCache { .. };
    date.common_200[..17].copy_from(H1_OK200_LINE[..]);
    let in_common = safe_srv.len > 0 && safe_srv.len <= H1_COMMON_MAX_SRV;
    if in_common {
        let srv_end = 17 + safe_srv.len;
        if srv_end >= 17 && srv_end <= date.common_200.len {
            date.common_200[17..srv_end].copy_from(safe_srv);
            date.srv_len = safe_srv.len;
        }
    }
    date.common_len = 17 + date.srv_len + 37;
    let extra_srv = if in_common { server_hdr[..0] } else { safe_srv };
    var memo = H1FieldsMemo { .. };
    memo.enabled = (opts & H1_CTX_MEMO) != 0;
    return H1FastCtx<Handler> {
        handler:         handler,
        date:            date,
        memo:            memo,
        server_hdr:      extra_srv,
        emit_keep_alive: (opts & H1_CTX_EMIT_KEEP_ALIVE) != 0,
        ..
    };
}

// ---- RFC 9110 Date Cache (Zero Libc Mutex, Zero Globals) --------------------

inline fn write_two_digits(dst: u8[:], off: i64, val: i64) {
    guard off >= 0 && off + 1 < dst.len && val >= 0 && val < 100 else { return; }
    dst[off] = ('0' + (val / 10)) as! u8;
    dst[off + 1] = ('0' + (val % 10)) as! u8;
}

inline fn refresh_common_200_cache(cache: H1DateCache&, unix_sec: i64) {
    let sec = if unix_sec >= 0 { unix_sec } else { 0 };
    if cache.common_len == 0 {
        cache.common_200[..17].copy_from(H1_OK200_LINE[..]);
        cache.srv_len = 0;
        cache.common_len = 54;
    }
    if cache.last_sec == sec { return; }
    let days = sec / 86400;
    let rem = sec % 86400;
    let dow = (days + 4) % 7;
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = max<i64>(0, min<i64>(9999, if month <= 2 { y + 1 } else { y }));
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let date_off = 17 + cache.srv_len;
    let date_end = date_off + 37;
    guard dow >= 0 && dow < 7 && month >= 1 && month <= 12 &&
          date_off >= 17 && date_off <= date_end && date_end <= cache.common_200.len else {
        return;
    }
    let d = cache.common_200[date_off..date_end];
    guard d.len == 37 else { return; }
    d[..6].copy_from("Date: ");
    d[6..9].copy_from(HTTP_DAYS[dow][..]);
    d[9] = ',';
    d[10] = ' ';
    write_two_digits(d, 11, day);
    d[13] = ' ';
    d[14..17].copy_from(HTTP_MONTHS[month - 1][..]);
    d[17] = ' ';
    write_two_digits(d, 18, year / 100);
    write_two_digits(d, 20, year % 100);
    d[22] = ' ';
    write_two_digits(d, 23, hour);
    d[25] = ':';
    write_two_digits(d, 26, minute);
    d[28] = ':';
    write_two_digits(d, 29, second);
    d[31..37].copy_from(" GMT\r\n");
    cache.last_sec = sec;
}

// Updates `cache` at most once per Unix second and returns `"Date: <IMF-fixdate>\r\n"` (37 B).
fn fast_update_date(cache: H1DateCache&, unix_sec: i64) -> const u8[:] {
    refresh_common_200_cache(cache, unix_sec);
    let date_off = 17 + cache.srv_len;
    let date_end = date_off + 37;
    guard date_off >= 17 && date_off <= date_end && date_end <= cache.common_200.len else {
        return "";
    }
    return cache.common_200[date_off..date_end];
}

// Updates `cache` at most once per Unix second and returns `"HTTP/1.1 200 OK\r\n" + server + date`.
inline fn fast_update_common_200(cache: H1DateCache&, unix_sec: i64) -> const u8[:] {
    refresh_common_200_cache(cache, unix_sec);
    let total = cache.common_len;
    guard total >= 54 && total <= cache.common_200.len else { return ""; }
    return cache.common_200[..total];
}

// ---- Fast Single-Pass Strict RFC 9112 Parser --------------------------------

inline fn classify_method(m: const u8[:]) -> u8 {
    if m == "GET" { return H1_METH_GET; }
    if m == "POST" { return H1_METH_POST; }
    if m == "HEAD" { return H1_METH_HEAD; }
    if m == "PUT" { return H1_METH_PUT; }
    if m == "DELETE" { return H1_METH_DELETE; }
    if m == "PATCH" { return H1_METH_PATCH; }
    if m == "OPTIONS" { return H1_METH_OPTIONS; }
    if m == "CONNECT" { return H1_METH_CONNECT; }
    return H1_METH_OTHER;
}

inline fn fast_incomplete_or_431(wire_len: i64, max_head: i64) -> ParseStatus {
    return if wire_len >= max_head { ParseStatus.HeadersTooLarge } else { ParseStatus.Incomplete };
}

// Validates a `%XX` percent-escape starting at `wire[i] == '%'` (RFC 3986 Section 2.1).
//
// Example:
//   wire = "/%2F", i = 1, max_head = 8192
//   returns: ParseStatus.Complete
inline fn validate_pct_escape(wire: const u8[:], i: i64, max_head: i64) -> ParseStatus {
    guard i >= 0 && i + 1 < wire.len else { return fast_incomplete_or_431(wire.len, max_head); }
    guard core::is_ascii_hexdigit(wire[i + 1]) else { return ParseStatus.BadRequest; }
    guard i + 2 < wire.len else { return fast_incomplete_or_431(wire.len, max_head); }
    guard core::is_ascii_hexdigit(wire[i + 2]) else { return ParseStatus.BadRequest; }
    return ParseStatus.Complete;
}

// Scans and validates an origin-form request target (`/...`) in one pass.
// Records the first `?` split index in `q_pos`; returns `(target_end, status)`.
//
// Example:
//   wire = "GET /api/v1/users/42?a=1 HTTP/1.1\r\n", start = 4, max_head = 8192
//   returns: 24, q_pos = 20, ParseStatus.Complete
fn scan_origin_target(
    wire:     const u8[:],
    start:    i64,
    max_head: i64,
    q_pos:    i64&,
) -> i64, ParseStatus {
    let limit = min(wire.len, max_head);
    var i = start;
    q_pos = -1;
    while i >= 0 && i < limit {
        let b = wire[i];
        let cls = TARGET_CHAR_CLS[b];
        if cls == 1 {
            i += 1;
            continue;
        }
        if cls == 3 {
            if q_pos < 0 { q_pos = i; }
            i += 1;
            continue;
        }
        if cls == 2 {
            let p_st = validate_pct_escape(wire, i, max_head);
            guard p_st == ParseStatus.Complete else { return 0, p_st; }
            i += 3;
            continue;
        }
        if b == ' ' { return i, ParseStatus.Complete; }
        return 0, ParseStatus.BadRequest;
    }
    return 0, fast_incomplete_or_431(wire.len, max_head);
}

inline fn fast_extract_abs_pq(target: const u8[:], req: H1Req&) {
    let sl_off = if core::starts_with_fold(target, "https://") { 8 } else { 7 };
    guard sl_off >= 0 && sl_off <= target.len else { return; }
    let rest = target[sl_off..];
    let sl = core::index_of_byte(rest, '/');
    let qm = core::index_of_byte(rest, '?');
    var auth_end = rest.len;
    if sl >= 0 && sl < auth_end { auth_end = sl; }
    if qm >= 0 && qm < auth_end { auth_end = qm; }
    if auth_end > 0 && auth_end <= rest.len { req.host_override = rest[..auth_end]; }
    if sl >= 0 && sl < rest.len && (qm < 0 || sl < qm) {
        let p, q, _ = core::split_once_byte(rest[sl..], '?');
        req.path = p;
        req.query = q;
        return;
    }
    req.path = "/";
    let q_off = core::add_sat_i64(qm, 1);
    req.query = if qm >= 0 && q_off >= 0 && q_off <= rest.len { rest[q_off..] } else { "" };
}

// Scans and validates a non-origin request target (absolute-form, authority-form, or `*`).
//
// Example:
//   wire = "GET http://ex.test/items?x=1 HTTP/1.1\r\n", start = 4, max_head = 8192
//   returns: 28, ParseStatus.Complete (req.path = "/items", req.query = "x=1")
fn scan_non_origin_target(
    wire:     const u8[:],
    start:    i64,
    max_head: i64,
    req:      H1Req&,
) -> i64, ParseStatus {
    let limit = min(wire.len, max_head);
    var i = start;
    while i >= 0 && i < limit && wire[i] != ' ' {
        let b = wire[i];
        guard b >= 0x21 && b <= 0x7E && b != '#' && b != '\\' else {
            return 0, ParseStatus.BadRequest;
        }
        i += 1;
    }
    guard i < limit else { return 0, fast_incomplete_or_431(wire.len, max_head); }
    let target = wire[start..i];
    guard is_valid_request_target(target, req.method) else { return 0, ParseStatus.BadRequest; }
    if req.method_id == H1_METH_CONNECT || (target.len == 1 && target[0] == '*') {
        req.path = target;
        req.query = "";
    } else {
        fast_extract_abs_pq(target, req);
    }
    return i, ParseStatus.Complete;
}

inline fn check_partial_http_ver(tail: const u8[:]) -> ParseStatus {
    let pat = "HTTP/1.1\r\n";
    for b, k in tail {
        if k == 7 {
            guard b == '0' || b == '1' else { return ParseStatus.BadRequest; }
        } else if k < pat.len {
            guard b == pat[k] else { return ParseStatus.BadRequest; }
        } else {
            return ParseStatus.BadRequest;
        }
    }
    return ParseStatus.Incomplete;
}

// Validates `HTTP/1.x\r\n` starting at `wire[v_start]` and records `H1_FLAG_HTTP10` if 1.0.
//
// Example:
//   wire = "GET / HTTP/1.1\r\nHost: x\r\n\r\n", v_start = 6, max_head = 8192
//   returns: 16, ParseStatus.Complete
inline fn fast_parse_http_ver_crlf(
    wire:     const u8[:],
    v_start:  i64,
    max_head: i64,
    req:      H1Req&,
) -> i64, ParseStatus {
    guard v_start >= 0 && v_start <= wire.len else {
        return 0, fast_incomplete_or_431(wire.len, max_head);
    }
    if wire.len - v_start < 10 {
        let p_st = check_partial_http_ver(wire[v_start..]);
        if p_st == ParseStatus.BadRequest { return 0, ParseStatus.BadRequest; }
        return 0, fast_incomplete_or_431(wire.len, max_head);
    }
    let vw = core::read_le_u64(wire, v_start);
    if vw == H1_VER_10_LE {
        req.flags = req.flags | H1_FLAG_HTTP10;
    } else if vw != H1_VER_11_LE {
        return 0, ParseStatus.BadRequest;
    }
    guard core::read_le_u16(wire, v_start + 8) == H1_CRLF_LE else {
        return 0, ParseStatus.BadRequest;
    }
    let hdr_start = v_start + 10;
    guard hdr_start <= max_head else { return 0, ParseStatus.HeadersTooLarge; }
    return hdr_start, ParseStatus.Complete;
}

// Parses `METHOD SP target SP HTTP/1.x\r\n` directly from `wire`, populating `req`.
//
// Example:
//   wire = "GET /plaintext HTTP/1.1\r\nHost: x\r\n\r\n", max_head = 8192
//   returns: 25, ParseStatus.Complete
fn fast_parse_req_line(wire: const u8[:], max_head: i64, req: H1Req&) -> i64, ParseStatus {
    let limit = min(wire.len, max_head);
    var sp1: i64 = 0;
    if limit >= 4 && core::read_le_u32(wire, 0) == H1_GET_SP_LE {
        req.method = wire[..3];
        req.method_id = H1_METH_GET;
        sp1 = 3;
    } else {
        while sp1 >= 0 && sp1 < limit && core::is_tchar(wire[sp1]) { sp1 += 1; }
        guard sp1 < limit else { return 0, fast_incomplete_or_431(wire.len, max_head); }
        guard sp1 > 0 && wire[sp1] == ' ' else { return 0, ParseStatus.BadRequest; }
        req.method = wire[..sp1];
        req.method_id = classify_method(req.method);
    }

    let t_start = sp1 + 1;
    guard t_start < limit else { return 0, fast_incomplete_or_431(wire.len, max_head); }
    var t_end: i64 = 0;
    if wire[t_start] == '/' && req.method_id != H1_METH_CONNECT {
        var q_pos: i64 = -1;
        let end_i, st_t = scan_origin_target(wire, t_start + 1, max_head, q_pos);
        guard st_t == ParseStatus.Complete else { return 0, st_t; }
        t_end = end_i;
        let p_end = if q_pos >= 0 && q_pos <= t_end { q_pos } else { t_end };
        guard t_start <= p_end && p_end <= t_end && t_end <= wire.len else {
            return 0, ParseStatus.BadRequest;
        }
        req.path = wire[t_start..p_end];
        let q_start = q_pos + 1;
        req.query = if q_pos >= 0 && q_start > 0 && q_start <= t_end && t_end <= wire.len {
            wire[q_start..t_end]
        } else {
            ""
        };
    } else {
        let end_i, st_t = scan_non_origin_target(wire, t_start, max_head, req);
        guard st_t == ParseStatus.Complete else { return 0, st_t; }
        t_end = end_i;
    }
    return fast_parse_http_ver_crlf(wire, t_end + 1, max_head, req);
}

inline fn fast_apply_host(
    hdr_start: i64,
    val_start: i64,
    val:       const u8[:],
    req:       H1Req&,
) -> ParseStatus {
    guard (req.flags & H1_FLAG_HAS_HOST) == 0 && core::is_valid_http_host_header(val) else {
        return ParseStatus.BadRequest;
    }
    let h_off = val_start - hdr_start;
    guard h_off >= 0 && h_off <= 65535 && val.len <= 65535 else {
        return ParseStatus.HeadersTooLarge;
    }
    req.flags = req.flags | H1_FLAG_HAS_HOST;
    req.host_off = h_off as u16;
    req.host_len = val.len as u16;
    return ParseStatus.Complete;
}

inline fn fast_apply_framing(
    name:           const u8[:],
    hdr_start:      i64,
    val_start:      i64,
    val:            const u8[:],
    max_body_bytes: i64,
    req:            H1Req&,
) -> ParseStatus {
    let nlen = name.len;
    guard nlen > 0 else { return ParseStatus.BadRequest; }
    let first = name[0] | 0x20;
    if nlen == 4 && first == 'h' && core::eq_ascii_fold(name, "host") {
        return fast_apply_host(hdr_start, val_start, val, req);
    }
    if nlen == 10 && first == 'c' && core::eq_ascii_fold(name, "connection") {
        if header_value_has_token(val, "close") { req.flags = req.flags | H1_FLAG_CONN_CLOSE; }
        if header_value_has_token(val, "keep-alive") {
            req.flags = req.flags | H1_FLAG_CONN_KEEP_ALIVE;
        }
        return ParseStatus.Complete;
    }
    if nlen == 14 && first == 'c' && core::eq_ascii_fold(name, "content-length") {
        return apply_content_length_header(val, req.flags, req.content_length, max_body_bytes);
    }
    if nlen == 17 && first == 't' && core::eq_ascii_fold(name, "transfer-encoding") {
        return apply_transfer_encoding_header(val, req.flags);
    }
    return ParseStatus.Complete;
}

// Scans one strict CRLF-terminated header line at `wire[pos..]`, advancing `pos` past CRLF.
//
// Example:
//   wire = "Host: ex.test\r\n\r\n", hdr_start = 0, pos = 0, max_head = 8192, max_body_bytes = 1024
//   returns: ParseStatus.Complete (pos = 15)
fn scan_one_fast_header(
    wire:           const u8[:],
    hdr_start:      i64,
    pos:            i64&,
    max_head:       i64,
    max_body_bytes: i64,
    req:            H1Req&,
) -> ParseStatus {
    let limit = min(wire.len, max_head);
    let name_start = pos;
    var p = pos;
    guard name_start >= 0 && limit >= 0 && limit <= wire.len else {
        return ParseStatus.BadRequest;
    }
    while p >= name_start && p < limit && core::is_tchar(wire[p]) { p += 1; }
    guard p < limit else { return fast_incomplete_or_431(wire.len, max_head); }
    guard p > name_start && wire[p] == ':' else { return ParseStatus.BadRequest; }
    let name = wire[name_start..p];
    p += 1;
    while p >= 0 && p < limit && core::is_lws(wire[p]) { p += 1; }
    let val_start = p;
    while p >= val_start && p < limit && FIELD_VAL_OK[wire[p]] { p += 1; }
    guard p < limit else { return fast_incomplete_or_431(wire.len, max_head); }
    guard wire[p] == '\r' else { return ParseStatus.BadRequest; }
    guard p + 1 < wire.len else { return fast_incomplete_or_431(wire.len, max_head); }
    guard wire[p + 1] == '\n' else { return ParseStatus.BadRequest; }
    guard val_start <= p && p <= wire.len else { return ParseStatus.BadRequest; }
    let trimmed_val = core::trim_lws_end(wire[val_start..p]);
    let st = fast_apply_framing(
        name, hdr_start, val_start, trimmed_val, max_body_bytes, req,
    );
    guard st == ParseStatus.Complete else { return st; }
    pos = p + 2;
    return ParseStatus.Complete;
}

inline fn try_match_fields_memo(
    wire:      const u8[:],
    hdr_start: i64,
    max_head:  i64,
    memo:      const H1FieldsMemo&,
    req:       H1Req&,
) -> i64 {
    guard memo.enabled && memo.valid && memo.len > 0 else { return -1; }
    let mlen = memo.len as i64;
    guard hdr_start >= 0 && hdr_start <= wire.len - 2 else { return -1; }
    guard mlen <= wire.len - hdr_start - 2 else { return -1; }
    let hdr_end = hdr_start + mlen;
    let body_start = hdr_end + 2;
    guard body_start <= max_head && hdr_start <= hdr_end && hdr_end <= wire.len - 2 &&
          mlen <= memo.buf.len else {
        return -1;
    }
    guard wire[hdr_end] == '\r' && wire[hdr_end + 1] == '\n' else { return -1; }
    guard wire[hdr_start..hdr_end] == memo.buf[..mlen] else { return -1; }
    let eff_flags = req.flags | memo.flags;
    // RFC 9112 Section 3.2: Re-verify HTTP/1.1 Host requirement even on memo hit.
    guard (eff_flags & H1_FLAG_HTTP10) != 0 || (eff_flags & H1_FLAG_HAS_HOST) != 0 else {
        return -1;
    }
    req.headers_raw = wire[hdr_start..hdr_end];
    req.flags = eff_flags;
    req.host_off = memo.host_off;
    req.host_len = memo.host_len;
    req.hdr_count = memo.hdr_count;
    return body_start;
}

inline fn store_fields_memo(memo: H1FieldsMemo&, req: const H1Req&) {
    guard memo.enabled else { return; }
    guard (req.flags & (H1_FLAG_HAS_CL | H1_FLAG_HAS_TE)) == 0 else { return; }
    let hlen = req.headers_raw.len;
    guard hlen > 0 && hlen <= H1_MEMO_CAP && hlen <= memo.buf.len else { return; }
    memo.buf[..hlen].copy_from(req.headers_raw);
    memo.len = hlen as u16;
    memo.flags = req.flags & (~H1_FLAG_HTTP10);
    memo.host_off = req.host_off;
    memo.host_len = req.host_len;
    memo.hdr_count = req.hdr_count;
    memo.valid = true;
}

inline fn finalize_fast_head(
    wire:      const u8[:],
    hdr_start: i64,
    hdr_end:   i64,
    hdr_count: i64,
    memo:      H1FieldsMemo&,
    req:       H1Req&,
) -> ParseStatus {
    guard (req.flags & H1_FLAG_HTTP10) != 0 || (req.flags & H1_FLAG_HAS_HOST) != 0 else {
        return ParseStatus.BadRequest;
    }
    if (req.flags & H1_FLAG_HAS_TE) != 0 {
        guard (req.flags & H1_FLAG_TE_CHUNKED) != 0 else { return ParseStatus.BadRequest; }
    }
    if req.method_id == H1_METH_CONNECT {
        guard (req.flags & H1_FLAG_HAS_TE) == 0 && req.content_length <= 0 else {
            return ParseStatus.BadRequest;
        }
    }
    guard hdr_start >= 0 && hdr_start <= hdr_end && hdr_end <= wire.len else {
        return ParseStatus.BadRequest;
    }
    req.headers_raw = wire[hdr_start..hdr_end];
    req.hdr_count = hdr_count as u8;
    store_fields_memo(memo, req);
    return ParseStatus.Complete;
}

fn fast_resolve_chunked_body(
    wire:           const u8[:],
    body_start:     i64,
    max_body_bytes: i64,
    req:            H1Req&,
) -> i64, ParseStatus {
    let src = wire[body_start..];
    var cursor:     i64 = 0;
    var total_body: i64 = 0;
    while cursor >= 0 && cursor < src.len {
        let d_start, d_end, c_st = parse_next_chunk_span(src, cursor, max_body_bytes);
        guard c_st == ParseStatus.Complete else { return 0, c_st; }
        if d_start == d_end {
            let total = core::add_sat_i64(body_start, cursor);
            guard total >= body_start && total <= wire.len else {
                return 0, ParseStatus.BadRequest;
            }
            req.body = wire[body_start..total];
            return total, ParseStatus.Complete;
        }
        guard d_start >= 0 && d_end >= d_start else { return 0, ParseStatus.BadRequest; }
        total_body = core::add_sat_i64(total_body, d_end - d_start);
        guard total_body <= max_body_bytes else { return 0, ParseStatus.PayloadTooLarge; }
    }
    return 0, ParseStatus.Incomplete;
}

fn fast_resolve_body(
    wire:           const u8[:],
    body_start:     i64,
    max_body_bytes: i64,
    req:            H1Req&,
) -> i64, ParseStatus {
    guard body_start >= 0 && body_start <= wire.len else { return 0, ParseStatus.Incomplete; }
    if (req.flags & (H1_FLAG_HAS_TE | H1_FLAG_HAS_CL)) == 0 {
        req.body = "";
        return body_start, ParseStatus.Complete;
    }
    if (req.flags & H1_FLAG_HAS_TE) != 0 {
        if (req.flags & H1_FLAG_TE_NON_CHUNKED) != 0 {
            return 0, ParseStatus.NotImplemented;
        }
        return fast_resolve_chunked_body(wire, body_start, max_body_bytes, req);
    }
    guard req.content_length >= 0 && req.content_length <= max_body_bytes else {
        return 0, ParseStatus.PayloadTooLarge;
    }
    guard req.content_length <= wire.len - body_start else { return 0, ParseStatus.Incomplete; }
    let total = body_start + req.content_length;
    guard total >= body_start && total <= wire.len else { return 0, ParseStatus.Incomplete; }
    req.body = wire[body_start..total];
    return total, ParseStatus.Complete;
}

// Single-pass strict RFC 9112 parser returning a 96-byte borrowed `H1Req`.
// Uses optional per-worker `memo` for framing-free exact header-block matches.
//
// Example:
//   wire = "GET /plaintext HTTP/1.1\r\nHost: x\r\n\r\n"
//   returns: H1Req { method: "GET", path: "/plaintext", .. }, 36, ParseStatus.Complete
inline fn parse_fast_request(
    wire:           const u8[:],
    memo:           H1FieldsMemo&,
    max_head_bytes: i64 = MAX_H1_HEAD_BYTES,
    max_body_bytes: i64 = MAX_H1_BODY_BYTES,
) -> H1Req, i64, ParseStatus {
    var req = H1Req { .. };
    guard wire.len > 0 else { return req, 0, ParseStatus.Incomplete; }
    let max_head = min<i64>(max_head_bytes, 65535);
    let hdr_start, rl_st = fast_parse_req_line(wire, max_head, req);
    guard rl_st == ParseStatus.Complete else { return req, 0, rl_st; }

    let memo_end = try_match_fields_memo(wire, hdr_start, max_head, memo, req);
    if memo_end >= 0 { return req, memo_end, ParseStatus.Complete; }

    var pos = hdr_start;
    var fields_left: i64 = MAX_H1_HEADERS;
    while pos >= 0 && pos < wire.len {
        guard pos < max_head else { return req, 0, ParseStatus.HeadersTooLarge; }
        if wire[pos] == '\r' {
            guard pos + 1 < wire.len else { return req, 0, fast_incomplete_or_431(wire.len, max_head); }
            guard wire[pos + 1] == '\n' else { return req, 0, ParseStatus.BadRequest; }
            let body_start = pos + 2;
            guard body_start <= max_head else { return req, 0, ParseStatus.HeadersTooLarge; }
            let hdr_count = MAX_H1_HEADERS - fields_left;
            let f_st = finalize_fast_head(wire, hdr_start, pos, hdr_count, memo, req);
            guard f_st == ParseStatus.Complete else { return req, 0, f_st; }
            let total, b_st = fast_resolve_body(wire, body_start, max_body_bytes, req);
            return req, total, b_st;
        }
        guard fields_left > 0 else { return req, 0, ParseStatus.HeadersTooLarge; }
        let h_st = scan_one_fast_header(wire, hdr_start, pos, max_head, max_body_bytes, req);
        guard h_st == ParseStatus.Complete else { return req, 0, h_st; }
        fields_left -= 1;
    }
    return req, 0, fast_incomplete_or_431(wire.len, max_head);
}

// ---- Zero-Copy H1Req Accessors & Route Helper -------------------------------

// Looks up the first header matching `name` (case-insensitive) directly inside `req.headers_raw`.
// Returns `""` if absent.
inline fn fast_header(req: const H1Req&, name: const u8[:]) -> const u8[:] {
    let raw = req.headers_raw;
    let nlen = name.len;
    guard nlen > 0 && raw.len > 0 && core::index_of_byte(name, ':') < 0 else { return ""; }
    let first_lo = core::to_lower_ascii_byte(name[0]);
    var pos: i64 = 0;
    while pos >= 0 && pos < raw.len {
        let rem = raw.len - pos;
        let name_end = pos + nlen;
        if name_end >= pos && name_end < raw.len &&
           core::to_lower_ascii_byte(raw[pos]) == first_lo &&
           raw[name_end] == ':' &&
           core::eq_ascii_fold(raw[pos..name_end], name) {
            let val_s = name_end + 1;
            let rel_crlf = core::find_crlf(raw[val_s..]);
            let val_e = if rel_crlf >= 0 && rel_crlf <= raw.len - val_s {
                val_s + rel_crlf
            } else {
                raw.len
            };
            guard val_s <= val_e && val_e <= raw.len else { return ""; }
            return core::trim_lws(raw[val_s..val_e]);
        }
        let rel_crlf = core::find_crlf(raw[pos..]);
        if rel_crlf < 0 || rel_crlf > rem - 2 { break; }
        pos = pos + rel_crlf + 2;
    }
    return "";
}

// Returns the validated effective host in O(1) without scanning `req.headers_raw`.
// RFC 9112 §3.2.2: an absolute-form target authority overrides the Host header.
inline fn fast_host(req: const H1Req&) -> const u8[:] {
    if req.host_override.len > 0 { return req.host_override; }
    let s: i64 = req.host_off;
    let l: i64 = req.host_len;
    let e = s + l;
    guard s >= 0 && e >= s && e <= req.headers_raw.len else { return ""; }
    return req.headers_raw[s..e];
}

// RFC 9112 Section 9.3: Returns true if the connection must close after this response.
inline fn fast_wants_close(req: const H1Req&) -> bool {
    return (req.flags & H1_FLAG_CONN_CLOSE) != 0 ||
        ((req.flags & H1_FLAG_HTTP10) != 0 && (req.flags & H1_FLAG_CONN_KEEP_ALIVE) == 0);
}

// Extracts one non-empty path segment immediately following `prefix`, rejecting extra slashes and dot segments.
//
// Example:
//   path = "/api/v1/users/42", prefix = "/api/v1/users/"
//   returns: "42", true
inline fn fast_match_param(path: const u8[:], prefix: const u8[:]) -> const u8[:], bool {
    guard path.len > prefix.len && core::starts_with(path, prefix) else { return "", false; }
    let seg = path[prefix.len..];
    guard core::index_of_byte(seg, '/') < 0 && seg != "." && seg != ".." else { return "", false; }
    return seg, true;
}

// ---- RFC 8259 JSON Escaping (Zero `json` Stdlib Dependency) -----------------

inline fn fast_escape_json_short(b: u8) -> const u8[:] {
    if b == '"' { return "\\\""; }
    if b == '\\' { return "\\\\"; }
    if b == '\n' { return "\\n"; }
    if b == '\r' { return "\\r"; }
    if b == '\t' { return "\\t"; }
    if b == 8 { return "\\b"; }
    if b == 12 { return "\\f"; }
    return "";
}

// Escapes `s` with RFC 8259 Section 7 sequences into `out`, rolling back on overflow.
//
// Example:
//   s = "a\"b", out = ""
//   returns: true, out = "a\\\"b"
fn escape_json_slow_append<B>(out: B&, s: const u8[:]) -> bool {
    let saved = out.len;
    var committed = false;
    defer if !committed { out.resize(saved); };
    let hex = "0123456789abcdef";
    for b in s {
        let esc = fast_escape_json_short(b);
        if esc.len > 0 {
            guard buf_append(out, esc) else { return false; }
        } else if b < 0x20 {
            let hi = ((b >> 4) & 0x0F) as i64;
            let lo = (b & 0x0F) as i64;
            guard hi < hex.len && lo < hex.len else { return false; }
            let seq: u8[6] = ['\\', 'u', '0', '0', hex[hi], hex[lo]];
            guard buf_append(out, seq[..]) else { return false; }
        } else {
            guard buf_push(out, b) else { return false; }
        }
    }
    committed = true;
    return true;
}

// RFC 8259 Section 7 JSON string-escape table: true for 0x00..0x1F, '"', and '\\'.
const JSON_NEEDS_ESC: const bool[256] = [
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true,
    false, false, true, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, true, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false,
];

// Appends `s` with RFC 8259 Section 7 JSON escaping into bounded buffer `out`.
// Uses a single copy when `s` has no quotes, backslashes, or control bytes.
// Rolls back `out` on capacity overflow.
inline fn fast_json_escape_append<B>(out: B&, s: const u8[:]) -> bool {
    for b in s {
        if JSON_NEEDS_ESC[b] {
            return escape_json_slow_append(out, s);
        }
    }
    return buf_append(out, s);
}

// ---- 64-Byte Direct-to-TX Reply Writer --------------------------------------

inline fn fast_status_line(code: u16) -> const u8[:] {
    return match code {
        200 => "HTTP/1.1 200 OK\r\n",
        201 => "HTTP/1.1 201 Created\r\n",
        204 => "HTTP/1.1 204 No Content\r\n",
        304 => "HTTP/1.1 304 Not Modified\r\n",
        400 => "HTTP/1.1 400 Bad Request\r\n",
        404 => "HTTP/1.1 404 Not Found\r\n",
        405 => "HTTP/1.1 405 Method Not Allowed\r\n",
        413 => "HTTP/1.1 413 Content Too Large\r\n",
        431 => "HTTP/1.1 431 Request Header Fields Too Large\r\n",
        500 => "HTTP/1.1 500 Internal Server Error\r\n",
        501 => "HTTP/1.1 501 Not Implemented\r\n",
        503 => "HTTP/1.1 503 Service Unavailable\r\n",
        _ => "",
    };
}

inline fn rep_fail(rep: H1Reply&) -> bool {
    rep.pos = rep.start;
    rep.flags = rep.flags | H1_REP_FAILED;
    return false;
}

inline fn rep_overflow(rep: H1Reply&) -> bool {
    rep.pos = rep.start;
    rep.flags = rep.flags | H1_REP_FAILED | H1_REP_OVERFLOW;
    return false;
}

fn rep_overflow_spill(rep: H1Reply&, src: const u8[:]) -> bool {
    if (rep.flags & H1_REP_NO_SPILL) != 0 { return rep_overflow(rep); }
    if (rep.flags & H1_REP_SPILLED) == 0 {
        let s = rep.start as i64;
        let p = rep.pos as i64;
        guard s >= 0 && s <= p && p <= rep.tx.len else { return rep_overflow(rep); }
        let pref_len = p - s;
        guard pref_len <= H1_MAX_SPILL_TX && src.len <= H1_MAX_SPILL_TX - pref_len else {
            return rep_overflow(rep);
        }
        rep.spill.clear();
        if pref_len > 0 { rep.spill.append(rep.tx[s..p]); }
        rep.flags = rep.flags | H1_REP_SPILLED;
    } else if rep.spill.len > H1_MAX_SPILL_TX || src.len > H1_MAX_SPILL_TX - rep.spill.len {
        return rep_overflow(rep);
    }
    rep.spill.append(src);
    return true;
}

inline fn rep_write(rep: H1Reply&, src: const u8[:]) -> bool {
    guard src.len > 0 else { return true; }
    if (rep.flags & H1_REP_SPILLED) != 0 {
        return rep_overflow_spill(rep, src);
    }
    let p = rep.pos as i64;
    guard p >= 0 && p <= rep.tx.len && src.len <= rep.tx.len - p else {
        return rep_overflow_spill(rep, src);
    }
    let end = p + src.len;
    guard end >= p && end <= rep.tx.len && end <= 0x7FFFFFFF else {
        return rep_overflow_spill(rep, src);
    }
    rep.tx[p..end].copy_from(src);
    rep.pos = end as u32;
    return true;
}

fn rep_write_status_fallback(rep: H1Reply&, status: u16) -> bool {
    var buf: u8[..64] = [];
    let _ = buf_append(buf, "HTTP/1.1 ");
    core::format_u64_dec(status, buf);
    let _ = buf_append(buf, " ");
    let _ = buf_append(buf, status_phrase(status));
    let _ = buf_append(buf, "\r\n");
    return rep_write(rep, buf[..]);
}

inline fn rep_write_status(rep: H1Reply&, status: u16) -> bool {
    guard status >= 100 && status <= 599 else { return rep_fail(rep); }
    let line = fast_status_line(status);
    if line.len > 0 {
        return rep_write(rep, line);
    }
    return rep_write_status_fallback(rep, status);
}

inline fn rep_write_cl_digits(rep: H1Reply&, body_len: i64) -> bool {
    guard body_len >= 0 else { return rep_fail(rep); }
    if (rep.flags & H1_REP_SPILLED) == 0 {
        let p = rep.pos as i64;
        if p >= 0 && p < rep.tx.len {
            if body_len < 10 {
                rep.tx[p] = ('0' + body_len) as! u8;
                rep.pos = (p + 1) as u32;
                return true;
            }
            if body_len < 100 && p + 1 < rep.tx.len {
                rep.tx[p] = ('0' + (body_len / 10)) as! u8;
                rep.tx[p + 1] = ('0' + (body_len % 10)) as! u8;
                rep.pos = (p + 2) as u32;
                return true;
            }
            let n = core::fast_u64toa(body_len as u64, rep.tx[p..]);
            if n > 0 && n <= rep.tx.len - p && p + n <= 0x7FFFFFFF {
                rep.pos = (p + n) as u32;
                return true;
            }
        }
    }
    var tmp: u8[32] = [0; 32];
    let n = core::fast_u64toa(body_len as u64, tmp[..]);
    guard n > 0 && n <= tmp.len else { return rep_fail(rep); }
    return rep_write(rep, tmp[..n]);
}

inline fn rep_write_cl(rep: H1Reply&, body_len: i64) -> bool {
    return rep_write(rep, "Content-Length: ") &&
        rep_write_cl_digits(rep, body_len) &&
        rep_write(rep, "\r\n");
}

inline fn rep_write_head_prefix(rep: H1Reply&, status: u16, content_type: const u8[:]) -> bool {
    rep.status = status;
    if status == 200 && rep.common_200.len >= 54 {
        guard rep_write(rep, rep.common_200) && rep_write(rep, rep.server_extra) else {
            return false;
        }
    } else {
        let srv_date = if rep.common_200.len >= 17 { rep.common_200[17..] } else { rep.common_200 };
        guard rep_write_status(rep, status) &&
              rep_write(rep, srv_date) &&
              rep_write(rep, rep.server_extra) else {
            return false;
        }
    }
    if content_type.len > 0 {
        guard is_valid_field_value(content_type) else { return rep_fail(rep); }
        guard rep_write(rep, "Content-Type: ") &&
              rep_write(rep, content_type) &&
              rep_write(rep, "\r\n") else {
            return false;
        }
    }
    return true;
}

inline fn rep_write_conn_and_end_head(rep: H1Reply&) -> bool {
    if (rep.flags & H1_REP_CLOSE) != 0 {
        return rep_write(rep, "Connection: close\r\n\r\n");
    }
    if (rep.flags & H1_REP_EMIT_KA) != 0 {
        return rep_write(rep, "Connection: keep-alive\r\n\r\n");
    }
    return rep_write(rep, "\r\n");
}

fn fast_reply_static_slow(
    rep:          H1Reply&,
    status:       u16,
    content_type: const u8[:],
    body:         const u8[:],
) -> bool {
    guard rep_write_head_prefix(rep, status, content_type) else { return false; }
    let no_body = is_empty_body_status(status);
    if !no_body {
        guard rep_write_cl(rep, body.len) else { return false; }
    }
    guard rep_write_conn_and_end_head(rep) else { return false; }
    if !no_body && (rep.flags & H1_REP_HEAD) == 0 {
        guard rep_write(rep, body) else { return false; }
    }
    return true;
}

// Writes a complete HTTP/1.1 response directly into `rep.tx` with zero intermediate copy.
inline fn fast_reply_static(
    rep:          H1Reply&,
    status:       u16,
    content_type: const u8[:],
    body:         const u8[:],
) -> bool {
    if status != 200 || rep.common_200.len < 54 || rep.server_extra.len != 0 ||
       rep.flags != 0 || body.len < 0 || body.len >= 100 {
        return fast_reply_static_slow(rep, status, content_type, body);
    }
    let is_text = content_type == "text/plain";
    if !is_text && content_type != "application/json" {
        return fast_reply_static_slow(rep, status, content_type, body);
    }
    rep.status = 200;
    let common = rep.common_200;
    let ct_cl = if is_text { H1_CT_TEXT_CL[..] } else { H1_CT_JSON_CL[..] };
    let cl_digits: i64 = if body.len < 10 { 1 } else { 2 };
    let total = common.len + ct_cl.len + cl_digits + 4 + body.len;
    let p = rep.pos as i64;
    if p < 0 || p > rep.tx.len || total > rep.tx.len - p || p + total > 0x7FFFFFFF {
        return fast_reply_static_slow(rep, status, content_type, body);
    }
    let c_end = p + common.len;
    let ct_end = c_end + ct_cl.len;
    let d_end = ct_end + cl_digits;
    let h_end = d_end + 4;
    let b_end = h_end + body.len;
    guard c_end >= p && ct_end >= c_end && d_end >= ct_end && h_end >= d_end &&
          b_end >= h_end && b_end <= rep.tx.len else {
        return rep_overflow(rep);
    }
    rep.tx[p..c_end].copy_from(common);
    rep.tx[c_end..ct_end].copy_from(ct_cl);
    if body.len < 10 {
        guard ct_end < d_end else { return rep_overflow(rep); }
        rep.tx[ct_end] = ('0' + body.len) as! u8;
    } else {
        guard ct_end + 1 < d_end else { return rep_overflow(rep); }
        rep.tx[ct_end] = ('0' + (body.len / 10)) as! u8;
        rep.tx[ct_end + 1] = ('0' + (body.len % 10)) as! u8;
    }
    rep.tx[d_end..h_end].copy_from("\r\n\r\n");
    if body.len > 0 {
        rep.tx[h_end..b_end].copy_from(body);
    }
    rep.pos = b_end as u32;
    return true;
}

// Starts a response with custom headers; follow with `fast_reply_header`* then `fast_reply_end`.
fn fast_reply_begin(rep: H1Reply&, status: u16, content_type: const u8[:]) -> bool {
    rep.flags = rep.flags & (~H1_REP_FAILED);
    return rep_write_head_prefix(rep, status, content_type);
}

// Appends a validated response header line directly into `rep.tx`.
// Rejects CR/LF/CTL/invalid tchar and framing/connection headers to prevent smuggling.
fn fast_reply_header(rep: H1Reply&, name: const u8[:], val: const u8[:]) -> bool {
    guard (rep.flags & H1_REP_FAILED) == 0 else { return false; }
    guard is_valid_token(name) && is_valid_field_value(val) else { return rep_fail(rep); }
    let forbidden = core::eq_ascii_fold(name, "content-length") ||
        core::eq_ascii_fold(name, "transfer-encoding") ||
        core::eq_ascii_fold(name, "connection") ||
        core::eq_ascii_fold(name, "host");
    guard !forbidden else { return rep_fail(rep); }
    return rep_write(rep, name) &&
        rep_write(rep, ": ") &&
        rep_write(rep, val) &&
        rep_write(rep, "\r\n");
}

// Finishes a response started with `fast_reply_begin`, writing Content-Length, Connection, CRLF, and body.
fn fast_reply_end(rep: H1Reply&, body: const u8[:]) -> bool {
    guard (rep.flags & H1_REP_FAILED) == 0 else { return false; }
    let no_body = is_empty_body_status(rep.status);
    if !no_body {
        guard rep_write_cl(rep, body.len) else { return false; }
    }
    guard rep_write_conn_and_end_head(rep) else { return false; }
    if !no_body && (rep.flags & H1_REP_HEAD) == 0 {
        guard rep_write(rep, body) else { return false; }
    }
    return true;
}

// Writes a plain-text error response with `Connection: close` into `tx[start..]`.
// Returns bytes written, or 0 if `tx[start..]` lacks room.
fn fast_reply_error(
    tx:           u8[:],
    start:        i64,
    status:       u16,
    msg:          const u8[:],
    common_200:   const u8[:],
    server_extra: const u8[:],
) -> i64, bool {
    guard start >= 0 && start <= tx.len && start <= 0x7FFFFFFF else { return 0, false; }
    var rep = H1Reply {
        tx:           tx,
        common_200:   common_200,
        server_extra: server_extra,
        start:        start as u32,
        pos:          start as u32,
        status:       status,
        flags:        H1_REP_CLOSE | H1_REP_NO_SPILL,
        ..
    };
    guard fast_reply_static(rep, status, "text/plain", msg) else { return 0, false; }
    guard (rep.flags & H1_REP_SPILLED) == 0 else { return 0, false; }
    return rep.pos - start, true;
}

// ---- Batch Pipelined Dispatch & `h1/event_loop.goose` Contract --------------

fn fast_parse_err_response(
    tx:           u8[:],
    tx_pos:       i64,
    st:           ParseStatus,
    common_200:   const u8[:],
    server_extra: const u8[:],
) -> i64, bool {
    if st == ParseStatus.HeadersTooLarge {
        return fast_reply_error(
            tx, tx_pos, 431, "Request Header Fields Too Large", common_200, server_extra,
        );
    }
    if st == ParseStatus.PayloadTooLarge {
        return fast_reply_error(
            tx, tx_pos, 413, "Content Too Large", common_200, server_extra,
        );
    }
    if st == ParseStatus.NotImplemented {
        return fast_reply_error(
            tx, tx_pos, 501, "Not Implemented", common_200, server_extra,
        );
    }
    return fast_reply_error(tx, tx_pos, 400, "Bad Request", common_200, server_extra);
}

inline fn finish_fast_handler_result(
    tx:         u8[:],
    tx_pos:     i64,
    rep:        H1Reply&,
    ok:         bool,
    common_200: const u8[:],
    server_hdr: const u8[:],
) -> bool, bool, i64, bool {
    if ok && (rep.flags & H1_REP_FAILED) == 0 {
        if (rep.flags & H1_REP_SPILLED) != 0 {
            return true, true, 0, (rep.flags & H1_REP_CLOSE) != 0;
        }
        let end_pos = rep.pos as i64;
        guard end_pos >= tx_pos && end_pos <= tx.len else { return false, false, 0, true; }
        return true, false, end_pos - tx_pos, (rep.flags & H1_REP_CLOSE) != 0;
    }
    if (rep.flags & H1_REP_OVERFLOW) != 0 {
        return false, true, 0, false;
    }
    // Defense(HandlerFail500): Non-overflow handler errors emit 500 + close instead of growing TX to 16 MB.
    rep.start = tx_pos as u32;
    rep.pos = tx_pos as u32;
    rep.flags = H1_REP_CLOSE;
    rep.spill.clear();
    guard fast_reply_static(rep, 500, "text/plain", "Internal Server Error") else {
        return false, true, 0, true;
    }
    if (rep.flags & H1_REP_SPILLED) != 0 {
        return true, true, 0, true;
    }
    let err_end = rep.pos as i64;
    guard err_end >= tx_pos && err_end <= tx.len else { return false, false, 0, true; }
    return true, false, err_end - tx_pos, true;
}

// Decodes a chunked request body outside the hot loop to keep hot-path frames free of `[>..]`.
// Returns `(handled_ok, spilled_or_overflow, tx_bytes_written, close_after)`.
fn dispatch_fast_te_request<Handler>(
    ctx:        H1FastCtx<Handler>&,
    req:        const H1Req&,
    rep:        H1Reply&,
    common_200: const u8[:],
) -> bool, bool, i64, bool {
    let start = rep.start as i64;
    var decoded: u8[>..] = [];
    let _, dec_st = decode_chunked_body(req.body, decoded, ctx.max_body_bytes);
    if dec_st != ParseStatus.Complete {
        let err_n, ok_err = fast_parse_err_response(
            rep.tx, start, dec_st, common_200, ctx.server_hdr,
        );
        return ok_err, !ok_err, err_n, true;
    }
    var eff = req;
    eff.body = decoded[..];
    let ok = ctx.handler.handle_fast(eff, rep);
    return finish_fast_handler_result(rep.tx, start, rep, ok, common_200, ctx.server_hdr);
}

inline fn reset_req_reply(
    rep:             H1Reply&,
    tx_pos:          i64,
    emit_keep_alive: bool,
    req:             const H1Req&,
) {
    var rflags: u16 = 0;
    if fast_wants_close(req) { rflags = rflags | H1_REP_CLOSE; }
    if req.method_id == H1_METH_HEAD { rflags = rflags | H1_REP_HEAD; }
    if emit_keep_alive { rflags = rflags | H1_REP_EMIT_KA; }
    rep.start = tx_pos as u32;
    rep.pos = tx_pos as u32;
    rep.status = 200;
    rep.flags = rflags;
    rep.spill.clear();
}

// Handles one complete pipelined request at `tx[tx_pos..]`.
// Returns `(handled_ok, spilled_or_overflow, tx_bytes_written, should_close)`.
inline fn dispatch_one_fast<Handler>(
    ctx:        H1FastCtx<Handler>&,
    req:        const H1Req&,
    rep:        H1Reply&,
    tx_pos:     i64,
    common_200: const u8[:],
) -> bool, bool, i64, bool {
    guard tx_pos >= 0 && tx_pos <= rep.tx.len && tx_pos <= 0x7FFFFFFF else {
        return false, true, 0, false;
    }
    reset_req_reply(rep, tx_pos, ctx.emit_keep_alive, req);
    if (req.flags & H1_FLAG_HAS_TE) != 0 {
        if (req.flags & H1_FLAG_TE_NON_CHUNKED) != 0 {
            let err_n, ok_e = fast_reply_error(
                rep.tx, tx_pos, 501, "Not Implemented", common_200, ctx.server_hdr,
            );
            return ok_e, !ok_e, err_n, true;
        }
        return dispatch_fast_te_request(ctx, req, rep, common_200);
    }
    let ok = ctx.handler.handle_fast(req, rep);
    return finish_fast_handler_result(rep.tx, tx_pos, rep, ok, common_200, ctx.server_hdr);
}

// Clears any stashed overflow response when the enclosing reactor finishes or aborts a connection turn.
fn on_conn_done<Handler>(ctx: H1FastCtx<Handler>&) {
    ctx.pending_reply.clear();
    ctx.pending_step = 0;
    ctx.pending_close = false;
}

inline fn flush_pending_reply<Handler>(
    ctx:      H1FastCtx<Handler>&,
    tx:       u8[:],
    consumed: i64&,
    tx_pos:   i64&,
    handled:  i64&,
    out_cl:   bool&,
) -> bool {
    guard ctx.pending_reply.len > 0 else { return true; }
    guard ctx.pending_reply.len <= tx.len else { return false; }
    let plen = ctx.pending_reply.len;
    tx[..plen].copy_from(ctx.pending_reply[..plen]);
    out_cl = ctx.pending_close;
    consumed = ctx.pending_step;
    tx_pos = plen;
    handled = 1;
    on_conn_done(ctx);
    return true;
}

fn stash_pending_reply<Handler>(
    ctx:         H1FastCtx<Handler>&,
    spilled:     const u8[:],
    step_len:    i64,
    close_after: bool,
) {
    ctx.pending_reply.clear();
    ctx.pending_reply.append(spilled);
    ctx.pending_step = step_len;
    ctx.pending_close = close_after;
}

// Parses and serializes as many pipelined HTTP/1.1 requests as fit in `tx`.
// Returns `(consumed, tx_len, should_close, need_more_tx)` matching `h1/event_loop.goose`.
// Defense(PartialBatch): When a reply overflows the remaining `tx` slice, `H1Reply.spill`
//   captures the full wire bytes into `ctx.pending_reply` so the handler executes once and is
//   never replayed across flushes or `tx_over` growth.
fn fast_serve_batch<Handler>(
    ctx:     H1FastCtx<Handler>&,
    rx:      const u8[:],
    tx:      u8[:],
    now_sec: i64,
) -> i64, i64, bool, bool {
    var consumed: i64 = 0;
    var tx_pos:   i64 = 0;
    var handled:  i64 = 0;
    var p_close = false;
    guard flush_pending_reply(ctx, tx, consumed, tx_pos, handled, p_close) else {
        return 0, 0, false, true;
    }
    if p_close { return consumed, tx_pos, true, false; }
    let common_200 = fast_update_common_200(ctx.date, now_sec);
    var rep = H1Reply {
        tx:           tx,
        common_200:   common_200,
        server_extra: ctx.server_hdr,
        ..
    };
    var stashed_step: i64 = 0;
    var stashed_close = false;
    var stashed = false;
    while consumed >= 0 && consumed < rx.len {
        let req, step_len, st = parse_fast_request(
            rx[consumed..], ctx.memo, ctx.max_head_bytes, ctx.max_body_bytes,
        );
        if st == ParseStatus.Incomplete { break; }
        if st != ParseStatus.Complete || step_len <= 0 || step_len > rx.len - consumed {
            let err_n, ok_err = fast_parse_err_response(
                tx, tx_pos, st, common_200, ctx.server_hdr,
            );
            if ok_err { return rx.len, tx_pos + err_n, true, false; }
            return consumed, tx_pos, false, handled == 0;
        }
        let ok_d, spilled, wrote, close_after = dispatch_one_fast(ctx, req, rep, tx_pos, common_200);
        if !ok_d { return consumed, tx_pos, !spilled, spilled && handled == 0; }
        if spilled {
            if handled == 0 && rep.spill.len <= tx.len {
                let slen = rep.spill.len;
                tx[..slen].copy_from(rep.spill[..slen]);
                consumed += step_len;
                tx_pos = slen;
                handled = 1;
                if close_after { return consumed, tx_pos, true, false; }
                continue;
            }
            stashed_step = step_len;
            stashed_close = close_after;
            stashed = true;
            break;
        }
        consumed += step_len;
        tx_pos += wrote;
        handled += 1;
        if close_after { return consumed, tx_pos, true, false; }
    }
    if stashed {
        let saved_spill = copy(rep.spill);
        stash_pending_reply(ctx, saved_spill[..], stashed_step, stashed_close);
        return consumed, tx_pos, false, handled == 0;
    }
    return consumed, tx_pos, false, false;
}

// `h1/event_loop.goose` zero-copy per-worker batch callback adapter for `H1FastCtx<Handler>`.
fn on_conn_data<Handler>(
    ctx:     H1FastCtx<Handler>&,
    rx:      const u8[:],
    tx:      u8[:],
    now_sec: i64,
) -> i64, i64, bool, bool {
    return fast_serve_batch(ctx, rx, tx, now_sec);
}

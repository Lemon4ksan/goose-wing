// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Zero-Copy HTTP/1.1 Wire Codec (RFC 9112) ===
//
// Module map:
//   wire bytes -> parse_request_view -> RequestView (HeaderSlice[..64])
//   chunked    -> parse_next_chunk_span / scan_chunked_framing / decode_*
//   response   -> ResponseView -> serialize_response[_head] / send_*_vectored
//   helpers    -> buf_{append,push,set}, token/field/target validators
//
// Usage:
//   let req, consumed, st = wing_h1::parse_request_view(wire);
//   var res = wing_h1::ResponseView { .. };
//   wing_h1::set_text_view(res, 200, "ok");
//   var out: u8[..256] = [];
//   let ok = wing_h1::serialize_response(res, false, out);

// Zero-copy HTTP/1.1 wire request view parser, chunked decoder, and response serializer (RFC 9112).
// Parses directly into borrowed `const u8[:]` slices with ~640 B request stack footprint.
namespace wing_h1;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import .transport;

namespace core = wing_core;

// RFC 9112 Section 5: Field Syntax - bounded header count and head block limits.
const MAX_H1_HEADERS:    i64 = 64;
const MAX_H1_HEAD_BYTES: i64 = 8192;
const MAX_H1_BODY_BYTES: i64 = 10485760;

// Bitmask flags recorded on parsed `RequestView` and `ResponseHeadView`.
const H1_FLAG_HTTP10:          u16 = 1 << 0;
const H1_FLAG_HAS_HOST:        u16 = 1 << 1;
const H1_FLAG_HAS_CL:          u16 = 1 << 2;
const H1_FLAG_HAS_TE:          u16 = 1 << 3;
const H1_FLAG_CONN_CLOSE:      u16 = 1 << 4;
const H1_FLAG_CONN_KEEP_ALIVE: u16 = 1 << 5;
const H1_FLAG_TE_CHUNKED:      u16 = 1 << 6;
const H1_FLAG_TE_NON_CHUNKED:  u16 = 1 << 7;

// Outcome of wing_h1 HTTP/1.1 request, response, header, and chunked wire parsers (RFC 9112).
// Distinct from http::HeaderParseError in wing_http. Used to select HTTP error statuses in
// write_parse_error_response (HeadersTooLarge -> 431, PayloadTooLarge -> 413,
// NotImplemented -> 501, BadRequest -> 400).
enum ParseStatus {
    // Input contained a complete, valid syntactic unit; bytes_consumed or output spans are valid.
    Complete,
    // Input ended mid-frame or mid-message without syntax errors. Buffer more bytes and retry.
    Incomplete,
    // Input violated HTTP/1.1 syntax or framing rules (e.g. CRLF smuggling, bad CL/TE). Close socket.
    BadRequest,
    // Head block exceeded MAX_H1_HEAD_BYTES, header count exceeded MAX_H1_HEADERS, or trailer caps hit.
    HeadersTooLarge,
    // Content-Length, chunk size, or total decoded chunked body exceeded the configured body limit.
    PayloadTooLarge,
    // Unsupported non-chunked Transfer-Encoding (returned by h1/fast.goose and mapped to HTTP 501
    // in h1/pipeline.goose and h1/fast.goose). Not returned directly by h1/wire.goose parsers.
    NotImplemented,
}

// 8-byte zero-copy offset span indexing a header name and trimmed value inside `raw`.
struct HeaderSlice {
    name_start: u16 = 0,
    name_end:   u16 = 0,
    val_start:  u16 = 0,
    val_end:    u16 = 0,
}

// ~640-byte zero-copy view over a parsed HTTP/1.1 request in a wire or ring buffer.
struct RequestView {
    raw:            const u8[:]       = "",
    method:         const u8[:]       = "",
    target:         const u8[:]       = "",
    path:           const u8[:]       = "",
    query:          const u8[:]       = "",
    body:           const u8[:]       = "",
    host:           const u8[:]       = "",
    headers:        HeaderSlice[..64] = [],
    content_length: i64               = 0,
    flags:          u16               = 0,
}

// ~2.6 KB stack-bounded response builder supporting both zero-copy views and dynamic bodies.
struct ResponseView {
    status_code:  u16         = 200,
    content_type: u8[..64]    = "text/plain",
    extra_hdrs:   u8[..512]   = [],
    body:         const u8[:] = "",
    body_buf:     u8[..2048]  = [],
    close_conn:   bool        = false,
}

// ---- Bounded Buffer Helpers (Zero core.ufcs / core.crypto Dependency) -------

inline fn buf_append(dst: u8[>..]&, src: const u8[:]) -> bool {
    let max_cap = MAX_H1_HEAD_BYTES + MAX_H1_BODY_BYTES;
    guard src.len >= 0 && goose_core::add_sat_i64(dst.len, src.len) <= max_cap else { return false; }
    dst.append(src);
    return true;
}

inline fn buf_append<B>(dst: B&, src: const u8[:]) -> bool {
    guard dst.len >= 0 && src.len >= 0 && goose_core::add_sat_i64(dst.len, src.len) <= dst.cap else {
        return false;
    }
    dst.append(src);
    return true;
}

inline fn buf_push(dst: u8[>..]&, item: u8) -> bool {
    guard dst.len >= 0 && dst.len < MAX_H1_HEAD_BYTES + MAX_H1_BODY_BYTES else { return false; }
    dst.push(item);
    return true;
}

inline fn buf_push<B, T>(dst: B&, item: T) -> bool {
    guard dst.len >= 0 && dst.len < dst.cap else { return false; }
    dst.push(item);
    return true;
}

inline fn buf_set(dst: u8[>..]&, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= MAX_H1_HEAD_BYTES + MAX_H1_BODY_BYTES else { return false; }
    dst.clear();
    dst.append(src);
    return true;
}

inline fn buf_set<B>(dst: B&, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= dst.cap else { return false; }
    dst.clear();
    dst.append(src);
    return true;
}

// ---- RFC 9110 / RFC 9112 Lexical Validators & SWAR Tables -------------------

// Little-endian wire constants for single-compare method, version, and CRLF matching.
const H1_GET_SP_LE: u32 = 0x20544547;          // "GET "
const H1_POST_LE:   u32 = 0x54534F50;          // "POST"
const H1_VER_11_LE: u64 = 0x312E312F50545448;  // "HTTP/1.1"
const H1_VER_10_LE: u64 = 0x302E312F50545448;  // "HTTP/1.0"
const H1_CRLF_LE:   u16 = 0x0A0D;              // "\r\n"

// RFC 9110 / RFC 9112 / RFC 3986 combined byte classification LUT (fits in 4 cache lines).
// Bit 0 (0x01): origin-form plain target byte (0x21..0x7E except '#', '%', '?', '\\').
// Bit 1 (0x02): RFC 9110 tchar. Bit 2 (0x04): RFC 9110 field-value byte (HTAB/SP/VCHAR/obs-text).
// Bit 3 (0x08): ASCII hex digit; bits 4..7 hold the hex nibble value (0..15).
const H1_BYTE_CLS: const u8[256] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x07, 0x05, 0x06, 0x07, 0x06, 0x07, 0x07, 0x05, 0x05, 0x07, 0x07, 0x05, 0x07, 0x07, 0x05,
    0x0F, 0x1F, 0x2F, 0x3F, 0x4F, 0x5F, 0x6F, 0x7F, 0x8F, 0x9F, 0x05, 0x05, 0x05, 0x05, 0x05, 0x04,
    0x05, 0xAF, 0xBF, 0xCF, 0xDF, 0xEF, 0xFF, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x05, 0x04, 0x05, 0x07, 0x07,
    0x07, 0xAF, 0xBF, 0xCF, 0xDF, 0xEF, 0xFF, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x05, 0x07, 0x05, 0x07, 0x00,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
];

// Branchless 8-byte HTTP tchar run check via H1_BYTE_CLS bit 1 (0x02).
checkfree inline fn h1_tchar8(s: const u8[:], p: i64) -> bool {
    guard p >= 0 && p <= s.len - 8 else { return false; }
    let w = s[p..p + 8];
    let lo = H1_BYTE_CLS[w[0]] & H1_BYTE_CLS[w[1]] & H1_BYTE_CLS[w[2]] & H1_BYTE_CLS[w[3]];
    let hi = H1_BYTE_CLS[w[4]] & H1_BYTE_CLS[w[5]] & H1_BYTE_CLS[w[6]] & H1_BYTE_CLS[w[7]];
    return ((lo & hi) & 0x02) != 0;
}

// Advances `p` across valid RFC 9110 tchar bytes inside `wire[..limit]` in 8/4/1-byte steps.
//
// Example:
//   wire = "Content-Length: 42\r\n", p = 0, limit = 20
//   returns: p = 14
checkfree inline fn h1_scan_tchars(wire: const u8[:], p: i64&, limit: i64) {
    let lim = min(limit, wire.len);
    guard lim >= 0 && lim <= wire.len else { return; }
    let s = wire[..lim];
    let slen = s.len;
    var i = p;
    guard i >= 0 else { return; }
    while i <= slen - 8 && h1_tchar8(s, i) { i += 8; }
    if i <= slen - 4 {
        let w = s[i..i + 4];
        let m = H1_BYTE_CLS[w[0]] & H1_BYTE_CLS[w[1]] & H1_BYTE_CLS[w[2]] & H1_BYTE_CLS[w[3]];
        if (m & 0x02) != 0 { i += 4; }
    }
    while i >= 0 && i < slen && (H1_BYTE_CLS[s[i]] & 0x02) != 0 { i += 1; }
    p = i;
}

// Advances `p` past OWS (' ' or '\t') inside `s` (RFC 9110 Section 5.6.3).
//
// Example:
//   s = "  value", p = 0 -> p = 2
checkfree inline fn h1_skip_lws(s: const u8[:], p: i64&) {
    let slen = s.len;
    var i = p;
    while i >= 0 && i < slen && (s[i] == ' ' || s[i] == '\t') { i += 1; }
    p = i;
}

// Rewinds `end` backward past trailing OWS (' ' or '\t') down to `start`.
checkfree inline fn h1_trim_lws_end(s: const u8[:], start: i64, end: i64) -> i64 {
    let slen = s.len;
    var v = min(end, slen);
    while v > start && v > 0 {
        let prev = v - 1;
        guard prev >= 0 && prev < slen else { break; }
        if s[prev] != ' ' && s[prev] != '\t' { break; }
        v = prev;
    }
    return v;
}

// Advances `p` across valid RFC 9110 field-value bytes inside `wire[..limit]` using 64-bit SWAR.
//
// Example:
//   wire = "application/json\r\n", p = 0, limit = 18
//   returns: p = 16
checkfree inline fn h1_scan_field_val(wire: const u8[:], p: i64&, limit: i64) {
    let lim = min(limit, wire.len);
    guard lim >= 0 && lim <= wire.len else { return; }
    let s = wire[..lim];
    let slen = s.len;
    var i = p;
    guard i >= 0 else { return; }
    while i <= slen - 8 && !goose_core::swar_has_ctl_or_del(goose_core::read_le_u64(s, i)) { i += 8; }
    while i >= 0 && i < slen && (H1_BYTE_CLS[s[i]] & 0x04) != 0 { i += 1; }
    p = i;
}

// Exact masked-integer ASCII case-folded framing-header matchers (0x00 mask on '-').
checkfree inline fn is_hdr_host(name: const u8[:]) -> bool {
    return name.len == 4 && (goose_core::read_le_u32(name, 0) | 0x20202020) == 0x74736F68;
}

checkfree inline fn is_hdr_connection(name: const u8[:]) -> bool {
    return name.len == 10 &&
        (goose_core::read_le_u64(name, 0) | 0x2020202020202020) == 0x697463656E6E6F63 &&
        (goose_core::read_le_u16(name, 8) | 0x2020) == 0x6E6F;
}

checkfree inline fn is_hdr_content_length(name: const u8[:]) -> bool {
    return name.len == 14 &&
        (goose_core::read_le_u64(name, 0) | 0x0020202020202020) == 0x2D746E65746E6F63 &&
        (goose_core::read_le_u64(name, 6) | 0x2020202020200020) == 0x6874676E656C2D74;
}

checkfree inline fn is_hdr_transfer_encoding(name: const u8[:]) -> bool {
    return name.len == 17 &&
        (goose_core::read_le_u64(name, 0) | 0x2020202020202020) == 0x726566736E617274 &&
        name[8] == '-' &&
        (goose_core::read_le_u64(name, 9) | 0x2020202020202020) == 0x676E69646F636E65;
}

// Applies `Connection` header tokens (`close`, `keep-alive`) with O(1) exact fast paths.
inline fn apply_connection_header(val: const u8[:], flags: u16&) {
    if val.len == 10 &&
       (goose_core::read_le_u64(val, 0) | 0x2020200020202020) == 0x696C612D7065656B &&
       (goose_core::read_le_u16(val, 8) | 0x2020) == 0x6576 {
        flags = flags | H1_FLAG_CONN_KEEP_ALIVE;
        return;
    }
    if val.len == 5 &&
       (goose_core::read_le_u32(val, 0) | 0x20202020) == 0x736F6C63 &&
       (val[4] | 0x20) == 'e' {
        flags = flags | H1_FLAG_CONN_CLOSE;
        return;
    }
    if header_value_has_token(val, "close") { flags = flags | H1_FLAG_CONN_CLOSE; }
    if header_value_has_token(val, "keep-alive") { flags = flags | H1_FLAG_CONN_KEEP_ALIVE; }
}

// RFC 9110 Section 5.6.2: Tokens - verifies non-empty HTTP token characters.
checkfree fn is_valid_token(s: const u8[:]) -> bool {
    guard s.len > 0 else { return false; }
    var p: i64 = 0;
    h1_scan_tchars(s, p, s.len);
    return p == s.len;
}

// RFC 9110 Section 5.5: Field Values - permits HTAB, SP, VCHAR, and obs-text (0x80..0xFF).
checkfree fn is_valid_field_value(s: const u8[:]) -> bool {
    var p: i64 = 0;
    h1_scan_field_val(s, p, s.len);
    return p == s.len;
}

inline fn absolute_target_scheme_len(target: const u8[:]) -> i64 {
    if goose_core::starts_with_fold(target, "http://") { return 7; }
    if goose_core::starts_with_fold(target, "https://") { return 8; }
    return 0;
}

// RFC 9112 Section 3.2.3: authority-form (`host:port`) for CONNECT requests.
fn is_valid_authority_target(target: const u8[:]) -> bool {
    guard target.len >= 3 && url::is_valid_http_host_header(target) else { return false; }
    if target[0] == '[' {
        let close_idx = goose_core::index_of_byte(target, ']');
        let colon_idx = close_idx + 1;
        guard close_idx > 1 && colon_idx >= 0 && colon_idx < target.len && colon_idx + 1 < target.len else {
            return false;
        }
        return target[colon_idx] == ':';
    }
    let col = goose_core::index_of_byte(target, ':');
    return col > 0 && col + 1 < target.len;
}

// RFC 9112 Section 3.2.2: absolute-form (`http://host[:port][path][?query]`).
fn is_valid_absolute_target(target: const u8[:]) -> bool {
    let scheme_len = absolute_target_scheme_len(target);
    guard scheme_len > 0 && scheme_len < target.len else { return false; }
    let rest = target[scheme_len..];
    let sl = goose_core::index_of_byte(rest, '/');
    let qm = goose_core::index_of_byte(rest, '?');
    var auth_end = rest.len;
    if sl >= 0 && sl < auth_end { auth_end = sl; }
    if qm >= 0 && qm < auth_end { auth_end = qm; }
    guard auth_end > 0 && auth_end <= rest.len else { return false; }
    let auth = rest[..auth_end];
    guard auth[auth_end - 1] != ':' else { return false; }
    return url::is_valid_http_host_header(auth);
}

// RFC 9112 Section 3.2: Request Target - origin-form, absolute-form, authority-form, and asterisk-form.
fn is_valid_request_target(target: const u8[:], method: const u8[:]) -> bool {
    guard target.len > 0 else { return false; }
    for b, i in target {
        guard b >= 0x21 && b <= 0x7E && b != '#' && b != '\\' else { return false; }
        if b == '%' {
            let valid_pct = i + 2 < target.len &&
                goose_core::is_ascii_hexdigit(target[i + 1]) &&
                goose_core::is_ascii_hexdigit(target[i + 2]);
            guard valid_pct else { return false; }
        }
    }
    if target[0] == '/' { return method != "CONNECT"; }
    if target.len == 1 && target[0] == '*' { return method == "OPTIONS"; }
    if method == "CONNECT" { return is_valid_authority_target(target); }
    return is_valid_absolute_target(target);
}

// Checks whether `s` contains any bare CR or bare LF not paired as `\r\n`.
fn has_bare_cr_or_lf(s: const u8[:]) -> bool {
    let n = s.len;
    for i in n {
        let b = s[i];
        if b == '\r' {
            guard i + 1 < n && s[i + 1] == '\n' else { return true; }
        }
        if b == '\n' {
            guard i > 0 && s[i - 1] == '\r' else { return true; }
        }
    }
    return false;
}

// Checks whether a comma-separated header value contains `token` (case-insensitive).
fn header_value_has_token(val: const u8[:], token: const u8[:]) -> bool {
    var rem = val;
    while rem.len > 0 {
        let head, tail, has_comma = goose_core::split_once_byte(rem, ',');
        if goose_core::eq_ascii_fold(goose_core::trim_lws(head), token) {
            return true;
        }
        if !has_comma { break; }
        rem = tail;
    }
    return false;
}

// ---- Zero-Copy RequestView Accessors ----------------------------------------

// Extracts zero-copy slice of `name` from `raw` for `hs`, returning "" if out of bounds.
inline fn header_slice_name(raw: const u8[:], hs: HeaderSlice) -> const u8[:] {
    let s = hs.name_start as i64;
    let e = hs.name_end as i64;
    guard s <= e && e <= raw.len else { return ""; }
    return raw[s..e];
}

// Extracts zero-copy slice of trimmed value from `raw` for `hs`, returning "" if out of bounds.
inline fn header_slice_val(raw: const u8[:], hs: HeaderSlice) -> const u8[:] {
    let s = hs.val_start as i64;
    let e = hs.val_end as i64;
    guard s <= e && e <= raw.len else { return ""; }
    return raw[s..e];
}

// Looks up the first header matching `name` (ASCII case-insensitive) as a zero-copy slice.
fn header(req: const RequestView&, name: const u8[:]) -> const u8[:] {
    let nlen = name.len;
    guard nlen > 0 else { return ""; }
    let raw = req.raw;
    let raw_len = raw.len;
    let first_lo = name[0] | 0x20;
    for &hs in req.headers {
        let s = hs.name_start as i64;
        let e = hs.name_end as i64;
        if s >= 0 && s < e && e <= raw_len && e - s == nlen &&
           (raw[s] | 0x20) == first_lo &&
           goose_core::eq_ascii_fold(raw[s..e], name) {
            return header_slice_val(raw, hs);
        }
    }
    return "";
}

// Returns true when `req` contains at least one header matching `name` (case-insensitive).
fn has_header(req: const RequestView&, name: const u8[:]) -> bool {
    let nlen = name.len;
    guard nlen > 0 else { return false; }
    let raw = req.raw;
    let raw_len = raw.len;
    let first_lo = name[0] | 0x20;
    for &hs in req.headers {
        let s = hs.name_start as i64;
        let e = hs.name_end as i64;
        if s >= 0 && s < e && e <= raw_len && e - s == nlen &&
           (raw[s] | 0x20) == first_lo &&
           goose_core::eq_ascii_fold(raw[s..e], name) {
            return true;
        }
    }
    return false;
}

// RFC 9112 Section 9.3: Persistence - determines whether the connection must close after this turn.
fn wants_close(req: const RequestView&) -> bool {
    return (req.flags & H1_FLAG_CONN_CLOSE) != 0 ||
        ((req.flags & H1_FLAG_HTTP10) != 0 && (req.flags & H1_FLAG_CONN_KEEP_ALIVE) == 0);
}

// Match outcome for query string parameter lookups in query_param_raw and query_param.
// Default/absent state is Missing.
enum QueryMatch {
    // Key was not found in req.query (also returned by query_param if percent-decoding or
    // output buffer append fails).
    Missing,
    // Key appeared without '=' (e.g. "?debug"). Returned value slice is empty.
    Valueless,
    // Key appeared with '=' (e.g. "?a=1" or "?a="). Value may still be empty for "?a=".
    Value,
}

// Decodes an application/x-www-form-urlencoded query value (`+` -> `' '`, `%XX` -> byte) into `out`.
// Rolls back `out` on malformed percent-escape or capacity overflow.
//
// Example:
//   raw = "hello%20world+ok", out = []
//   returns: true, out = "hello world ok"
fn decode_query_component<B>(raw: const u8[:], out: B&) -> bool {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    var idx: i64 = 0;
    let total = raw.len;
    while idx < total {
        let b = raw[idx];
        if b == '+' {
            guard buf_push(out, ' ') else { return false; }
            idx += 1;
            continue;
        }
        if b == '%' {
            guard idx + 3 <= total else { return false; }
            let dec_byte, ok_hex = goose_core::parse_u8_hex(raw[idx + 1..idx + 3]);
            guard ok_hex && buf_push(out, dec_byte) else { return false; }
            idx += 3;
            continue;
        }
        guard buf_push(out, b) else { return false; }
        idx += 1;
    }
    committed = true;
    return true;
}

// Looks up a raw (zero-copy) query parameter by `key` directly inside `req.query`.
fn query_param_raw(req: const RequestView&, key: const u8[:]) -> const u8[:], QueryMatch {
    guard key.len > 0 && req.query.len > 0 else { return "", QueryMatch.Missing; }
    var rem = req.query;
    while rem.len > 0 {
        let pair, tail, has_amp = goose_core::split_once_byte(rem, '&');
        if pair.len > 0 {
            let k, v, has_eq = goose_core::split_once_byte(pair, '=');
            if k == key {
                if !has_eq { return "", QueryMatch.Valueless; }
                return v, QueryMatch.Value;
            }
        }
        if !has_amp { break; }
        rem = tail;
    }
    return "", QueryMatch.Missing;
}

// Looks up and percent-decodes a query parameter from `req.query` into `out`.
// Unlike query_param_raw, returns QueryMatch.Missing if decode_query_component fails due to
// malformed %XX escapes or out capacity overflow, so callers cannot distinguish that from absent.
fn query_param<B>(req: const RequestView&, key: const u8[:], out: B&) -> QueryMatch {
    out.clear();
    let raw_val, m = query_param_raw(req, key);
    guard m == QueryMatch.Value else { return m; }
    guard decode_query_component(raw_val, out) else { return QueryMatch.Missing; }
    return QueryMatch.Value;
}

// ---- RFC 9112 Zero-Copy Request Parser --------------------------------------

// Parses a single decimal Content-Length item (RFC 9112 Section 6.2).
//
// Example:
//   head = " 1024 "
//   returns: 1024, ParseStatus.Complete
fn parse_cl_piece(head: const u8[:], max_body_bytes: i64 = MAX_H1_BODY_BYTES) -> i64, ParseStatus {
    let piece = goose_core::trim_lws(head);
    guard piece.len > 0 else { return 0, ParseStatus.BadRequest; }
    let cl_u, ok_u = goose_core::parse_u64_dec(piece);
    guard ok_u else { return 0, ParseStatus.BadRequest; }
    guard max_body_bytes >= 0 && cl_u <= (max_body_bytes as u64) else {
        return 0, ParseStatus.PayloadTooLarge;
    }
    return cl_u as i64, ParseStatus.Complete;
}

// RFC 9112 Section 6.2: Content-Length - validates single or identical comma-folded lengths and duplicates.
fn apply_content_length_header(
    val:            const u8[:],
    flags:          u16&,
    content_length: i64&,
    max_body_bytes: i64 = MAX_H1_BODY_BYTES,
) -> ParseStatus {
    guard (flags & H1_FLAG_HAS_TE) == 0 else { return ParseStatus.BadRequest; }
    guard val.len > 0 && val[0] != ',' && val[val.len - 1] != ',' else {
        return ParseStatus.BadRequest;
    }
    var rem = val;
    var has_first = false;
    var first_cl: i64 = 0;
    while rem.len > 0 {
        let head, tail, has_comma = goose_core::split_once_byte(rem, ',');
        let cl_i, st = parse_cl_piece(head, max_body_bytes);
        guard st == ParseStatus.Complete else { return st; }
        if !has_first {
            first_cl = cl_i;
            has_first = true;
        } else if cl_i != first_cl {
            return ParseStatus.BadRequest;
        }
        if !has_comma { break; }
        rem = tail;
    }
    guard has_first else { return ParseStatus.BadRequest; }
    if (flags & H1_FLAG_HAS_CL) != 0 && content_length != first_cl {
        return ParseStatus.BadRequest;
    }
    flags = flags | H1_FLAG_HAS_CL;
    content_length = first_cl;
    return ParseStatus.Complete;
}

inline fn is_known_non_chunked_coding(name: const u8[:]) -> bool {
    return goose_core::eq_ascii_fold(name, "gzip") ||
        goose_core::eq_ascii_fold(name, "deflate") ||
        goose_core::eq_ascii_fold(name, "compress") ||
        goose_core::eq_ascii_fold(name, "br") ||
        goose_core::eq_ascii_fold(name, "zstd") ||
        goose_core::eq_ascii_fold(name, "identity");
}

fn is_valid_h1_transfer_params(params: const u8[:]) -> bool {
    var rem = params;
    while rem.len > 0 {
        let head, tail, has_semi = goose_core::split_once_unquoted_byte(rem, ';');
        let p_str = goose_core::trim_lws(head);
        guard p_str.len > 0 else { return false; }
        let k_raw, v_raw, has_eq = goose_core::split_once_byte(p_str, '=');
        let k = goose_core::trim_lws(k_raw);
        let v = goose_core::trim_lws(v_raw);
        guard has_eq && is_valid_token(k) && v.len > 0 else { return false; }
        var v_pos: i64 = 0;
        guard scan_chunk_ext_val(v, v_pos) && v_pos == v.len else { return false; }
        if !has_semi { break; }
        rem = tail;
    }
    return true;
}

fn is_valid_h1_transfer_coding(coding: const u8[:]) -> bool, bool, bool {
    guard coding.len > 0 else { return false, false, false; }
    let semi = goose_core::find_unquoted_byte(coding, ';');
    guard semi >= 0 && semi <= coding.len else { return false, false, false; }
    let name = goose_core::trim_lws(coding[..semi]);
    guard is_valid_token(name) else { return false, false, false; }
    if goose_core::eq_ascii_fold(name, "chunked") {
        return semi == coding.len, true, false;
    }
    guard is_known_non_chunked_coding(name) else { return false, false, false; }
    let non_ident = !goose_core::eq_ascii_fold(name, "identity");
    if semi < coding.len {
        return is_valid_h1_transfer_params(coding[semi + 1..]), false, non_ident;
    }
    return true, false, non_ident;
}

inline fn record_te_coding_piece(
    head:            const u8[:],
    seen_chunked:    bool&,
    last_is_chunked: bool&,
    has_non_ident:   bool&,
) -> bool {
    let piece = goose_core::trim_lws(head);
    let ok_c, is_ch, non_ident = is_valid_h1_transfer_coding(piece);
    guard ok_c else { return false; }
    if is_ch {
        guard !seen_chunked else { return false; }
        seen_chunked = true;
        last_is_chunked = true;
    } else {
        last_is_chunked = false;
        if non_ident {
            has_non_ident = true;
        }
    }
    return true;
}

// RFC 9112 Section 6.1: Transfer-Encoding - supports stacked codings, rejects TE+CL, HTTP/1.0 TE, and non-final chunked.
fn apply_transfer_encoding_header(val: const u8[:], flags: u16&) -> ParseStatus {
    guard (flags & H1_FLAG_HAS_CL) == 0 && (flags & H1_FLAG_HTTP10) == 0 else {
        return ParseStatus.BadRequest;
    }
    guard (flags & H1_FLAG_TE_CHUNKED) == 0 else { return ParseStatus.BadRequest; }
    let trimmed = goose_core::trim_lws(val);
    guard trimmed.len > 0 && trimmed[0] != ',' && trimmed[trimmed.len - 1] != ',' else {
        return ParseStatus.BadRequest;
    }
    var rem = trimmed;
    var seen_chunked = false;
    var last_is_chunked = false;
    var has_non_ident = false;
    while rem.len > 0 {
        let head, tail, has_comma = goose_core::split_once_unquoted_byte(rem, ',');
        guard record_te_coding_piece(head, seen_chunked, last_is_chunked, has_non_ident) else {
            return ParseStatus.BadRequest;
        }
        if !has_comma { break; }
        rem = tail;
    }
    if seen_chunked && !last_is_chunked { return ParseStatus.BadRequest; }
    flags = flags | H1_FLAG_HAS_TE;
    if last_is_chunked {
        flags = flags | H1_FLAG_TE_CHUNKED;
    }
    if has_non_ident {
        flags = flags | H1_FLAG_TE_NON_CHUNKED;
    }
    return ParseStatus.Complete;
}

// Validates Host, Content-Length, Transfer-Encoding, and Connection framing semantics.
inline fn apply_request_framing_header(name: const u8[:], val: const u8[:], req: RequestView&) -> ParseStatus {
    let nlen = name.len;
    guard nlen > 0 else { return ParseStatus.BadRequest; }
    let first = name[0] | 0x20;
    if nlen == 4 && first == 'h' && is_hdr_host(name) {
        // RFC 9112 Section 3.2: Request Target - reject missing, malformed, or duplicate Host headers.
        guard (req.flags & H1_FLAG_HAS_HOST) == 0 && url::is_valid_http_host_header(val) else {
            return ParseStatus.BadRequest;
        }
        req.flags = req.flags | H1_FLAG_HAS_HOST;
        req.host = val;
        return ParseStatus.Complete;
    }
    if nlen == 10 && first == 'c' && is_hdr_connection(name) {
        apply_connection_header(val, req.flags);
        return ParseStatus.Complete;
    }
    if nlen == 14 && first == 'c' && is_hdr_content_length(name) {
        return apply_content_length_header(val, req.flags, req.content_length);
    }
    if nlen == 17 && first == 't' && is_hdr_transfer_encoding(name) {
        return apply_transfer_encoding_header(val, req.flags);
    }
    return ParseStatus.Complete;
}

// Advances cursor `pos` past any RFC 9110 OWS (' ' or '\t') bytes in `s`.
//
// Example:
//   s = ";  a=1", pos = 1
//   returns: pos = 3
fn advance_h1_lws(s: const u8[:], pos: i64&) {
    var p = pos;
    let n = s.len;
    guard p >= 0 && p < n else { return; }
    while p < n && goose_core::is_lws(s[p]) { p += 1; }
    pos = p;
}

// Parses an RFC 9112 §7.1.1 chunk-ext-val (token or quoted-string) starting after OWS.
// Advances `pos` past the value on success; restores `pos` on failure.
//
// Example:
//   ext = "name=\"v\\n1\"", pos = 5
//   returns: true, pos = 12
fn scan_chunk_ext_val(ext: const u8[:], pos: i64&) -> bool {
    let saved = pos;
    let n = ext.len;
    advance_h1_lws(ext, pos);
    let p0 = pos;
    guard p0 >= 0 && p0 < n else { pos = saved; return false; }
    if ext[p0] != '"' {
        h1_scan_tchars(ext, pos, n);
        guard pos > p0 else { pos = saved; return false; }
        return true;
    }
    var p = p0 + 1;
    var escaped = false;
    while p < n {
        guard p >= 0 else { pos = saved; return false; }
        let b = ext[p];
        p += 1;
        guard b == '\t' || (b >= 0x20 && b != 0x7F) else { pos = saved; return false; }
        if escaped {
            escaped = false;
        } else if b == '\\' {
            escaped = true;
        } else if b == '"' {
            pos = p;
            return true;
        }
    }
    pos = saved;
    return false;
}

// Validates RFC 9112 §7.1.1 chunk-ext syntax: *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] ).
inline fn is_valid_chunk_ext(ext: const u8[:]) -> bool {
    var pos: i64 = 0;
    let n = ext.len;
    while pos >= 0 && pos < n {
        advance_h1_lws(ext, pos);
        let name_start = pos;
        h1_scan_tchars(ext, pos, n);
        guard pos > name_start else { return false; }
        advance_h1_lws(ext, pos);
        if pos >= 0 && pos < n && ext[pos] == '=' {
            pos += 1;
            guard scan_chunk_ext_val(ext, pos) else { return false; }
            advance_h1_lws(ext, pos);
        }
        if pos >= n { return true; }
        guard pos >= 0 && ext[pos] == ';' else { return false; }
        pos += 1;
        guard pos < n else { return false; }
    }
    return false;
}

// Parses an RFC 9112 Section 7.1 chunk-size line (`hex-digits[;ext]`), validating chunk extensions.
//
// Example:
//   line = "1a;foo=bar"
//   returns: 26, ParseStatus.Complete
fn parse_chunk_size_and_ext(
    line:           const u8[:],
    max_body_bytes: i64 = MAX_H1_BODY_BYTES,
) -> i64, ParseStatus {
    let sz_raw, ext_raw, has_semi = goose_core::split_once_byte(line, ';');
    let sz_clean = if has_semi { goose_core::trim_lws_end(sz_raw) } else { sz_raw };
    guard sz_clean.len > 0 else { return 0, ParseStatus.BadRequest; }
    for b in sz_clean {
        guard goose_core::is_ascii_hexdigit(b) else { return 0, ParseStatus.BadRequest; }
    }
    if has_semi {
        guard is_valid_chunk_ext(ext_raw) else { return 0, ParseStatus.BadRequest; }
    }
    let parsed, ok_hex = goose_core::parse_u64_hex(sz_clean);
    guard ok_hex else { return 0, ParseStatus.BadRequest; }
    guard max_body_bytes >= 0 && parsed <= (max_body_bytes as u64) else {
        return 0, ParseStatus.PayloadTooLarge;
    }
    return parsed as i64, ParseStatus.Complete;
}

// RFC 9112 Section 7.1.2: Chunked Trailer Section - rejects framing, routing, auth, and conditional fields.
inline fn is_disallowed_h1_trailer_field(name: const u8[:]) -> bool {
    guard name.len > 0 && name[0] != ':' else { return true; }
    return match name.len {
        2 => goose_core::eq_ascii_fold(name, "te"),
        3 => goose_core::eq_ascii_fold(name, "age"),
        4 => goose_core::eq_ascii_fold(name, "host") || goose_core::eq_ascii_fold(name, "vary") ||
            goose_core::eq_ascii_fold(name, "date"),
        5 => goose_core::eq_ascii_fold(name, "range"),
        6 => goose_core::eq_ascii_fold(name, "expect") || goose_core::eq_ascii_fold(name, "pragma") ||
            goose_core::eq_ascii_fold(name, "cookie"),
        7 => goose_core::eq_ascii_fold(name, "trailer") || goose_core::eq_ascii_fold(name, "upgrade") ||
            goose_core::eq_ascii_fold(name, "warning") || goose_core::eq_ascii_fold(name, "expires"),
        8 => goose_core::eq_ascii_fold(name, "location") || goose_core::eq_ascii_fold(name, "if-match") ||
            goose_core::eq_ascii_fold(name, "if-range"),
        10 => goose_core::eq_ascii_fold(name, "connection") || goose_core::eq_ascii_fold(name, "keep-alive") ||
            goose_core::eq_ascii_fold(name, "set-cookie"),
        11 => goose_core::eq_ascii_fold(name, "retry-after"),
        12 => goose_core::eq_ascii_fold(name, "max-forwards") || goose_core::eq_ascii_fold(name, "content-type"),
        13 => goose_core::eq_ascii_fold(name, "authorization") || goose_core::eq_ascii_fold(name, "cache-control") ||
            goose_core::eq_ascii_fold(name, "content-range") || goose_core::eq_ascii_fold(name, "if-none-match"),
        14 => goose_core::eq_ascii_fold(name, "content-length"),
        16 => goose_core::eq_ascii_fold(name, "proxy-connection") || goose_core::eq_ascii_fold(name, "www-authenticate") ||
            goose_core::eq_ascii_fold(name, "content-encoding"),
        17 => goose_core::eq_ascii_fold(name, "transfer-encoding") || goose_core::eq_ascii_fold(name, "if-modified-since"),
        18 => goose_core::eq_ascii_fold(name, "proxy-authenticate"),
        19 => goose_core::eq_ascii_fold(name, "proxy-authorization") || goose_core::eq_ascii_fold(name, "if-unmodified-since"),
        _ => false,
    };
}

inline fn validate_chunk_trailer_line(t_line: const u8[:]) -> bool {
    let col = goose_core::index_of_byte(t_line, ':');
    guard col > 0 && col < t_line.len else { return false; }
    let t_name = t_line[..col];
    guard is_valid_token(t_name) && !is_disallowed_h1_trailer_field(t_name) else {
        return false;
    }
    let t_val = goose_core::trim_lws(t_line[col + 1..]);
    return is_valid_field_value(t_val);
}

// Scans one strict CRLF-terminated line at the start of `rem`, rejecting bare CR/LF.
//
// Example:
//   rem = "5;ext=1\r\nhello"
//   returns: "5;ext=1", 9, ParseStatus.Complete
fn scan_strict_crlf_line(rem: const u8[:]) -> const u8[:], i64, ParseStatus {
    let crlf = goose_core::find_crlf(rem);
    if crlf < 0 {
        let check_slice, _ = goose_core::strip_suffix(rem, "\r");
        if has_bare_cr_or_lf(check_slice) { return "", 0, ParseStatus.BadRequest; }
        return "", 0, ParseStatus.Incomplete;
    }
    guard crlf <= rem.len else { return "", 0, ParseStatus.BadRequest; }
    let line = rem[..crlf];
    guard !has_bare_cr_or_lf(line) else { return "", 0, ParseStatus.BadRequest; }
    let next_off = goose_core::add_sat_i64(crlf, 2);
    guard next_off > crlf && next_off <= rem.len else { return "", 0, ParseStatus.Incomplete; }
    return line, next_off, ParseStatus.Complete;
}

// Parses an RFC 9112 Section 7.1.2 trailer-section (`*( field-line CRLF ) CRLF`) starting right after `0\r\n`.
// Returns `(consumed_bytes, ParseStatus)`.
//
// Example:
//   after_hdr = "X-Checksum: abc\r\n\r\n"
//   returns: 19, ParseStatus.Complete
fn parse_chunk_trailer_section(after_hdr: const u8[:]) -> i64, ParseStatus {
    if after_hdr.len >= 2 && after_hdr[0] == '\r' && after_hdr[1] == '\n' {
        return 2, ParseStatus.Complete;
    }
    let hdr_n = after_hdr.len;
    var t_pos:   i64 = 0;
    var t_count: i64 = 0;
    while t_pos >= 0 && t_pos < hdr_n {
        let t_line, step, line_st = scan_strict_crlf_line(after_hdr[t_pos..]);
        guard line_st == ParseStatus.Complete else { return 0, line_st; }
        guard step > 0 && step <= hdr_n - t_pos else { return 0, ParseStatus.BadRequest; }
        t_pos += step;
        if t_line.len == 0 {
            return t_pos, ParseStatus.Complete;
        }
        guard validate_chunk_trailer_line(t_line) else { return 0, ParseStatus.BadRequest; }
        t_count += 1;
        guard t_count <= MAX_H1_HEADERS && t_pos <= MAX_H1_HEAD_BYTES else {
            return 0, ParseStatus.HeadersTooLarge;
        }
    }
    return 0, ParseStatus.Incomplete;
}

// Parses a chunk-size line containing RFC 9112 §7.1.1 chunk extensions or BWS.
//
// Example:
//   src = "5;ext=1\r\nhello\r\n", pos = 0 -> 5, 9, ParseStatus.Complete
fn scan_chunk_ext_head(
    src:            const u8[:],
    pos:            i64,
    max_body_bytes: i64,
) -> i64, i64, ParseStatus {
    let line, hdr_end, line_st = scan_strict_crlf_line(src[pos..]);
    guard line_st == ParseStatus.Complete else { return 0, 0, line_st; }
    let ext_sz, sz_st = parse_chunk_size_and_ext(line, max_body_bytes);
    guard sz_st == ParseStatus.Complete else { return 0, 0, sz_st; }
    let data_start = goose_core::add_sat_i64(pos, hdr_end);
    guard data_start >= pos && data_start <= src.len else { return 0, 0, ParseStatus.BadRequest; }
    return ext_sz, data_start, ParseStatus.Complete;
}

fn finish_plain_chunk_head(
    src:            const u8[:],
    pos:            i64,
    p:              i64,
    chunk_sz:       i64,
    sig_digits:     i64,
    too_large:      bool,
    max_body_bytes: i64,
) -> i64, i64, ParseStatus {
    guard p > pos && sig_digits <= 16 else { return 0, 0, ParseStatus.BadRequest; }
    guard p <= src.len - 2 else { return 0, 0, ParseStatus.Incomplete; }
    guard src[p + 1] == '\n' else { return 0, 0, ParseStatus.BadRequest; }
    guard max_body_bytes >= 0 && !too_large && chunk_sz <= max_body_bytes else {
        return 0, 0, ParseStatus.PayloadTooLarge;
    }
    return chunk_sz, p + 2, ParseStatus.Complete;
}

inline fn accum_chunk_hex_digit(d: i64, chunk_sz: i64&, sig_digits: i64&, too_large: bool&) {
    if sig_digits > 0 || d != 0 { sig_digits += 1; }
    if sig_digits > 16 || chunk_sz > 0x07FFFFFFFFFFFFFF {
        too_large = true;
    } else {
        chunk_sz = (chunk_sz << 4) | d;
    }
}

// Scans hex chunk-size digits at `src[pos..]`, returning `(chunk_sz, data_start, status)`.
//
// Example:
//   src = "1a\r\n...", pos = 0 -> 26, 4, ParseStatus.Complete
fn scan_chunk_hex_head(
    src:            const u8[:],
    pos:            i64,
    max_body_bytes: i64,
) -> i64, i64, ParseStatus {
    let n = src.len;
    var p = pos;
    var chunk_sz:   i64  = 0;
    var sig_digits: i64  = 0;
    var too_large:  bool = false;
    while p >= 0 && p < n {
        let cls = H1_BYTE_CLS[src[p]];
        if (cls & 0x08) == 0 { break; }
        accum_chunk_hex_digit(cls >> 4, chunk_sz, sig_digits, too_large);
        p += 1;
    }
    guard p < n else { return 0, 0, ParseStatus.Incomplete; }
    let sep = src[p];
    if sep == '\r' {
        return finish_plain_chunk_head(src, pos, p, chunk_sz, sig_digits, too_large, max_body_bytes);
    }
    guard p > pos && (sep == ';' || sep == ' ' || sep == '\t') else {
        return 0, 0, ParseStatus.BadRequest;
    }
    return scan_chunk_ext_head(src, pos, max_body_bytes);
}

// Parses one RFC 9112 Section 7.1 chunk at `src[cursor..]`, advancing `cursor` past its trailing CRLF
// (or past the terminal trailer-section and CRLF for the `0` chunk).
// Returns `(data_start, data_end, Complete)`; `data_start == data_end` signals the terminal `0\r\n` chunk.
// Leaves `cursor` unchanged when returning a non-Complete status.
//
// Example:
//   src = "5\r\nhello\r\n", cursor = 0
//   returns: 3, 8, ParseStatus.Complete, cursor = 10
fn parse_next_chunk_span(
    src:            const u8[:],
    cursor:         i64&,
    max_body_bytes: i64 = MAX_H1_BODY_BYTES,
) -> i64, i64, ParseStatus {
    let n = src.len;
    let pos = cursor;
    guard pos >= 0 && pos < n else { return 0, 0, ParseStatus.Incomplete; }
    let chunk_sz, data_start, head_st = scan_chunk_hex_head(src, pos, max_body_bytes);
    guard head_st == ParseStatus.Complete else { return 0, 0, head_st; }
    guard data_start >= 0 && data_start <= n else { return 0, 0, ParseStatus.BadRequest; }
    if chunk_sz == 0 {
        if data_start <= n - 2 && src[data_start] == '\r' && src[data_start + 1] == '\n' {
            cursor = data_start + 2;
            return data_start, data_start, ParseStatus.Complete;
        }
        let tr_len, tr_st = parse_chunk_trailer_section(src[data_start..]);
        guard tr_st == ParseStatus.Complete else { return 0, 0, tr_st; }
        cursor = goose_core::add_sat_i64(data_start, tr_len);
        return data_start, data_start, ParseStatus.Complete;
    }
    guard chunk_sz > 0 && chunk_sz <= n - data_start else { return 0, 0, ParseStatus.Incomplete; }
    let data_end = data_start + chunk_sz;
    if data_end < n && src[data_end] != '\r' { return 0, 0, ParseStatus.BadRequest; }
    guard data_end <= n - 2 else { return 0, 0, ParseStatus.Incomplete; }
    guard src[data_end + 1] == '\n' else { return 0, 0, ParseStatus.BadRequest; }
    cursor = data_end + 2;
    return data_start, data_end, ParseStatus.Complete;
}

// Scans a chunked body in `src` (RFC 9112 Section 7.1), returning total framed bytes consumed.
//
// Example:
//   src = "5\r\nhello\r\n0\r\n\r\n"
//   returns: 15, ParseStatus.Complete
fn scan_chunked_framing(src: const u8[:]) -> i64, ParseStatus {
    var cursor:     i64 = 0;
    var total_body: i64 = 0;
    let total = src.len;
    while cursor < total {
        let d_start, d_end, st = parse_next_chunk_span(src, cursor);
        guard st == ParseStatus.Complete else { return 0, st; }
        if d_start == d_end { return cursor, ParseStatus.Complete; }
        total_body += d_end - d_start;
        guard total_body <= MAX_H1_BODY_BYTES else { return 0, ParseStatus.PayloadTooLarge; }
    }
    return 0, ParseStatus.Incomplete;
}

// Decodes RFC 9112 Section 7.1 chunked body bytes into `out`. Rolls back `out` on error.
//
// Example:
//   raw_chunked = "5\r\nhello\r\n0\r\n\r\n", out = []
//   returns: 15, ParseStatus.Complete, out = "hello"
fn decode_chunked_body<B>(
    raw_chunked:    const u8[:],
    out:            B&,
    max_body_bytes: i64 = MAX_H1_BODY_BYTES,
) -> i64, ParseStatus {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var cursor:     i64 = 0;
    var rem_budget: i64 = max_body_bytes;
    let total = raw_chunked.len;
    while cursor < total {
        let d_start, d_end, st = parse_next_chunk_span(raw_chunked, cursor, rem_budget);
        guard st == ParseStatus.Complete else { return 0, st; }
        if d_start == d_end {
            committed = true;
            return cursor, ParseStatus.Complete;
        }
        guard d_start >= 0 && d_start <= d_end && d_end <= total else {
            return 0, ParseStatus.BadRequest;
        }
        guard buf_append(out, raw_chunked[d_start..d_end]) else {
            return 0, ParseStatus.PayloadTooLarge;
        }
        rem_budget -= d_end - d_start;
    }
    return 0, ParseStatus.Incomplete;
}

// Extracts origin-relative `path` and `query` slices from a validated request target.
//
// Example:
//   target = "http://example.com/users/42?role=admin", method = "GET"
//   returns: path = "/users/42", query = "role=admin"
fn extract_target_path_query(
    target:    const u8[:],
    method:    const u8[:],
    path_out:  const u8[:]&,
    query_out: const u8[:]&,
) {
    if method == "CONNECT" || (target.len == 1 && target[0] == '*') {
        path_out = target;
        query_out = "";
        return;
    }
    let scheme_len = absolute_target_scheme_len(target);
    if scheme_len > 0 && scheme_len <= target.len {
        let rest = target[scheme_len..];
        let sl = goose_core::index_of_byte(rest, '/');
        let qm = goose_core::index_of_byte(rest, '?');
        if sl >= 0 && sl < rest.len && (qm < 0 || sl < qm) {
            let p, q, _ = goose_core::split_once_byte(rest[sl..], '?');
            path_out = p;
            query_out = q;
            return;
        }
        path_out = "/";
        let q_off = qm + 1;
        query_out = if qm >= 0 && q_off >= 0 && q_off <= rest.len { rest[q_off..] } else { "" };
        return;
    }
    let p, q, _ = goose_core::split_once_byte(target, '?');
    path_out = p;
    query_out = q;
}

// RFC 9112 Section 3.2.2: extracts the authority component of an absolute-form target.
// Example:
//   target = "http://ex.test:8080/path", method = "GET"
//   returns: "ex.test:8080"
inline fn extract_absolute_target_authority(target: const u8[:], method: const u8[:]) -> const u8[:] {
    if method == "CONNECT" || (target.len == 1 && target[0] == '*') { return ""; }
    let scheme_len = absolute_target_scheme_len(target);
    guard scheme_len > 0 && scheme_len < target.len else { return ""; }
    let rest = target[scheme_len..];
    let sl = goose_core::index_of_byte(rest, '/');
    let qm = goose_core::index_of_byte(rest, '?');
    var auth_end = rest.len;
    if sl >= 0 && sl < auth_end { auth_end = sl; }
    if qm >= 0 && qm < auth_end { auth_end = qm; }
    guard auth_end > 0 && auth_end <= rest.len else { return ""; }
    return rest[..auth_end];
}

// Resolves framed body bounds (chunked or Content-Length) for a parsed request head.
//
// Example:
//   wire = "...\r\n\r\nhello", body_start = 42, req.content_length = 5
//   returns: 47, ParseStatus.Complete, req.body = "hello"
fn resolve_request_body_bounds(wire: const u8[:], body_start: i64, req: RequestView&) -> i64, ParseStatus {
    guard body_start >= 0 && body_start <= wire.len else { return 0, ParseStatus.Incomplete; }
    if (req.flags & H1_FLAG_HAS_TE) != 0 {
        let chunk_consumed, c_st = scan_chunked_framing(wire[body_start..]);
        guard c_st == ParseStatus.Complete else { return 0, c_st; }
        let total = body_start + chunk_consumed;
        guard chunk_consumed >= 0 && total >= body_start && total <= wire.len else {
            return 0, ParseStatus.BadRequest;
        }
        req.body = wire[body_start..total];
        return total, ParseStatus.Complete;
    }
    guard req.content_length >= 0 && req.content_length <= wire.len - body_start else {
        return 0, ParseStatus.Incomplete;
    }
    let total = body_start + req.content_length;
    guard total >= body_start && total <= wire.len else { return 0, ParseStatus.Incomplete; }
    req.body = wire[body_start..total];
    return total, ParseStatus.Complete;
}

inline fn view_incomplete_or_431(wire_len: i64) -> ParseStatus {
    return if wire_len > MAX_H1_HEAD_BYTES { ParseStatus.HeadersTooLarge } else { ParseStatus.Incomplete };
}

checkfree inline fn validate_h1_pct_escape(wire: const u8[:], i: i64, inc_st: ParseStatus) -> ParseStatus {
    guard i >= 0 && i <= wire.len - 2 else { return inc_st; }
    guard (H1_BYTE_CLS[wire[i + 1]] & 0x08) != 0 else { return ParseStatus.BadRequest; }
    guard i <= wire.len - 3 else { return inc_st; }
    guard (H1_BYTE_CLS[wire[i + 2]] & 0x08) != 0 else { return ParseStatus.BadRequest; }
    return ParseStatus.Complete;
}

checkfree inline fn skip_origin_plain4(s: const u8[:], pos: i64&) {
    let slen = s.len;
    var i = pos;
    while i >= 0 && i <= slen - 4 {
        let w = s[i..i + 4];
        let m = H1_BYTE_CLS[w[0]] & H1_BYTE_CLS[w[1]] & H1_BYTE_CLS[w[2]] & H1_BYTE_CLS[w[3]];
        if (m & 0x01) == 0 { break; }
        i += 4;
    }
    pos = i;
}

checkfree inline fn step_origin_special(
    wire:   const u8[:],
    b:      u8,
    i:      i64&,
    q_pos:  i64&,
    inc_st: ParseStatus,
) -> ParseStatus {
    if b == '?' {
        if q_pos < 0 { q_pos = i; }
        i += 1;
        return ParseStatus.Complete;
    }
    guard b == '%' else { return ParseStatus.BadRequest; }
    let p_st = validate_h1_pct_escape(wire, i, inc_st);
    guard p_st == ParseStatus.Complete else { return p_st; }
    i += 3;
    return ParseStatus.Complete;
}

// Scans and validates an origin-form request target (`/...`) in one pass with 4-byte unrolling.
// Shared between `RequestView` (`h1/wire.goose`) and `H1Req` (`h1/fast.goose`).
//
// Example:
//   wire = "GET /api/v1/orders?page=2 HTTP/1.1\r\n", start = 5, max_head = 8192
//   returns: 25, q_pos = 18, ParseStatus.Complete
checkfree fn scan_origin_target(
    wire:     const u8[:],
    start:    i64,
    max_head: i64,
    inc_st:   ParseStatus,
    q_pos:    i64&,
) -> i64, ParseStatus {
    let lim = min(max_head, wire.len);
    guard lim >= 0 && lim <= wire.len else { return 0, inc_st; }
    let s = wire[..lim];
    let slen = s.len;
    var i = start;
    q_pos = -1;
    while i >= 0 && i < slen {
        skip_origin_plain4(s, i);
        guard i >= 0 && i < slen else { break; }
        let b = s[i];
        if (H1_BYTE_CLS[b] & 0x01) != 0 { i += 1; continue; }
        if b == ' ' { return i, ParseStatus.Complete; }
        let st = step_origin_special(wire, b, i, q_pos, inc_st);
        guard st == ParseStatus.Complete else { return 0, st; }
    }
    return 0, inc_st;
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

// Validates `HTTP/1.x\r\n` at `wire[v_start]` and records `H1_FLAG_HTTP10` if 1.0.
//
// Example:
//   wire = "GET / HTTP/1.1\r\nHost: x\r\n\r\n", v_start = 6, max_head = 8192
//   returns: 16, ParseStatus.Complete
fn parse_http_ver_crlf(
    wire:     const u8[:],
    v_start:  i64,
    max_head: i64,
    inc_st:   ParseStatus,
    flags:    u16&,
) -> i64, ParseStatus {
    guard v_start >= 0 && v_start <= wire.len else { return 0, inc_st; }
    if wire.len - v_start < 10 {
        let p_st = check_partial_http_ver(wire[v_start..]);
        if p_st == ParseStatus.BadRequest { return 0, ParseStatus.BadRequest; }
        return 0, inc_st;
    }
    let vw = goose_core::read_le_u64(wire, v_start);
    if vw == H1_VER_10_LE {
        flags = flags | H1_FLAG_HTTP10;
    } else if vw != H1_VER_11_LE {
        return 0, ParseStatus.BadRequest;
    }
    guard goose_core::read_le_u16(wire, v_start + 8) == H1_CRLF_LE else {
        return 0, ParseStatus.BadRequest;
    }
    let hdr_start = v_start + 10;
    guard hdr_start <= max_head else { return 0, ParseStatus.HeadersTooLarge; }
    return hdr_start, ParseStatus.Complete;
}

// Scans and validates a non-origin request target (absolute, authority, or `*`) for `RequestView`.
//
// Example:
//   wire = "GET http://ex.test/a HTTP/1.1\r\n", t_start = 4, limit = 31
//   returns: 20, ParseStatus.Complete
fn scan_view_non_origin_target(
    wire:    const u8[:],
    t_start: i64,
    limit:   i64,
    req:     RequestView&,
) -> i64, ParseStatus {
    let lim = min(max(limit, 0), wire.len);
    let s = wire[..lim];
    let slen = s.len;
    var i = t_start;
    while i >= 0 && i < slen && s[i] != ' ' { i += 1; }
    guard i >= t_start && i < slen else { return 0, view_incomplete_or_431(wire.len); }
    let target = s[t_start..i];
    guard is_valid_request_target(target, req.method) else { return 0, ParseStatus.BadRequest; }
    req.target = target;
    extract_target_path_query(target, req.method, req.path, req.query);
    return i, ParseStatus.Complete;
}

// Scans the HTTP method token at the start of `wire[..limit]` up to `' '`.
//
// Example:
//   wire = "GET / HTTP/1.1\r\n", limit = 16 -> 3, ParseStatus.Complete
fn scan_view_method(wire: const u8[:], limit: i64, inc_st: ParseStatus) -> i64, ParseStatus {
    if limit >= 4 && goose_core::read_le_u32(wire, 0) == H1_GET_SP_LE { return 3, ParseStatus.Complete; }
    if limit >= 5 && goose_core::read_le_u32(wire, 0) == H1_POST_LE && wire[4] == ' ' {
        return 4, ParseStatus.Complete;
    }
    var sp1: i64 = 0;
    h1_scan_tchars(wire, sp1, limit);
    guard sp1 < limit else { return 0, inc_st; }
    guard sp1 > 0 && wire[sp1] == ' ' else { return 0, ParseStatus.BadRequest; }
    return sp1, ParseStatus.Complete;
}

inline fn apply_view_origin_target(
    wire:    const u8[:],
    t_start: i64,
    t_end:   i64,
    q_pos:   i64,
    req:     RequestView&,
) -> bool {
    let p_end = if q_pos >= 0 && q_pos <= t_end { q_pos } else { t_end };
    guard t_start >= 0 && t_start <= p_end && p_end <= t_end && t_end <= wire.len else { return false; }
    req.target = wire[t_start..t_end];
    req.path = wire[t_start..p_end];
    if q_pos >= 0 && q_pos < t_end { req.query = wire[q_pos + 1..t_end]; }
    return true;
}

// Parses a single-pass `METHOD SP target SP HTTP/1.x\r\n` request line directly into `req`.
//
// Example:
//   wire = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"
//   returns: 22, is_origin = true, ParseStatus.Complete
fn scan_view_request_line(wire: const u8[:], req: RequestView&) -> i64, bool, ParseStatus {
    let limit = min(wire.len, MAX_H1_HEAD_BYTES);
    let inc_st = view_incomplete_or_431(wire.len);
    let sp1, m_st = scan_view_method(wire, limit, inc_st);
    guard m_st == ParseStatus.Complete else { return 0, false, m_st; }
    guard sp1 >= 0 && sp1 <= limit else { return 0, false, ParseStatus.BadRequest; }
    req.method = wire[..sp1];

    let t_start = sp1 + 1;
    guard t_start < limit else { return 0, false, inc_st; }
    var t_end: i64 = 0;
    var is_origin = false;
    if wire[t_start] == '/' && req.method != "CONNECT" {
        is_origin = true;
        var q_pos: i64 = -1;
        let end_i, st_t = scan_origin_target(wire, t_start + 1, limit, inc_st, q_pos);
        guard st_t == ParseStatus.Complete else { return 0, false, st_t; }
        t_end = end_i;
        guard apply_view_origin_target(wire, t_start, t_end, q_pos, req) else {
            return 0, false, ParseStatus.BadRequest;
        }
    } else {
        let end_i, st_t = scan_view_non_origin_target(wire, t_start, limit, req);
        guard st_t == ParseStatus.Complete else { return 0, false, st_t; }
        t_end = end_i;
    }
    let hdr_start, v_st = parse_http_ver_crlf(wire, t_end + 1, MAX_H1_HEAD_BYTES, inc_st, req.flags);
    return hdr_start, is_origin, v_st;
}

inline fn commit_view_header_span(
    s:          const u8[:],
    name_start: i64,
    name_end:   i64,
    val_start:  i64,
    val_end:    i64,
    req:        RequestView&,
) -> ParseStatus {
    let hs = HeaderSlice {
        name_start: name_start as u16,
        name_end:   name_end as u16,
        val_start:  val_start as u16,
        val_end:    val_end as u16,
    };
    guard buf_push(req.headers, hs) else { return ParseStatus.HeadersTooLarge; }
    let nlen = name_end - name_start;
    if nlen == 4 || nlen == 10 || nlen == 14 || nlen == 17 {
        guard name_start >= 0 && name_start <= name_end && name_end <= s.len &&
              val_start >= 0 && val_start <= val_end && val_end <= s.len else {
            return ParseStatus.BadRequest;
        }
        return apply_request_framing_header(s[name_start..name_end], s[val_start..val_end], req);
    }
    return ParseStatus.Complete;
}

// Scans one strict CRLF-terminated header line at `s[pos..]`, pushing its span into `req`.
//
// Example:
//   wire = "Host: api.example.com\r\n\r\n", s = wire, pos = 0
//   returns: ParseStatus.Complete, pos = 23
inline fn scan_view_one_header(wire: const u8[:], s: const u8[:], pos: i64&, req: RequestView&) -> ParseStatus {
    let slen = s.len;
    let inc_st = view_incomplete_or_431(wire.len);
    let name_start = pos;
    var p = pos;
    guard name_start >= 0 && name_start < slen else { return inc_st; }
    h1_scan_tchars(s, p, slen);
    guard p >= name_start && p < slen else { return inc_st; }
    guard p > name_start && s[p] == ':' else { return ParseStatus.BadRequest; }
    let name_end = p;
    p += 1;
    h1_skip_lws(s, p);
    let val_start = p;
    h1_scan_field_val(s, p, slen);
    guard val_start >= 0 && p >= val_start && p < slen else { return inc_st; }
    guard s[p] == '\r' else { return ParseStatus.BadRequest; }
    guard p <= wire.len - 2 else { return inc_st; }
    guard wire[p + 1] == '\n' else { return ParseStatus.BadRequest; }
    let val_end = h1_trim_lws_end(s, val_start, p);
    let st = commit_view_header_span(s, name_start, name_end, val_start, val_end, req);
    guard st == ParseStatus.Complete else { return st; }
    pos = p + 2;
    return ParseStatus.Complete;
}

inline fn finalize_view_request_head(req: RequestView&, is_origin: bool) -> ParseStatus {
    // RFC 9112 Section 3.2: Request Target - HTTP/1.1 requests MUST include a Host header field.
    guard (req.flags & H1_FLAG_HTTP10) != 0 || (req.flags & H1_FLAG_HAS_HOST) != 0 else {
        return ParseStatus.BadRequest;
    }
    if !is_origin {
        // RFC 9112 Section 3.2.2: absolute-form authority overrides the received Host header.
        let abs_auth = extract_absolute_target_authority(req.target, req.method);
        if abs_auth.len > 0 { req.host = abs_auth; }
        // RFC 9110 Section 9.3.6: CONNECT requests carry no content.
        if req.method == "CONNECT" {
            guard (req.flags & H1_FLAG_HAS_TE) == 0 && req.content_length <= 0 else {
                return ParseStatus.BadRequest;
            }
        }
    }
    // RFC 9112 Section 6.3: If Transfer-Encoding is present in a request, chunked MUST be final.
    if (req.flags & H1_FLAG_HAS_TE) != 0 {
        guard (req.flags & H1_FLAG_TE_CHUNKED) != 0 else { return ParseStatus.BadRequest; }
    }
    return ParseStatus.Complete;
}

// Parses a raw HTTP/1.1 request directly into a zero-copy `RequestView` over `wire` (RFC 9112).
// Single-pass SWAR scanner with zero copies on request path, headers, or body.
//
// Example:
//   wire = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"
//   returns: RequestView { method: "GET", path: "/health", .. }, 41, ParseStatus.Complete
fn parse_request_view(wire: const u8[:]) -> RequestView, i64, ParseStatus {
    guard wire.len > 0 else { return RequestView { .. }, 0, ParseStatus.Incomplete; }
    var req = RequestView { raw: wire, .. };
    let hdr_start, is_origin, rl_st = scan_view_request_line(wire, req);
    guard rl_st == ParseStatus.Complete else { return RequestView { .. }, 0, rl_st; }

    let limit = min(wire.len, MAX_H1_HEAD_BYTES);
    let head = wire[..limit];
    var pos = hdr_start;
    while pos >= 0 && pos < limit {
        if head[pos] == '\r' {
            guard pos + 1 < wire.len else {
                return RequestView { .. }, 0, view_incomplete_or_431(wire.len);
            }
            guard wire[pos + 1] == '\n' else { return RequestView { .. }, 0, ParseStatus.BadRequest; }
            let body_start = pos + 2;
            guard body_start <= MAX_H1_HEAD_BYTES else {
                return RequestView { .. }, 0, ParseStatus.HeadersTooLarge;
            }
            let f_st = finalize_view_request_head(req, is_origin);
            guard f_st == ParseStatus.Complete else { return RequestView { .. }, 0, f_st; }
            if (req.flags & (H1_FLAG_HAS_TE | H1_FLAG_HAS_CL)) == 0 {
                return req, body_start, ParseStatus.Complete;
            }
            let total, b_st = resolve_request_body_bounds(wire, body_start, req);
            guard b_st == ParseStatus.Complete else { return RequestView { .. }, 0, b_st; }
            return req, total, ParseStatus.Complete;
        }
        let h_st = scan_view_one_header(wire, head, pos, req);
        guard h_st == ParseStatus.Complete else { return RequestView { .. }, 0, h_st; }
    }
    return RequestView { .. }, 0, view_incomplete_or_431(wire.len);
}

// ---- Zero-Copy / Stack-Bounded Response Serializer --------------------------

// Resets `res` to a clean `200 OK` state for reuse across pipelined keep-alive requests.
fn reset_response(res: ResponseView&) {
    res = ResponseView { .. };
}

// Configures `res` with a zero-copy `text/plain` slice (no copy into `body_buf`).
fn set_text_view(res: ResponseView&, status: u16, body_view: const u8[:]) {
    res.status_code = status;
    let _ = buf_set(res.content_type, "text/plain");
    res.body_buf.clear();
    res.body = body_view;
}

// Configures `res` with a zero-copy `application/json` slice (no copy into `body_buf`).
fn set_json_view(res: ResponseView&, status: u16, body_view: const u8[:]) {
    res.status_code = status;
    let _ = buf_set(res.content_type, "application/json");
    res.body_buf.clear();
    res.body = body_view;
}

// Copies a dynamic body into `res.body_buf` with explicit content type and status.
fn set_body_buf(res: ResponseView&, status: u16, content_type: const u8[:], body: const u8[:]) -> bool {
    guard is_valid_field_value(content_type) &&
          content_type.len <= res.content_type.cap &&
          body.len <= res.body_buf.cap else {
        return false;
    }
    res.status_code = status;
    let _ = buf_set(res.content_type, content_type);
    res.body = "";
    let _ = buf_set(res.body_buf, body);
    return true;
}

// Appends a dynamic chunk to `res.body_buf` (clears zero-copy `res.body` view).
fn write_body(res: ResponseView&, chunk: const u8[:]) -> bool {
    res.body = "";
    return buf_append(res.body_buf, chunk);
}

inline fn is_forbidden_response_extra_header(name: const u8[:]) -> bool {
    return goose_core::eq_ascii_fold(name, "content-length") ||
        goose_core::eq_ascii_fold(name, "transfer-encoding") ||
        goose_core::eq_ascii_fold(name, "host");
}

// Appends a validated header line (`Name: Value\r\n`) to `res.extra_hdrs`. Rolls back on overflow.
// Rejects framing/routing headers (`Content-Length`, `Transfer-Encoding`, `Host`) to prevent smuggling.
fn add_header(res: ResponseView&, name: const u8[:], val: const u8[:]) -> bool {
    guard is_valid_token(name) && is_valid_field_value(val) else { return false; }
    guard !is_forbidden_response_extra_header(name) else { return false; }
    let saved_len = res.extra_hdrs.len;
    var committed = false;
    defer if !committed { res.extra_hdrs.resize(saved_len); };
    guard buf_append(res.extra_hdrs, name) &&
          buf_append(res.extra_hdrs, ": ") &&
          buf_append(res.extra_hdrs, val) &&
          buf_append(res.extra_hdrs, "\r\n") else {
        return false;
    }
    committed = true;
    return true;
}

// RFC 9110 Section 15: Status Codes - canonical reason phrase lookup.
fn status_phrase(code: u16) -> const u8[:] {
    return match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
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
        _ => "Unknown",
    };
}

// RFC 9112 Section 6.3: Message Body Length - 1xx, 204, and 304 responses never carry a body.
inline fn is_empty_body_status(code: u16) -> bool {
    return (code >= 100 && code < 200) || code == 204 || code == 304;
}

inline fn active_response_body(res: const ResponseView&) -> const u8[:] {
    return if res.body.len > 0 { res.body } else { res.body_buf[..] };
}

const H1_200_JSON_CL: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ";
const H1_200_TEXT_CL: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ";

inline fn append_cl_digits<B>(body_len: i64, out: B&) -> bool {
    if body_len < 10 { return buf_push(out, ('0' + body_len) as! u8); }
    if body_len < 100 {
        return buf_push(out, ('0' + (body_len / 10)) as! u8) &&
            buf_push(out, ('0' + (body_len % 10)) as! u8);
    }
    var num: u8[24] = [0; 24];
    let n = goose_core::fast_u64toa(body_len as u64, num[..]);
    return n > 0 && n <= num.len && buf_append(out, num[..n]);
}

inline fn serialize_response_head_slow<B>(res: const ResponseView&, body_len: i64, out: B&) -> bool {
    var code_buf: u8[..8] = [];
    goose_core::format_u64_dec(res.status_code as u64, code_buf);
    guard buf_append(out, "HTTP/1.1 ") && buf_append(out, code_buf[..]) &&
          buf_append(out, " ") && buf_append(out, status_phrase(res.status_code)) &&
          buf_append(out, "\r\n") else {
        return false;
    }
    if res.content_type.len > 0 {
        guard buf_append(out, "Content-Type: ") && buf_append(out, res.content_type[..]) &&
              buf_append(out, "\r\n") else {
            return false;
        }
    }
    if !is_empty_body_status(res.status_code) {
        guard buf_append(out, "Content-Length: ") && append_cl_digits(body_len, out) &&
              buf_append(out, "\r\n") else {
            return false;
        }
    }
    return true;
}

inline fn serialize_response_head_prefix<B>(res: const ResponseView&, body_len: i64, out: B&) -> bool {
    let ct = res.content_type[..];
    if res.status_code == 200 && (ct == "application/json" || ct == "text/plain") {
        let pfx = if ct == "application/json" { H1_200_JSON_CL } else { H1_200_TEXT_CL };
        return buf_append(out, pfx) && append_cl_digits(body_len, out) && buf_append(out, "\r\n");
    }
    return serialize_response_head_slow(res, body_len, out);
}

// Serializes an HTTP/1.1 response status line and headers into `out` (RFC 9112 Section 4).
// Rolls back `out` on capacity overflow.
//
// Example:
//   res = ResponseView { status_code: 200, body: "ok", .. }, is_head_req = false
//   returns: true, out appended with "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n..."
fn serialize_response_head<B>(res: const ResponseView&, is_head_req: bool, out: B&) -> bool {
    guard res.status_code >= 100 && res.status_code <= 599 else { return false; }
    let _ = is_head_req;
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard serialize_response_head_prefix(res, active_response_body(res).len, out) else { return false; }
    if res.extra_hdrs.len == 0 {
        let end_conn = if res.close_conn { "Connection: close\r\n\r\n" } else { "Connection: keep-alive\r\n\r\n" };
        guard buf_append(out, end_conn) else { return false; }
    } else {
        let conn_hdr = if res.close_conn { "Connection: close\r\n" } else { "Connection: keep-alive\r\n" };
        guard buf_append(out, conn_hdr) && buf_append(out, res.extra_hdrs[..]) &&
              buf_append(out, "\r\n") else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Serializes the full HTTP/1.1 response (head + body) into `out`, omitting body on HEAD or 1xx/204/304.
// Rolls back `out` on capacity overflow.
//
// Example:
//   res = ResponseView { status_code: 200, body: "pong", .. }, is_head_req = false
//   returns: true, out ends with "\r\n\r\npong"
fn serialize_response<B>(res: const ResponseView&, is_head_req: bool, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard serialize_response_head(res, is_head_req, out) else { return false; }
    if !is_head_req && !is_empty_body_status(res.status_code) {
        let body = active_response_body(res);
        guard buf_append(out, body) else { return false; }
    }
    committed = true;
    return true;
}

// Transmits `res` over `s` via single-syscall vectored send (`send2`), avoiding body copy.
fn send_response_vectored(s: TcpStream&, res: const ResponseView&, is_head_req: bool) -> bool {
    var head_buf: u8[..1024] = [];
    guard serialize_response_head(res, is_head_req, head_buf) else { return false; }
    let body = active_response_body(res);
    if is_head_req || is_empty_body_status(res.status_code) || body.len == 0 {
        return send_all(s, head_buf[..]);
    }
    let sent = send2(s, head_buf[..], body);
    guard sent > 0 else { return false; }
    let sent_i = sent as i64;
    let total = goose_core::add_sat_i64(head_buf.len, body.len);
    if sent_i == total {
        return true;
    }
    if sent_i < head_buf.len {
        return send_all(s, head_buf[sent_i..]) && send_all(s, body);
    }
    let body_off = sent_i - head_buf.len;
    guard body_off >= 0 && body_off <= body.len else { return false; }
    return send_all(s, body[body_off..]);
}

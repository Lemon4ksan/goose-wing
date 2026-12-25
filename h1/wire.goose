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
import core.bytes.case;
import core.bytes.trim;
import core.bytes.search;
import core.bytes.split;
import core.bytes.parse;
import core.bytes.format;
import core.bytes.utf8;
import core.math.arithmetic;
import core.url.ip;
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

enum ParseStatus {
    Complete,
    Incomplete,
    BadRequest,
    HeadersTooLarge,
    PayloadTooLarge,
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
    guard src.len >= 0 && core::add_sat_i64(dst.len, src.len) <= max_cap else { return false; }
    dst.append(src);
    return true;
}

inline fn buf_append<B>(dst: B&, src: const u8[:]) -> bool {
    guard dst.len >= 0 && src.len >= 0 && core::add_sat_i64(dst.len, src.len) <= dst.cap else {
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

// ---- RFC 9110 / RFC 9112 Lexical Validators ---------------------------------

// RFC 9110 Section 5.6.2: Tokens - verifies non-empty HTTP token characters.
fn is_valid_token(s: const u8[:]) -> bool {
    guard s.len > 0 else { return false; }
    for b in s {
        guard core::is_tchar(b) else { return false; }
    }
    return true;
}

// RFC 9110 Section 5.5: Field Values - permits HTAB, SP, VCHAR, and obs-text (0x80..0xFF).
fn is_valid_field_value(s: const u8[:]) -> bool {
    for b in s {
        guard b == '\t' || (b >= 0x20 && b <= 0x7E) || b >= 0x80 else { return false; }
    }
    return true;
}

inline fn absolute_target_scheme_len(target: const u8[:]) -> i64 {
    if core::starts_with_fold(target, "http://") { return 7; }
    if core::starts_with_fold(target, "https://") { return 8; }
    return 0;
}

// RFC 9112 Section 3.2.3: authority-form (`host:port`) for CONNECT requests.
fn is_valid_authority_target(target: const u8[:]) -> bool {
    guard target.len >= 3 && core::is_valid_http_host_header(target) else { return false; }
    if target[0] == '[' {
        let close_idx = core::index_of_byte(target, ']');
        let colon_idx = close_idx + 1;
        guard close_idx > 1 && colon_idx >= 0 && colon_idx < target.len && colon_idx + 1 < target.len else {
            return false;
        }
        return target[colon_idx] == ':';
    }
    let col = core::index_of_byte(target, ':');
    return col > 0 && col + 1 < target.len;
}

// RFC 9112 Section 3.2.2: absolute-form (`http://host[:port][path][?query]`).
fn is_valid_absolute_target(target: const u8[:]) -> bool {
    let scheme_len = absolute_target_scheme_len(target);
    guard scheme_len > 0 && scheme_len < target.len else { return false; }
    let rest = target[scheme_len..];
    let sl = core::index_of_byte(rest, '/');
    let qm = core::index_of_byte(rest, '?');
    var auth_end = rest.len;
    if sl >= 0 && sl < auth_end { auth_end = sl; }
    if qm >= 0 && qm < auth_end { auth_end = qm; }
    guard auth_end > 0 && auth_end <= rest.len else { return false; }
    let auth = rest[..auth_end];
    guard auth[auth_end - 1] != ':' else { return false; }
    return core::is_valid_http_host_header(auth);
}

// RFC 9112 Section 3.2: Request Target - origin-form, absolute-form, authority-form, and asterisk-form.
fn is_valid_request_target(target: const u8[:], method: const u8[:]) -> bool {
    guard target.len > 0 else { return false; }
    for b, i in target {
        guard b >= 0x21 && b <= 0x7E && b != '#' && b != '\\' else { return false; }
        if b == '%' {
            let valid_pct = i + 2 < target.len &&
                core::is_ascii_hexdigit(target[i + 1]) &&
                core::is_ascii_hexdigit(target[i + 2]);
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
        let head, tail, has_comma = core::split_once_byte(rem, ',');
        if core::eq_ascii_fold(core::trim_lws(head), token) {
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
    for i in req.headers.len {
        let hs = req.headers[i];
        if core::eq_ascii_fold(header_slice_name(req.raw, hs), name) {
            return header_slice_val(req.raw, hs);
        }
    }
    return "";
}

// Returns true when `req` contains at least one header matching `name` (case-insensitive).
fn has_header(req: const RequestView&, name: const u8[:]) -> bool {
    for i in req.headers.len {
        if core::eq_ascii_fold(header_slice_name(req.raw, req.headers[i]), name) {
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

enum QueryMatch {
    Missing,
    Valueless,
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
            let dec_byte, ok_hex = core::parse_u8_hex(raw[idx + 1..idx + 3]);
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
        let pair, tail, has_amp = core::split_once_byte(rem, '&');
        if pair.len > 0 {
            let k, v, has_eq = core::split_once_byte(pair, '=');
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
fn query_param<B>(req: const RequestView&, key: const u8[:], out: B&) -> QueryMatch {
    out.clear();
    let raw_val, m = query_param_raw(req, key);
    guard m == QueryMatch.Value else { return m; }
    guard decode_query_component(raw_val, out) else { return QueryMatch.Missing; }
    return QueryMatch.Value;
}

// ---- RFC 9112 Zero-Copy Request Parser --------------------------------------

// Parses a single header line at `wire[line_start..line_end]` and updates framing flags.
fn record_request_header_line(
    wire:       const u8[:],
    line_start: i64,
    line_end:   i64,
    req:        RequestView&,
) -> ParseStatus {
    guard line_start >= 0 && line_start < line_end && line_end <= wire.len && line_end <= MAX_H1_HEAD_BYTES else {
        return ParseStatus.BadRequest;
    }
    let line = wire[line_start..line_end];
    let col = core::index_of_byte(line, ':');
    guard col > 0 && col < line.len else { return ParseStatus.BadRequest; }

    let name = line[..col];
    guard is_valid_token(name) else { return ParseStatus.BadRequest; }
    let raw_val = line[col + 1..];
    let lead = core::trim_lws_start(raw_val);
    let trimmed = core::trim_lws_end(lead);
    guard is_valid_field_value(trimmed) else { return ParseStatus.BadRequest; }

    let v_start = line_start + col + 1 + (raw_val.len - lead.len);
    let hs = HeaderSlice {
        name_start: line_start as u16,
        name_end:   (line_start + col) as u16,
        val_start:  v_start as u16,
        val_end:    (v_start + trimmed.len) as u16,
    };
    guard buf_push(req.headers, hs) else { return ParseStatus.HeadersTooLarge; }
    return apply_request_framing_header(name, trimmed, req);
}

// Parses a single decimal Content-Length item (RFC 9112 Section 6.2).
//
// Example:
//   head = " 1024 "
//   returns: 1024, ParseStatus.Complete
fn parse_cl_piece(head: const u8[:], max_body_bytes: i64 = MAX_H1_BODY_BYTES) -> i64, ParseStatus {
    let piece = core::trim_lws(head);
    guard piece.len > 0 else { return 0, ParseStatus.BadRequest; }
    let cl_u, ok_u = core::parse_u64_dec(piece);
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
        let head, tail, has_comma = core::split_once_byte(rem, ',');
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
    return core::eq_ascii_fold(name, "gzip") ||
        core::eq_ascii_fold(name, "deflate") ||
        core::eq_ascii_fold(name, "compress") ||
        core::eq_ascii_fold(name, "br") ||
        core::eq_ascii_fold(name, "zstd") ||
        core::eq_ascii_fold(name, "identity");
}

fn is_valid_h1_transfer_params(params: const u8[:]) -> bool {
    var rem = params;
    while rem.len > 0 {
        let head, tail, has_semi = core::split_once_unquoted_byte(rem, ';');
        let p_str = core::trim_lws(head);
        guard p_str.len > 0 else { return false; }
        let k_raw, v_raw, has_eq = core::split_once_byte(p_str, '=');
        let k = core::trim_lws(k_raw);
        let v = core::trim_lws(v_raw);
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
    let semi = core::find_unquoted_byte(coding, ';');
    guard semi >= 0 && semi <= coding.len else { return false, false, false; }
    let name = core::trim_lws(coding[..semi]);
    guard is_valid_token(name) else { return false, false, false; }
    if core::eq_ascii_fold(name, "chunked") {
        return semi == coding.len, true, false;
    }
    guard is_known_non_chunked_coding(name) else { return false, false, false; }
    let non_ident = !core::eq_ascii_fold(name, "identity");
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
    let piece = core::trim_lws(head);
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
    let trimmed = core::trim_lws(val);
    guard trimmed.len > 0 && trimmed[0] != ',' && trimmed[trimmed.len - 1] != ',' else {
        return ParseStatus.BadRequest;
    }
    var rem = trimmed;
    var seen_chunked = false;
    var last_is_chunked = false;
    var has_non_ident = false;
    while rem.len > 0 {
        let head, tail, has_comma = core::split_once_unquoted_byte(rem, ',');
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
fn apply_request_framing_header(name: const u8[:], val: const u8[:], req: RequestView&) -> ParseStatus {
    if core::eq_ascii_fold(name, "host") {
        // RFC 9112 Section 3.2: Request Target - reject missing, malformed, or duplicate Host headers.
        guard (req.flags & H1_FLAG_HAS_HOST) == 0 && core::is_valid_http_host_header(val) else {
            return ParseStatus.BadRequest;
        }
        req.flags = req.flags | H1_FLAG_HAS_HOST;
        req.host = val;
        return ParseStatus.Complete;
    }
    if core::eq_ascii_fold(name, "content-length") {
        return apply_content_length_header(val, req.flags, req.content_length);
    }
    if core::eq_ascii_fold(name, "transfer-encoding") {
        return apply_transfer_encoding_header(val, req.flags);
    }
    if core::eq_ascii_fold(name, "connection") {
        if header_value_has_token(val, "close") {
            req.flags = req.flags | H1_FLAG_CONN_CLOSE;
        }
        if header_value_has_token(val, "keep-alive") {
            req.flags = req.flags | H1_FLAG_CONN_KEEP_ALIVE;
        }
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
    while p < n && core::is_lws(s[p]) { p += 1; }
    pos = p;
}

// Advances cursor `pos` past RFC 9110 tchar token bytes in `s`.
//
// Example:
//   s = "name=val", pos = 0
//   returns: pos = 4
fn advance_h1_tchar(s: const u8[:], pos: i64&) {
    var p = pos;
    let n = s.len;
    guard p >= 0 && p < n else { return; }
    while p < n && core::is_tchar(s[p]) { p += 1; }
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
        advance_h1_tchar(ext, pos);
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
        advance_h1_tchar(ext, pos);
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
    let sz_raw, ext_raw, has_semi = core::split_once_byte(line, ';');
    let sz_clean = if has_semi { core::trim_lws_end(sz_raw) } else { sz_raw };
    guard sz_clean.len > 0 else { return 0, ParseStatus.BadRequest; }
    for b in sz_clean {
        guard core::is_ascii_hexdigit(b) else { return 0, ParseStatus.BadRequest; }
    }
    if has_semi {
        guard is_valid_chunk_ext(ext_raw) else { return 0, ParseStatus.BadRequest; }
    }
    let parsed, ok_hex = core::parse_u64_hex(sz_clean);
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
        2 => core::eq_ascii_fold(name, "te"),
        3 => core::eq_ascii_fold(name, "age"),
        4 => core::eq_ascii_fold(name, "host") || core::eq_ascii_fold(name, "vary") ||
            core::eq_ascii_fold(name, "date"),
        5 => core::eq_ascii_fold(name, "range"),
        6 => core::eq_ascii_fold(name, "expect") || core::eq_ascii_fold(name, "pragma") ||
            core::eq_ascii_fold(name, "cookie"),
        7 => core::eq_ascii_fold(name, "trailer") || core::eq_ascii_fold(name, "upgrade") ||
            core::eq_ascii_fold(name, "warning") || core::eq_ascii_fold(name, "expires"),
        8 => core::eq_ascii_fold(name, "location") || core::eq_ascii_fold(name, "if-match") ||
            core::eq_ascii_fold(name, "if-range"),
        10 => core::eq_ascii_fold(name, "connection") || core::eq_ascii_fold(name, "keep-alive") ||
            core::eq_ascii_fold(name, "set-cookie"),
        11 => core::eq_ascii_fold(name, "retry-after"),
        12 => core::eq_ascii_fold(name, "max-forwards") || core::eq_ascii_fold(name, "content-type"),
        13 => core::eq_ascii_fold(name, "authorization") || core::eq_ascii_fold(name, "cache-control") ||
            core::eq_ascii_fold(name, "content-range") || core::eq_ascii_fold(name, "if-none-match"),
        14 => core::eq_ascii_fold(name, "content-length"),
        16 => core::eq_ascii_fold(name, "proxy-connection") || core::eq_ascii_fold(name, "www-authenticate") ||
            core::eq_ascii_fold(name, "content-encoding"),
        17 => core::eq_ascii_fold(name, "transfer-encoding") || core::eq_ascii_fold(name, "if-modified-since"),
        18 => core::eq_ascii_fold(name, "proxy-authenticate"),
        19 => core::eq_ascii_fold(name, "proxy-authorization") || core::eq_ascii_fold(name, "if-unmodified-since"),
        _ => false,
    };
}

inline fn validate_chunk_trailer_line(t_line: const u8[:]) -> bool {
    let col = core::index_of_byte(t_line, ':');
    guard col > 0 && col < t_line.len else { return false; }
    let t_name = t_line[..col];
    guard is_valid_token(t_name) && !is_disallowed_h1_trailer_field(t_name) else {
        return false;
    }
    let t_val = core::trim_lws(t_line[col + 1..]);
    return is_valid_field_value(t_val);
}

// Scans one strict CRLF-terminated line at the start of `rem`, rejecting bare CR/LF.
//
// Example:
//   rem = "5;ext=1\r\nhello"
//   returns: "5;ext=1", 9, ParseStatus.Complete
fn scan_strict_crlf_line(rem: const u8[:]) -> const u8[:], i64, ParseStatus {
    let crlf = core::find_crlf(rem);
    if crlf < 0 {
        let check_slice, _ = core::strip_suffix(rem, "\r");
        if has_bare_cr_or_lf(check_slice) { return "", 0, ParseStatus.BadRequest; }
        return "", 0, ParseStatus.Incomplete;
    }
    guard crlf <= rem.len else { return "", 0, ParseStatus.BadRequest; }
    let line = rem[..crlf];
    guard !has_bare_cr_or_lf(line) else { return "", 0, ParseStatus.BadRequest; }
    let next_off = core::add_sat_i64(crlf, 2);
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

inline fn verify_chunk_trailing_crlf(after_hdr: const u8[:], chunk_sz: i64) -> ParseStatus {
    guard chunk_sz > 0 && chunk_sz <= after_hdr.len else { return ParseStatus.Incomplete; }
    let trail = after_hdr[chunk_sz..];
    if trail.len > 0 && trail[0] != '\r' { return ParseStatus.BadRequest; }
    guard trail.len >= 2 else { return ParseStatus.Incomplete; }
    guard trail[0] == '\r' && trail[1] == '\n' else { return ParseStatus.BadRequest; }
    return ParseStatus.Complete;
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
    let pos = cursor;
    guard pos >= 0 && pos < src.len else { return 0, 0, ParseStatus.Incomplete; }
    let rem = src[pos..];
    let line, hdr_end, line_st = scan_strict_crlf_line(rem);
    guard line_st == ParseStatus.Complete else { return 0, 0, line_st; }
    let chunk_sz, sz_st = parse_chunk_size_and_ext(line, max_body_bytes);
    guard sz_st == ParseStatus.Complete else { return 0, 0, sz_st; }
    guard hdr_end >= 0 && hdr_end <= rem.len else { return 0, 0, ParseStatus.BadRequest; }
    let after_hdr = rem[hdr_end..];
    let data_start = core::add_sat_i64(pos, hdr_end);
    if chunk_sz == 0 {
        let tr_len, tr_st = parse_chunk_trailer_section(after_hdr);
        guard tr_st == ParseStatus.Complete else { return 0, 0, tr_st; }
        cursor = core::add_sat_i64(data_start, tr_len);
        return data_start, data_start, ParseStatus.Complete;
    }
    let tr_st = verify_chunk_trailing_crlf(after_hdr, chunk_sz);
    guard tr_st == ParseStatus.Complete else { return 0, 0, tr_st; }
    let data_end = core::add_sat_i64(data_start, chunk_sz);
    cursor = core::add_sat_i64(data_end, 2);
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
    var cursor:  i64 = 0;
    var decoded: i64 = 0;
    let total = raw_chunked.len;
    while cursor < total {
        let d_start, d_end, st = parse_next_chunk_span(raw_chunked, cursor, max_body_bytes);
        guard st == ParseStatus.Complete else { return 0, st; }
        if d_start == d_end {
            committed = true;
            return cursor, ParseStatus.Complete;
        }
        guard d_start >= 0 && d_start <= d_end && d_end <= total else {
            return 0, ParseStatus.BadRequest;
        }
        decoded = core::add_sat_i64(decoded, d_end - d_start);
        guard max_body_bytes >= 0 && decoded <= max_body_bytes &&
            buf_append(out, raw_chunked[d_start..d_end]) else {
            return 0, ParseStatus.PayloadTooLarge;
        }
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
        let sl = core::index_of_byte(rest, '/');
        let qm = core::index_of_byte(rest, '?');
        if sl >= 0 && sl < rest.len && (qm < 0 || sl < qm) {
            let p, q, _ = core::split_once_byte(rest[sl..], '?');
            path_out = p;
            query_out = q;
            return;
        }
        path_out = "/";
        let q_off = qm + 1;
        query_out = if qm >= 0 && q_off >= 0 && q_off <= rest.len { rest[q_off..] } else { "" };
        return;
    }
    let p, q, _ = core::split_once_byte(target, '?');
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
    let sl = core::index_of_byte(rest, '/');
    let qm = core::index_of_byte(rest, '?');
    var auth_end = rest.len;
    if sl >= 0 && sl < auth_end { auth_end = sl; }
    if qm >= 0 && qm < auth_end { auth_end = qm; }
    guard auth_end > 0 && auth_end <= rest.len else { return ""; }
    return rest[..auth_end];
}

// Parses the HTTP/1.x request line (`METHOD SP target SP HTTP/1.x`) into `req`.
//
// Example:
//   line = "GET /users/42?role=admin HTTP/1.1"
//   returns: true, req.method = "GET", req.path = "/users/42", req.query = "role=admin"
fn parse_request_line(line: const u8[:], req: RequestView&) -> bool {
    let sp1 = core::index_of_byte(line, ' ');
    guard sp1 > 0 && sp1 < line.len else { return false; }
    let method = line[..sp1];
    guard is_valid_token(method) else { return false; }

    let after_m = sp1 + 1;
    guard after_m > 0 && after_m <= line.len else { return false; }
    let sp2_rel = core::index_of_byte(line[after_m..], ' ');
    guard sp2_rel > 0 && sp2_rel < line.len - after_m else { return false; }
    let sp2 = after_m + sp2_rel;
    guard sp2 > after_m && sp2 < line.len else { return false; }
    let target = line[after_m..sp2];
    guard is_valid_request_target(target, method) else { return false; }

    let ver_s = sp2 + 1;
    guard ver_s > 0 && ver_s <= line.len else { return false; }
    let ver = line[ver_s..];
    guard ver == "HTTP/1.1" || ver == "HTTP/1.0" else { return false; }
    req.method = method;
    req.target = target;
    extract_target_path_query(target, method, req.path, req.query);
    if ver == "HTTP/1.0" {
        req.flags = req.flags | H1_FLAG_HTTP10;
    }
    return true;
}

// Loops through all header lines inside `wire[start..hdr_end]` and records offset spans into `req`.
//
// Example:
//   wire = "GET / HTTP/1.1\r\nHost: a\r\n\r\n", start = 16, hdr_end = 23
//   returns: ParseStatus.Complete, req.headers.len = 1
fn collect_request_headers(wire: const u8[:], start: i64, hdr_end: i64, req: RequestView&) -> ParseStatus {
    guard start >= 0 && hdr_end <= wire.len else { return ParseStatus.BadRequest; }
    var cursor = start;
    while cursor >= 0 && cursor < hdr_end {
        let rel = core::find_crlf(wire[cursor..hdr_end]);
        let line_end = if rel >= 0 && rel <= hdr_end - cursor { cursor + rel } else { hdr_end };
        let st = record_request_header_line(wire, cursor, line_end, req);
        guard st == ParseStatus.Complete else { return st; }
        if rel < 0 { break; }
        cursor = line_end + 2;
    }
    return ParseStatus.Complete;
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

// Parses the request line, header lines, Host presence, and final-chunked TE check for `head`.
//
// Example:
//   wire = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", hdr_end = 37
//   returns: ParseStatus.Complete
fn decode_request_head_block(wire: const u8[:], head: const u8[:], hdr_end: i64, req: RequestView&) -> ParseStatus {
    let rl_end = core::find_crlf(head);
    if rl_end < 0 {
        guard parse_request_line(head, req) else { return ParseStatus.BadRequest; }
    } else {
        guard rl_end <= head.len && parse_request_line(head[..rl_end], req) else {
            return ParseStatus.BadRequest;
        }
        let h_st = collect_request_headers(wire, core::add_sat_i64(rl_end, 2), hdr_end, req);
        guard h_st == ParseStatus.Complete else { return h_st; }
    }
    // RFC 9112 Section 3.2: Request Target - HTTP/1.1 requests MUST include a Host header field.
    guard (req.flags & H1_FLAG_HTTP10) != 0 || (req.flags & H1_FLAG_HAS_HOST) != 0 else {
        return ParseStatus.BadRequest;
    }
    // RFC 9112 Section 3.2.2: absolute-form authority overrides the received Host header.
    let abs_auth = extract_absolute_target_authority(req.target, req.method);
    if abs_auth.len > 0 { req.host = abs_auth; }
    // RFC 9112 Section 6.3: If Transfer-Encoding is present in a request, chunked MUST be final.
    if (req.flags & H1_FLAG_HAS_TE) != 0 {
        guard (req.flags & H1_FLAG_TE_CHUNKED) != 0 else { return ParseStatus.BadRequest; }
    }
    // RFC 9110 Section 9.3.6: CONNECT requests carry no content.
    if req.method == "CONNECT" {
        guard (req.flags & H1_FLAG_HAS_TE) == 0 && req.content_length <= 0 else {
            return ParseStatus.BadRequest;
        }
    }
    return ParseStatus.Complete;
}

// Parses a raw HTTP/1.1 request directly into a zero-copy `RequestView` over `wire` (RFC 9112).
// Returns `(RequestView, bytes_consumed, ParseStatus)`. Zero copies on request path, headers, or body.
//
// Example:
//   wire = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"
//   returns: RequestView { method: "GET", path: "/health", .. }, 41, ParseStatus.Complete
fn parse_request_view(wire: const u8[:]) -> RequestView, i64, ParseStatus {
    var empty = RequestView { .. };
    guard wire.len > 0 else { return empty, 0, ParseStatus.Incomplete; }
    let hdr_end = core::fast_find_crlfcrlf(wire);
    if hdr_end < 0 {
        return empty, 0, if wire.len > MAX_H1_HEAD_BYTES {
            ParseStatus.HeadersTooLarge
        } else {
            ParseStatus.Incomplete
        };
    }
    let body_start = core::add_sat_i64(hdr_end, 4);
    guard hdr_end <= wire.len && body_start <= MAX_H1_HEAD_BYTES else {
        return empty, 0, ParseStatus.HeadersTooLarge;
    }
    let head = wire[..hdr_end];
    guard !has_bare_cr_or_lf(head) else { return empty, 0, ParseStatus.BadRequest; }

    var req = RequestView { raw: wire, .. };
    let head_st = decode_request_head_block(wire, head, hdr_end, req);
    guard head_st == ParseStatus.Complete else { return empty, 0, head_st; }
    let total, b_st = resolve_request_body_bounds(wire, body_start, req);
    guard b_st == ParseStatus.Complete else { return empty, 0, b_st; }
    return req, total, ParseStatus.Complete;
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
    return core::eq_ascii_fold(name, "content-length") ||
        core::eq_ascii_fold(name, "transfer-encoding") ||
        core::eq_ascii_fold(name, "host");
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

    var code_buf: u8[..8] = [];
    core::format_u64_dec(res.status_code as u64, code_buf);
    guard buf_append(out, "HTTP/1.1 ") &&
          buf_append(out, code_buf[..]) &&
          buf_append(out, " ") &&
          buf_append(out, status_phrase(res.status_code)) &&
          buf_append(out, "\r\n") else {
        return false;
    }

    if res.content_type.len > 0 {
        guard buf_append(out, "Content-Type: ") &&
              buf_append(out, res.content_type[..]) &&
              buf_append(out, "\r\n") else {
            return false;
        }
    }

    let body = active_response_body(res);
    if !is_empty_body_status(res.status_code) {
        var cl_buf: u8[..24] = [];
        core::format_i64_dec(body.len, cl_buf);
        guard buf_append(out, "Content-Length: ") &&
              buf_append(out, cl_buf[..]) &&
              buf_append(out, "\r\n") else {
            return false;
        }
    }

    let conn_hdr = if res.close_conn { "Connection: close\r\n" } else { "Connection: keep-alive\r\n" };
    guard buf_append(out, conn_hdr) &&
          buf_append(out, res.extra_hdrs[..]) &&
          buf_append(out, "\r\n") else {
        return false;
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
    let total = core::add_sat_i64(head_buf.len, body.len);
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

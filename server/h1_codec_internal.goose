// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HTTP/1.1 lexical parsing, framing validation, and serialization helpers for `server/h1_codec.goose`.
// ============================================================================
// Internal HTTP/1.1 Lexical & Framing Helpers (server/h1_codec_internal.goose)
// ----------------------------------------------------------------------------
//   SWAR space/method scan -> request-target/host/TE checks
//     -> header-pair parse + H1HeaderParseCache -> chunked/framing validation
//
// Usage:
//   let pos = server_internal::swar_find_space(line, 0);
//   let ok = server_internal::parse_http1_request_headers(wire, req, end);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import http.headers;
import http.headers.lexical;
import http.headers.chunked;
import http.headers.perfect_hash;
import http.headers.internal;
import http.request;
import http.response;
import wire.h1;
import .prof_hooks;
import .h1_codec;
import .h1_serialize_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_prof = wing_server_prof;

// Appends transfer-encoding header value with comma delimiter.
fn append_te_header_value<B>(te_buf: B&, val: const u8[:]) -> bool {
    if te_buf.len > 0 {
        let needed = goose_core::add_sat_i64(goose_core::add_sat_i64(te_buf.len, 2), val.len);
        guard needed <= te_buf.cap else { return false; }
        te_buf.append(", ");
        te_buf.append(val);
        return true;
    }
    return te_buf.try_append(val);
}

// Scans slice for the first space delimiter (' ') starting at `start` offset using 64-bit SWAR.
// Returns the index of the first space, or -1 if none found.
//
// Example:
//   s = "/index.html HTTP/1.1", start = 0
//   returns: 11
checkfree fn swar_find_space(s: const u8[:], start: i64) -> i64 {
    var i: i64 = start;
    if i < 0 { return -1; }
    let limit = s.len - 8;
    while i <= limit {
        let w = http_internal::h1_read_le_u64(s[i..]);
        let x = w ^ 0x2020202020202020;
        let zero_match = (x - 0x0101010101010101) & (~x) & 0x8080808080808080;
        if zero_match != 0 {
            return i + (ctz(zero_match) >> 3);
        }
        i += 8;
    }
    guard i <= s.len else { return -1; }
    for b, off in s[i..] {
        if b == ' ' { return i + off; }
    }
    return -1;
}

// RFC 9112 Section 3.2: Request Target - visible ASCII excluding '#', '\', and malformed '%XX'
checkfree fn validate_request_target_chars(path_slice: const u8[:]) -> bool {
    let n = path_slice.len;
    var i: i64 = 0;
    while i < n {
        let b = path_slice[i];
        guard b >= 0x21 && b <= 0x7E && b != '#' && b != '\\' else { return false; }
        if b == '%' {
            guard i + 2 < n
                && goose_core::is_ascii_hexdigit(path_slice[i + 1])
                && goose_core::is_ascii_hexdigit(path_slice[i + 2]) else {
                return false;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    return true;
}

// Scans and recognizes standard HTTP methods using 64-bit SWAR word matching.
// Returns consumed method length (without trailing space) and method name slice.
// If not a standard method, returns 0 and "".
//
// Example:
//   w0 = 0x20544547 ("GET ")
//   returns: 3, "GET"
checkfree fn match_swar_method(w0: u64) -> i64, const u8[:] {
    let w0_32 = (w0 & 0xFFFFFFFF) as u32;
    if w0_32 == rfc::METHOD_GET_U32 {
        return 3, "GET";
    }
    if (w0 & 0xFFFFFFFFFF) == rfc::METHOD_POST_U64 {
        return 4, "POST";
    }
    if (w0 & 0xFFFFFFFFFF) == rfc::METHOD_HEAD_U64 {
        return 4, "HEAD";
    }
    if w0_32 == rfc::METHOD_PUT_U32 {
        return 3, "PUT";
    }
    if (w0 & 0xFFFFFFFFFFFFFF) == rfc::METHOD_DELETE_U64 {
        return 6, "DELETE";
    }
    if w0 == rfc::METHOD_OPTIONS_U64 {
        return 7, "OPTIONS";
    }
    if w0 == rfc::METHOD_CONNECT_U64 {
        return 7, "CONNECT";
    }
    if (w0 & 0xFFFFFFFFFFFF) == rfc::METHOD_PATCH_U64 {
        return 5, "PATCH";
    }
    if (w0 & 0xFFFFFFFFFFFF) == rfc::METHOD_TRACE_U64 {
        return 5, "TRACE";
    }
    return 0, "";
}

// RFC 9112 §3.2.3: Validates authority-form request target for CONNECT method (host:port).
inline fn validate_connect_authority(target: const u8[:]) -> bool {
    guard target.len >= 3 else { return false; }
    if target[0] == '[' {
        let close_idx = target.index_of_byte(']');
        let colon_idx = goose_core::add_sat_i64(close_idx, 1);
        let port_idx = goose_core::add_sat_i64(close_idx, 2);
        guard close_idx > 1 && close_idx < target.len && colon_idx >= 0 && colon_idx < target.len &&
            port_idx >= 0 && port_idx < target.len && target[colon_idx] == ':' else {
            return false;
        }
        var comp_buf: u8[..64] = [];
        guard url::parse_and_compress_ipv6(target[1..close_idx], comp_buf) else {
            return false;
        }
        let port_num, port_ok = url::parse_port_number(target[port_idx..]);
        return port_ok && port_num > 0;
    }
    let col = target.index_of_byte(':');
    let port_idx = goose_core::add_sat_i64(col, 1);
    guard col > 0 && col < target.len && port_idx >= 0 && port_idx < target.len else { return false; }
    guard validate_host_header_chars(target[..col]) && server::validate_host_header_structure(target) else {
        return false;
    }
    let port_num, port_ok = url::parse_port_number(target[port_idx..]);
    return port_ok && port_num > 0;
}

// Host reg-name lookup table: 0=invalid, 1=valid reg-name byte, 2=':', 3='%'.
const HOST_REGNAME_CLASS: u8[256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 0, 0, 1, 3, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 0, 1, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

// Defense(host-port-bounds): Enforces port 1..65535 and ASCII reg-name/bracket rules; removing
// accepts :0, obs-text >= 0x80, and delimiter smuggling (RFC 3986 Section 3.2.2).
checkfree inline fn validate_optional_host_port(port_slice: const u8[:]) -> bool {
    if port_slice.len == 0 {
        return true;
    }
    guard port_slice.len <= 5 else { return false; }
    var acc: i64 = 0;
    for i in port_slice.len {
        let pb = port_slice[i];
        guard pb >= '0' && pb <= '9' else { return false; }
        acc = (acc * 10) + (pb - '0');
    }
    return acc >= 1 && acc <= 65535;
}

// Single-pass RFC 3986 Section 3.2.2 reg-name Host + optional port validator.
checkfree fn validate_host_regname_fast(host_val: const u8[:]) -> bool {
    guard host_val.len > 0 else { return false; }
    for i in host_val.len {
        let cls = HOST_REGNAME_CLASS[host_val[i]];
        guard cls != 0 else { return false; }
        if cls == 3 {
            guard i + 2 < host_val.len
                && goose_core::is_ascii_hexdigit(host_val[i + 1])
                && goose_core::is_ascii_hexdigit(host_val[i + 2]) else {
                return false;
            }
        } else if cls == 2 {
            guard i > 0 else { return false; }
            return validate_optional_host_port(host_val[(i + 1)..]);
        }
    }
    return true;
}

inline fn validate_host_fast(host_val: const u8[:]) -> bool {
    guard host_val.len > 0 else { return false; }
    if host_val[0] == '[' {
        return validate_host_header_chars(host_val) && server::validate_host_header_structure(host_val);
    }
    return validate_host_regname_fast(host_val);
}

// RFC 3986 Section 3.2.2: Host - reg-name characters and valid pct-encoded triplets
checkfree fn validate_host_header_chars(host_val: const u8[:]) -> bool {
    for i in host_val.len {
        let b = host_val[i];
        guard b > 0x20 && b < 0x7F else { return false; }
        guard b != '/' && b != '?' && b != '#' && b != '@' && b != ','
            && b != '\\' && b != '<' && b != '>' && b != '"' && b != '^'
            && b != '|' && b != '`' && b != '{' && b != '}' else {
            return false;
        }
        if b == '%' {
            let rem = host_val[i..];
            guard rem.len >= 3
                && goose_core::is_ascii_hexdigit(rem[1])
                && goose_core::is_ascii_hexdigit(rem[2]) else {
                return false;
            }
        }
    }
    return true;
}

checkfree fn trim_header_value_bounds(slice: const u8[:]) -> i64, i64 {
    var start: i64 = 0;
    for b in slice {
        if b != ' ' && b != '\t' { break; }
        start++;
    }
    var end_pos: i64 = slice.len;
    while end_pos > start && end_pos > 0 && end_pos <= slice.len &&
          (slice[end_pos - 1] == ' ' || slice[end_pos - 1] == '\t') {
        end_pos--;
    }
    return start, end_pos;
}

fn validate_span_host_header(
    headers:  const http::HeaderMap&,
    host_idx: i16,
) -> bool {
    let idx = host_idx as i64;
    guard idx >= 0 && idx < headers.entries.len else { return false; }
    let host_val = http::entry_value(headers, headers.entries[idx]);
    guard host_val.len > 0 && validate_host_header_chars(host_val) else { return false; }
    guard server::validate_host_header_structure(host_val) else { return false; }
    return true;
}

// Validates that a Transfer-Encoding value uses only unparameterized `identity` before final
// unparameterized `chunked` when no transfer-coding decompression layer is installed.
fn validate_decodeable_chunked_te(val: const u8[:]) -> bool {
    guard http::validate_transfer_encoding_value(val) else { return false; }
    var rem = val.trim_lws();
    for _ in rem.len + 1 {
        let head, tail, found = rem.split_once_unquoted_byte(',');
        let piece = head.trim_lws();
        guard piece.find_unquoted_byte(';') == piece.len else { return false; }
        guard piece.eq_ascii_fold("identity") || piece.eq_ascii_fold("chunked") else { return false; }
        guard found else { break; }
        rem = tail;
    }
    return true;
}

fn validate_span_te_header(
    headers: const http::HeaderMap&,
    te_idx:  i16,
) -> bool {
    let idx = te_idx as i64;
    guard idx >= 0 && idx < headers.entries.len else { return false; }
    let te_val = http::entry_value(headers, headers.entries[idx]);
    return validate_decodeable_chunked_te(te_val);
}

checkfree inline fn clear_request_headers_state<Req>(req: Req&) {
    if req.headers.entries.len > 0 || req.headers.raw_buf.len > 0 || !req.headers.valid {
        req.headers.clear();
    }
    req.presence_mask = 0;
}

checkfree inline fn has_smuggling_conflict(mask: u32) -> bool {
    let both = http::HDR_PRESENCE_TRANSFER_ENCODING | http::HDR_PRESENCE_CONTENT_LENGTH;
    return (mask & both) == both;
}

struct H1HeaderParseCache {
    enabled:          bool                        = false,
    valid_host:       u8[..128]                   = [],
    has_valid_host:   bool                        = false,
    rest_headers:     u8[..1024]                  = [],
    raw_buf:          u8[..1024]                  = [],
    entries:          http::HeaderEntry[..32]     = [],
    inline_slots:     u8[64]                      = [0xFF; 64],
    bloom:            http::HeaderBloomFilter     = http::HeaderBloomFilter { .. },
    contains_comma:   bool[..32]                  = [],
    presence_mask:    u32                         = 0,
    presence_tracker: http::HeaderPresenceTracker = http::HeaderPresenceTracker { .. },
}

fn validate_request_host_presence<Req>(
    out_req:          const Req&,
    presence_tracker: const http::HeaderPresenceTracker&,
) -> bool {
    let has_host = (presence_tracker.mask & http::HDR_PRESENCE_HOST) != 0;
    if !out_req.is_http10 {
        guard has_host else { return false; }
    }
    if has_host {
        if server::g_h1_parse_cache.enabled {
            guard validate_span_host_header_memoized(
                out_req.headers,
                presence_tracker.host_idx,
                server::g_h1_parse_cache.valid_host,
                server::g_h1_parse_cache.has_valid_host,
            ) else {
                return false;
            }
        } else {
            guard validate_span_host_header(out_req.headers, presence_tracker.host_idx) else {
                return false;
            }
        }
    }
    return true;
}

inline fn store_parsed_header_item<Req>(
    out_req: Req&,
    hname:   const u8[:],
    hval:    const u8[:],
) -> bool {
    guard hname.len <= 256 && hval.len <= 4096 else { return false; }
    return http::append_validated_header(out_req.headers, hname, hval);
}

struct H1HeaderPair {
    name: const u8[:] = "",
    val:  const u8[:] = "",
    step: i64         = 0,
    ok:   bool        = false,
}

// Scans one HTTP/1.x `Name: Value\r\n` header line via SWAR, returning trimmed name/value slices and byte step.
//
// Example:
//   rem = "Host: example.com\r\n\r\n" -> H1HeaderPair { name: "Host", val: "example.com", step: 19, ok: true }
inline fn scan_h1_header_pair(rem: const u8[:]) -> H1HeaderPair {
    let name_len, ok_name = http::scan_header_field_name_swar(rem);
    guard ok_name && name_len > 0 && name_len < rem.len else { return H1HeaderPair { .. }; }
    let val_slice = rem[(name_len + 1)..];
    let val_len, crlf_len, ok_val = http::scan_header_field_value_swar(val_slice);
    guard ok_val && crlf_len == 2 && val_len >= 0 && val_len <= val_slice.len else { return H1HeaderPair { .. }; }
    let lead_ws, end_ws = trim_header_value_bounds(val_slice[..val_len]);
    guard lead_ws >= 0 && lead_ws <= end_ws && end_ws <= val_slice.len else { return H1HeaderPair { .. }; }
    return H1HeaderPair {
        name: rem[..name_len],
        val:  val_slice[lead_ws..end_ws],
        step: name_len + 1 + val_len + crlf_len,
        ok:   true,
    };
}

// Parses a single wire header line using single-pass SWAR scanning and tchar validation.
// Advances `cursor` past the trailing CRLF delimiter.
//
// Example:
//   rest_headers = "Host: example.com\r\n\r\n", cursor = 0
//   returns: ok = true, cursor = 19 (points to final CRLF)
fn parse_http1_wire_header_line<Req>(
    rest_headers:     const u8[:],
    cursor:           i64&,
    presence_tracker: http::HeaderPresenceTracker&,
    out_req:          Req&,
    base_offset:      i64 = 0,
) -> bool {
    let cur = cursor;
    guard cur >= 0 && cur < rest_headers.len else { return false; }
    let pair = scan_h1_header_pair(rest_headers[cur..]);
    guard pair.ok else { return false; }

    let cur_hdr_idx = out_req.headers.entries.len as i16;
    let known_id = http::identify_known_header(pair.name);
    let saved_tracker = presence_tracker;
    let saved_mask = out_req.presence_mask;
    guard http::track_known_header_presence(presence_tracker, known_id, pair.val, cur_hdr_idx) else {
        return false;
    }

    out_req.presence_mask |= http::header_id_to_bit(known_id);

    guard store_parsed_header_item(out_req, pair.name, pair.val) else {
        presence_tracker = saved_tracker;
        presence_tracker.has_capacity_overflow = true;
        out_req.presence_mask = saved_mask;
        return false;
    }

    cursor += pair.step;
    return true;
}

checkfree inline fn verify_headers_terminator_consumed(cursor: i64, total_len: i64) -> bool {
    return cursor + 2 == total_len;
}

checkfree inline fn is_headers_cache_already_loaded<Req>(out_req: const Req&) -> bool {
    guard out_req.headers.valid
        && out_req.headers.entries.len == server::g_h1_parse_cache.entries.len
        && out_req.headers.raw_buf.len == server::g_h1_parse_cache.raw_buf.len
        && out_req.presence_mask == server::g_h1_parse_cache.presence_mask else {
        return false;
    }
    return out_req.headers.raw_buf[..] == server::g_h1_parse_cache.raw_buf[..];
}

fn try_restore_cached_headers_stream<Req>(
    rest_headers:     const u8[:],
    out_req:          Req&,
    presence_tracker: http::HeaderPresenceTracker&,
) -> bool {
    guard server::g_h1_parse_cache.enabled
        && server::g_h1_parse_cache.rest_headers.len > 0
        && rest_headers == server::g_h1_parse_cache.rest_headers[..] else {
        return false;
    }
    if is_headers_cache_already_loaded(out_req) {
        out_req.headers.bloom = server::g_h1_parse_cache.bloom;
        presence_tracker = server::g_h1_parse_cache.presence_tracker;
        return true;
    }
    clear_request_headers_state(out_req);
    out_req.headers.raw_buf.append(server::g_h1_parse_cache.raw_buf[..]);
    out_req.headers.entries.append(server::g_h1_parse_cache.entries[..]);
    out_req.headers.inline_slots = server::g_h1_parse_cache.inline_slots;
    out_req.headers.bloom = server::g_h1_parse_cache.bloom;
    out_req.headers.header_contains_comma.append(server::g_h1_parse_cache.contains_comma[..]);
    out_req.presence_mask = server::g_h1_parse_cache.presence_mask;
    presence_tracker = server::g_h1_parse_cache.presence_tracker;
    return true;
}

fn save_cached_headers_stream<Req>(
    rest_headers:     const u8[:],
    out_req:          const Req&,
    presence_tracker: const http::HeaderPresenceTracker&,
) {
    guard server::g_h1_parse_cache.enabled && rest_headers.len > 0 && rest_headers.len <= 1024 else { return; }
    guard out_req.headers.raw_buf.len <= 1024 && out_req.headers.entries.len <= 32 else { return; }
    guard out_req.headers.header_contains_comma.len <= 32 else { return; }
    let _ = server::g_h1_parse_cache.rest_headers.try_set(rest_headers);
    let _ = server::g_h1_parse_cache.raw_buf.try_set(out_req.headers.raw_buf[..]);
    let _ = server::g_h1_parse_cache.entries.try_set(out_req.headers.entries[..]);
    server::g_h1_parse_cache.inline_slots = out_req.headers.inline_slots;
    server::g_h1_parse_cache.bloom = out_req.headers.bloom;
    let _ = server::g_h1_parse_cache.contains_comma.try_set(out_req.headers.header_contains_comma[..]);
    server::g_h1_parse_cache.presence_mask = out_req.presence_mask;
    server::g_h1_parse_cache.presence_tracker = presence_tracker;
}

// Validates HTTP/1.1 framing limits and parses the request line up to the start of headers.
//
// Example:
//   wire = "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
//   returns: rest_headers = "Host: a\r\n\r\n", base_offset = 16, ok = true, body_start_idx = 27
fn parse_http1_request_preamble<Req>(
    wire:             const u8[:],
    out_req:          Req&,
    body_start_idx:   i64&,
    max_header_bytes: i64 = 8192,
) -> const u8[:], i64, bool {
    guard wire.len >= 4 else { return "", 0, false; }

    // RFC 9112 Section 3.1: No whitespace is allowed before the method name
    guard wire[0] != ' ' && wire[0] != '\t' else { return "", 0, false; }

    // RFC 9112 Section 2.2: A server that is expecting to receive a request-line
    // SHOULD ignore at least one empty line (CRLF) received prior to any request-line.
    // A server MUST NOT ignore more than one empty line.
    var req_offset: i64 = 0;
    if wire.len >= 2 && wire[0] == '\r' && wire[1] == '\n' {
        req_offset = 2;
        guard req_offset < wire.len else { return "", 0, false; }
        guard wire[req_offset] != '\r' && wire[req_offset] != '\n' &&
              wire[req_offset] != ' ' && wire[req_offset] != '\t' else { return "", 0, false; }
    }

    let active_wire = wire[req_offset..];
    let eff_hdr_limit = if max_header_bytes > 0 { max_header_bytes } else { 8192 };

    // Find end of headers (\r\n\r\n) via AVX2 / 32-bit fast scanner
    let _pf = server_prof::lit_prof_enter("http1.framing");
    let hdr_end = goose_core::fast_find_crlfcrlf(active_wire);
    server_prof::lit_prof_leave(_pf);
    // RFC 9112 Section 2.1: Total header block must not exceed configured limit
    if hdr_end > eff_hdr_limit || (hdr_end < 0 && active_wire.len > eff_hdr_limit) {
        return "", 0, false;
    }
    guard hdr_end >= 0 && hdr_end <= active_wire.len - 4 else { return "", 0, false; }
    let header_end_idx = hdr_end + 4;
    guard header_end_idx <= eff_hdr_limit else { return "", 0, false; }
    let header_bytes = active_wire[..header_end_idx];

    // Find end of request line
    let line_end = goose_core::find_crlf(header_bytes);
    let rest_start = goose_core::add_sat_i64(line_end, 2);
    guard line_end > 0 && line_end <= header_bytes.len && rest_start >= 2 && rest_start <= header_bytes.len else {
        return "", 0, false;
    }
    guard server::parse_http1_request_line(header_bytes[..line_end], out_req) else { return "", 0, false; }

    body_start_idx = req_offset + header_end_idx;
    return header_bytes[rest_start..], req_offset + rest_start, true;
}

// Parses HTTP/1.1 request-line and headers up to the body boundary without shrinking `out_req.body`.
// Enforces RFC 9112 Section 3.1, 3.2, 5.1 and Section 6.1 (smuggling protection).
//
// Example:
//   wire = "POST /api HTTP/1.1\r\nHost: loc\r\n\r\n..."
//   returns: ok = true, body_start_idx = 33
// Defense(h1-te-cl-limits): Validates Transfer-Encoding to reject HTTP/1.0 TE and
// non-chunked-final TE; removing hangs TE:gzip or permits smuggling (RFC 9112 Section 6.1).
fn parse_http1_request_headers_fixed<Req>(
    wire:             const u8[:],
    out_req:          Req&,
    presence_tracker: http::HeaderPresenceTracker&,
    body_start_idx:   i64&,
    max_header_bytes: i64 = 8192,
) -> bool {
    var next_body_start: i64 = 0;
    let rest_headers, base_offset, ok_pre = parse_http1_request_preamble(
        wire, out_req, next_body_start, max_header_bytes,
    );
    guard ok_pre else {
        clear_request_headers_state(out_req);
        return false;
    }

    // Parse headers
    presence_tracker = http::HeaderPresenceTracker { .. };
    guard server::parse_http1_headers_stream(rest_headers, out_req, presence_tracker, base_offset) else {
        clear_request_headers_state(out_req);
        return false;
    }

    out_req.trailers.clear();

    // RFC 9112 Section 3.2 & uWS #1949: Host header validation
    let _phv = server_prof::lit_prof_enter("http1.host_val");
    let ok_host = validate_request_host_presence(out_req, presence_tracker);
    server_prof::lit_prof_leave(_phv);
    guard ok_host else {
        clear_request_headers_state(out_req);
        return false;
    }

    // RFC 9112 Section 6.1 Smuggling Protection:
    // If both Transfer-Encoding and Content-Length are present, reject as smuggling attempt.
    if has_smuggling_conflict(presence_tracker.mask) {
        clear_request_headers_state(out_req);
        return false;
    }

    if (presence_tracker.mask & http::HDR_PRESENCE_TRANSFER_ENCODING) != 0 {
        // RFC 9112 Section 6.1: Transfer-Encoding - reject Transfer-Encoding in HTTP/1.0 requests
        guard !out_req.is_http10 && validate_span_te_header(out_req.headers, presence_tracker.te_idx) else {
            clear_request_headers_state(out_req);
            return false;
        }
    }

    body_start_idx = next_body_start;
    return true;
}

// Parses HTTP/1.1 request-line and headers up to the body boundary.
// Enforces RFC 9112 Section 3.1, 3.2, 5.1 and Section 6.1 (smuggling protection).
// Returns true on valid headers, populating `presence_tracker` and `body_start_idx`.
//
// Example:
//   wire = "POST /api HTTP/1.1\r\nHost: loc\r\n\r\n..."
//   returns: ok = true, body_start_idx = 33
fn parse_http1_request_headers<Req>(
    wire:             const u8[:],
    out_req:          Req&,
    presence_tracker: http::HeaderPresenceTracker&,
    body_start_idx:   i64&,
    max_header_bytes: i64 = 8192,
) -> bool {
    guard parse_http1_request_headers_fixed(wire, out_req, presence_tracker, body_start_idx, max_header_bytes) else {
        return false;
    }
    out_req.body.clear();
    return true;
}

struct H1FramingProbe {
    ok:             bool = false,
    is_http10:      bool = false,
    has_cl:         bool = false,
    parsed_cl:      i64  = 0,
    has_te:         bool = false,
    expect_100:     bool = false,
    expect_invalid: bool = false,
    has_upgrade:    bool = false,
    body_start:     i64  = 0,
}

inline fn finalize_framing_probe(
    tracker: const http::HeaderPresenceTracker&,
    out:     H1FramingProbe&,
) -> bool {
    let has_host = (tracker.mask & http::HDR_PRESENCE_HOST) != 0;
    guard (out.is_http10 || has_host) && !has_smuggling_conflict(tracker.mask) else { return false; }
    out.has_cl = (tracker.mask & http::HDR_PRESENCE_CONTENT_LENGTH) != 0;
    out.parsed_cl = tracker.parsed_cl;
    out.has_te = (tracker.mask & http::HDR_PRESENCE_TRANSFER_ENCODING) != 0;
    guard !(out.has_te && out.is_http10) else { return false; }
    out.ok = true;
    return true;
}

// Scans HTTP/1.x request framing headers without allocating `http::Request` or `HeaderMap`.
// Returns `ok = false` on parse errors, limits, or CL+TE conflicts so callers emit 400/431 immediately.
//
// Example:
//   wire = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n"
//   returns: H1FramingProbe { ok: true, has_cl: true, parsed_cl: 5, body_start: 48, .. }
fn scan_h1_framing_probe(
    wire:             const u8[:],
    hdr_end:          i64,
    max_header_bytes: i64 = 16384,
) -> H1FramingProbe {
    let eff_hdr = if max_header_bytes > 0 { max_header_bytes } else { 16384 };
    var req_off: i64 = 0;
    if wire.len >= 2 && wire[0] == '\r' && wire[1] == '\n' {
        req_off = 2;
        guard req_off < wire.len && wire[req_off] != '\r' && wire[req_off] != '\n' else {
            return H1FramingProbe { .. };
        }
    }
    let active_hdr_end = if req_off == 0 { hdr_end } else { goose_core::fast_find_crlfcrlf(wire[req_off..]) };
    let head_end = goose_core::add_sat_i64(req_off, goose_core::add_sat_i64(active_hdr_end, 4));
    guard active_hdr_end >= 0 && head_end > req_off && head_end <= wire.len && active_hdr_end + 4 <= eff_hdr else {
        return H1FramingProbe { .. };
    }
    let header_bytes = wire[req_off..head_end];
    let line_end = goose_core::find_crlf(header_bytes);
    guard line_end >= 10 && line_end + 2 <= header_bytes.len else { return H1FramingProbe { .. }; }
    let sp_idx = line_end - 9;
    guard sp_idx >= 0 && sp_idx < header_bytes.len && header_bytes[sp_idx] == ' ' else {
        return H1FramingProbe { .. };
    }
    let ver_u64 = goose_core::read_le_u64(header_bytes, line_end - 8);
    guard ver_u64 == rfc::HTTP_VERSION_1_1_U64 || ver_u64 == rfc::HTTP_VERSION_1_0_U64 else {
        return H1FramingProbe { .. };
    }
    var out = H1FramingProbe { is_http10: ver_u64 == rfc::HTTP_VERSION_1_0_U64, body_start: head_end, .. };
    var tracker = http::HeaderPresenceTracker { .. };
    let rest_off = line_end + 2;
    guard rest_off >= 0 && rest_off <= header_bytes.len else { return H1FramingProbe { .. }; }
    let rest = header_bytes[rest_off..];
    var cursor:  i64 = 0;
    var hdr_idx: i16 = 0;
    for _ in rest.len {
        guard cursor >= 0 && cursor < rest.len else { return H1FramingProbe { .. }; }
        if cursor + 2 <= rest.len && rest[cursor] == '\r' && rest[cursor + 1] == '\n' {
            guard verify_headers_terminator_consumed(cursor, rest.len) &&
                finalize_framing_probe(tracker, out) else { return H1FramingProbe { .. }; }
            return out;
        }
        let pair = scan_h1_header_pair(rest[cursor..]);
        guard pair.ok && pair.name.len <= 256 && pair.val.len <= 4096 else { return H1FramingProbe { .. }; }
        let known_id = http::identify_known_header(pair.name);
        if known_id == http::KnownHeaderId.Host && !validate_host_fast(pair.val) {
            return H1FramingProbe { .. };
        }
        guard http::track_known_header_presence(tracker, known_id, pair.val, hdr_idx) else {
            return H1FramingProbe { .. };
        }
        if known_id == http::KnownHeaderId.Upgrade { out.has_upgrade = true; }
        else if known_id == http::KnownHeaderId.Expect {
            if !out.is_http10 && pair.val.eq_ascii_fold(rfc::EXPECT_100_CONTINUE) { out.expect_100 = true; }
            else { out.expect_invalid = true; }
        }
        if hdr_idx < 32767 { hdr_idx += 1; }
        cursor += pair.step;
    }
    return H1FramingProbe { .. };
}

struct ResponseFramingInfo {
    has_te: bool     = false,
    te_buf: u8[..64] = [],
    has_cl: bool     = false,
    cl_len: i64      = 0,
}

// Parses raw HTTP/1.1 response header lines into header items (RFC 9112 Section 5).
//
// Parses a single HTTP/1.1 response header line using SWAR scanning and records its HeaderSpan.
// Advances `cursor` past the trailing CRLF delimiter.
//
// Example:
//   rest_headers = "Content-Type: text/plain\r\n\r\n", cursor = 0
//   returns: ok = true, cursor = 26
fn parse_http1_wire_response_header_line<Res>(
    rest_headers: const u8[:],
    cursor:       i64&,
    out_res:      Res&,
    base_offset:  i64 = 0,
) -> bool {
    let cur = cursor;
    guard cur >= 0 && cur < rest_headers.len else { return false; }
    let pair = scan_h1_header_pair(rest_headers[cur..]);
    guard pair.ok && pair.name.len <= 256 && pair.val.len <= 4096 else { return false; }
    guard http::append_validated_header(out_res.headers, pair.name, pair.val) else { return false; }
    cursor += pair.step;
    return true;
}

// Example:
//   rest_headers = "Content-Type: text/plain\r\n\r\n"
//   returns: true (out_res.headers populated)
fn parse_http1_response_headers_block<Res>(
    rest_headers: const u8[:],
    out_res:      Res&,
    base_offset:  i64 = 0,
) -> bool {
    var cursor: i64 = 0;
    if out_res.headers.entries.len > 0 || out_res.headers.raw_buf.len > 0 || !out_res.headers.valid {
        out_res.headers.clear();
    }
    for _ in rest_headers.len {
        guard cursor >= 0 && cursor < rest_headers.len else { break; }
        if rest_headers[cursor] == '\r' && cursor + 1 < rest_headers.len && rest_headers[cursor + 1] == '\n' {
            if cursor + 2 == rest_headers.len {
                return true;
            }
            out_res.headers.clear();
            return false;
        }
        guard parse_http1_wire_response_header_line(rest_headers, cursor, out_res, base_offset) else {
            out_res.headers.clear();
            return false;
        }
    }
    return true;
}

fn inspect_response_framing_headers(headers: const http::HeaderMap&) -> ResponseFramingInfo, bool {
    var info = ResponseFramingInfo { .. };
    var cl_count = 0;

    for &e in headers.entries {
        let hname = http::entry_name(headers, e);
        let hval = http::entry_value(headers, e);
        if hname.eq_ascii_fold("transfer-encoding") {
            if info.has_te {
                guard info.te_buf.len + 2 + hval.len <= info.te_buf.cap else { return info, false; }
                info.te_buf.append(", ");
                info.te_buf.append(hval);
            } else {
                info.has_te = true;
                guard info.te_buf.try_set(hval) else { return info, false; }
            }
        } else if hname.eq_ascii_fold("content-length") {
            info.has_cl = true;
            cl_count++;
            let parsed_cl, ok_cl = http::validate_content_length_value(hval);
            guard ok_cl && parsed_cl >= 0 else { return info, false; }
            if cl_count == 1 {
                info.cl_len = parsed_cl;
            } else if info.cl_len != parsed_cl {
                return info, false;
            }
        }
    }
    return info, true;
}

inline fn purge_conflicting_cl_from_response<Res>(out_res: Res&) {
    http::remove_header_by_name(out_res.headers, "content-length");
    out_res.presence_mask = detect_response_presence_mask(out_res.headers);
}

// RFC 9112 Section 4: Status Line - HTTP-version SP status-code SP [ reason-phrase ]
//
// Example:
//   status_line = "HTTP/1.1 200 OK"
//   returns: true, out_res.status_code = 200
checkfree fn parse_http1_wire_status_line<Res>(status_line: const u8[:], out_res: Res&) -> bool {
    guard status_line.len >= 12 &&
          status_line[..7] == "HTTP/1." &&
          (status_line[7] == '0' || status_line[7] == '1') &&
          status_line[8] == ' ' &&
          (status_line.len == 12 || status_line[12] == ' ') else {
        return false;
    }
    if status_line.len > 13 {
        for b in status_line[13..] {
            guard http::is_valid_header_value_byte(b) else { return false; }
        }
    }

    guard status_line[9] >= '1' && status_line[9] <= '5' &&
          status_line[10] >= '0' && status_line[10] <= '9' &&
          status_line[11] >= '0' && status_line[11] <= '9' else {
        return false;
    }
    let c0 = status_line[9] - '0';
    let c1 = status_line[10] - '0';
    let c2 = status_line[11] - '0';
    out_res.status_code = c0 as i32 * 100 + c1 as i32 * 10 + c2;
    out_res.protocol.clear();
    guard out_res.protocol.cap >= 8 else { return false; }
    out_res.protocol.append(status_line[..8]);
    return true;
}

checkfree inline fn clear_parsed_wire_response<Res>(out_res: Res&) {
    out_res.status_code = 0;
    out_res.protocol.clear();
    if out_res.headers.entries.len > 0 || out_res.headers.raw_buf.len > 0 || !out_res.headers.valid {
        out_res.headers.clear();
    }
    out_res.trailers.clear();
    out_res.body.clear();
    out_res.presence_mask = 0;
}

// Collects transfer-encoding headers into `out_te`. Rolls back `out_te` on overflow.
fn collect_transfer_encoding_headers<B>(headers: const http::HeaderMap&, out_te: B&) -> bool {
    let saved_len = out_te.len;
    var committed = false;
    defer if !committed { out_te.resize(saved_len); };
    for &hdr in headers.entries {
        if http::entry_name(headers, hdr).eq_ascii_fold("transfer-encoding") {
            guard append_te_header_value(out_te, http::entry_value(headers, hdr)) else {
                return false;
            }
        }
    }
    committed = true;
    return true;
}

inline fn validate_http1_request_target_for_mode(
    path_slice:  const u8[:],
    verb:        server::RequestTargetVerb,
    target_mode: server::RequestTargetMode,
) -> bool {
    guard path_slice.len > 0 else { return false; }
    if path_slice[0] == '/' {
        return verb != server::RequestTargetVerb.Connect;
    }
    if path_slice.len == 1 && path_slice[0] == '*' {
        return verb == server::RequestTargetVerb.Options;
    }
    if verb == server::RequestTargetVerb.Connect {
        return validate_connect_authority(path_slice);
    }
    guard target_mode == server::RequestTargetMode.AllowAbsoluteForm && verb != server::RequestTargetVerb.Options else {
        return false;
    }
    let uv, _ = url::parse_view(path_slice);
    return uv.valid && uv.host.len > 0 &&
        (uv.scheme.eq_ascii_fold("http") || uv.scheme.eq_ascii_fold("https"));
}

// Validates the `Host` header, skipping redundant character/authority parsing when the keep-alive
// `Host` slice matches the previously validated `last_valid_host` on the connection (FastHTTP parity).
fn validate_span_host_header_memoized(
    headers:         const http::HeaderMap&,
    host_idx:        i16,
    last_valid_host: u8[..128]&,
    has_valid_host:  bool&,
) -> bool {
    let idx = host_idx as i64;
    guard idx >= 0 && idx < headers.entries.len else { return false; }
    let host_val = http::entry_value(headers, headers.entries[idx]);
    if has_valid_host && host_val == last_valid_host[..] {
        return true;
    }
    guard validate_span_host_header(headers, host_idx) else { return false; }
    if last_valid_host.try_set(host_val) {
        has_valid_host = true;
    }
    return true;
}

// Incrementally scans `active_wire` for the `\r\n\r\n` header terminator starting at `max(hdr_scan_cursor - 3, 0)`.
// Updates `hdr_scan_cursor` to `active_wire.len` if incomplete, or resets to `0` when found (FastHTTP parity).
//
// Example:
//   active_wire = "GET / HTTP/1.1\r\nHost: a\r\n\r\n", hdr_scan_cursor = 14
//   returns: 23, hdr_scan_cursor = 0
// Defense(h1-incr-crlfcrlf): Resumes CRLFCRLF scans from max(hdr_scan_cursor - 3, 0) instead of
// rescanning from offset 0 on fragmented reads.
fn scan_crlfcrlf_incremental(active_wire: const u8[:], hdr_scan_cursor: i64&) -> i64 {
    let cur_val = hdr_scan_cursor;
    let clamped_cursor = min(max(cur_val, 0), active_wire.len);
    let scan_start = if clamped_cursor > 3 { clamped_cursor - 3 } else { 0 };
    guard scan_start >= 0 && scan_start <= active_wire.len else { return -1; }
    let rel_idx = goose_core::fast_find_crlfcrlf(active_wire[scan_start..]);
    if rel_idx < 0 {
        hdr_scan_cursor = active_wire.len;
        return -1;
    }
    hdr_scan_cursor = 0;
    return goose_core::add_sat_i64(scan_start, rel_idx);
}

fn strip_leading_h1_wire_crlf(wire: const u8[:]) -> const u8[:], server::H1WireParseStatus {
    guard wire.len > 0 else { return "", server::H1WireParseStatus.Incomplete; }
    guard wire[0] != ' ' && wire[0] != '\t' else { return "", server::H1WireParseStatus.BadRequest; }
    if wire.len == 1 && wire[0] == '\r' {
        return "", server::H1WireParseStatus.Incomplete;
    }
    guard wire.len >= 2 && wire[0] == '\r' && wire[1] == '\n' else {
        return wire, server::H1WireParseStatus.Ok;
    }
    guard wire.len > 2 else { return "", server::H1WireParseStatus.Incomplete; }
    let b0 = wire[2];
    guard b0 != '\r' && b0 != '\n' && b0 != ' ' && b0 != '\t' else {
        return "", server::H1WireParseStatus.BadRequest;
    }
    return wire[2..], server::H1WireParseStatus.Ok;
}

// Checks HTTP/1.1 wire prefix framing and header block byte cap before full header parsing.
//
// Example:
//   wire = "GET / HTTP/1.1\r\nHost: a\r\n\r\n", max_header_bytes = 16
//   returns: server::H1WireParseStatus.HeadersTooLarge
fn inspect_h1_wire_header_limit(wire: const u8[:], max_header_bytes: i64) -> server::H1WireParseStatus {
    let active, pre_st = strip_leading_h1_wire_crlf(wire);
    guard pre_st == server::H1WireParseStatus.Ok else { return pre_st; }
    let eff_limit = if max_header_bytes > 0 { max_header_bytes } else { 16384 };
    let hdr_end = goose_core::fast_find_crlfcrlf(active);
    let measured = if hdr_end >= 0 { goose_core::add_sat_i64(hdr_end, 4) } else { active.len };
    if measured > eff_limit {
        return server::H1WireParseStatus.HeadersTooLarge;
    }
    if hdr_end < 0 {
        return server::H1WireParseStatus.Incomplete;
    }
    return server::H1WireParseStatus.Ok;
}

// Defense(h1-chunked-cumul-limit): Sums partial/complete chunk sizes against eff_body on
// UnexpectedEof so multi-chunk floods return ContentTooLarge before buffering up to 10 MiB;
// rejects ChunkSizeOverflow as BadRequest per RFC 9112 Section 7.1.
fn classify_partial_chunked_status(body_wire: const u8[:], eff_body: i64) -> server::H1WireParseStatus {
    var cur: i64 = 0;
    var running_total = 0 as u64;
    let max_body = max(eff_body, 0) as u64;
    for _ in body_wire.len {
        guard cur >= 0 && cur < body_wire.len else { break; }
        let csz, sz_err = http::read_chunk_size_line(body_wire, cur);
        if sz_err == http::ChunkedDecodeError.ChunkSizeOverflow {
            return server::H1WireParseStatus.BadRequest;
        }
        guard sz_err == http::ChunkedDecodeError.None else { break; }
        if csz > max_body - running_total { return server::H1WireParseStatus.ContentTooLarge; }
        running_total += csz;
        if csz == 0 { break; }
        let rem = body_wire.len - cur;
        guard (csz as i64) <= rem - 2 && csz <= 0x7FFFFFFFFFFFFFFD else { break; }
        cur += (csz as i64) + 2;
    }
    return server::H1WireParseStatus.Incomplete;
}

// Parses a chunked HTTP/1.1 request body while enforcing `eff_body` bytes maximum payload size.
//
// Example:
//   wire = "...\r\n\r\n5\r\nhello\r\n0\r\n\r\n", eff_body = 64
//   returns: server::H1WireParseStatus.Ok, total_consumed
fn parse_http1_wire_chunked_body_with_limit<Req>(
    wire:           const u8[:],
    body_start_idx: i64,
    te_idx:         i16,
    out_req:        Req&,
    eff_body:       i64,
) -> server::H1WireParseStatus, i64 {
    let _pbf = server_prof::lit_prof_enter("http1.body_framing");
    defer server_prof::lit_prof_leave(_pbf);
    guard validate_span_te_header(out_req.headers, te_idx) else {
        clear_request_headers_state(out_req);
        return server::H1WireParseStatus.BadRequest, 0;
    }
    guard body_start_idx >= 0 && body_start_idx <= wire.len else {
        clear_request_headers_state(out_req);
        return server::H1WireParseStatus.BadRequest, 0;
    }
    let body_wire = wire[body_start_idx..];
    let dec_err, chunked_consumed = http::decode_chunked_body_with_trailers(
        body_wire, out_req.body, out_req.trailers,
    );
    if out_req.body.len > eff_body {
        out_req.body.clear();
        out_req.trailers.clear();
        clear_request_headers_state(out_req);
        return server::H1WireParseStatus.ContentTooLarge, 0;
    }
    if dec_err == http::ChunkedDecodeError.UnexpectedEof || dec_err == http::ChunkedDecodeError.EmptyInput {
        out_req.body.clear();
        out_req.trailers.clear();
        let st = classify_partial_chunked_status(body_wire, eff_body);
        if st != server::H1WireParseStatus.Incomplete {
            clear_request_headers_state(out_req);
        }
        return st, 0;
    }
    if dec_err == http::ChunkedDecodeError.BodyTooLarge {
        out_req.body.clear();
        out_req.trailers.clear();
        clear_request_headers_state(out_req);
        return server::H1WireParseStatus.ContentTooLarge, 0;
    }
    guard dec_err == http::ChunkedDecodeError.None else {
        out_req.body.clear();
        out_req.trailers.clear();
        clear_request_headers_state(out_req);
        return server::H1WireParseStatus.BadRequest, 0;
    }
    return server::H1WireParseStatus.Ok, goose_core::add_sat_i64(body_start_idx, chunked_consumed);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Sans-IO HTTP/1.1 Wire Framing (RFC 9112) ===
//
// Request/response encoders and strict status-line and header-block decoders.
//
// Flow:
//   encode:  validate target/host -> filter hop-by-hop -> framing headers -> body
//   decode:  raw bytes -> status line -> header field scan (reject bare CR/LF) -> HeaderMap
//
// Usage:
//   let ok = wire::encode_h1_request(
//       "GET", "/", "example.com", headers, "", wire::H1HeaderFilterMode.StripHopByHop, out,
//   );
//   let consumed, err = wire::decode_h1_response_head(raw, status, out_headers);
namespace wing_wire;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core.ufcs_base;
import rfc.http;
import http.headers;
import http.headers.lexical;

namespace http = wing_http;
namespace rfc = wing_rfc;

// Controls whether encode_h1_request and encode_h1_request_spill drop hop-by-hop headers
// before serializing an outbound HTTP/1.1 request (RFC 9110 Section 7.6.1).
enum H1HeaderFilterMode {
    // Emit all validated header entries from HeaderMap (and OverflowArena) verbatim.
    PreserveAll,
    // Drop hop-by-hop headers and names listed in Connection, except "TE: trailers".
    StripHopByHop,
}

inline fn is_valid_h1_request_target(target: const u8[:]) -> bool {
    guard target.len > 0 else { return false; }
    for b in target {
        guard b > 0x20 && b != 0x7F else { return false; }
    }
    return true;
}

// RFC 9112 Section 3.2.3: CONNECT request-target is authority-form `host:port`.
checkfree inline fn is_valid_h1_authority_target(target: const u8[:]) -> bool {
    guard target.len >= 3 && is_valid_h1_host_value(target) else { return false; }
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

// Defense(h1-host-chars): Rejects CTL, SP, DEL, and URI/header delimiters in Host; removing
// permits malformed or injected HTTP/1.1 Host lines on the wire.
inline fn is_valid_h1_host_value(host: const u8[:]) -> bool {
    for b in host {
        guard b > 0x20 && b < 0x7F &&
              b != '/' && b != '?' && b != '#' && b != '\\' && b != '@' &&
              b != ',' && b != ';' && b != '=' && b != '"' && b != '<' && b != '>' &&
              b != '{' && b != '}' && b != '|' && b != '^' && b != '`' else {
            return false;
        }
    }
    return true;
}

inline fn should_skip_h1_header_slices(
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    name:          const u8[:],
    val:           const u8[:],
    filter_mode:   H1HeaderFilterMode,
) -> bool {
    guard filter_mode == H1HeaderFilterMode.StripHopByHop else { return false; }
    if http::is_hop_by_hop_header_name(name) {
        return !(name.eq_ascii_fold("te") && val.trim_lws().eq_ascii_fold("trailers"));
    }
    return http::entries_have_connection_token(headers.entries[..], headers.raw_buf[..], spill_raw, name) ||
        http::entries_have_connection_token(spill_entries, headers.raw_buf[..], spill_raw, name);
}

struct H1HeaderScanFlags {
    has_host:   bool = false,
    has_server: bool = false,
    has_cl:     bool = false,
    has_te:     bool = false,
    cl_val:     i64  = -1,
}

inline fn h1_request_framing_valid(
    eff_ver: const u8[:],
    body:    const u8[:],
    flags:   const H1HeaderScanFlags&,
) -> bool {
    // RFC 9112 §6.1: No Transfer-Encoding on HTTP/1.0, and TE needs explicit chunk framing.
    guard !(eff_ver == "HTTP/1.0" && flags.has_te) else { return false; }
    guard !(flags.has_te && body.len > 0) else { return false; }
    guard !(flags.has_cl && body.len > 0 && flags.cl_val != body.len) else { return false; }
    return true;
}

inline fn h1_response_framing_valid(
    emits_body: bool,
    body:       const u8[:],
    flags:      const H1HeaderScanFlags&,
) -> bool {
    guard !(emits_body && flags.has_te && body.len > 0) else { return false; }
    guard !(emits_body && flags.has_cl && flags.cl_val != body.len) else { return false; }
    return true;
}

// Defense(h1-cl-te-smuggle): Rejects duplicate Content-Length, duplicate/invalid
// Transfer-Encoding, and Content-Length+Transfer-Encoding co-presence on encode; removing
// enables request/response smuggling or chunk-framed desync (RFC 9112 §6.1, §6.2).
fn record_h1_framing_header(name: const u8[:], val: const u8[:], flags: H1HeaderScanFlags&) -> bool {
    if name.eq_ascii_fold("transfer-encoding") {
        guard !flags.has_cl && !flags.has_te &&
            http::validate_transfer_encoding_value(val) else { return false; }
        flags.has_te = true;
        return true;
    }
    if name.eq_ascii_fold("content-length") {
        // RFC 9112 Section 6.2: Content-Length - reject duplicate Content-Length or Transfer-Encoding co-presence.
        guard !flags.has_te && !flags.has_cl else { return false; }
        let trimmed_cl = val.trim_lws();
        let parsed_cl, ok_cl = trimmed_cl.parse_i64_dec();
        let _, ok_u = trimmed_cl.parse_u64_dec();
        guard ok_cl && ok_u && parsed_cl >= 0 else { return false; }
        flags.has_cl = true;
        flags.cl_val = parsed_cl;
    }
    return true;
}

fn check_and_record_h1_header_entry(
    name:       const u8[:],
    val:        const u8[:],
    is_request: bool,
    flags:      H1HeaderScanFlags&,
) -> bool {
    guard http::is_valid_header_name(name) && http::is_valid_header_value(val) else {
        return false;
    }
    if is_request && name.eq_ascii_fold("host") {
        guard !flags.has_host && is_valid_h1_host_value(val.trim_lws()) else { return false; }
        flags.has_host = true;
    }
    if name.eq_ascii_fold("server") {
        flags.has_server = true;
    }
    return record_h1_framing_header(name, val, flags);
}

fn append_h1_request_entries<B>(
    entries:       const http::HeaderEntry[:],
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    filter_mode:   H1HeaderFilterMode,
    flags:         H1HeaderScanFlags&,
    out:           B&,
) -> bool {
    for &e in entries {
        let name = http::resolve_entry_name_buf(headers.raw_buf[..], spill_raw, e);
        let val = http::resolve_entry_value_buf(headers.raw_buf[..], spill_raw, e);
        if should_skip_h1_header_slices(headers, spill_entries, spill_raw, name, val, filter_mode) {
            continue;
        }
        guard check_and_record_h1_header_entry(name, val, true, flags) else { return false; }
        guard out.try_append(name) &&
              out.try_append(": ") &&
              out.try_append(val) &&
              out.try_append("\r\n") else {
            return false;
        }
    }
    return true;
}

fn append_h1_request_head_lines<B>(
    method:        const u8[:],
    eff_target:    const u8[:],
    eff_ver:       const u8[:],
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    filter_mode:   H1HeaderFilterMode,
    flags:         H1HeaderScanFlags&,
    out:           B&,
) -> bool {
    guard out.try_append(method) &&
          out.try_append(" ") &&
          out.try_append(eff_target) &&
          out.try_append(" ") &&
          out.try_append(eff_ver) &&
          out.try_append("\r\n") else {
        return false;
    }
    guard append_h1_request_entries(
        headers.entries[..], headers, spill_entries, spill_raw, filter_mode, flags, out,
    ) else {
        return false;
    }
    if spill_entries.len > 0 {
        return append_h1_request_entries(
            spill_entries, headers, spill_entries, spill_raw, filter_mode, flags, out,
        );
    }
    return true;
}

fn finish_h1_request_framing_and_body<B>(
    eff_ver: const u8[:],
    host:    const u8[:],
    body:    const u8[:],
    flags:   const H1HeaderScanFlags&,
    out:     B&,
) -> bool {
    // RFC 9112 Section 3.2: Request Target - an HTTP/1.1 client MUST send a Host header field in all requests.
    guard eff_ver != "HTTP/1.1" || flags.has_host || host.len > 0 else { return false; }
    guard h1_request_framing_valid(eff_ver, body, flags) else { return false; }

    if !flags.has_host && host.len > 0 {
        guard out.try_append("Host: ") &&
              out.try_append(host) &&
              out.try_append("\r\n") else {
            return false;
        }
    }

    if !flags.has_cl && !flags.has_te && body.len > 0 {
        var cl_str: u8[..32] = [];
        body.len.format_i64_dec(cl_str);
        guard out.try_append("Content-Length: ") &&
              out.try_append(cl_str[..]) &&
              out.try_append("\r\n") else {
            return false;
        }
    }

    return out.try_append("\r\n") && out.try_append(body);
}

// Defense(h1-encode-atomic): Uses try_append and rolls back out.resize(start_len) on overflow or
// validation failure; removing emits truncated HTTP/1.1 requests without terminating CRLFCRLF.
fn encode_h1_request_slices<B>(
    method:        const u8[:],
    target:        const u8[:],
    host:          const u8[:],
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    body:          const u8[:],
    filter_mode:   H1HeaderFilterMode,
    out:           B&,
    http_version:  const u8[:],
) -> bool {
    let eff_target = if target.len > 0 { target } else { "/" };
    let eff_ver = if http_version.len > 0 { http_version } else { "HTTP/1.1" };
    let valid_ver = eff_ver == "HTTP/1.1" || eff_ver == "HTTP/1.0";
    let is_connect = method.eq_ascii_fold("CONNECT");
    guard http::is_valid_header_name(method) &&
          is_valid_h1_request_target(eff_target) &&
          is_valid_h1_host_value(host) &&
          valid_ver &&
          (!is_connect || (body.len == 0 && is_valid_h1_authority_target(eff_target))) else {
        return false;
    }

    let start_len = out.len;
    var committed = false;
    defer if !committed { out.resize(start_len); };

    var flags = H1HeaderScanFlags { .. };
    guard append_h1_request_head_lines(
        method, eff_target, eff_ver, headers, spill_entries, spill_raw, filter_mode, flags, out,
    ) else {
        return false;
    }
    guard !(is_connect && (flags.has_te || flags.has_cl)) else { return false; }
    guard finish_h1_request_framing_and_body(eff_ver, host, body, flags, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Serializes an HTTP/1.1 request head and optional body into `out` (RFC 9112 §3).
// Validates method token, request-target, and header field values against CRLF injection.
//
// Example:
//   encode_h1_request("GET", "/index.html", "example.com", headers, "", H1HeaderFilterMode.PreserveAll, out)
//   returns: true, out = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
fn encode_h1_request<B>(
    method:       const u8[:],
    target:       const u8[:],
    host:         const u8[:],
    headers:      const http::HeaderMap&,
    body:         const u8[:],
    filter_mode:  H1HeaderFilterMode,
    out:          B&,
    http_version: const u8[:] = "HTTP/1.1",
) -> bool {
    return encode_h1_request_slices(
        method, target, host, headers, headers.entries[..0], "", body, filter_mode, out, http_version,
    );
}

// Serializes an HTTP/1.1 request head and body resolving both stack `HeaderMap` and `OverflowArena`.
//
// Example:
//   encode_h1_request_spill("POST", "/upload", "api.example.com", headers, arena, "ok", PreserveAll, out)
//   returns: true, out = "POST /upload HTTP/1.1\r\n..."
fn encode_h1_request_spill<B>(
    method:       const u8[:],
    target:       const u8[:],
    host:         const u8[:],
    headers:      const http::HeaderMap&,
    arena:        const http::OverflowArena&,
    body:         const u8[:],
    filter_mode:  H1HeaderFilterMode,
    out:          B&,
    http_version: const u8[:] = "HTTP/1.1",
) -> bool {
    return encode_h1_request_slices(
        method,
        target,
        host,
        headers,
        arena.spill_entries[..],
        arena.spill_raw[..],
        body,
        filter_mode,
        out,
        http_version,
    );
}

fn append_h1_response_headers<B>(
    headers:     const http::HeaderMap&,
    status_code: u16,
    flags:       H1HeaderScanFlags&,
    out:         B&,
) -> bool {
    let forbid_cl = status_code < 200 || status_code == 204;
    let forbid_te = rfc::is_empty_body_status(status_code as i32);
    for &e in headers.entries {
        let name = http::entry_name(headers, e);
        let val = http::entry_value(headers, e);
        guard check_and_record_h1_header_entry(name, val, false, flags) else { return false; }
        guard !(forbid_cl && name.eq_ascii_fold("content-length")) &&
              !(forbid_te && name.eq_ascii_fold("transfer-encoding")) else {
            return false;
        }
        guard out.try_append(name) &&
              out.try_append(": ") &&
              out.try_append(val) &&
              out.try_append("\r\n") else {
            return false;
        }
    }
    return true;
}

// Serializes an HTTP/1.1 response status line, headers, and optional body into `out` (RFC 9112 §4).
// Suppresses body emission when `is_head_request` is true or status code has no message body (1xx, 204, 304).
//
// Example:
//   encode_h1_response(200, "OK", "goose-wing", headers, "hello", false, out)
//   returns: true, out = "HTTP/1.1 200 OK\r\nServer: goose-wing\r\nContent-Length: 5\r\n\r\nhello"
// Defense(transactional-out): Uses try_append and defers out.resize(start_len) on !committed;
// removing silently truncates HTTP/1.1 responses or corrupts pre-existing bytes in out.
fn encode_h1_response<B>(
    status_code:     u16,
    reason:          const u8[:],
    server_name:     const u8[:],
    headers:         const http::HeaderMap&,
    body:            const u8[:],
    is_head_request: bool,
    out:             B&,
) -> bool {
    guard status_code >= 100 && status_code <= 599 else { return false; }
    let eff_reason = if reason.len > 0 { reason } else { rfc::status_phrase(status_code as i32) };
    guard http::is_valid_header_value(eff_reason) &&
          http::is_valid_header_value(server_name) else {
        return false;
    }

    let start_len = out.len;
    var committed = false;
    defer if !committed { out.resize(start_len); };

    var sc_str: u8[..16] = [];
    status_code.format_u64_dec(sc_str);
    guard out.try_append("HTTP/1.1 ") &&
          out.try_append(sc_str[..]) &&
          out.try_append(" ") &&
          out.try_append(eff_reason) &&
          out.try_append("\r\n") else {
        return false;
    }

    let is_empty_status = rfc::is_empty_body_status(status_code as i32);
    var flags = H1HeaderScanFlags { .. };
    guard append_h1_response_headers(headers, status_code, flags, out) else { return false; }
    guard h1_response_framing_valid(!is_head_request && !is_empty_status, body, flags) else {
        return false;
    }

    if !flags.has_server && server_name.len > 0 {
        guard out.try_append("Server: ") &&
              out.try_append(server_name) &&
              out.try_append("\r\n") else {
            return false;
        }
    }

    if !is_empty_status && !flags.has_cl && !flags.has_te {
        var cl_str: u8[..32] = [];
        body.len.format_i64_dec(cl_str);
        guard out.try_append("Content-Length: ") &&
              out.try_append(cl_str[..]) &&
              out.try_append("\r\n") else {
            return false;
        }
    }

    let body_to_emit = if !is_head_request && !is_empty_status { body } else { "" };
    guard out.try_append("\r\n") && out.try_append(body_to_emit) else { return false; }
    committed = true;
    return true;
}

inline fn is_valid_h1_reason_phrase(reason: const u8[:]) -> bool {
    for b in reason {
        guard (b >= 0x20 && b <= 0x7E) || b >= 0x80 || b == '\t' else { return false; }
    }
    return true;
}

// Scans header field name characters up to ':', validating RFC 9110 tchars via 8-byte SWAR chunks.
//
// Example:
//   src = "Content-Type: text/plain\r\n"
//   returns: 12, ok = true (points to ':')
fn scan_h1_wire_field_name(src: const u8[:]) -> i64, bool {
    guard src.len > 0 else { return 0, false; }
    var i: i64 = 0;
    for k in src.len / 8 {
        let off = k * 8;
        if !http::is_valid_token_word_swar(src, off) {
            break;
        }
        i = off + 8;
    }
    guard i >= 0 && i <= src.len else { return 0, false; }
    for j in i..src.len {
        let b = src[j];
        if b == ':' {
            guard j > 0 else { return 0, false; }
            return j, true;
        }
        guard goose_core::is_tchar(b) else { return 0, false; }
    }
    return 0, false;
}

// Parses an HTTP/1.x status line (RFC 9112 §4) and extracts the 3-digit status code into `out_status`.
//
// Example:
//   line = "HTTP/1.1 200 OK"
//   returns: true, out_status = 200
fn parse_h1_wire_status_line(line: const u8[:], out_status: u16&) -> bool {
    guard line.len >= 12 else { return false; }
    let ver_str, rest, has_sp1 = line.split_once_byte(' ');
    guard has_sp1 && (ver_str == "HTTP/1.1" || ver_str == "HTTP/1.0") else { return false; }

    let code_str, reason_str, has_sp2 = rest.split_once_byte(' ');
    let sc_part = if has_sp2 { code_str } else { rest };
    guard sc_part.len == 3 else { return false; }
    let sc, ok_sc = sc_part.parse_i32_dec();
    guard ok_sc && sc >= 100 && sc <= 599 else { return false; }
    if has_sp2 {
        guard is_valid_h1_reason_phrase(reason_str) else { return false; }
    }
    out_status = sc as u16;
    return true;
}

inline fn has_bare_cr_or_lf(s: const u8[:]) -> bool {
    for i in s.len {
        let b = s[i];
        if b == '\r' && (i + 1 >= s.len || s[i + 1] != '\n') {
            return true;
        }
        if b == '\n' && (i == 0 || s[i - 1] != '\r') {
            return true;
        }
    }
    return false;
}

// Decodes an HTTP/1.1 response status line and headers directly into `out_headers` (RFC 9112 §4).
// Returns `(body_start_offset, HeaderParseError)`. When headers are incomplete (`\r\n\r\n` not yet received),
// returns `(0, HeaderParseError.Incomplete)`.
//
// Example:
//   raw = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody"
//   returns: consumed = 45, err = HeaderParseError.None, out_status = 200
// Invariant(h1-head-meta-sync): Resets out_status/out_headers on failure and populates
// status_code/http_major/http_minor on all success exits; removing leaves stale metadata on
// HeaderMap.
fn decode_h1_response_head(
    raw:            const u8[:],
    out_status:     u16&,
    out_headers:    http::HeaderMap&,
    allow_obs_fold: bool = false,
) -> i64, http::HeaderParseError {
    var committed = false;
    out_status = 0;
    out_headers.clear();
    defer if !committed {
        out_status = 0;
        out_headers.clear();
    };

    let crlfcrlf_off = goose_core::fast_find_crlfcrlf(raw);
    guard crlfcrlf_off >= 0 && crlfcrlf_off <= raw.len else {
        return 0, http::HeaderParseError.Incomplete;
    }
    let head_no_end = raw[..crlfcrlf_off];
    let body_offset = goose_core::add_sat_i64(crlfcrlf_off, 4);

    let status_line, headers_no_end, has_crlf = head_no_end.split_once("\r\n");
    if !has_crlf {
        guard head_no_end.len >= 12 &&
              !has_bare_cr_or_lf(head_no_end) &&
              parse_h1_wire_status_line(head_no_end, out_status) else {
            return 0, http::HeaderParseError.MalformedStatusLine;
        }
        out_headers.status_code = out_status;
        out_headers.http_major = 1;
        out_headers.http_minor = if goose_core::starts_with(head_no_end, "HTTP/1.0 ") { 0 } else { 1 };
        committed = true;
        return body_offset, http::HeaderParseError.None;
    }

    guard status_line.len >= 12 &&
          !has_bare_cr_or_lf(status_line) &&
          parse_h1_wire_status_line(status_line, out_status) else {
        return 0, http::HeaderParseError.MalformedStatusLine;
    }
    let minor: u8 = if goose_core::starts_with(status_line, "HTTP/1.0 ") { 0 } else { 1 };

    if headers_no_end.len == 0 {
        out_headers.status_code = out_status;
        out_headers.http_major = 1;
        out_headers.http_minor = minor;
        committed = true;
        return body_offset, http::HeaderParseError.None;
    }

    guard !has_bare_cr_or_lf(headers_no_end) else {
        return 0, http::HeaderParseError.InvalidHeaderValue;
    }

    let err = http::parse_headers(headers_no_end, out_headers, allow_obs_fold);
    guard err == http::HeaderParseError.None else {
        return 0, err;
    }
    out_headers.status_code = out_status;
    out_headers.http_major = 1;
    out_headers.http_minor = minor;
    committed = true;
    return body_offset, http::HeaderParseError.None;
}

// ---- HTTP/1.x request-line parser (RFC 9112 Section 3.1-3.2) ---------------

// Controls whether parse_http1_request_line accepts forward-proxy absolute-form URIs (RFC 9112 §3.2.2).
// Default parameter value is OriginOnly.
enum RequestTargetMode {
    // Accept only origin-form ("/..."), asterisk-form for OPTIONS, and authority-form for CONNECT.
    OriginOnly,
    // Additionally accept http:// and https:// absolute-form URIs for non-CONNECT, non-OPTIONS methods.
    AllowAbsoluteForm,
}

// Method category tracked inside parse_http1_request_line when validating request-target forms.
// Used solely to apply CONNECT (authority-form) and OPTIONS (asterisk-form) rules (RFC 9112 §3.2).
enum RequestTargetVerb {
    // Any method other than CONNECT or OPTIONS. Rejects authority-form and asterisk-form targets.
    Regular,
    // CONNECT method. Requires authority-form host:port; rejects origin-form and asterisk-form.
    Connect,
    // OPTIONS method. Permits origin-form and asterisk-form ("*"); rejects absolute-form.
    Options,
}

checkfree fn h1_match_swar_method(w0: u64) -> i64 {
    let w0_32 = (w0 & 0xFFFFFFFF) as u32;
    if w0_32 == rfc::METHOD_GET_U32 || w0_32 == rfc::METHOD_PUT_U32 { return 3; }
    let w0_40 = w0 & 0xFFFFFFFFFF;
    if w0_40 == rfc::METHOD_POST_U64 || w0_40 == rfc::METHOD_HEAD_U64 { return 4; }
    let w0_48 = w0 & 0xFFFFFFFFFFFF;
    if w0_48 == rfc::METHOD_PATCH_U64 || w0_48 == rfc::METHOD_TRACE_U64 { return 5; }
    if (w0 & 0xFFFFFFFFFFFFFF) == rfc::METHOD_DELETE_U64 { return 6; }
    if w0 == rfc::METHOD_OPTIONS_U64 || w0 == rfc::METHOD_CONNECT_U64 { return 7; }
    return 0;
}

checkfree fn h1_swar_find_space(s: const u8[:], start: i64) -> i64 {
    var i: i64 = start;
    guard i >= 0 else { return -1; }
    let limit = s.len - 8;
    while i <= limit {
        let w = goose_core::read_le_u64(s, i);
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

// RFC 9112 Section 3.2: Request Target - visible ASCII excluding '#', '\', and malformed '%XX'.
checkfree fn h1_validate_request_target_chars(path_slice: const u8[:]) -> bool {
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

checkfree inline fn h1_validate_optional_host_port(port_slice: const u8[:]) -> bool {
    if port_slice.len == 0 { return true; }
    guard port_slice.len <= 5 else { return false; }
    var acc: i64 = 0;
    for i in port_slice.len {
        let pb = port_slice[i];
        guard pb >= '0' && pb <= '9' else { return false; }
        acc = (acc * 10) + (pb - '0');
    }
    return acc >= 1 && acc <= 65535;
}

checkfree fn h1_validate_host_chars(host_val: const u8[:]) -> bool {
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

fn h1_validate_connect_authority(target: const u8[:]) -> bool {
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
        guard url::parse_and_compress_ipv6(target[1..close_idx], comp_buf) else { return false; }
        let port_num, port_ok = url::parse_port_number(target[port_idx..]);
        return port_ok && port_num > 0;
    }
    for b in target {
        guard b != '[' && b != ']' else { return false; }
    }
    let col = target.index_of_byte(':');
    let port_idx = goose_core::add_sat_i64(col, 1);
    guard col > 0 && col < target.len && port_idx >= 0 && port_idx < target.len else { return false; }
    guard h1_validate_host_chars(target[..col]) &&
        h1_validate_optional_host_port(target[port_idx..]) else {
        return false;
    }
    let port_num, port_ok = url::parse_port_number(target[port_idx..]);
    return port_ok && port_num > 0;
}

fn h1_validate_request_target_for_mode(
    path_slice:  const u8[:],
    verb:        RequestTargetVerb,
    target_mode: RequestTargetMode,
) -> bool {
    guard path_slice.len > 0 else { return false; }
    if path_slice[0] == '/' {
        return verb != RequestTargetVerb.Connect;
    }
    if path_slice.len == 1 && path_slice[0] == '*' {
        return verb == RequestTargetVerb.Options;
    }
    if verb == RequestTargetVerb.Connect {
        return h1_validate_connect_authority(path_slice);
    }
    guard target_mode == RequestTargetMode.AllowAbsoluteForm && verb != RequestTargetVerb.Options else {
        return false;
    }
    let uv, _ = url::parse_view(path_slice);
    return uv.valid && uv.host.len > 0 &&
        (uv.scheme.eq_ascii_fold("http") || uv.scheme.eq_ascii_fold("https"));
}

// Parses the HTTP/1.x request line (Method SP Request-Target SP HTTP-Version) per RFC 9112 §3.1.
// Leaves `out_req` untouched on failure.
//
// Example:
//   req_line = "GET /index.html HTTP/1.1"
//   returns: true, out_req.method = "GET", out_req.url = "/index.html"
fn parse_http1_request_line<Req>(
    req_line:    const u8[:],
    out_req:     Req&,
    target_mode: RequestTargetMode = RequestTargetMode.OriginOnly,
) -> bool {
    guard req_line.len >= 14 else { return false; }

    let w0 = goose_core::read_le_u64(req_line, 0);
    var sp1 = h1_match_swar_method(w0);
    var verb: RequestTargetVerb = RequestTargetVerb.Regular;

    if sp1 > 0 {
        if w0 == rfc::METHOD_CONNECT_U64 {
            verb = RequestTargetVerb.Connect;
        } else if w0 == rfc::METHOD_OPTIONS_U64 {
            verb = RequestTargetVerb.Options;
        }
    } else {
        sp1 = h1_swar_find_space(req_line, 0);
        guard sp1 > 0 && sp1 < req_line.len else { return false; }
        let custom_method = req_line[..sp1];
        guard http::is_valid_header_name(custom_method) else { return false; }
        if custom_method == "CONNECT" {
            verb = RequestTargetVerb.Connect;
        } else if custom_method == "OPTIONS" {
            verb = RequestTargetVerb.Options;
        }
    }

    let p_lo = sp1 + 1;
    guard sp1 > 0 && sp1 <= out_req.method.cap && sp1 <= req_line.len && p_lo >= 0 && p_lo < req_line.len else {
        return false;
    }
    let method_slice = req_line[..sp1];
    let sp2 = h1_swar_find_space(req_line, p_lo);
    guard sp2 > p_lo && sp2 < req_line.len && req_line.len - (sp2 + 1) == 8 else { return false; }
    let path_slice = req_line[p_lo..sp2];
    guard path_slice.len <= out_req.url.cap else { return false; }
    guard h1_validate_request_target_chars(path_slice) else { return false; }
    guard h1_validate_request_target_for_mode(path_slice, verb, target_mode) else { return false; }

    let proto_u64 = goose_core::read_le_u64(req_line, sp2 + 1);
    guard proto_u64 == rfc::HTTP_VERSION_1_1_U64 || proto_u64 == rfc::HTTP_VERSION_1_0_U64 else { return false; }
    let _ = out_req.method.try_set(method_slice);
    let _ = out_req.url.try_set(path_slice);
    out_req.is_http10 = (proto_u64 == rfc::HTTP_VERSION_1_0_U64);
    return true;
}

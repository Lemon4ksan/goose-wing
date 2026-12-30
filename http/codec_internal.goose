// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/codec_internal.goose).
// === Codec Internal Helpers (http/codec_internal.goose) ===
//
//   Shared helpers for bhttp, client_cert, compression_dict,
//   digest_fields, and ohttp (namespace wing_http_internal)
//
// Usage:
//   let digest, ok = http_internal::compute_digest_bytes(body, "sha-256");
// ===
namespace wing_http_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import rfc.h3_quic;
import rfc.tls;
import core;
import http.bhttp;
import http.client_cert;
import http.compression_dict;
import http.digest_fields;
import http.headers.chunked_fsm;
import http.headers;
import http.ohttp;
import http.request;
import http.response;
import http.sfv;
import rfc.http;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- http/bhttp.goose internal helpers ----

// Encoded byte length of a bhttp length prefix (QUIC-style varint).
fn bhttp_varint_size(v: u64) -> u64 {
    if v <= 63 {
        return 1;
    }
    if v <= 16383 {
        return 2;
    }
    if v <= 1073741823 {
        return 4;
    }
    return 8;
}

inline fn bhttp_append_varint<B>(v: u64, out: B&) -> bool {
    var vbuf: u8[..8] = [];
    guard rfc::encode_varint(v, vbuf) else { return false; }
    return out.try_append(vbuf[..]);
}

// Appends one length-prefixed byte string (varint length + bytes) with an
// explicit capacity guard; returns false when the output would overflow.
fn bhttp_put_len_bytes<B>(out: B&, val: const u8[:]) -> bool {
    let need = (bhttp_varint_size(val.len as u64) as i64) + val.len;
    guard core::crypto_buf_has_room(out, need) else { return false; }
    guard bhttp_append_varint(val.len as u64, out) else { return false; }
    return out.try_append(val);
}

fn bhttp_stack_entry_slices(
    map:   const http::HeaderMap&,
    entry: const http::HeaderEntry&,
) -> const u8[:], const u8[:], bool {
    guard entry.reserved == http::HEADER_SRC_STACK else { return "", "", false; }
    let nb: i64 = entry.name_begin;
    let ne: i64 = entry.name_end;
    let vb: i64 = entry.values_begin;
    let ve: i64 = entry.values_end;
    guard nb >= 0 && nb <= ne && ne <= map.raw_buf.len else { return "", "", false; }
    guard vb >= 0 && vb <= ve && ve <= map.raw_buf.len else { return "", "", false; }
    return map.raw_buf[nb..ne], map.raw_buf[vb..ve], true;
}

// Serialized size in bytes of all field lines in a header map (Section 3.6).
// Returns `(0, false)` if any entry is arena-spilled (`HEADER_SRC_ARENA`) or has out-of-bounds offsets.
fn bhttp_field_section_size(map: const http::HeaderMap&) -> u64, bool {
    var total: i64 = 0;
    for &entry in map.entries {
        let name, val, ok = bhttp_stack_entry_slices(map, entry);
        guard ok else { return 0, false; }
        if name.len == 0 {
            continue;
        }
        total += (bhttp_varint_size(name.len as u64) as i64) + name.len;
        total += (bhttp_varint_size(val.len as u64) as i64) + val.len;
    }
    return total as u64, true;
}

// RFC 9292 Section 3.6: Reject connection-specific hop-by-hop headers (RFC 9113 Section 8.2.2).
inline fn is_disallowed_bhttp_connection_header(name: const u8[:], val: const u8[:]) -> bool {
    if name.eq_ascii_fold("connection") ||
       name.eq_ascii_fold("transfer-encoding") ||
       name.eq_ascii_fold("keep-alive") ||
       name.eq_ascii_fold("upgrade") ||
       name.eq_ascii_fold("proxy-connection") {
        return true;
    }
    if name.eq_ascii_fold("te") {
        return !val.trim_lws().eq_ascii_fold("trailers");
    }
    return false;
}

// Encodes a known-length header or trailer field section (RFC 9292 Section 3.6).
fn bhttp_encode_known_field_section<B>(
    map:         const http::HeaderMap&,
    is_trailers: bool,
    out:         B&,
) -> bool {
    let section_len, ok_sec = bhttp_field_section_size(map);
    guard ok_sec else { return false; }
    let section_need = (bhttp_varint_size(section_len) as i64) + (section_len as i64);
    guard core::crypto_buf_has_room(out, section_need) else { return false; }
    guard bhttp_append_varint(section_len, out) else { return false; }
    for &entry in map.entries {
        let name, val, ok_e = bhttp_stack_entry_slices(map, entry);
        guard ok_e else { return false; }
        if name.len == 0 {
            continue;
        }
        guard !rfc::bhttp_is_reserved_pseudo(name) &&
              http::is_valid_header_name_h2(name) &&
              http::is_valid_header_value(val) &&
              !is_disallowed_bhttp_connection_header(name, val) else {
            return false;
        }
        if is_trailers {
            guard name.len > 0 && name[0] != ':' && !rfc::is_disallowed_trailer_field(name) else { return false; }
        }
        guard bhttp_put_len_bytes(out, name) && bhttp_put_len_bytes(out, val) else { return false; }
    }
    return true;
}

// Encodes an indeterminate-length header or trailer field section terminated by 0x00 (RFC 9292 Section 3.6).
fn bhttp_encode_indet_field_section<B>(
    map:         const http::HeaderMap&,
    is_trailers: bool,
    out:         B&,
) -> bool {
    for &entry in map.entries {
        let name, val, ok_e = bhttp_stack_entry_slices(map, entry);
        guard ok_e else { return false; }
        if name.len == 0 {
            continue;
        }
        guard !rfc::bhttp_is_reserved_pseudo(name) &&
              http::is_valid_header_name_h2(name) &&
              http::is_valid_header_value(val) &&
              !is_disallowed_bhttp_connection_header(name, val) else {
            return false;
        }
        if is_trailers {
            guard name.len > 0 && name[0] != ':' && !rfc::is_disallowed_trailer_field(name) else { return false; }
        }
        guard bhttp_put_len_bytes(out, name) && bhttp_put_len_bytes(out, val) else { return false; }
    }
    return out.try_push(0);
}

// Writes known-length header section, content, and trailers after control data.
fn bhttp_encode_tail<B>(
    headers:  const http::HeaderMap&,
    body:     const u8[:],
    trailers: const http::HeaderMap&,
    out:      B&,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard bhttp_encode_known_field_section(headers, false, out) else { return false; }
    guard bhttp_put_len_bytes(out, body) else { return false; }
    guard bhttp_encode_known_field_section(trailers, true, out) else { return false; }
    committed = true;
    return true;
}

// Writes indeterminate-length header section, content chunk(s), and trailers (RFC 9292 Section 3.2).
fn bhttp_encode_indet_tail<B>(
    headers:  const http::HeaderMap&,
    body:     const u8[:],
    trailers: const http::HeaderMap&,
    out:      B&,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard bhttp_encode_indet_field_section(headers, false, out) else { return false; }
    if body.len > 0 {
        guard bhttp_put_len_bytes(out, body) else { return false; }
    }
    guard out.try_push(0) else { return false; }
    guard bhttp_encode_indet_field_section(trailers, true, out) else { return false; }
    committed = true;
    return true;
}

inline fn is_valid_bhttp_regular_field(
    headers: http::HeaderMap&,
    name:    const u8[:],
    val:     const u8[:],
) -> bool {
    guard !is_disallowed_bhttp_connection_header(name, val) else { return false; }
    if name.eq_ascii_fold("host") {
        let host_err = http::validate_host_header_conflict(headers, val, headers.has_header("host"));
        guard http::is_ok(host_err) else { return false; }
    }
    return true;
}

// Parses one field line at idx within the bounded view `sec`, appending it to
// `headers`. Enforces name length >= 1, bounds, pseudo-field ordering, and
// rejects the reserved pseudo-fields (RFC 9292 Section 3.6).
// Advances idx past the field line on success; idx is unchanged on failure.
//
// Example:
//   sec = [0x06, 'a', 'c', 'c', 'e', 'p', 't', 0x03, '*', '/', '*'], idx = 0
//   returns: ok = true, headers gains ("accept", "*/*"), idx = 11
fn bhttp_decode_field_line(
    sec:          const u8[:],
    idx:          i64&,
    headers:      http::HeaderMap&,
    seen_regular: bool&,
) -> bool {
    var scan = idx;
    let name_len, ok1 = rfc::decode_varint_cursor(sec, scan);
    let name_start = scan;
    guard ok1 && name_start >= 0 && name_start <= sec.len else { return false; }
    guard name_len >= 1 && name_len <= ((sec.len - name_start) as u64) else { return false; }
    let name_end = name_start + (name_len as i64);
    guard name_start >= 0 && name_start <= name_end && name_end <= sec.len else { return false; }
    let name = sec[name_start..name_end];
    scan = name_end;

    let val_len, ok2 = rfc::decode_varint_cursor(sec, scan);
    let val_start = scan;
    guard ok2 && val_start >= 0 && val_start <= sec.len else { return false; }
    guard val_len <= ((sec.len - val_start) as u64) else { return false; }
    let val_end = val_start + (val_len as i64);
    guard val_start >= 0 && val_start <= val_end && val_end <= sec.len else { return false; }
    let val = sec[val_start..val_end];

    guard name.len > 0 && http::is_valid_header_name_h2(name) && http::is_valid_header_value(val) else {
        return false;
    }
    guard name.len >= 1 else { return false; }
    if name[0] == ':' {
        // Pseudo-fields must precede regular fields; reserved names are invalid (Section 3.6).
        guard !seen_regular && !rfc::bhttp_is_reserved_pseudo(name) else { return false; }
    } else {
        seen_regular = true;
        guard is_valid_bhttp_regular_field(headers, name, val) else { return false; }
    }
    guard headers.append_header(name, val) else { return false; }
    idx = val_end;
    return true;
}

inline fn validate_bhttp_content_length(headers: const http::HeaderMap&, body_len: i32) -> bool {
    for &entry in headers.entries {
        guard headers.entry_name(entry) == "content-length" else { continue; }
        let cl_val, ok_cl = http::validate_content_length_value(headers.entry_value(entry));
        guard ok_cl && cl_val == body_len else { return false; }
    }
    return true;
}

// Decodes one binary HTTP trailer line into `trailers` and advances `idx` (RFC 9292 Section 3.6).
//
// Example:
//   sec = [0x04, 'e', 't', 'a', 'g', 0x02, '3', '3'], idx = 0
//   returns: true, idx = 8, trailers gains ("etag", "33")
fn bhttp_decode_trailer_into(
    sec:      const u8[:],
    idx:      i64&,
    trailers: http::HeaderMap&,
) -> bool {
    var scan = idx;
    let name_len, ok1 = rfc::decode_varint_cursor(sec, scan);
    let name_start = scan;
    guard ok1 && name_start >= 0 && name_start <= sec.len else { return false; }
    guard name_len >= 1 && name_len <= ((sec.len - name_start) as u64) else { return false; }
    let name_end = name_start + (name_len as i64);
    guard name_start >= 0 && name_start <= name_end && name_end <= sec.len else { return false; }
    let name = sec[name_start..name_end];
    scan = name_end;

    let val_len, ok2 = rfc::decode_varint_cursor(sec, scan);
    let val_start = scan;
    guard ok2 && val_start >= 0 && val_start <= sec.len else { return false; }
    guard val_len <= ((sec.len - val_start) as u64) else { return false; }
    let val_end = val_start + (val_len as i64);
    guard val_start >= 0 && val_start <= val_end && val_end <= sec.len else { return false; }
    let val = sec[val_start..val_end];

    guard name.len > 0 && name[0] != ':' && !rfc::is_disallowed_trailer_field(name) else { return false; }
    guard name.len > 0 && http::is_valid_header_name_h2(name) && http::is_valid_header_value(val) else {
        return false;
    }
    guard trailers.append_header(name, val) else { return false; }
    idx = val_end;
    return true;
}

// Decodes a known-length 1xx informational field section and advances `idx` (RFC 9292 Section 3.5.1).
//
// Example:
//   raw = [0x00], idx = 0
//   returns: true, idx = 1
fn bhttp_decode_known_info_section(
    raw:     const u8[:],
    idx:     i64&,
    headers: http::HeaderMap&,
) -> bool {
    var scan = idx;
    guard scan >= 0 && scan < raw.len else { return false; }
    let sec_len, ok_sec = rfc::decode_varint_cursor(raw, scan);
    let sec_start = scan;
    guard ok_sec && sec_start >= 0 && sec_start <= raw.len else { return false; }
    guard sec_len <= ((raw.len - sec_start) as u64) else { return false; }
    let sec_end = sec_start + (sec_len as i64);
    guard sec_start >= 0 && sec_start <= sec_end && sec_end <= raw.len else { return false; }
    let sec = raw[sec_start..sec_end];
    let sec_n = sec.len;
    var jdx: i64 = 0;
    var seen_regular = false;
    while jdx < sec_n {
        guard bhttp_decode_field_line(sec, jdx, headers, seen_regular) else { return false; }
    }
    idx = sec_end;
    return true;
}

// Decodes one indeterminate-length field line (already read non-zero `name_len`) into `headers`.
fn bhttp_decode_indet_field_pair(
    raw:          const u8[:],
    scan:         i64&,
    name_len:     u64,
    is_trailers:  bool,
    headers:      http::HeaderMap&,
    seen_regular: bool&,
) -> bool {
    let name_start = scan;
    guard name_start >= 0 && name_start <= raw.len && name_len <= ((raw.len - name_start) as u64) else {
        return false;
    }
    let name_end = name_start + (name_len as i64);
    guard name_start >= 0 && name_start <= name_end && name_end <= raw.len else { return false; }
    let name = raw[name_start..name_end];
    var cur = name_end;

    let val_len, ok_v = rfc::decode_varint_cursor(raw, cur);
    let val_start = cur;
    guard ok_v && val_start >= 0 && val_start <= raw.len && val_len <= ((raw.len - val_start) as u64) else {
        return false;
    }
    let val_end = val_start + (val_len as i64);
    guard val_start >= 0 && val_start <= val_end && val_end <= raw.len else { return false; }
    let val = raw[val_start..val_end];

    guard name.len > 0 && http::is_valid_header_name_h2(name) && http::is_valid_header_value(val) else {
        return false;
    }
    if is_trailers {
        guard name.len > 0 && name[0] != ':' && !rfc::is_disallowed_trailer_field(name) else { return false; }
    } else if name[0] == ':' {
        guard !seen_regular && !rfc::bhttp_is_reserved_pseudo(name) else { return false; }
    } else {
        seen_regular = true;
        guard is_valid_bhttp_regular_field(headers, name, val) else { return false; }
    }
    guard headers.append_header(name, val) else { return false; }
    scan = val_end;
    return true;
}

// Decodes an indeterminate-length header field section terminated by 0x00 or truncation (RFC 9292 Section 3.6/3.8).
//
// Example:
//   raw = [0x00], idx = 0
//   returns: true, idx = 1
fn bhttp_decode_indet_field_section(
    raw:     const u8[:],
    idx:     i64&,
    headers: http::HeaderMap&,
) -> bool {
    var scan = idx;
    let raw_n = raw.len;
    var seen_regular = false;
    var saw_item = false;
    while scan < raw_n {
        let name_len, ok_n = rfc::decode_varint_cursor(raw, scan);
        guard ok_n else { return false; }
        if name_len == 0 {
            idx = scan;
            return true;
        }
        saw_item = true;
        guard bhttp_decode_indet_field_pair(raw, scan, name_len, false, headers, seen_regular) else {
            return false;
        }
    }
    guard !saw_item else { return false; }
    idx = scan;
    return true;
}

// Decodes an indeterminate-length trailer field section terminated by 0x00 or truncation.
//
// Example:
//   raw = [0x00], idx = 0
//   returns: true, idx = 1
fn bhttp_decode_indet_trailer_section(
    raw:      const u8[:],
    idx:      i64&,
    trailers: http::HeaderMap&,
) -> bool {
    var scan = idx;
    let raw_n = raw.len;
    var seen_regular = true;
    var saw_item = false;
    while scan < raw_n {
        let name_len, ok_n = rfc::decode_varint_cursor(raw, scan);
        guard ok_n else { return false; }
        if name_len == 0 {
            idx = scan;
            return true;
        }
        saw_item = true;
        guard bhttp_decode_indet_field_pair(raw, scan, name_len, true, trailers, seen_regular) else {
            return false;
        }
    }
    guard !saw_item else { return false; }
    idx = scan;
    return true;
}

// Shared tail of every known-length decode: field section, content, trailers,
// and zero-padding validation after control data (RFC 9292 Sections 3.1, 3.8).
// Truncated missing lengths are treated as zero (Section 3.8).
//
// Example:
//   raw = [0x03,'G','E','T',0x00,0x00,0x00,0x00,0x00,0x00], idx = 7
//   returns: ok = true, empty headers/body, idx = 10 (all sections zero-length)
fn bhttp_decode_tail(
    raw:      const u8[:],
    idx:      i64&,
    headers:  http::HeaderMap&,
    body:     u8[..65536]&,
    body_len: i32&,
    trailers: http::HeaderMap&,
) -> bool {
    var scan = idx;
    guard scan >= 0 else { return false; }
    if scan < raw.len {
        guard bhttp_decode_known_info_section(raw, scan, headers) else { return false; }
    }

    if scan < raw.len {
        let clen, ok = rfc::decode_varint_cursor(raw, scan);
        let s = scan;
        guard ok && s >= 0 && s <= raw.len && clen <= ((raw.len - s) as u64) else { return false; }
        let cend = s + (clen as i64);
        guard s >= 0 && s <= cend && cend <= raw.len else { return false; }
        guard body.try_set(raw[s..cend]) else { return false; }
        body_len = clen as i32;
        scan = cend;
    }

    guard validate_bhttp_content_length(headers, body_len) else { return false; }

    if scan < raw.len {
        let tlen, ok = rfc::decode_varint_cursor(raw, scan);
        let s = scan;
        guard ok && s >= 0 && s <= raw.len && tlen <= ((raw.len - s) as u64) else { return false; }
        let tend = s + (tlen as i64);
        guard s >= 0 && s <= tend && tend <= raw.len else { return false; }
        let tr_sec = raw[s..tend];
        let tr_n = tr_sec.len;
        var jdx: i64 = 0;
        while jdx < tr_n {
            guard bhttp_decode_trailer_into(tr_sec, jdx, trailers) else { return false; }
        }
        scan = tend;
    }

    // Remaining bytes are padding and must be zero-valued (Section 3.8).
    guard scan >= 0 && scan <= raw.len else { return false; }
    for b in raw[scan..] {
        guard b == 0 else { return false; }
    }
    idx = raw.len;
    return true;
}

// Shared tail of every indeterminate-length decode (RFC 9292 Sections 3.2, 3.8).
//
// Example:
//   raw = [0x00, 0x00, 0x00], idx = 0
//   returns: ok = true, idx = 3
fn bhttp_decode_indet_tail(
    raw:      const u8[:],
    idx:      i64&,
    headers:  http::HeaderMap&,
    body:     u8[..65536]&,
    body_len: i32&,
    trailers: http::HeaderMap&,
) -> bool {
    var scan = idx;
    guard scan >= 0 else { return false; }
    guard bhttp_decode_indet_field_section(raw, scan, headers) else { return false; }

    var saw_content = false;
    var saw_term = false;
    let raw_n = raw.len;
    while scan < raw_n {
        let clen, ok_c = rfc::decode_varint_cursor(raw, scan);
        guard ok_c else { return false; }
        if clen == 0 {
            saw_term = true;
            break;
        }
        saw_content = true;
        guard scan >= 0 && scan <= raw.len && clen <= ((raw.len - scan) as u64) else { return false; }
        let cend = scan + (clen as i64);
        guard scan >= 0 && scan <= cend && cend <= raw.len else { return false; }
        guard body.try_append(raw[scan..cend]) else { return false; }
        scan = cend;
    }
    guard !saw_content || saw_term else { return false; }
    body_len = body.len as i32;
    guard validate_bhttp_content_length(headers, body_len) else { return false; }
    guard bhttp_decode_indet_trailer_section(raw, scan, trailers) else { return false; }

    guard scan >= 0 && scan <= raw.len else { return false; }
    for b in raw[scan..] {
        guard b == 0 else { return false; }
    }
    idx = raw.len;
    return true;
}

inline fn is_valid_bhttp_uri_part(s: const u8[:]) -> bool {
    guard s.len > 0 && s[0] == '/' else { return false; }
    for b in s {
        guard b > 0x20 && b < 0x7F && b != '#' && b != '\\' else { return false; }
    }
    return true;
}

inline fn is_valid_bhttp_authority(s: const u8[:]) -> bool {
    for b in s {
        let forbidden = b <= 0x20 || b >= 0x7F || b == '/' || b == '?' || b == '#' || b == '@' || b == ',';
        guard !forbidden else { return false; }
    }
    return true;
}

// RFC 9292 Section 3.4: Request Control Data - Scheme follows RFC 3986 ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
inline fn is_valid_bhttp_scheme(s: const u8[:]) -> bool {
    guard s.len > 0 && s.len <= 16 && goose_core::is_ascii_alpha(s[0]) else { return false; }
    for b in s[1..] {
        guard goose_core::is_ascii_alpha(b) || goose_core::is_ascii_digit(b) || b == '+' || b == '-' || b == '.' else {
            return false;
        }
    }
    return true;
}

fn resolve_bhttp_full_url_control(
    raw_url:    const u8[:],
    scheme_out: u8[..16]&,
    auth_out:   u8[..256]&,
    path_out:   u8[..2048]&,
) -> bool {
    let view, _ = url::parse_view(raw_url);
    guard view.valid && is_valid_bhttp_scheme(view.scheme) && scheme_out.try_set(view.scheme) else {
        return false;
    }
    guard auth_out.try_set(view.host) else { return false; }
    if view.port > 0 {
        var pbuf: u8[..16] = [];
        view.port.format_i64_dec(pbuf);
        guard auth_out.try_push(':') && auth_out.try_append(pbuf[..]) else { return false; }
    }
    let p = if view.pathname.len > 0 { view.pathname } else { "/" };
    guard path_out.try_set(p) && (view.search.len == 0 || path_out.try_append(view.search)) else {
        return false;
    }
    return auth_out.len > 0 && is_valid_bhttp_authority(auth_out[..]) && is_valid_bhttp_uri_part(path_out[..]);
}

// Strips the scheme's default port (:443 for https, :80 for http) for authority comparison.
// Leaves CONNECT authorities (scheme == "") and non-default/explicit :0 ports intact.
checkfree fn strip_bhttp_default_port(auth: const u8[:], scheme: const u8[:]) -> const u8[:] {
    let suffix = if scheme.eq_ascii_fold("https") {
        ":443"
    } else if scheme.eq_ascii_fold("http") {
        ":80"
    } else {
        ""
    };
    if suffix.len > 0 && auth.len >= suffix.len && goose_core::ends_with(auth, suffix) {
        let end = auth.len - suffix.len;
        guard end >= 0 && end <= auth.len else { return auth; }
        return auth[..end];
    }
    return auth;
}

// Defense(bhttp-host-authority): Rejects duplicate Host headers or Host disagreeing with
// :authority per RFC 9292 Section 3.4 / RFC 9113 Section 8.3.1, normalizing default ports.
fn validate_bhttp_host_matches_authority(
    headers:   const http::HeaderMap&,
    authority: const u8[:],
    scheme:    const u8[:] = "",
) -> bool {
    let norm_auth = strip_bhttp_default_port(authority, scheme);
    var host_count: i64 = 0;
    for &e in headers.entries {
        guard http::entry_name(headers, e).eq_ascii_fold("host") else { continue; }
        host_count += 1;
        guard host_count == 1 else { return false; }
        let norm_host = strip_bhttp_default_port(http::entry_value(headers, e), scheme);
        guard norm_auth.len > 0 && norm_host.eq_ascii_fold(norm_auth) else { return false; }
    }
    return true;
}

fn resolve_bhttp_connect_control(
    req:      const http::BhttpRequest&,
    auth_out: u8[..256]&,
) -> bool {
    guard !goose_core::contains(req.target[..], "://") else { return false; }
    let auth_src = if req.authority.len > 0 {
        req.authority[..]
    } else if req.target.len > 0 {
        req.target[..]
    } else {
        req.headers.get_header("host")
    };
    guard auth_src.len > 0 && is_valid_bhttp_authority(auth_src) && auth_out.try_set(auth_src) else {
        return false;
    }
    return validate_bhttp_host_matches_authority(req.headers, auth_out[..], "");
}

fn resolve_bhttp_request_control(
    req:        const http::BhttpRequest&,
    scheme_out: u8[..16]&,
    auth_out:   u8[..256]&,
    path_out:   u8[..2048]&,
) -> bool {
    if req.method[..] == "CONNECT" {
        return resolve_bhttp_connect_control(req, auth_out);
    }
    let target_scheme, _, has_scheme_sep = req.target[..].split_once("://");
    if has_scheme_sep && is_valid_bhttp_scheme(target_scheme) {
        guard resolve_bhttp_full_url_control(req.target[..], scheme_out, auth_out, path_out) else {
            return false;
        }
        return validate_bhttp_host_matches_authority(req.headers, auth_out[..], scheme_out[..]);
    }
    guard is_valid_bhttp_scheme(req.scheme[..]) && scheme_out.try_set(req.scheme[..]) else {
        return false;
    }
    let auth_src = if req.authority.len > 0 { req.authority[..] } else { req.headers.get_header("host") };
    guard auth_src.len > 0 && is_valid_bhttp_authority(auth_src) && auth_out.try_set(auth_src) else {
        return false;
    }
    guard validate_bhttp_host_matches_authority(req.headers, auth_out[..], scheme_out[..]) else { return false; }
    return req.target.len > 0 && is_valid_bhttp_uri_part(req.target[..]) && path_out.try_set(req.target[..]);
}

inline fn reset_bhttp_request(out: http::BhttpRequest&) {
    out.method.clear();
    out.scheme.clear();
    out.authority.clear();
    out.target.clear();
    out.headers.reset_for_keep_alive();
    out.trailers.reset_for_keep_alive();
    out.body.clear();
    out.body_len = 0;
}

inline fn reset_bhttp_response(out: http::BhttpResponse&) {
    out.status = 200;
    out.informational.clear();
    out.headers.reset_for_keep_alive();
    out.trailers.reset_for_keep_alive();
    out.body.clear();
    out.body_len = 0;
}

inline fn validate_bhttp_decoded_control(
    method:    const u8[:],
    scheme:    const u8[:],
    authority: const u8[:],
    path:      const u8[:],
) -> bool {
    if method == "CONNECT" {
        return scheme.len == 0 && path.len == 0 &&
               authority.len > 0 && authority.len <= 256 && is_valid_bhttp_authority(authority);
    }
    return is_valid_bhttp_scheme(scheme) &&
           authority.len > 0 && authority.len <= 256 && is_valid_bhttp_authority(authority) &&
           path.len > 0 && path.len <= 2048 && is_valid_bhttp_uri_part(path);
}

// ---- http/client_cert.goose internal helpers ----

// Decodes one Byte Sequence item into the next chain slot (RFC 9440 §2.3).
fn append_client_cert_chain_item(
    sf_item:   const http::SfItem&,
    out_certs: u8[..4096][..4]&,
) -> bool {
    guard out_certs.len < http::CLIENT_CERT_CHAIN_MAX_ITEMS else { return false; }

    var item: u8[..4096] = [];
    guard sf_decode_byte_sequence(sf_item, item) else { return false; }
    guard item.len > 0 && item.len <= http::CLIENT_CERT_MAX_DER_LEN else { return false; }

    out_certs.push(item);
    return true;
}

// ---- http/compression_dict.goose internal helpers ----

fn apply_dict_match_dest(p: http::DictionaryParams&, entry: const http::SfDictEntry&) -> bool {
    guard entry.is_inner_list else {
        p.valid = false;
        return false;
    }
    p.match_dest.clear();
    for &inner in entry.inner_items {
        guard inner.kind == http::SfType.String else {
            p.valid = false;
            return false;
        }
        var dest: u8[..64] = [];
        guard http::sf_unescape_string(inner.str_val, dest) && p.match_dest.try_push(dest) else {
            p.valid = false;
            return false;
        }
    }
    return true;
}

fn apply_dict_ttl(p: http::DictionaryParams&, item: const http::SfItem&) -> bool {
    guard item.kind == http::SfType.Integer && item.int_val >= 0 && item.int_val <= 4294967295 else {
        p.valid = false;
        return false;
    }
    p.ttl_sec = item.int_val as u32;
    return true;
}

// RFC 9842 Section 2.1.4: "type" - Value MUST be an SF Token ("raw").
fn apply_dict_type(p: http::DictionaryParams&, item: const http::SfItem&) -> bool {
    guard item.kind == http::SfType.Token && item.str_val == "raw" && p.dict_type.try_set(item.str_val) else {
        p.valid = false;
        return false;
    }
    return true;
}

// RFC 9842 Section 2.1.1: "match" - URLPattern regexp groups are prohibited in Use-As-Dictionary match patterns.
inline fn has_unescaped_urlpattern_regexp(pat: const u8[:]) -> bool {
    var escaped = false;
    for b in pat {
        if escaped {
            escaped = false;
            continue;
        }
        if b == '\\' {
            escaped = true;
            continue;
        }
        if b == '(' || b == ')' {
            return true;
        }
    }
    return false;
}

fn apply_dictionary_kv(p: http::DictionaryParams&, key: const u8[:], item: const http::SfItem&) -> bool {
    if key == "match" {
        guard item.kind == http::SfType.String && http::sf_unescape_string(item.str_val, p.match_pattern) else {
            p.match_pattern.clear();
            p.valid = false;
            return false;
        }
        guard p.match_pattern.len > 0 && p.match_pattern[0] == '/' &&
              !has_unescaped_urlpattern_regexp(p.match_pattern[..]) else {
            p.match_pattern.clear();
            p.valid = false;
            return false;
        }
        p.valid = true;
    } else if key == "id" {
        guard item.kind == http::SfType.String && http::sf_unescape_string(item.str_val, p.id) else {
            p.id.clear();
            p.valid = false;
            return false;
        }
    } else if key == "ttl" {
        return apply_dict_ttl(p, item);
    } else if key == "type" {
        return apply_dict_type(p, item);
    }
    return true;
}

// RFC 9842 Section 2.1: Use-As-Dictionary - Ignore unrecognized SF member parameters.
fn apply_dictionary_entry(p: http::DictionaryParams&, entry: const http::SfDictEntry&) -> bool {
    if entry.key == "match-dest" {
        return apply_dict_match_dest(p, entry);
    }
    guard !entry.is_inner_list && apply_dictionary_kv(p, entry.key, entry.item) else {
        p.valid = false;
        return false;
    }
    return true;
}

inline fn is_dcz_rfc9842_magic(wire: const u8[:]) -> bool {
    guard wire.len >= 40 else { return false; }
    return wire[0] == rfc::DCZ_RFC9842_MAGIC0 && wire[1] == rfc::DCZ_RFC9842_MAGIC1 &&
           wire[2] == rfc::DCZ_RFC9842_MAGIC2 && wire[3] == rfc::DCZ_RFC9842_MAGIC3 &&
           wire[4] == rfc::DCZ_RFC9842_MAGIC4 && wire[5] == rfc::DCZ_RFC9842_MAGIC5 &&
           wire[6] == rfc::DCZ_RFC9842_MAGIC6 && wire[7] == rfc::DCZ_RFC9842_MAGIC7;
}

inline fn is_dcz_legacy_magic(wire: const u8[:]) -> bool {
    guard wire.len >= 36 else { return false; }
    return wire[0] == rfc::DCZ_MAGIC_BYTE0 && wire[1] == rfc::DCZ_MAGIC_BYTE1 &&
           wire[2] == rfc::DCZ_MAGIC_BYTE2 && wire[3] == rfc::DCZ_MAGIC_BYTE3;
}

// Defense(comp-dict-match-bounds): Requires non-empty id on id-match, picks longest
// match_pattern, enforces SFV types for match/ttl/type, and checks output cap in DCZ/DCB codecs.
fn find_matching_dict_entry_index(
    cache:         const http::DictionaryCache&,
    origin:        const u8[:],
    id_str:        const u8[:],
    match_pattern: const u8[:],
) -> i64 {
    for i in cache.entries.len {
        let entry = &cache.entries[i];
        if entry.valid && entry.origin[..] == origin &&
           ((id_str.len > 0 && entry.id[..] == id_str) || entry.match_pattern[..] == match_pattern) {
            return i;
        }
    }
    return -1;
}

fn find_oldest_dict_entry_index(cache: const http::DictionaryCache&) -> i64 {
    var oldest_idx: i64 = 0;
    guard cache.entries.len > 0 else { return 0; }
    var oldest_time = cache.entries[0].inserted_at_sec;
    for i in cache.entries.len {
        let entry = &cache.entries[i];
        if !entry.valid {
            return i;
        }
        if entry.inserted_at_sec < oldest_time {
            oldest_time = entry.inserted_at_sec;
            oldest_idx = i;
        }
    }
    return oldest_idx;
}

fn populate_dict_entry(
    entry:         http::DictionaryEntry&,
    origin:        const u8[:],
    match_pattern: const u8[:],
    match_dest:    const u8[..64][..16]&,
    id_str:        const u8[:],
    body:          const u8[:],
    hash:          const u8[32]&,
    b64_hash:      const u8[:],
    ttl_sec:       u32,
    now_sec:       i64,
) -> bool {
    guard origin.len > 0 && entry.origin.try_set(origin) &&
          entry.match_pattern.try_set(match_pattern) &&
          entry.id.try_set(id_str) &&
          entry.sha256_base64.try_set(b64_hash) &&
          entry.content.try_set(body) else { return false; }
    entry.match_dest.clear();
    for &d in match_dest {
        guard entry.match_dest.try_push(d) else { return false; }
    }
    entry.valid = ttl_sec > 0;
    entry.sha256_hash = hash;
    entry.inserted_at_sec = now_sec;
    entry.ttl_sec = ttl_sec;
    return true;
}

fn same_dict_origin_normalized(a: const u8[:], b: const u8[:]) -> bool {
    guard a.len > 0 && b.len > 0 &&
          goose_core::contains(a, "://") && goose_core::contains(b, "://") else {
        return false;
    }
    let ua, err_a = url::parse(a);
    let ub, err_b = url::parse(b);
    guard err_a == url::ParseError.None && ua.valid &&
          err_b == url::ParseError.None && ub.valid else {
        return false;
    }
    return url::is_same_origin(url::origin(ua), url::origin(ub));
}

fn dict_entry_matches_request(
    entry:    const http::DictionaryEntry&,
    origin:   const u8[:],
    url_path: const u8[:],
    now_sec:  i64,
    dest:     const u8[:] = "",
) -> bool {
    guard entry.valid && entry.ttl_sec > 0 && same_dict_origin_normalized(entry.origin[..], origin) else {
        return false;
    }
    guard now_sec >= entry.inserted_at_sec &&
        goose_core::sub_sat_i64(now_sec, entry.inserted_at_sec) < entry.ttl_sec else {
        return false;
    }
    if entry.match_dest.len > 0 {
        var dest_ok = false;
        for &d in entry.match_dest {
            if d[..] == dest {
                dest_ok = true;
                break;
            }
        }
        guard dest_ok else { return false; }
    }
    return http::url_path_matches_pattern(url_path, entry.match_pattern[..]);
}

// Scans `raw_content` against `dict` with a 4096-entry greedy hash table and records LZ77 commands into `cmds`.
//
// Example:
//   dict = "shared_prefix_data", raw_content = "shared_prefix_data_tail", cmds = []
//   returns: 18
fn scan_dcb_dict_commands(
    dict:        const u8[:],
    raw_content: const u8[:],
    cmds:        core::BrotliLz77Cmd[..2048]&,
) -> i64 {
    cmds.clear();
    let d_len = min(dict.len, 65520);
    let d_start = dict.len - d_len;
    guard d_start >= 0 && d_start <= dict.len else { return 0; }
    let d_slice = dict[d_start..];
    var combined: u8[>..] = [];
    combined.append(d_slice);
    combined.append(raw_content);

    var htable: i32[4096] = [-1; 4096];
    var d_pos:  i64       = 0;
    while d_pos + 4 <= d_len {
        let h = core::hash4_brotli(combined[..], d_pos) & 4095;
        htable[h] = d_pos as i32;
        d_pos += 1;
    }

    var pos:           i64 = 0;
    var lit_start:     i64 = 0;
    var matched_bytes: i64 = 0;
    while pos + 4 <= raw_content.len {
        let c_pos = d_len + pos;
        let h = core::hash4_brotli(combined[..], c_pos) & 4095;
        let cand = htable[h] as i64;
        let mlen = core::measure_lz77_match(combined[..], cand, c_pos);
        if mlen >= 4 && mlen <= raw_content.len - pos && cand >= 0 && cand < c_pos &&
            (c_pos - cand) <= 65520 {
            let cmd = core::BrotliLz77Cmd {
                ins_start: lit_start as u32,
                ins_len:   (pos - lit_start) as u32,
                copy_len:  mlen as u32,
                distance:  (c_pos - cand) as u32,
            };
            guard cmds.try_push(cmd) else { break; }
            htable[h] = c_pos as i32;
            matched_bytes += mlen;
            pos += mlen;
            lit_start = pos;
            continue;
        }
        htable[h] = c_pos as i32;
        pos += 1;
    }

    if lit_start < raw_content.len && cmds.len > 0 {
        let tail_cmd = core::BrotliLz77Cmd {
            ins_start: lit_start as u32,
            ins_len:   (raw_content.len - lit_start) as u32,
            copy_len:  2,
            distance:  1,
        };
        guard cmds.try_push(tail_cmd) else { return 0; }
    }
    return matched_bytes;
}

// Compresses a payload with Brotli using `dictionary_content` for RFC 9842 `dcb` encoding.
fn compress_dcb_payload<B>(
    raw_content:        const u8[:],
    dictionary_content: const u8[:],
    out_buf:            B&,
    level:              i32 = 1,
) -> bool {
    if dictionary_content.len < 4 || raw_content.len < 4 || raw_content.len > 65536 || level <= 0 {
        return core::brotli_compress(raw_content, out_buf, level);
    }
    var cmds: core::BrotliLz77Cmd[..2048] = [];
    let matched = scan_dcb_dict_commands(dictionary_content, raw_content, cmds);
    if cmds.len == 0 || matched < 4 {
        return core::brotli_compress(raw_content, out_buf, 0);
    }
    var w = core::BrotliBitWriter { .. };
    var dist_ring: u32[4] = [4, 11, 15, 16];
    let saved_len = out_buf.len;
    var committed = false;
    defer if !committed { out_buf.resize(saved_len); };
    core::emit_brotli_stream_header(w, out_buf);
    core::emit_brotli_compressed_chunk(w, raw_content, cmds[..], dist_ring, out_buf);
    core::emit_brotli_final_empty_metablock(w, out_buf);
    guard !w.overflow else { return false; }
    committed = true;
    return true;
}

inline fn is_valid_sf_string_value(s: const u8[:]) -> bool {
    for b in s {
        if b < 0x20 || b >= 0x7F || b == '"' || b == '\\' {
            return false;
        }
    }
    return true;
}

// RFC 9842 Section 2.2 & Section 6: Negotiates Compression Dictionary Transport on an incoming `Request`
// by verifying `Available-Dictionary` (RFC 9651 `:base64:` byte sequence), `Dictionary-ID`, and `Accept-Encoding`
// (`dcz` or `dcb`), returning the negotiated Content-Encoding (`"dcz"` or `"dcb"`) and `ok == true`.
fn negotiate_compression_dictionary(
    req:           const http::Request&,
    expected_hash: const u8[32]&,
    expected_id:   const u8[:] = "",
) -> const u8[:], bool {
    guard expected_id.len <= 126 else { return "", false; }
    let avail_hdr = http::find_header(req.headers, "Available-Dictionary").trim_lws();
    guard avail_hdr.len >= 3 && avail_hdr[0] == ':' && avail_hdr[avail_hdr.len - 1] == ':' else {
        return "", false;
    }

    var expected_b64: u8[..64] = [];
    http::format_available_dictionary_header(expected_b64, expected_hash);
    guard core::ct_eq_bytes(avail_hdr, expected_b64[..]) else {
        return "", false;
    }

    let id_hdr = http::find_header(req.headers, "Dictionary-ID").trim_lws();
    if expected_id.len > 0 {
        var exp_id_wire: u8[..128] = [];
        guard http::format_dictionary_id_header(exp_id_wire, expected_id) &&
            exp_id_wire.len > 0 && id_hdr == exp_id_wire[..] else {
            return "", false;
        }
    } else {
        guard id_hdr.len == 0 else { return "", false; }
    }

    let ae = http::find_header(req.headers, "Accept-Encoding");
    if http::accept_encoding_has_token(ae, rfc::ENCODING_DCZ) {
        return rfc::ENCODING_DCZ, true;
    }
    if http::accept_encoding_has_token(ae, rfc::ENCODING_DCB) {
        return rfc::ENCODING_DCB, true;
    }
    return "", false;
}

// ---- http/digest_fields.goose internal helpers ----

inline fn compute_sha256_digest(data: const u8[:]) -> u8[..64] {
    var out: u8[..64] = [];
    let hash = core::sha256(data);
    out.append(hash[..]);
    return out;
}

inline fn compute_sha512_digest(data: const u8[:]) -> u8[..64] {
    var out: u8[..64] = [];
    let hash = core::sha512(data);
    out.append(hash[..]);
    return out;
}

// Computes raw RFC 9530 digest bytes (SHA-256 or SHA-512) returning bounded array via RVO.
//
// Example:
//   data = "hello world", alg = "sha-256"
//   returns: [185, 91, 154, ...], ok = true
fn compute_digest_bytes(data: const u8[:], alg: const u8[:]) -> u8[..64], bool {
    if alg.eq_ascii_fold(rfc::DIGEST_ALG_SHA256) {
        return compute_sha256_digest(data), true;
    }
    if alg.eq_ascii_fold(rfc::DIGEST_ALG_SHA512) {
        return compute_sha512_digest(data), true;
    }
    var empty: u8[..64] = [];
    return empty, false;
}

fn check_digest_match(expected_b64: const u8[:], alg: const u8[:], data: const u8[:]) -> bool {
    var expected_hash: u8[..64] = [];
    guard core::base64_decode(expected_b64, expected_hash) else { return false; }
    let computed_hash, ok_hash = compute_digest_bytes(data, alg);
    guard ok_hash else { return false; }
    guard computed_hash.len == expected_hash.len else { return false; }
    return core::ct_eq_bytes(computed_hash[..], expected_hash[..]);
}

fn verify_single_digest_entry(entry: const http::SfDictEntry&, data: const u8[:]) -> bool {
    guard entry.item.kind == http::SfType.Binary else { return false; }
    return check_digest_match(entry.item.str_val[..], entry.key[..], data);
}

// RFC 9530 Section 4: Integrity Preference Fields - Parse Want-*-Digest SF Dictionary weights (0..10).
fn accumulate_want_digest_weights(
    raw:   const u8[:],
    w_256: i64&,
    w_512: i64&,
) -> bool {
    guard raw.len > 0 else { return true; }
    var entries: http::SfDictEntry[..16] = [];
    guard http::parse_sf_dict(raw, entries) else { return false; }
    for &e in entries {
        guard !e.is_inner_list && e.item.kind == http::SfType.Integer &&
              e.item.int_val >= 0 && e.item.int_val <= 10 else {
            return false;
        }
        if e.key.eq_ascii_fold(rfc::DIGEST_ALG_SHA256) {
            w_256 = e.item.int_val;
        } else if e.key.eq_ascii_fold(rfc::DIGEST_ALG_SHA512) {
            w_512 = e.item.int_val;
        }
    }
    return true;
}

inline fn apply_streaming_digest_entry(v: http::StreamingDigestVerifier&, entry: const http::SfDictEntry&) -> bool {
    guard !entry.is_inner_list && entry.item.kind == http::SfType.Binary else { return false; }
    let is_sha256 = entry.key[..].eq_ascii_fold(rfc::DIGEST_ALG_SHA256);
    let is_sha512 = entry.key[..].eq_ascii_fold(rfc::DIGEST_ALG_SHA512);
    guard is_sha256 || is_sha512 else { return true; }

    var decoded: u8[..64] = [];
    guard core::base64_decode(entry.item.str_val[..], decoded) else { return false; }
    let req_len: i64 = if is_sha512 { 64 } else { 32 };
    guard decoded.len == req_len else { return false; }

    if is_sha256 {
        core::ct_copy_bytes(v.expected_sha256[..], decoded[..]);
        v.has_sha256 = true;
    } else {
        core::ct_copy_bytes(v.expected_sha512[..], decoded[..]);
        v.has_sha512 = true;
    }
    if !v.is_valid_init || is_sha512 {
        v.algo = if is_sha512 { http::StreamingDigestAlgo.Sha512 } else { http::StreamingDigestAlgo.Sha256 };
        v.expected_hash.clear();
        v.expected_hash.append(decoded[..]);
    }
    v.is_valid_init = true;
    return true;
}

// ---- http/ohttp.goose internal helpers ----

// Suite support: DHKEM(X25519, HKDF-SHA256) paired with
// AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305 (RFC 9458 Section 4.3).
fn ohttp_suite_supported(kem_id: u16, kdf_id: u16, aead_id: u16) -> bool {
    if kem_id != rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256 {
        return false;
    }
    if kdf_id != rfc::HPKE_KDF_HKDF_SHA256 {
        return false;
    }
    return aead_id == rfc::HPKE_AEAD_AES_128_GCM ||
           aead_id == rfc::HPKE_AEAD_AES_256_GCM ||
           aead_id == rfc::HPKE_AEAD_CHACHA20_POLY1305;
}

// Builds the 7-byte message header hdr = key_id || kem_id || kdf_id || aead_id
// in network byte order (RFC 9458 Section 4.3 step 1).
fn ohttp_build_hdr(cfg: const http::OhttpKeyConfig&, out: u8[7]&) {
    out[0] = cfg.key_id;
    goose_core::write_be_u16_at(out[..], 1, cfg.kem_id);
    goose_core::write_be_u16_at(out[..], 3, cfg.kdf_id);
    goose_core::write_be_u16_at(out[..], 5, cfg.aead_id);
}

// Builds info = "message/bhttp request" || 0x00 || hdr (RFC 9458 Section 4.3 step 2):
// 21-byte label + 1 zero byte + 7-byte hdr = 29 bytes (Appendix A info vector).
fn ohttp_request_info(hdr: const u8[:], out: u8[..30]&) -> bool {
    out.clear();
    out.append(rfc::OHTTP_INFO_REQUEST);
    out.push(0);
    out.append(hdr);
    return out.len == 29;
}

// Derives the response AEAD key and nonce (RFC 9458 Section 4.4 steps 1-5):
// secret = context.Export("message/bhttp response", max(Nn, Nk));
// prk = Extract(salt = enc || response_nonce, ikm = secret);
// key = Expand(prk, "key", Nk); nonce = Expand(prk, "nonce", Nn).
// Raw HKDF from RFC 5869, not TLS-style labeled expand.
fn ohttp_derive_response_aead(
    session:        const http::OhttpSession&,
    response_nonce: const u8[:],
    out_key:        u8[32]&,
    out_nonce:      u8[12]&,
) -> bool {
    let nk = session.ctx.key_len;
    let nn = session.ctx.nonce_len;
    let exp_len = max(nk, nn);
    guard nk > 0 && nk <= 32 && nn > 0 && nn <= 12 else { return false; }
    guard response_nonce.len == exp_len else { return false; }
    guard session.enc_len == 32 && session.enc.len == 32 else { return false; }

    let exp_i: i64 = exp_len;
    var secret: u8[32] = [0; 32];
    defer core::secure_zeroize_32(secret);
    guard exp_i >= 0 && exp_i <= secret.len else { return false; }
    guard core::hpke_export(session.ctx, rfc::OHTTP_INFO_RESPONSE, secret[..exp_i]) else { return false; }

    var salt: u8[..64] = [];
    defer core::secure_zeroize_slice(salt[..]);
    salt.append(session.enc[..]);
    salt.append(response_nonce);
    let prk = core::hkdf_extract(salt[..], secret[..exp_i]);
    defer core::secure_zeroize_32(prk);

    let ok_k = core::hkdf_expand_bytes_256(prk[..], "key", nk, out_key[..nk]);
    let ok_n = core::hkdf_expand_bytes_256(prk[..], "nonce", nn, out_nonce[..nn]);
    return ok_k && ok_n;
}

// RFC 9458 Section 3.1: Key Configuration Encoding - Select the first supported (KDF, AEAD) pair and skip unsupported pairs.
//
// Example:
//   raw = key_config_bytes, kem_id = 0x0020, sym_len = 4
//   returns: true, out_kdf = 0x0001, out_aead = 0x0001
fn scan_supported_ohttp_sym_suite(
    raw:      const u8[:],
    kem_id:   u16,
    sym_len:  u16,
    out_kdf:  u16&,
    out_aead: u16&,
) -> bool {
    let limit = sym_len as i64;
    let sym_end = goose_core::add_sat_i64(37, limit);
    guard 37 <= sym_end && sym_end <= raw.len else { return false; }
    var cur = core::cursor_from(raw[37..sym_end]);
    while cur.buf.len >= 4 {
        let kdf, ok_kdf = cur.read_u16();
        let aead, ok_aead = cur.read_u16();
        guard ok_kdf && ok_aead else { return false; }
        if ohttp_suite_supported(kem_id, kdf, aead) {
            out_kdf = kdf;
            out_aead = aead;
            return true;
        }
    }
    return false;
}

fn ohttp_rfc9180_kem_pk_len(kem_id: u16) -> i64 {
    if kem_id == 0x0010 { return 65; }
    if kem_id == 0x0011 { return 97; }
    if kem_id == 0x0012 { return 133; }
    if kem_id == 0x0020 { return 32; }
    if kem_id == 0x0021 { return 56; }
    return 0;
}

// RFC 9458 Section 3.2: Key Configuration Media Type - Well-formed configs with unsupported KEM/AEAD are skipped.
fn is_skippable_ohttp_key_config(raw: const u8[:]) -> bool {
    var cur = core::cursor_from(raw);
    let _, ok_kid = cur.read_u8();
    let kem_id, ok_kem = cur.read_u16();
    let pk_len = ohttp_rfc9180_kem_pk_len(kem_id);
    guard ok_kid && ok_kem && pk_len > 0 else { return false; }
    let _, ok_pk = cur.read_bytes(pk_len);
    let sym_bytes, ok_sym = cur.read_u16_prefixed();
    return ok_pk && ok_sym && cur.buf.len == 0 && sym_bytes.len >= 4 && (sym_bytes.len & 3) == 0;
}

inline fn is_ohttp_replay_stale(ts: i64, now_sec: i64, ttl_sec: i64) -> bool {
    return now_sec >= ts && goose_core::sub_sat_i64(now_sec, ts) > ttl_sec;
}

fn ohttp_replay_cache_find_idx(
    cache:    const http::OhttpReplayCache&,
    enc_hash: const u8[32]&,
    now_sec:  i64,
) -> i64 {
    for i in http::OHTTP_REPLAY_CACHE_CAP {
        if !cache.occupied[i] || is_ohttp_replay_stale(cache.timestamps[i], now_sec, cache.ttl_sec) {
            continue;
        }
        if core::ct_eq_tag32(cache.enc_hashes[i], enc_hash) {
            return i;
        }
    }
    return -1;
}

fn ohttp_replay_cache_has(
    cache:    const http::OhttpReplayCache&,
    enc_hash: const u8[32]&,
    now_sec:  i64,
) -> bool {
    return ohttp_replay_cache_find_idx(cache, enc_hash, now_sec) >= 0;
}

fn ohttp_replay_cache_touch(
    cache:    http::OhttpReplayCache&,
    enc_hash: const u8[32]&,
    now_sec:  i64,
) -> bool {
    let idx = ohttp_replay_cache_find_idx(cache, enc_hash, now_sec);
    guard idx >= 0 && idx < http::OHTTP_REPLAY_CACHE_CAP else { return false; }
    cache.access_clock += 1;
    cache.last_used[idx] = cache.access_clock;
    return true;
}

fn ohttp_replay_cache_select_victim(cache: const http::OhttpReplayCache&, now_sec: i64) -> i64 {
    var exp_idx: i64 = -1;
    var min_seq = 0 as u64;
    for i in http::OHTTP_REPLAY_CACHE_CAP {
        if !cache.occupied[i] {
            return i;
        }
        if is_ohttp_replay_stale(cache.timestamps[i], now_sec, cache.ttl_sec) &&
           (exp_idx < 0 || cache.last_used[i] < min_seq) {
            min_seq = cache.last_used[i];
            exp_idx = i;
        }
    }
    return exp_idx;
}

fn ohttp_replay_cache_insert(
    cache:    http::OhttpReplayCache&,
    enc_hash: const u8[32]&,
    now_sec:  i64,
) -> bool {
    let idx = ohttp_replay_cache_select_victim(cache, now_sec);
    guard idx >= 0 && idx < http::OHTTP_REPLAY_CACHE_CAP else { return false; }
    cache.access_clock += 1;
    cache.enc_hashes[idx] = enc_hash;
    cache.timestamps[idx] = now_sec;
    cache.last_used[idx] = cache.access_clock;
    cache.occupied[idx] = true;
    return true;
}

inline fn ohttp_strike_hash_bits(hash_key: const u8[32]&, enc_hash: const u8[32]&) -> u32[4] {
    var mac = core::hmac_sha256(hash_key[..], enc_hash[..]);
    defer core::secure_zeroize_32(mac);
    var bits: u32[4] = [0; 4];
    for i in 4 {
        let idx: u32 = goose_core::read_be_u16(mac[..], i * 2);
        bits[i] = idx & 65535;
    }
    return bits;
}

fn ohttp_strike_rotate(reg: http::OhttpStrikeRegister&, now_sec: i64) {
    guard reg.ttl_sec > 0 else { return; }
    let epoch = now_sec / reg.ttl_sec;
    guard epoch > reg.current_epoch else { return; }
    if epoch == reg.current_epoch + 1 {
        reg.bitmap_previous = reg.bitmap_current;
    } else {
        for i in 1024 { reg.bitmap_previous[i] = 0; }
    }
    for i in 1024 { reg.bitmap_current[i] = 0; }
    reg.current_epoch = epoch;
}

inline fn ohttp_strike_insert_bits(bitmap: u64[1024]&, bits: const u32[4]&) {
    for i in 4 {
        let bit = bits[i];
        let word_idx = ((bit >> 6) & 1023) as i64;
        let bit_mask: u64 = (1 as u64) << (bit & 63);
        bitmap[word_idx] |= bit_mask;
    }
}

fn ohttp_strike_prepare(reg: http::OhttpStrikeRegister&, now_sec: i64) -> i64, bool {
    guard now_sec >= 0 && reg.ttl_sec > 0 else { return 0, false; }
    if !reg.keyed {
        guard core::csprng_fill(reg.hash_key[..]) else { return 0, false; }
        reg.keyed = true;
    }
    let epoch = now_sec / reg.ttl_sec;
    guard epoch >= reg.current_epoch - 1 else { return 0, false; }
    ohttp_strike_rotate(reg, now_sec);
    return epoch, true;
}

fn ohttp_strike_is_fresh(
    reg:      http::OhttpStrikeRegister&,
    enc_hash: const u8[32]&,
    now_sec:  i64,
) -> bool {
    let _, ok_p = ohttp_strike_prepare(reg, now_sec);
    guard ok_p else { return false; }
    let bits = ohttp_strike_hash_bits(reg.hash_key, enc_hash);
    var in_current = true;
    var in_previous = true;
    for i in 4 {
        let bit = bits[i];
        let word_idx = ((bit >> 6) & 1023) as i64;
        let bit_mask: u64 = (1 as u64) << (bit & 63);
        if (reg.bitmap_current[word_idx] & bit_mask) == 0 {
            in_current = false;
        }
        if (reg.bitmap_previous[word_idx] & bit_mask) == 0 {
            in_previous = false;
        }
    }
    return !(in_current || in_previous);
}

fn ohttp_strike_record(
    reg:      http::OhttpStrikeRegister&,
    enc_hash: const u8[32]&,
    now_sec:  i64,
) -> bool {
    let epoch, ok_p = ohttp_strike_prepare(reg, now_sec);
    guard ok_p else { return false; }
    let bits = ohttp_strike_hash_bits(reg.hash_key, enc_hash);
    if epoch == reg.current_epoch - 1 {
        ohttp_strike_insert_bits(reg.bitmap_previous, bits);
    }
    ohttp_strike_insert_bits(reg.bitmap_current, bits);
    return true;
}

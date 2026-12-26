// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/meta_internal.goose).
// === Metadata Header Internal Helpers (http/meta_internal.goose) ===
//
//   Shared helpers for forwarded, priority, security_txt, server_timing,
//   status_diagnostics, and trace (namespace wing_http_internal)
//
// Usage:
//   let ok = http_internal::is_valid_tracestate_key("vendor@tenant");
// ===
namespace wing_http_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import http.forwarded;
import http.headers;
import http.mime;
import http.priority;
import http.response;
import http.security_txt;
import http.server_timing;
import http.sfv;
import http.status_diagnostics;
import http.trace;
import rfc.http;

namespace core = wing_core;
namespace http = wing_http;

// ---- http/forwarded.goose internal helpers ----

// Appends an RFC 7239 node/host identifier, quoting and escaping non-tchar characters (RFC 9110 §5.6.4).
// Rejects ASCII CTL bytes and rolls back `out` on capacity overflow.
fn append_quoted_node<B>(val: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var needs_quotes = val.len == 0;
    for b in val {
        guard b >= 0x20 && b != 0x7F else { return false; }
        if !goose_core::is_tchar(b) {
            needs_quotes = true;
        }
    }
    if !needs_quotes {
        guard out.try_append(val) else { return false; }
        committed = true;
        return true;
    }
    guard out.try_push('"') else { return false; }
    for b in val {
        if b == '"' || b == '\\' {
            guard out.try_push('\\') else { return false; }
        }
        guard out.try_push(b) else { return false; }
    }
    guard out.try_push('"') else { return false; }
    committed = true;
    return true;
}

// Validates an RFC 7239 Section 5.4 URI scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`).
fn is_valid_forwarded_proto(val: const u8[:]) -> bool {
    guard val.len > 0 && goose_core::is_ascii_alpha(val[0]) else { return false; }
    for i in 1..val.len {
        let b = val[i];
        guard goose_core::is_ascii_alpha(b) || goose_core::is_ascii_digit(b) || b == '+' || b == '-' || b == '.' else {
            return false;
        }
    }
    return true;
}

fn is_valid_obf_token(val: const u8[:]) -> bool {
    guard val.len >= 2 && val[0] == '_' else { return false; }
    for i in 1..val.len {
        let b = val[i];
        guard goose_core::is_ascii_alpha(b) || goose_core::is_ascii_digit(b) || b == '.' || b == '_' || b == '-' else {
            return false;
        }
    }
    return true;
}

fn is_valid_decimal_port(port: const u8[:]) -> bool {
    guard port.len >= 1 && port.len <= 5 else { return false; }
    for b in port {
        guard goose_core::is_ascii_digit(b) else { return false; }
    }
    let p_val, ok = port.parse_u32_dec();
    return ok && p_val <= 65535;
}

fn is_valid_node_port(port: const u8[:]) -> bool {
    guard port.len > 0 else { return false; }
    if port[0] == '_' {
        return is_valid_obf_token(port);
    }
    return is_valid_decimal_port(port);
}

fn is_valid_ipv4_octet(oct: const u8[:]) -> bool {
    guard oct.len >= 1 && oct.len <= 3 else { return false; }
    guard oct.len == 1 || oct[0] != '0' else { return false; }
    for b in oct {
        guard goose_core::is_ascii_digit(b) else { return false; }
    }
    let v, ok = oct.parse_u32_dec();
    return ok && v <= 255;
}

fn is_valid_ipv4_nodename(s: const u8[:]) -> bool {
    let o1, r1, ok1 = s.split_once_byte('.');
    guard ok1 && is_valid_ipv4_octet(o1) else { return false; }
    let o2, r2, ok2 = r1.split_once_byte('.');
    guard ok2 && is_valid_ipv4_octet(o2) else { return false; }
    let o3, o4, ok3 = r2.split_once_byte('.');
    return ok3 && is_valid_ipv4_octet(o3) && is_valid_ipv4_octet(o4);
}

fn is_valid_ipv6_nodename(inner: const u8[:]) -> bool {
    guard inner.len >= 2 && inner.len <= 45 && inner.contains_byte(':') else { return false; }
    for b in inner {
        guard goose_core::is_ascii_hexdigit(b) || b == ':' || b == '.' else { return false; }
    }
    let _, ok = url::parse_ipv6_octets(inner);
    return ok;
}

// Validates an RFC 7239 Section 6 node (`nodename [ ":" node-port ]`).
fn is_valid_forwarded_node(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    if val[0] == '[' {
        let inner, after, has_close = val[1..].split_once_byte(']');
        guard has_close && is_valid_ipv6_nodename(inner) else { return false; }
        if after.len == 0 {
            return true;
        }
        return after[0] == ':' && is_valid_node_port(after[1..]);
    }
    let host_part, port_part, has_colon = val.split_once_byte(':');
    if has_colon {
        guard is_valid_node_port(port_part) else { return false; }
    }
    return host_part == "unknown" || is_valid_obf_token(host_part) || is_valid_ipv4_nodename(host_part);
}

fn is_valid_reg_name_byte(b: u8) -> bool {
    return goose_core::is_uri_unreserved(b) ||
           b == '!' || b == '$' || b == '&' || b == '\'' || b == '(' || b == ')' ||
           b == '*' || b == '+' || b == ',' || b == ';' || b == '=' || b == '%';
}

// Validates an RFC 7239 Section 5.3 host (`uri-host [ ":" port ]`).
fn is_valid_forwarded_host(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    if val[0] == '[' {
        let inner, after, has_close = val[1..].split_once_byte(']');
        guard has_close && is_valid_ipv6_nodename(inner) else { return false; }
        if after.len == 0 {
            return true;
        }
        return after[0] == ':' && is_valid_decimal_port(after[1..]);
    }
    let host_part, port_part, has_colon = val.split_once_byte(':');
    guard host_part.len > 0 else { return false; }
    for b in host_part {
        guard is_valid_reg_name_byte(b) else { return false; }
    }
    return !has_colon || is_valid_decimal_port(port_part);
}

// Applies a parsed parameter key-value pair to a ForwardedElement (RFC 7239 Section 4 & Section 5.5).
// Defense(forwarded-strict-unique): Rejects duplicate RFC 7239 parameters within an element and
// fails closed on malformed elements so forwarding parsers cannot disagree.
fn apply_forwarded_param(
    param_str: const u8[:],
    out:       http::ForwardedElement&,
    ext_keys:  u8[..64][..16]&,
) -> bool {
    let key, val_raw, has_eq = param_str.split_once_byte('=');
    guard has_eq && http::is_valid_header_name(key) else { return false; }
    var val: u8[..128] = [];
    guard decode_token_or_quoted_param(val_raw, val, 128) else { return false; }

    if key.eq_ascii_fold("by") {
        guard is_valid_forwarded_node(val[..]) && out.by.len == 0 && out.by.try_append(val[..]) else {
            return false;
        }
        return true;
    }
    if key.eq_ascii_fold("for") {
        guard is_valid_forwarded_node(val[..]) && out.for_node.len == 0 && out.for_node.try_append(val[..]) else {
            return false;
        }
        return true;
    }
    if key.eq_ascii_fold("host") {
        guard is_valid_forwarded_host(val[..]) && out.host.len == 0 && out.host.try_append(val[..]) else {
            return false;
        }
        return true;
    }
    if key.eq_ascii_fold("proto") {
        guard is_valid_forwarded_proto(val[..]) && out.proto.len == 0 && out.proto.try_append(val[..]) else {
            return false;
        }
        return true;
    }
    // RFC 7239 Section 5.5: Extensions - Accept valid token=value extension parameters without duplicates
    for &seen in ext_keys {
        guard !seen[..].eq_ascii_fold(key) else { return false; }
    }
    var kbuf: u8[..64] = [];
    return kbuf.try_set(key) && ext_keys.try_push(kbuf);
}

// ---- http/priority.goose internal helpers ----

fn urgency_to_ascii(u: u8) -> u8 {
    match u {
        0 => '0',
        1 => '1',
        2 => '2',
        3 => '3',
        4 => '4',
        5 => '5',
        6 => '6',
        7 => '7',
        _ => '3',
    }
}

// ---- http/security_txt.goose internal helpers ----

fn is_security_txt_comment_or_pgp(trimmed: const u8[:]) -> bool {
    guard trimmed.len > 0 else { return true; }
    guard trimmed[0] != '#' else { return true; }
    guard !trimmed.starts_with("-----") else { return true; }
    guard !trimmed.starts_with("Hash:") else { return true; }
    return false;
}

inline fn has_security_txt_ctl(val: const u8[:]) -> bool {
    for b in val {
        if b < 0x20 || b == 0x7F { return true; }
    }
    return false;
}

// RFC 9116 Section 2.5: Field Definitions - Restrict URIs to safe allowlisted schemes and reject controls.
inline fn is_valid_security_txt_uri(val: const u8[:]) -> bool {
    guard val.len > 0 && val.len <= 256 else { return false; }
    for b in val {
        if b <= 0x20 || b == 0x7F { return false; }
    }
    if val.starts_with_fold("https://") { return val.len > 8; }
    if val.starts_with_fold("mailto:") { return val.len > 7; }
    if val.starts_with_fold("tel:") { return val.len > 4; }
    if val.starts_with_fold("dns:") { return val.len > 4; }
    return false;
}

fn apply_security_txt_contact(val: const u8[:], sec: http::SecurityTxt&) -> bool {
    guard is_valid_security_txt_uri(val) && sec.contact.try_push(val) else {
        sec.status = http::SEC_TXT_ERR_INVALID_FIELD;
        return false;
    }
    sec.has_contact = true;
    return true;
}

fn apply_security_txt_expires(val: const u8[:], now_epoch: i64, sec: http::SecurityTxt&) -> bool {
    guard !sec.has_expires else {
        sec.status = http::SEC_TXT_ERR_DUPLICATE_EXPIRES;
        return false;
    }
    let parsed_time, ok = core::parse_rfc3339(val);
    guard ok && sec.expires.try_set(val) else {
        sec.status = http::SEC_TXT_ERR_INVALID_EXPIRES;
        return false;
    }
    sec.expires_unix = parsed_time.unix();
    sec.has_expires = true;

    guard now_epoch <= 0 || sec.expires_unix >= now_epoch else {
        sec.is_expired = true;
        sec.status = http::SEC_TXT_ERR_EXPIRED;
        return false;
    }
    return true;
}

fn apply_security_txt_canonical(val: const u8[:], sec: http::SecurityTxt&) -> bool {
    guard val.starts_with_fold("https://") && is_valid_security_txt_uri(val) else {
        sec.status = http::SEC_TXT_ERR_INVALID_CANONICAL;
        return false;
    }
    guard sec.canonical.try_push(val) else {
        sec.status = http::SEC_TXT_ERR_INVALID_FIELD;
        return false;
    }
    return true;
}

fn push_security_txt_uri_slot(val: const u8[:], slot: u8[..256][..4]&, sec: http::SecurityTxt&) -> bool {
    guard is_valid_security_txt_uri(val) && slot.try_push(val) else {
        sec.status = http::SEC_TXT_ERR_INVALID_FIELD;
        return false;
    }
    return true;
}

fn apply_security_txt_metadata(name: const u8[:], val: const u8[:], sec: http::SecurityTxt&) -> bool {
    if name.eq_ascii_fold("encryption") {
        return push_security_txt_uri_slot(val, sec.encryption, sec);
    }
    if name.eq_ascii_fold("acknowledgments") || name.eq_ascii_fold("acknowledgements") {
        return push_security_txt_uri_slot(val, sec.acknowledgments, sec);
    }
    if name.eq_ascii_fold("policy") {
        return push_security_txt_uri_slot(val, sec.policy, sec);
    }
    if name.eq_ascii_fold("hiring") {
        return push_security_txt_uri_slot(val, sec.hiring, sec);
    }
    if name.eq_ascii_fold("preferred-languages") {
        guard sec.preferred_languages.len == 0 && val.len > 0 && !has_security_txt_ctl(val) &&
              sec.preferred_languages.try_append(val) else {
            sec.status = http::SEC_TXT_ERR_INVALID_FIELD;
            return false;
        }
        return true;
    }
    return true;
}

fn apply_security_txt_field(
    name:      const u8[:],
    val:       const u8[:],
    now_epoch: i64,
    sec:       http::SecurityTxt&,
) -> bool {
    guard val.len > 0 else {
        sec.status = http::SEC_TXT_ERR_EMPTY_VALUE;
        return false;
    }
    guard !has_security_txt_ctl(name) && !has_security_txt_ctl(val) else {
        sec.status = http::SEC_TXT_ERR_INVALID_FIELD;
        return false;
    }

    if name.eq_ascii_fold("contact") {
        return apply_security_txt_contact(val, sec);
    }
    if name.eq_ascii_fold("expires") {
        return apply_security_txt_expires(val, now_epoch, sec);
    }
    if name.eq_ascii_fold("canonical") {
        return apply_security_txt_canonical(val, sec);
    }

    return apply_security_txt_metadata(name, val, sec);
}

fn validate_mandatory_security_fields(sec: http::SecurityTxt&) -> bool {
    guard sec.has_contact else {
        sec.status = http::SEC_TXT_ERR_MISSING_CONTACT;
        return false;
    }
    guard sec.has_expires else {
        sec.status = http::SEC_TXT_ERR_MISSING_EXPIRES;
        return false;
    }
    guard !sec.is_expired else {
        sec.status = http::SEC_TXT_ERR_EXPIRED;
        return false;
    }
    sec.is_valid = true;
    sec.status = http::SEC_TXT_OK;
    return true;
}

// Parses a single line from security.txt (RFC 9116 §2.1).
//
// Example:
//   line = "Contact: mailto:sec@example.com", now_epoch = 1700000000
//   returns: true (Contact field populated)
fn parse_security_txt_line(line: const u8[:], now_epoch: i64, sec: http::SecurityTxt&) -> bool {
    let trimmed = line.trim_ascii_space();
    guard !is_security_txt_comment_or_pgp(trimmed) else { return true; }

    let raw_name, raw_val, has_colon = trimmed.split_once_byte(':');
    guard has_colon else { return true; }

    let name = raw_name.trim_ascii_space();
    let val = raw_val.trim_ascii_space();

    return apply_security_txt_field(name, val, now_epoch, sec);
}

// ---- http/server_timing.goose internal helpers ----

// RFC 9110 Section 5.6.4: Quoted Strings - Reject non-HTAB control octets and enforce capacity.
inline fn copy_valid_timing_desc(src: const u8[:], dst: u8[..64]&) -> bool {
    dst.clear();
    for b in src {
        if b == '\r' || b == '\n' || b == 0 { continue; }
        guard (b == '\t' || (b >= 0x20 && b != 0x7F)) && dst.try_push(b) else {
            dst.clear();
            return false;
        }
    }
    return true;
}

// ---- http/status_diagnostics.goose internal helpers ----

// Skips leading whitespace and comma delimiters.
// Advances `idx` past the skipped bytes.
//
// Example:
//   raw = ",  item", idx = 0
//   idx becomes 3 (pointing to 'i')
fn skip_status_list_delims(raw: const u8[:], idx: i64&) {
    let cur = idx;
    guard cur >= 0 && cur <= raw.len else { return; }
    let rem = raw[cur..];
    let trimmed = rem.trim_start_bytes(" \t,");
    idx = cur + (rem.len - trimmed.len);
}

// Skips semicolon, space, and tab parameter delimiters.
// Advances `idx` past the skipped bytes.
//
// Example:
//   raw = ";  foo=bar", idx = 0
//   idx becomes 3 (pointing to 'f')
fn skip_status_param_delims(raw: const u8[:], idx: i64&) {
    let cur = idx;
    guard cur >= 0 && cur <= raw.len else { return; }
    let rem = raw[cur..];
    let trimmed = rem.trim_start_bytes("; \t");
    idx = cur + (rem.len - trimmed.len);
}

// Skips linear whitespace spaces and tabs.
// Advances `idx` past the whitespace.
//
// Example:
//   raw = "  token", idx = 0
//   idx becomes 2 (pointing to 't')
fn skip_lws_at(raw: const u8[:], idx: i64&) {
    let cur = idx;
    guard cur >= 0 && cur <= raw.len else { return; }
    let rem = raw[cur..];
    let trimmed = rem.trim_lws_start();
    idx = cur + (rem.len - trimmed.len);
}

// Reads target name token up to delimiter.
// Advances `idx` past the token; leaves `idx` unchanged on invalid bytes.
//
// Example:
//   raw = "OriginCache; hit", idx = 0
//   returns: "OriginCache", ok = true, idx becomes 11
fn read_status_target_name(raw: const u8[:], idx: i64&) -> const u8[:], bool {
    var pos = idx;
    guard pos >= 0 && pos <= raw.len else { return raw[..0], false; }
    if pos < raw.len && raw[pos] == '"' {
        return read_quoted_status_val(raw, idx);
    }
    let start = pos;
    let raw_len = raw.len;
    while pos < raw_len {
        let b = raw[pos];
        if b == ';' || b == ',' || b == ' ' || b == '\t' {
            break;
        }
        if b < 0x20 || b == 0x7F || b == '"' || b == '\\' {
            return raw[..0], false;
        }
        pos += 1;
    }
    guard pos >= start && pos <= raw.len else { return raw[..0], false; }
    idx = pos;
    return raw[start..pos], pos > start;
}

// Reads and unescapes a Cache-Status / Proxy-Status target name into `out`.
// Advances `idx` past the token/quoted-string; leaves `idx` unchanged on failure.
//
// Example:
//   raw = "\"edge\\\"1\"; hit", idx = 0
//   returns: true, out = "edge\"1", idx = 9
fn read_status_target_name_into<B>(raw: const u8[:], idx: i64&, out: B&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out.clear();
    };
    guard saved_idx >= 0 && saved_idx < raw.len else { return false; }
    if raw[saved_idx] == '"' {
        let q_raw, q_ok = read_quoted_status_val(raw, idx);
        guard q_ok && http::sf_unescape_string(q_raw, out) && out.len > 0 else { return false; }
        committed = true;
        return true;
    }
    let name, name_ok = read_status_target_name(raw, idx);
    guard name_ok && out.try_set(name) else { return false; }
    committed = true;
    return true;
}

// Reads parameter name token up to '=' or delimiter.
// Advances `idx` past the token; leaves `idx` unchanged on invalid bytes.
//
// Example:
//   raw = "ttl=120", idx = 0
//   returns: "ttl", ok = true, idx becomes 3
fn read_status_param_name(raw: const u8[:], idx: i64&) -> const u8[:], bool {
    var pos = idx;
    guard pos >= 0 && pos <= raw.len else { return raw[..0], false; }
    let start = pos;
    let raw_len = raw.len;
    while pos < raw_len {
        let b = raw[pos];
        if b == '=' || b == ';' || b == ',' || b == ' ' || b == '\t' {
            break;
        }
        if b < 0x20 || b == 0x7F || b == '"' || b == '\\' {
            return raw[..0], false;
        }
        pos += 1;
    }
    guard pos >= start && pos <= raw.len else { return raw[..0], false; }
    idx = pos;
    return raw[start..pos], pos > start;
}

// Reads double-quoted parameter string value with backslash-escapes.
// Advances `idx` past closing quote; rejects CR, LF, NUL, and control characters.
//
// Example:
//   raw = "\"xyzzy\"", idx = 0
//   returns: "xyzzy", ok = true, idx becomes 7
// Defense(status-quoted-escape): Handles backslash escapes, rejects control bytes, and rolls back
// idx on malformed or unclosed quoted status values.
fn read_quoted_status_val(raw: const u8[:], idx: i64&) -> const u8[:], bool {
    let start_idx = idx;
    guard start_idx >= 0 && start_idx < raw.len && raw[start_idx] == '"' else { return raw[..0], false; }
    var p = start_idx + 1; // skip opening quote
    let v_start = p;
    var escaped = false;
    let raw_len = raw.len;
    while p < raw_len {
        let b = raw[p];
        if b < 0x20 || b == 0x7F {
            idx = start_idx;
            return raw[..0], false;
        }
        if escaped {
            guard b == '\\' || b == '"' else {
                idx = start_idx;
                return raw[..0], false;
            }
            escaped = false;
        } else if b == '\\' {
            escaped = true;
        } else if b == '"' {
            break;
        }
        p += 1;
    }
    guard p < raw.len && raw[p] == '"' && !escaped else {
        idx = start_idx;
        return raw[..0], false;
    }
    let val = raw[v_start..p];
    idx = p + 1; // skip closing quote
    return val, true;
}

// Reads unquoted token parameter value.
// Advances `idx` past the token; rejects controls and quotes.
//
// Example:
//   raw = "120; next", idx = 0
//   returns: "120", ok = true, idx becomes 3
fn read_token_status_val(raw: const u8[:], idx: i64&) -> const u8[:], bool {
    let v_start = idx;
    guard v_start >= 0 && v_start <= raw.len else { return raw[..0], false; }
    var pos = v_start;
    let raw_len = raw.len;
    while pos < raw_len {
        guard pos >= 0 && pos < raw.len else { break; }
        let b = raw[pos];
        if b == ';' || b == ',' || b == ' ' || b == '\t' {
            break;
        }
        if b < 0x20 || b == 0x7F || b == '"' || b == '\\' {
            return raw[..0], false;
        }
        pos += 1;
    }
    guard pos >= v_start && pos <= raw.len else { return raw[..0], false; }
    idx = pos;
    return raw[v_start..pos], pos > v_start;
}

// Reads parameter key-value pair and whether the value was quoted.
// Advances `idx` past consumed parameter.
//
// Example:
//   raw = "; detail=\"hit\\\"ok\"", idx = 0
//   returns: p_name="detail", p_val="hit\\\"ok", is_quoted=true, ok=true
fn read_status_param(raw: const u8[:], idx: i64&) -> const u8[:], const u8[:], bool, bool {
    skip_status_param_delims(raw, idx);
    let name_pos = idx;
    guard name_pos >= 0 && name_pos < raw.len else { return raw[..0], raw[..0], false, false; }
    guard raw[name_pos] != ',' else { return raw[..0], raw[..0], false, false; }

    let param_name, name_ok = read_status_param_name(raw, idx);
    guard name_ok else { return raw[..0], raw[..0], false, false; }
    skip_lws_at(raw, idx);

    var param_val = raw[..0];
    let eq_pos = idx;
    guard eq_pos >= 0 else { return raw[..0], raw[..0], false, false; }
    guard eq_pos < raw.len else { return param_name, param_val, false, true; }
    guard raw[eq_pos] == '=' else { return param_name, param_val, false, true; }
    idx = eq_pos + 1; // skip '='
    skip_lws_at(raw, idx);
    let val_pos = idx;
    guard val_pos >= 0 && val_pos < raw.len else { return raw[..0], raw[..0], false, false; }
    if raw[val_pos] == '"' {
        let q_val, q_ok = read_quoted_status_val(raw, idx);
        guard q_ok else { return raw[..0], raw[..0], false, false; }
        return param_name, q_val, true, true;
    }
    let tok_val, tok_ok = read_token_status_val(raw, idx);
    guard tok_ok else { return raw[..0], raw[..0], false, false; }
    return param_name, tok_val, false, true;
}

fn apply_cache_status_flags(entry: http::CacheStatusEntry&, name: const u8[:], val: const u8[:]) -> bool, bool {
    let is_true = val.len == 0 || val == "?1";
    let is_false = val == "?0";
    if name.eq_ascii_fold("hit") {
        guard is_true || is_false else { return true, false; }
        entry.hit = is_true;
        return true, true;
    }
    if name.eq_ascii_fold("stored") {
        guard is_true || is_false else { return true, false; }
        entry.stored = is_true;
        return true, true;
    }
    if name.eq_ascii_fold("collapsed") {
        guard is_true || is_false else { return true, false; }
        entry.collapsed = is_true;
        return true, true;
    }
    return false, true;
}

inline fn assign_status_str_field<B>(
    raw_val:   const u8[:],
    is_quoted: bool,
    out:       B&,
) -> bool {
    if is_quoted {
        return http::sf_unescape_string(raw_val, out);
    }
    return out.try_set(raw_val);
}

fn apply_cache_status_param(
    entry:     http::CacheStatusEntry&,
    name:      const u8[:],
    val:       const u8[:],
    is_quoted: bool,
) -> bool {
    let matched_flag, flag_ok = apply_cache_status_flags(entry, name, val);
    if matched_flag { return flag_ok; }

    if name.eq_ascii_fold("ttl") {
        guard !is_quoted else { return false; }
        let ttl_v, ok = val.parse_i64_dec();
        guard ok else { return false; }
        entry.ttl = ttl_v;
        entry.has_ttl = true;
    } else if name.eq_ascii_fold("fwd") {
        guard assign_status_str_field(val, is_quoted, entry.fwd) else { return false; }
    } else if name.eq_ascii_fold("fwd-status") {
        guard !is_quoted else { return false; }
        let fwd_v, ok = val.parse_i64_dec();
        guard ok && fwd_v >= 100 && fwd_v <= 599 else { return false; }
        entry.fwd_status = fwd_v as! i32;
    } else if name.eq_ascii_fold("key") {
        guard assign_status_str_field(val, is_quoted, entry.key) else { return false; }
    } else if name.eq_ascii_fold("detail") {
        guard assign_status_str_field(val, is_quoted, entry.detail) else { return false; }
    }
    return true;
}

inline fn is_safe_status_token(s: const u8[:]) -> bool {
    guard s.len > 0 else { return false; }
    for b in s {
        if b <= 0x20 || b == 0x7F || b == ';' || b == ',' || b == '"' || b == '\\' || b == '=' {
            return false;
        }
    }
    return true;
}

fn append_escaped_status_quoted<B>(out: B&, s: const u8[:]) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_push('"') else { return false; }
    for b in s {
        guard b >= 0x20 && b != 0x7F else { return false; }
        if b == '\\' || b == '"' {
            guard out.try_push('\\') else { return false; }
        }
        guard out.try_push(b) else { return false; }
    }
    guard out.try_push('"') else { return false; }
    committed = true;
    return true;
}

fn append_status_target_name<B>(out: B&, name: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    if is_safe_status_token(name) {
        return out.try_append(name);
    }
    return append_escaped_status_quoted(out, name);
}

fn format_cache_status_flags<B>(entry: const http::CacheStatusEntry&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    if entry.hit {
        guard out.try_append("; hit") else { return false; }
    }
    if entry.stored {
        guard out.try_append("; stored") else { return false; }
    }
    if entry.collapsed {
        guard out.try_append("; collapsed") else { return false; }
    }
    if entry.ttl != 0 || entry.has_ttl {
        var num_buf: u8[..32] = [];
        entry.ttl.format_i64_dec(num_buf);
        guard out.try_append("; ttl=") && out.try_append(num_buf[..]) else { return false; }
    }
    committed = true;
    return true;
}

fn format_cache_status_meta<B>(entry: const http::CacheStatusEntry&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    if entry.fwd.len > 0 {
        guard is_safe_status_token(entry.fwd[..]) &&
              out.try_append("; fwd=") &&
              out.try_append(entry.fwd[..]) else {
            return false;
        }
    }
    if entry.fwd_status > 0 {
        var num_buf: u8[..32] = [];
        (entry.fwd_status as i64).format_i64_dec(num_buf);
        guard out.try_append("; fwd-status=") && out.try_append(num_buf[..]) else { return false; }
    }
    if entry.key.len > 0 {
        guard out.try_append("; key=") && append_escaped_status_quoted(out, entry.key[..]) else {
            return false;
        }
    }
    if entry.detail.len > 0 {
        guard out.try_append("; detail=") && append_escaped_status_quoted(out, entry.detail[..]) else {
            return false;
        }
    }
    committed = true;
    return true;
}

fn apply_proxy_status_param(
    entry:     http::ProxyStatusEntry&,
    name:      const u8[:],
    val:       const u8[:],
    is_quoted: bool,
) -> bool {
    if name.eq_ascii_fold("error") {
        guard assign_status_str_field(val, is_quoted, entry.error_type) else { return false; }
    } else if name.eq_ascii_fold("next-hop") {
        guard assign_status_str_field(val, is_quoted, entry.next_hop) else { return false; }
    } else if name.eq_ascii_fold("details") {
        guard assign_status_str_field(val, is_quoted, entry.details) else { return false; }
    } else if name.eq_ascii_fold("received-status") {
        guard !is_quoted else { return false; }
        let rec_v, ok = val.parse_i64_dec();
        guard ok && rec_v >= 100 && rec_v <= 599 else { return false; }
        entry.received_status = rec_v as! i32;
    }
    return true;
}

// ---- http/trace.goose internal helpers ----

inline fn hex_val(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    return -1;
}

// Key validation conforming to W3C Section 3.3:
// simple key: [a-z][a-z0-9_*/-]{0,255}
// multi-tenant key: [a-z0-9_*/-]{1,241}@[a-z][a-z0-9_*/-]{0,13}
fn is_valid_tracestate_key(key: const u8[:]) -> bool {
    guard key.len >= 1 && key.len <= 256 else { return false; }
    var at_pos: i64 = -1;
    for i in key.len {
        let b = key[i];
        if b == '@' {
            guard at_pos < 0 else { return false; } // only one '@' allowed
            at_pos = i;
            continue;
        }
        let is_alpha_num = (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9');
        let valid_char = is_alpha_num || b == '_' || b == '-' || b == '*' || b == '/';
        guard valid_char else { return false; }
    }
    if at_pos >= 0 {
        let tenant_len = at_pos;
        let system_len = key.len - at_pos - 1;
        guard tenant_len >= 1 && tenant_len <= 241 else { return false; }
        guard system_len >= 1 && system_len <= 14 else { return false; }
        let sys_idx = at_pos + 1;
        guard sys_idx >= 0 && sys_idx < key.len else { return false; }
        let sys_first = key[sys_idx];
        guard sys_first >= 'a' && sys_first <= 'z' else { return false; }
        let tenant_first = key[0];
        let is_alnum = (tenant_first >= 'a' && tenant_first <= 'z') ||
            (tenant_first >= '0' && tenant_first <= '9');
        guard is_alnum else { return false; }
    } else {
        // Simple key MUST start with lowercase ASCII letter (W3C §3.3.1.1: lcalpha)
        let first = key[0];
        guard first >= 'a' && first <= 'z' else { return false; }
    }
    return true;
}

fn find_tracestate_entry_bounds(raw: const u8[:], cursor: i64, out_eq: i64&, out_comma: i64&) {
    var i = cursor;
    let raw_len = raw.len;
    while i < raw_len {
        let b = raw[i];
        if b == '=' && out_eq < 0 {
            out_eq = i;
        } else if b == ',' {
            out_comma = i;
            break;
        }
        i++;
    }
}

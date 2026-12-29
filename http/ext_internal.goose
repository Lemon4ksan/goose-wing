// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/ext_internal.goose).
// === HTTP Extension Internal Helpers (http/ext_internal.goose) ===
//
//   Shared helpers for altsvc, early_hints (CASPER), and targeted_cache
//   (namespace wing_http_internal)
//
// Usage:
//   let ok = http_internal::parse_named_cache_control(map, "cdn-cache-control", cc);
// ===
namespace wing_http_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import http.altsvc;
import http.cache.cache_control;
import http.early_hints;
import http.headers.lexical;
import http.headers;
import http.mime;
import http.sfv;
import http.targeted_cache;
import rfc.http;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- http/altsvc.goose internal helpers ----

// Finds index of valid origin entry in cache, or -1 if not found.
fn find_origin_entry_idx(cache: const http::AltSvcCache&, origin: const u8[:]) -> i64 {
    for &entry, idx in cache.entries {
        if entry.valid && entry.origin[..] == origin {
            return idx;
        }
    }
    return -1;
}

// Parses single parameter token: e.g. `ma=86400` or `persist=1` (RFC 7838 Section 3).
//
// Example:
//   param_str = "ma=86400"
//   returns: true, mutates ep.max_age_sec to 86400
fn parse_altsvc_param(param_str: const u8[:], ep: http::AltSvcEndpoint&) -> bool {
    let p_name_raw, p_val_raw, ok = param_str.split_once_byte('=');
    guard ok else { return false; }

    let p_name = p_name_raw.trim_lws();
    let v_trim = p_val_raw.trim_lws();
    guard p_name.len > 0 && http::is_valid_token_swar(p_name) && v_trim.len > 0 else { return false; }

    var p_val: u8[..128] = [];
    guard decode_token_or_quoted_param(v_trim, p_val, 128) else { return false; }

    if p_name == "ma" {
        guard p_val.len > 0 else { return false; }
        for b in p_val[..] {
            guard goose_core::is_ascii_digit(b) else { return false; }
        }
        let num, num_ok = p_val[..].parse_u32_dec();
        guard num_ok else { return false; }
        ep.max_age_sec = num;
    } else if p_name == "persist" {
        if p_val[..] == "1" {
            ep.persist = true;
        }
    }
    return true;
}

// Parses semicolon-delimited parameter list for an Alt-Svc entry (RFC 7838 Section 3).
//
// Example:
//   params_part = "; ma=86400; persist=1"
//   returns: true, populates ep parameters
// Defense(ext-header-quote-strict): Scans Alt-Svc and Link delimiters outside escaped quotes,
// validates proto/host syntax, keeps first rel/as, and rejects trailing tokens in Incremental.
fn parse_altsvc_params(params_part: const u8[:], ep: http::AltSvcEndpoint&) -> bool {
    let trimmed = params_part.trim_lws();
    if trimmed.len == 0 {
        return true;
    }
    guard trimmed[0] == ';' else { return false; }

    var rem = trimmed[1..];
    while rem.len > 0 {
        let semi_idx = rem.find_unquoted_byte(';');
        guard semi_idx >= 0 && semi_idx <= rem.len else { return false; }
        let p_trim = rem[..semi_idx].trim_lws();
        guard p_trim.len > 0 && parse_altsvc_param(p_trim, ep) else { return false; }
        if semi_idx >= rem.len {
            break;
        }
        rem = rem[semi_idx + 1..];
        guard rem.trim_lws().len > 0 else { return false; }
    }
    return true;
}

// Validates host component in Alt-Svc authority (RFC 7838 §3 & RFC 3986 §3.2.2).
// Bracketed IPv6 literals must validate under RFC 3986; unbracketed hosts only permit reg-name DNS/IPv4 bytes.
inline fn is_valid_altsvc_host(host_part: const u8[:]) -> bool {
    guard host_part.len > 0 else { return true; }
    if host_part[0] == '[' {
        guard host_part.len >= 3 else { return false; }
        let last_idx = host_part.len - 1;
        guard host_part[last_idx] == ']' else { return false; }
        let inner = host_part[1..last_idx];
        let _, ok_v6 = url::parse_ipv6_octets(inner);
        return ok_v6;
    }
    for b in host_part {
        let ok_ch = goose_core::is_ascii_alphanumeric(b) || b == '.' || b == '-' || b == '_';
        guard ok_ch else { return false; }
    }
    return true;
}

inline fn is_upper_hex_digit(b: u8) -> bool {
    return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'F');
}

// RFC 7838 Section 3.1: Caching Alt-Svc Header Field Values - Percent-decode ALPN protocol-id token.
//
// Example:
//   proto_token = "h3%2F1"
//   returns: true, out_proto = "h3/1"
fn decode_altsvc_proto_id(proto_token: const u8[:], out_proto: u8[..16]&) -> bool {
    out_proto.clear();
    let total = proto_token.len;
    guard total > 0 else { return false; }
    var committed = false;
    defer if !committed { out_proto.clear(); };

    var i: i64 = 0;
    while i < total {
        let b = proto_token[i];
        if b == '%' {
            guard i + 3 <= total else { return false; }
            let hex_pair = proto_token[i + 1..i + 3];
            guard is_upper_hex_digit(hex_pair[0]) && is_upper_hex_digit(hex_pair[1]) else { return false; }
            let dec, ok_hex = hex_pair.parse_u8_hex();
            guard ok_hex && goose_core::is_ascii_printable(dec) && out_proto.try_push(dec) else { return false; }
            i += 3;
        } else {
            guard goose_core::is_tchar(b) && out_proto.try_push(b) else { return false; }
            i += 1;
        }
    }
    committed = out_proto.len > 0;
    return committed;
}

// Scans the closing '"' of an RFC 9110 quoted-string starting at index 0, returning slice end index or -1.
//
// Example:
//   s = "\"alt.example.com:443\"; ma=60"
//   returns: 21
fn scan_altsvc_quoted_end(s: const u8[:]) -> i64 {
    let total = s.len;
    guard total >= 2 && s[0] == '"' else { return -1; }
    var idx: i64 = 1;
    while idx < total {
        let b = s[idx];
        if b == '\\' {
            idx += 2;
            continue;
        }
        if b == '"' { return idx + 1; }
        idx += 1;
    }
    return -1;
}

// Parses a single Alt-Svc protocol=authority[; params] directive (RFC 7838 §3).
//
// Example:
//   entry_str = "h3=\":443\"; ma=86400"
//   returns: true, ep.proto="h3", ep.port=443, ep.max_age_sec=86400
fn parse_single_altsvc_entry(entry_str: const u8[:], ep: http::AltSvcEndpoint&) -> bool {
    ep = http::AltSvcEndpoint { .. };
    var committed = false;
    defer if !committed { ep = http::AltSvcEndpoint { .. }; };

    let proto_token, rem_entry, has_eq = entry_str.split_once_byte('=');
    guard has_eq && proto_token.len > 0 && decode_altsvc_proto_id(proto_token, ep.proto) else {
        return false;
    }

    let q_end = scan_altsvc_quoted_end(rem_entry);
    guard q_end >= 2 && q_end <= rem_entry.len else { return false; }
    let quoted_auth = rem_entry[..q_end];
    let after_auth = rem_entry[q_end..];

    var authority: u8[..160] = [];
    guard http::strict_unquote(quoted_auth, authority, 160) &&
          http::parse_altsvc_authority(authority[..], ep) &&
          parse_altsvc_params(after_auth, ep) else {
        return false;
    }
    committed = true;
    return true;
}

fn read_next_altsvc_entry(rem: const u8[:]) -> const u8[:], const u8[:] {
    let s = rem.trim_start_bytes(" \t,");
    guard s.len > 0 else { return "", ""; }
    let entry_len = s.find_unquoted_byte(',');
    guard entry_len >= 0 && entry_len <= s.len else { return "", ""; }
    let entry_str = s[..entry_len].trim_lws();
    if entry_len < s.len {
        let next_start = entry_len + 1;
        guard next_start >= 0 && next_start <= s.len else { return entry_str, ""; }
        return entry_str, s[next_start..];
    }
    return entry_str, "";
}

fn update_altsvc_entry(
    entry:     http::AltSvcOriginEntry&,
    endpoints: const http::AltSvcEndpoint[:],
    now_sec:   i64,
) {
    entry.endpoints.clear();
    for &ep in endpoints { entry.endpoints.push(ep); }
    entry.inserted_at_sec = now_sec;
    if now_sec >= entry.broken_until_sec {
        entry.failed_attempts = 0;
        entry.broken_until_sec = 0;
    }
}

fn find_oldest_altsvc_idx(cache: const http::AltSvcCache&) -> i64 {
    var oldest_idx: i64 = 0;
    guard cache.entries.len > 0 else { return 0; }
    var oldest_time = cache.entries[0].inserted_at_sec;
    for &e, i in cache.entries {
        if !e.valid { return i; }
        if e.inserted_at_sec < oldest_time {
            oldest_time = e.inserted_at_sec;
            oldest_idx = i;
        }
    }
    return oldest_idx;
}

fn insert_new_altsvc_entry(
    cache:     http::AltSvcCache&,
    origin:    const u8[:],
    endpoints: const http::AltSvcEndpoint[:],
    now_sec:   i64,
) {
    var entry = http::AltSvcOriginEntry {
        inserted_at_sec: now_sec,
        valid:           true,
        ..
    };
    guard entry.origin.try_set(origin) else { return; }
    for &ep in endpoints { entry.endpoints.push(ep); }

    if !cache.entries.try_push(entry) {
        let oldest_idx = find_oldest_altsvc_idx(cache);
        if oldest_idx >= 0 && oldest_idx < cache.entries.len {
            cache.entries[oldest_idx] = entry;
        }
    }
}

// ---- http/early_hints.goose internal helpers ----

inline fn is_safe_link_uri(uri: const u8[:]) -> bool {
    guard uri.len > 0 else { return false; }
    for b in uri {
        if b <= 0x1F || b == 0x7F || b == '<' || b == '>' {
            return false;
        }
    }
    return true;
}

// Parses single Link parameter: e.g. `rel=preload` or `as=style` (RFC 8288 §3).
//
// Example:
//   param_str = "rel=preload"
//   mutates link.rel to "preload"
fn parse_link_param(param_str: const u8[:], link: http::EarlyHintLink&) -> bool {
    let p_name_raw, p_val_raw, has_eq = param_str.split_once_byte('=');
    if !has_eq {
        let p_name = param_str.trim_lws();
        guard http::is_valid_header_name(p_name) else { return false; }
        if p_name.eq_ascii_fold("crossorigin") {
            link.crossorigin = true;
        }
        return true;
    }

    let p_name = p_name_raw.trim_lws();
    let p_val_trim = p_val_raw.trim_lws();
    guard http::is_valid_header_name(p_name) else { return false; }
    var p_val: u8[..256] = [];
    guard decode_token_or_quoted_param(p_val_trim, p_val, 256) else { return false; }

    if p_name.eq_ascii_fold("rel") {
        guard http::is_valid_header_name(p_val[..]) else { return false; }
        guard link.rel.len == 0 else { return true; }
        guard link.rel.try_append(p_val[..]) else { return false; }
    } else if p_name.eq_ascii_fold("as") {
        guard http::is_valid_header_name(p_val[..]) else { return false; }
        guard link.as_type.len == 0 else { return true; }
        guard link.as_type.try_append(p_val[..]) else { return false; }
    } else if p_name.eq_ascii_fold("crossorigin") {
        link.crossorigin = true;
    }
    return true;
}

fn find_link_entry_end(s: const u8[:]) -> i64 {
    var in_quotes = false;
    var in_angle = false;
    var escaped = false;
    for i in s.len {
        let b = s[i];
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && b == '\\' {
            escaped = true;
            continue;
        }
        if b == '"' && !in_angle {
            in_quotes = !in_quotes;
        } else if b == '<' && !in_quotes {
            in_angle = true;
        } else if b == '>' && !in_quotes {
            in_angle = false;
        } else if !in_quotes && !in_angle && b == ',' {
            return i;
        }
    }
    return s.len;
}

// Defense(link-param-unquoted-semi): Splits Link parameters via find_unquoted_byte(';') so
// semicolons inside quoted values cannot inject or overwrite rel.
fn read_next_link_param(rem: const u8[:]) -> const u8[:], const u8[:] {
    let s = rem.trim_start_bytes(" \t;");
    guard s.len > 0 else { return "", ""; }
    let p_len = s.find_unquoted_byte(';');
    guard p_len >= 0 && p_len <= s.len else { return "", ""; }
    let param = s[..p_len].trim_lws();
    if p_len < s.len {
        let next_start = p_len + 1;
        guard next_start >= 0 && next_start <= s.len else { return param, ""; }
        return param, s[next_start..];
    }
    return param, "";
}

// Parses RFC 8288 semicolon-separated link parameters.
//
// Example:
//   params_str = "; rel=preload; as=style"
//   returns: true, link populated with rel="preload", as_type="style"
fn parse_link_params(params_str: const u8[:], link: http::EarlyHintLink&) -> bool {
    var rem = params_str;
    while rem.len > 0 {
        let param, next_rem = read_next_link_param(rem);
        guard param.len > 0 else { break; }
        guard parse_link_param(param, link) else { return false; }
        rem = next_rem;
    }
    return true;
}

// Parses a single RFC 8288 Link element (<URI> with optional semicolon parameters).
//
// Example:
//   entry_str = "</style.css>; rel=preload; as=style"
//   returns: true, link populated with uri="/style.css", rel="preload", as_type="style"
fn parse_single_link(entry_str: const u8[:], link: http::EarlyHintLink&) -> bool {
    link = http::EarlyHintLink { .. };
    var committed = false;
    defer if !committed { link = http::EarlyHintLink { .. }; };
    guard entry_str.len > 2 && entry_str[0] == '<' else { return false; }
    let rel_close = entry_str[1..].index_of_byte('>');
    guard rel_close >= 0 && rel_close < entry_str.len - 1 else { return false; }
    let close_idx = 1 + rel_close;
    guard close_idx >= 1 && close_idx <= entry_str.len else { return false; }
    let uri_slice = entry_str[1..close_idx];
    guard is_safe_link_uri(uri_slice) && link.uri.try_append(uri_slice) else { return false; }

    let after_idx = close_idx + 1;
    guard after_idx >= 0 && after_idx <= entry_str.len else { return false; }
    let after_uri = entry_str[after_idx..].trim_lws_start();
    if after_uri.len > 0 {
        guard after_uri[0] == ';' else { return false; }
        guard parse_link_params(after_uri, link) else { return false; }
    }
    committed = true;
    return true;
}

inline fn append_optional_link_attr<B>(out: B&, prefix: const u8[:], val: const u8[:]) -> bool {
    guard val.len > 0 else { return true; }
    return http::is_valid_header_name(val) && out.try_append(prefix) && out.try_append(val);
}

// Formats a single `EarlyHintLink` into an HTTP `Link: <uri>; ...` header line.
fn format_single_early_hint_link<B>(link: const http::EarlyHintLink&, out: B&) -> bool {
    guard is_safe_link_uri(link.uri[..]) else { return false; }

    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.try_append("Link: <") &&
          out.try_append(link.uri[..]) &&
          out.try_push('>' as u8) &&
          append_optional_link_attr(out, "; rel=", link.rel[..]) &&
          append_optional_link_attr(out, "; as=", link.as_type[..]) else {
        return false;
    }
    if link.crossorigin {
        guard out.try_append("; crossorigin") else { return false; }
    }
    guard out.try_append("\r\n") else { return false; }
    committed = true;
    return true;
}

// Computes truncated fingerprint for (path, etag) bounded by `(capacity_bits + remainder_bits)` bits.
fn compute_casper_key(set: const http::CasperSet&, path: const u8[:], etag: const u8[:]) -> u64 {
    let h_path = core::fnv1a_64(path);
    let h_etag = core::fnv1a_64(etag);
    let combined = core::hash_combine_u64(h_path, h_etag);
    let total_bits = min(goose_core::add_sat_u64(set.capacity_bits, set.remainder_bits), 14);
    let drop_bits = goose_core::sub_sat_u64(64, total_bits);
    let mask = if total_bits == 0 { 0 } else { 0xFFFFFFFFFFFFFFFF >> drop_bits };
    return combined & mask;
}

// Looks up `key` in sorted `set.keys`; returns `(insert_idx, found)`.
fn find_casper_key_slot(set: const http::CasperSet&, key: u64) -> i64, bool {
    var lo: i64 = 0;
    var hi = set.keys.len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let cur = set.keys[mid];
        if cur == key { return mid, true; }
        if cur < key { lo = mid + 1; } else { hi = mid; }
    }
    return lo, false;
}

fn append_casper_bit<B>(out: B&, cur_byte: i64&, bit_pos: i64&, bit: i64) -> bool {
    cur_byte = ((cur_byte << 1) | (bit & 1)) & 0xFF;
    bit_pos += 1;
    if bit_pos == 8 {
        guard out.try_push((cur_byte & 0xFF) as u8) else { return false; }
        cur_byte = 0;
        bit_pos = 0;
    }
    return true;
}

fn read_casper_bit(raw: const u8[:], byte_idx: i64&, bit_pos: i64&) -> i32 {
    guard byte_idx >= 0 && byte_idx < raw.len else { return -1; }
    let bit = ((raw[byte_idx] as i64) >> ((7 - bit_pos) & 7)) & 1;
    bit_pos += 1;
    if bit_pos == 8 {
        bit_pos = 0;
        byte_idx += 1;
    }
    return bit as i32;
}

// Decodes a single Golomb-Rice delta step from `raw` at `(byte_idx, bit_pos)`.
//
// Example:
//   raw = [0x40], rem_bits = 6, byte_idx = 0, bit_pos = 0
//   returns: delta = 16, has_val = true, valid = true, byte_idx = 0, bit_pos = 7
fn decode_casper_golomb_step(
    raw:      const u8[:],
    rem_bits: i64,
    byte_idx: i64&,
    bit_pos:  i64&,
) -> u64, bool, bool {
    var q: i64 = 0;
    var got_zero = false;
    let total = raw.len;
    while byte_idx < total {
        let b = read_casper_bit(raw, byte_idx, bit_pos);
        guard b >= 0 else { break; }
        if b == 0 {
            got_zero = true;
            break;
        }
        q += 1;
        guard q <= 512 else { return 0, false, false; }
    }
    guard got_zero else { return 0, false, true; }
    var r: i64 = 0;
    let shift_bits = rem_bits & 63;
    let r_count = min(rem_bits, 63);
    for _ in r_count {
        let rb = read_casper_bit(raw, byte_idx, bit_pos);
        guard rb >= 0 else { return 0, false, true; }
        r = (r << 1) | rb;
    }
    return ((q as u64) << (shift_bits as u64)) + (r as u64), true, true;
}

// ---- http/targeted_cache.goose internal helpers ----

fn is_empty_or_whitespace_value(val: const u8[:]) -> bool {
    for b in val {
        if b != ' ' && b != '\t' && b != ',' && b != '\r' && b != '\n' {
            return false;
        }
    }
    return true;
}

inline fn clamp_targeted_delta_seconds(v: i64) -> i32 {
    return min<i64>(v, rfc::MAX_DELTA_SECONDS) as i32;
}

fn apply_targeted_sf_int_entry(k: const u8[:], e: const http::SfDictEntry&, cc: http::CacheControl&) -> bool, bool {
    let is_int_key = k == "max-age" || k == "s-maxage"
        || k == "stale-while-revalidate" || k == "stale-if-error";
    guard is_int_key else { return false, true; }
    guard !e.is_inner_list && e.item.kind == http::SfType.Integer && e.item.int_val >= 0 else {
        return true, false;
    }
    let val = clamp_targeted_delta_seconds(e.item.int_val);
    if k == "max-age" {
        cc.max_age = val;
        cc.flags |= http::CC_HAS_MAX_AGE;
    } else if k == "s-maxage" {
        cc.s_maxage = val;
        cc.flags |= http::CC_HAS_S_MAXAGE;
    } else if k == "stale-while-revalidate" {
        cc.stale_while_revalidate = val;
        cc.flags |= http::CC_STALE_WHILE_REVALIDATE;
    } else {
        cc.stale_if_error = val;
        cc.flags |= http::CC_STALE_IF_ERROR;
    }
    return true, true;
}

fn targeted_bool_flag_for_key(k: const u8[:]) -> u32 {
    if k == "no-store" { return http::CC_NO_STORE; }
    if k == "no-cache" { return http::CC_NO_CACHE; }
    if k == "must-revalidate" { return http::CC_MUST_REVALIDATE; }
    if k == "proxy-revalidate" { return http::CC_PROXY_REVALIDATE; }
    if k == "must-understand" { return http::CC_MUST_UNDERSTAND; }
    if k == "private" { return http::CC_PRIVATE; }
    if k == "public" { return http::CC_PUBLIC; }
    if k == "immutable" { return http::CC_IMMUTABLE; }
    if k == "no-transform" { return http::CC_NO_TRANSFORM; }
    return 0;
}

fn apply_targeted_sf_entry(e: const http::SfDictEntry&, cc: http::CacheControl&) -> bool {
    let k = e.key;
    let matched_int, ok_int = apply_targeted_sf_int_entry(k, e, cc);
    if matched_int {
        return ok_int;
    }
    if k == "no-cache" && !e.is_inner_list && e.item.kind == http::SfType.String {
        var unq_nc: u8[..256] = [];
        guard http::sf_unescape_string(e.item.str_val, unq_nc) else { return false; }
        cc.flags = cc.flags | http::CC_NO_CACHE;
        parse_field_names(unq_nc[..], cc.no_cache_fields, cc.no_cache_overflow);
        return true;
    }
    if k == "private" && !e.is_inner_list && e.item.kind == http::SfType.String {
        var unq_pr: u8[..256] = [];
        guard http::sf_unescape_string(e.item.str_val, unq_pr) else { return false; }
        cc.flags = cc.flags | http::CC_PRIVATE;
        parse_field_names(unq_pr[..], cc.private_fields, cc.private_overflow);
        return true;
    }
    let flag = targeted_bool_flag_for_key(k);
    if flag != 0 {
        guard !e.is_inner_list && e.item.kind == http::SfType.Boolean else { return false; }
        if e.item.bool_val {
            cc.flags = cc.flags | flag;
        }
        return true;
    }
    return true;
}

inline fn collect_nonempty_header_combined<B>(
    map:         const http::HeaderMap&,
    header_name: const u8[:],
    out:         B&,
) -> bool {
    out.clear();
    for &entry in map.entries {
        guard entry.reserved == http::HEADER_SRC_STACK else { continue; }
        guard http::entry_name(map, entry).eq_ascii_fold(header_name) else { continue; }
        let val = http::entry_value(map, entry).trim_lws();
        guard !is_empty_or_whitespace_value(val) else { continue; }
        if out.len > 0 {
            guard out.try_append(", ") else { return false; }
        }
        guard out.try_append(val) else { return false; }
    }
    return out.len > 0;
}

// RFC 9213 Section 2.1: Syntax - Parse targeted header as RFC 8941 SF Dictionary and ignore field on parse error.
//
// Example:
//   header_name = "cdn-cache-control", map contains "CDN-Cache-Control: max-age=600"
//   returns: true, cc populated with max_age=600
fn parse_named_cache_control(
    map:         const http::HeaderMap&,
    header_name: const u8[:],
    cc:          http::CacheControl&,
) -> bool {
    guard http::has_header(map, header_name) else { return false; }
    var combined: u8[..2048] = [];
    guard collect_nonempty_header_combined(map, header_name, combined) else {
        return false;
    }
    var entries: http::SfDictEntry[..16] = [];
    guard http::parse_sf_dict(combined[..], entries) && entries.len > 0 else { return false; }

    var parsed = http::CacheControl { .. };
    for &e in entries {
        guard apply_targeted_sf_entry(e, parsed) else { return false; }
    }
    cc = parsed;
    return true;
}

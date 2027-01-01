// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/hsts_nvs_internal.goose).
// === HSTS & No-Vary-Search Internal Helpers (http/hsts_nvs_internal.goose) ===
//
//   Shared helpers for http/hsts.goose and http/novarysearch.goose
//   (namespace wing_http_internal): preload match, arena compaction,
//   authority splitting, SFV dict member parse, and query normalization
//
// Usage:
//   let ok = http_internal::is_valid_hsts_hostname("example.com");
// ===
namespace wing_http_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import http.headers.lexical;
import http.headers;
import http.hsts;
import http.mime;
import http.message_internal;
import http.novarysearch;
import http.sfv;
import http.sfv_sig_internal;
import http.sfv_wire_internal;
import rfc.http;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- http/hsts.goose internal helpers ----

const HSTS_MAX_AGE_CLAMP: i64 = 9223372036854775807;
const HSTS_MAX_AGE_DIV10: i64 = 922337203685477580;

inline fn accumulate_hsts_digit(acc: i64, digit: i64) -> i64 {
    if acc > HSTS_MAX_AGE_DIV10 || (acc == HSTS_MAX_AGE_DIV10 && digit >= 7) {
        return HSTS_MAX_AGE_CLAMP;
    }
    return acc * 10 + digit;
}

// Parses non-empty RFC 6797 `1*DIGIT` decimal integer into `i64`, clamping overflow to `i64::MAX`.
//
// Example:
//   s = "31536000"
//   returns: 31536000, ok = true
fn parse_hsts_digits(s: const u8[:]) -> i64, bool {
    guard s.len > 0 else { return 0, false; }
    var acc: i64 = 0;
    for b in s {
        guard goose_core::is_ascii_digit(b) else { return 0, false; }
        acc = accumulate_hsts_digit(acc, b - '0');
    }
    return acc, true;
}

// RFC 6797 Section 6.1.1: The max-age Directive - Streams unquoted or quoted `1*DIGIT` delta-seconds
// of arbitrary length and clamps values exceeding `i64::MAX`.
//
// Example:
//   val = "\"31536000\""
//   returns: 31536000, ok = true
fn parse_hsts_max_age(val: const u8[:]) -> i64, bool {
    guard val.len > 0 else { return 0, false; }
    if val[0] != '"' {
        return parse_hsts_digits(val);
    }
    guard val.len >= 3 && val[val.len - 1] == '"' else { return 0, false; }
    var i: i64 = 1;
    let end_idx = val.len - 1;
    var acc:         i64 = 0;
    var digit_count: i64 = 0;
    while i < end_idx {
        var ch = val[i];
        if ch == '\\' {
            guard i + 1 < end_idx else { return 0, false; }
            ch = val[i + 1];
            i += 2;
        } else {
            i += 1;
        }
        guard goose_core::is_ascii_digit(ch) else { return 0, false; }
        acc = accumulate_hsts_digit(acc, ch - '0');
        digit_count += 1;
    }
    guard digit_count > 0 else { return 0, false; }
    return acc, true;
}

// RFC 6797 Section 6.1: Strict-Transport-Security HTTP Response Header Field - Every directive MUST appear at most once.
fn record_unique_hsts_ext(seen_ext: u8[..64][..16]&, key: const u8[:]) -> bool {
    for &ext in seen_ext {
        if ext[..].eq_ascii_fold(key) {
            return false;
        }
    }
    var name_buf: u8[..64] = [];
    return name_buf.try_set(key) && seen_ext.try_push(name_buf);
}

fn apply_hsts_directive(d: http::HstsDirective&, seen_ext: u8[..64][..16]&, trimmed: const u8[:]) -> bool {
    let name, val, has_val = trimmed.split_once_byte('=');
    let key = name.trim_lws();
    if key.eq_ascii_fold(rfc::HSTS_DIR_INCLUDE_SUBDOMAINS) {
        guard !has_val && !d.include_subdomains else { return false; }
        d.include_subdomains = true;
        return true;
    }
    if key.eq_ascii_fold(rfc::HSTS_DIR_PRELOAD) {
        guard !has_val && !d.preload else { return false; }
        d.preload = true;
        return true;
    }
    if key.eq_ascii_fold(rfc::HSTS_DIR_MAX_AGE) {
        guard !d.valid && has_val else { return false; }
        let parsed_age, age_ok = parse_hsts_max_age(val.trim_lws());
        guard age_ok else { return false; }
        d.max_age_sec = parsed_age;
        d.valid = true;
        return true;
    }
    guard key.len > 0 else { return false; }
    for b in key {
        guard goose_core::is_tchar(b) else { return false; }
    }
    // RFC 6797 Section 6.1: Strict-Transport-Security HTTP Response Header Field - Validate token or quoted-string extension value.
    if has_val {
        var ext_val: u8[..256] = [];
        guard decode_token_or_quoted_param(val.trim_lws(), ext_val, 256) else { return false; }
    }
    return record_unique_hsts_ext(seen_ext, key);
}

fn host_matches_domain(sub: const u8[:], domain: const u8[:]) -> bool {
    return sub.eq_ascii_fold(domain) || is_subdomain_of(sub, domain);
}

fn is_preloaded_tld(hostname: const u8[:]) -> bool {
    for tld in http::HSTS_PRELOAD_TLDS {
        if hostname.ends_with_fold(tld) {
            return true;
        }
    }
    return false;
}

fn is_preloaded_property(h: const u8[:]) -> bool {
    for dom in http::HSTS_PRELOAD_DOMAINS {
        if host_matches_domain(h, dom) {
            return true;
        }
    }
    return false;
}

// Checks if a hostname matches static preload list (Chromium HSTS Preload list subset)
fn is_static_preloaded_host(hostname: const u8[:]) -> bool, bool {
    if is_preloaded_tld(hostname) || is_preloaded_property(hostname) {
        return true, true;
    }
    return false, false;
}

// Checks if host is a subdomain of parent (e.g. "api.example.com" of "example.com")
fn is_subdomain_of(sub: const u8[:], parent: const u8[:]) -> bool {
    let prefix, ok = sub.strip_suffix_fold(parent);
    return ok && prefix.len > 1 && goose_core::ends_with(prefix, ".");
}

inline fn hsts_hash_host_lower(hostname: const u8[:]) -> u32 {
    var h: u32 = core::FNV1A_32_OFFSET;
    for i in hostname.len {
        h ^= goose_core::ascii_to_lower(hostname[i]);
        h *= core::FNV1A_32_PRIME;
    }
    return h;
}

fn entry_matches_hsts(
    cache:      const http::HstsCache&,
    entry:      const http::HstsEntry&,
    entry_hash: u32,
    hostname:   const u8[:],
    host_hash:  u32,
    now_sec:    i64,
) -> bool {
    guard entry.valid && entry.expiry_epoch_sec >= now_sec else { return false; }
    let stored = http::hsts_entry_host(cache, entry);
    if entry_hash == host_hash && hostname.eq_ascii_fold(stored) {
        return true;
    }
    return entry.include_subdomains && is_subdomain_of(hostname, stored);
}

// RFC 6797 / Chromium `transport_security_state.cc:266-268`: `localhost` and `*.localhost`
// are exempt from HSTS upgrades so local development servers do not break plain HTTP localhost.
inline fn is_localhost_hsts_exempt(clean: const u8[:]) -> bool {
    return clean.eq_ascii_fold("localhost") || clean.ends_with_fold(".localhost");
}

fn find_hsts_entry_index(cache: const http::HstsCache&, hostname: const u8[:]) -> i64 {
    let target_hash = hsts_hash_host_lower(hostname);
    for i in cache.entries.len {
        guard i < cache.entries.len else { break; }
        let entry = &cache.entries[i];
        let h_i = if i < cache.host_hashes.len { cache.host_hashes[i] } else { 0 };
        if entry.valid && h_i == target_hash &&
            http::hsts_entry_host(cache, entry).eq_ascii_fold(hostname) {
            return i;
        }
    }
    return -1;
}

fn find_hsts_evict_index(cache: const http::HstsCache&, now_sec: i64) -> i64 {
    var evict_idx: i64 = 0;
    guard cache.entries.len > 0 else { return 0; }
    var min_expiry = cache.entries[0].expiry_epoch_sec;
    for i in cache.entries.len {
        guard i < cache.entries.len else { break; }
        let entry = &cache.entries[i];
        if !entry.valid || entry.expiry_epoch_sec < now_sec {
            return i;
        }
        if entry.expiry_epoch_sec < min_expiry {
            min_expiry = entry.expiry_epoch_sec;
            evict_idx = i;
        }
    }
    return evict_idx;
}

inline fn shift_hsts_arena_bytes(arena: u8[..8192]&, dst_off: i64, src_off: i64, count: i64) {
    guard dst_off >= 0 && src_off >= 0 && count > 0 &&
        dst_off + count <= arena.len && src_off + count <= arena.len else {
        return;
    }
    for k in count {
        let dst_idx = dst_off + k;
        let src_idx = src_off + k;
        guard dst_idx >= 0 && dst_idx < arena.len && src_idx >= 0 && src_idx < arena.len else {
            break;
        }
        arena[dst_idx] = arena[src_idx];
    }
}

fn compact_hsts_host_arena(cache: http::HstsCache&, now_sec: i64) {
    var write_entry: i64 = 0;
    var write_byte:  i64 = 0;
    for i in cache.entries.len {
        let e = cache.entries[i];
        guard e.valid && e.expiry_epoch_sec >= now_sec else { continue; }
        let src_off = e.host_off as i64;
        let hlen = e.host_len as i64;
        let src_end = src_off + hlen;
        guard hlen > 0 && src_off >= write_byte && src_end <= cache.host_arena.len else { continue; }
        if src_off != write_byte {
            shift_hsts_arena_bytes(cache.host_arena, write_byte, src_off, hlen);
        }
        guard write_entry >= 0 && write_entry < cache.entries.len else { break; }
        var moved = e;
        moved.host_off = write_byte as u16;
        cache.entries[write_entry] = moved;
        if write_entry < cache.host_hashes.len && i < cache.host_hashes.len {
            cache.host_hashes[write_entry] = cache.host_hashes[i];
        }
        write_entry += 1;
        write_byte += hlen;
    }
    cache.entries.resize(write_entry);
    cache.host_hashes.resize(write_entry);
    cache.host_arena.resize(write_byte);
}

fn store_hsts_entry(
    cache:   http::HstsCache&,
    host:    const u8[:],
    meta:    const http::HstsEntry&,
    now_sec: i64,
) {
    guard host.len > 0 && host.len <= 256 else { return; }
    if cache.entries.len >= cache.entries.cap || cache.host_arena.len + host.len > cache.host_arena.cap {
        compact_hsts_host_arena(cache, now_sec);
    }
    while cache.entries.len >= cache.entries.cap || cache.host_arena.len + host.len > cache.host_arena.cap {
        guard cache.entries.len > 0 else { return; }
        let evict_idx = find_hsts_evict_index(cache, now_sec);
        guard evict_idx >= 0 && evict_idx < cache.entries.len else { return; }
        cache.entries[evict_idx].valid = false;
        compact_hsts_host_arena(cache, now_sec);
    }
    let off = cache.host_arena.len as u16;
    guard cache.host_arena.try_append(host) else { return; }
    var entry = meta;
    entry.host_off = off;
    entry.host_len = host.len as u16;
    entry.valid = true;
    let _ = cache.entries.try_push(entry);
    let _ = cache.host_hashes.try_push(hsts_hash_host_lower(host));
}

inline fn is_valid_hsts_hostname(name: const u8[:]) -> bool {
    guard name.len > 0 && name.len <= 256 && !url::is_ip_address_literal(name) else {
        return false;
    }
    let last = name.len - 1;
    guard last >= 0 && last < name.len else { return false; }
    guard name[0] != '-' && name[0] != '.' && name[last] != '-' else { return false; }
    for b in name {
        guard goose_core::is_ascii_alphanumeric(b) || b == '.' || b == '-' || b == '_' else {
            return false;
        }
    }
    return true;
}

fn format_hsts_cache_line<B>(cache: const http::HstsCache&, entry: const http::HstsEntry&, out: B&) -> bool {
    let host = http::hsts_entry_host(cache, entry);
    guard is_valid_hsts_hostname(host) else { return false; }
    var line_buf: u8[..320] = [];
    guard line_buf.try_append(host) && line_buf.try_push('\t') else { return false; }
    entry.expiry_epoch_sec.format_i64_dec(line_buf);
    let sub_b: u8 = if entry.include_subdomains { '1' } else { '0' };
    let pre_b: u8 = if entry.is_preload { '1' } else { '0' };
    guard line_buf.try_push('\t') &&
          line_buf.try_push(sub_b) &&
          line_buf.try_push('\t') &&
          line_buf.try_push(pre_b) &&
          line_buf.try_push('\n') else {
        return false;
    }
    return out.try_append(line_buf[..]);
}

// Parses a single serialized HSTS cache line (`host\texpiry\tinclude_subdomains\tpreload`).
//
// Example:
//   line = "example.com\t1700003600\t1\t0"
//   returns: entry with expiry_epoch_sec=1700003600, ok=true, out_host="example.com"
fn parse_hsts_cache_line(
    line:     const u8[:],
    now_sec:  i64,
    out_host: u8[..256]&,
) -> http::HstsEntry, bool {
    var entry = http::HstsEntry { .. };
    out_host.clear();
    let trimmed = line.trim_bytes(" \t\r\n");
    guard trimmed.len > 0 && trimmed[0] != '#' else { return entry, false; }

    var tok = goose_core::make_byte_tokenizer(trimmed, '\t');
    let host_part, ok_h = tok.token_next();
    let exp_part, ok_e = tok.token_next();
    let sub_part, ok_s = tok.token_next();
    let pre_part, ok_p = tok.token_next();
    guard ok_h && ok_e && ok_s else { return entry, false; }

    let clean = host_part.trim_end_byte('.');
    guard is_valid_hsts_hostname(clean) else { return entry, false; }

    let expiry, exp_ok = exp_part.parse_i64_dec();
    guard exp_ok && expiry >= now_sec else { return entry, false; }

    guard out_host.try_set(clean) else { return entry, false; }
    entry.expiry_epoch_sec = expiry;
    entry.include_subdomains = (sub_part == "1" || sub_part.eq_ascii_fold("true"));
    entry.is_preload = ok_p && (pre_part == "1" || pre_part.eq_ascii_fold("true"));
    entry.valid = true;
    return entry, true;
}

fn upsert_hsts_entry(
    cache:   http::HstsCache&,
    host:    const u8[:],
    meta:    const http::HstsEntry&,
    now_sec: i64,
) {
    let existing_idx = find_hsts_entry_index(cache, host);
    if existing_idx >= 0 && existing_idx < cache.entries.len {
        cache.entries[existing_idx].expiry_epoch_sec = meta.expiry_epoch_sec;
        cache.entries[existing_idx].include_subdomains = meta.include_subdomains;
        cache.entries[existing_idx].is_preload = meta.is_preload;
    } else {
        store_hsts_entry(cache, host, meta, now_sec);
    }
}

fn find_authority_end(url: const u8[:]) -> i64 {
    for i in 7..url.len {
        let b = url[i];
        if b == '/' || b == '\\' || b == '?' || b == '#' {
            return i;
        }
    }
    return url.len;
}

// Extracts `(host, port)` from a bracketed IPv6 host-port slice.
//
// Example:
//   host_port = "[2001:db8::1]:8080"
//   returns: host = "[2001:db8::1]", port = "8080", ok = true
fn split_ipv6_host_port(host_port: const u8[:]) -> const u8[:], const u8[:], bool {
    let close_idx = host_port.index_of_byte(']');
    guard close_idx > 1 && close_idx < host_port.len else { return "", "", false; }
    let after = close_idx + 1;
    let host = host_port[..after];
    if after == host_port.len {
        return host, "", true;
    }
    let port, has_colon = host_port[after..].strip_prefix(":");
    guard has_colon else { return "", "", false; }
    return host, port, true;
}

// Extracts `(userinfo, host, port)` from an authority slice, handling `userinfo@` and IPv6 `[...]` brackets.
//
// Example:
//   auth = "user:pass@example.com:8080"
//   returns: userinfo = "user:pass@", host = "example.com", port = "8080", ok = true
fn split_authority_components(auth: const u8[:]) -> const u8[:], const u8[:], const u8[:], bool {
    guard auth.len > 0 else { return "", "", "", false; }
    let at_idx = auth.last_index_of_byte('@');
    var userinfo = auth[..0];
    var host_port = auth;
    if at_idx >= 0 && at_idx < auth.len {
        let split_at = at_idx + 1;
        userinfo = auth[..split_at];
        host_port = auth[split_at..];
    }
    guard host_port.len > 0 else { return "", "", "", false; }

    if host_port[0] == '[' {
        let host, port, ok = split_ipv6_host_port(host_port);
        return userinfo, host, port, ok;
    }

    let host, port, _ = host_port.split_once_byte(':');
    guard host.len > 0 else { return "", "", "", false; }
    return userinfo, host, port, true;
}

// ---- http/novarysearch.goose internal helpers ----

fn record_nvs_dict_key(seen_keys: u8[..64][..64]&, key: const u8[..64]&) -> bool {
    for &existing in seen_keys {
        if existing[..] == key[..] {
            return true;
        }
    }
    return seen_keys.try_push(key);
}

inline fn append_nvs_string_item(
    bare:        const http::SfvBareItem&,
    out_strings: u8[..64][..16]&,
    all_strings: bool&,
) {
    guard all_strings && bare.kind == http::SfvType.String else {
        all_strings = false;
        return;
    }
    var decoded: u8[..128] = [];
    var name:    u8[..64]  = [];
    if !decode_nvs_query_key(bare.text[..], decoded) || !name.try_set(decoded[..]) ||
        !out_strings.try_push(name) {
        all_strings = false;
    }
}

// Parses an RFC 9651 inner list of string items without allocating a full SfvMember frame.
// Leaves `cursor` and `out_strings` unchanged on syntax error.
//
// Example:
//   raw = "(\"utm_source\" \"fbclid\");p=1", cursor = 0
//   returns: ok = true, cursor = 27, out_strings = ["utm_source", "fbclid"], all_strings = true
// Defense(nvs-inner-list-sfv): Parses inner-list members with parse_sfv_bare_item instead of raw
// ')' scanning so parentheses and escaped quotes inside strings stay intact.
fn parse_nvs_inner_list(
    raw:         const u8[:],
    cursor:      i64&,
    out_strings: u8[..64][..16]&,
    all_strings: bool&,
) -> bool {
    let saved_cursor = cursor;
    out_strings.clear();
    all_strings = true;
    var committed = false;
    defer if !committed {
        cursor = saved_cursor;
        out_strings.clear();
    };

    guard cursor >= 0 && cursor < raw.len else { return false; }
    cursor += 1; // skip '('
    var closed = false;
    var item_count: i64 = 0;
    let raw_len = raw.len;
    while cursor >= 0 && cursor < raw_len {
        let sp_pos = sf_skip_sp(raw, cursor);
        cursor = sp_pos;
        guard sp_pos >= 0 && sp_pos < raw.len else { return false; }
        if raw[sp_pos] == ')' {
            cursor = sp_pos + 1;
            closed = true;
            break;
        }
        item_count += 1;
        guard item_count <= 32 else { return false; }
        var bare = http::SfvBareItem { .. };
        guard parse_sfv_bare_item(raw, cursor, bare) && skip_sfv_parameters(raw, cursor) else { return false; }
        append_nvs_string_item(bare, out_strings, all_strings);
        let cur = cursor;
        guard cur >= 0 && cur < raw.len else { return false; }
        let sep_ch = raw[cur];
        guard sep_ch == ' ' || sep_ch == ')' else { return false; }
    }
    guard closed && skip_sfv_parameters(raw, cursor) else { return false; }
    committed = true;
    return true;
}

fn apply_nvs_inner_list_entry(
    state:       http::NvsDictParseState&,
    key:         const u8[:],
    list_vals:   const u8[..64][..16]&,
    all_strings: bool,
) {
    if key == "params" {
        state.params_type_ok = all_strings;
        if all_strings {
            state.nvs.params = list_vals;
            state.nvs.ignore_all_params = false;
        }
        return;
    }
    if key == "except" {
        state.has_except = true;
        state.except_type_ok = all_strings;
        if all_strings {
            state.nvs.except_params = list_vals;
        }
        return;
    }
    if key == "key-order" {
        state.key_order_type_ok = false;
    }
}

fn apply_nvs_bare_entry(state: http::NvsDictParseState&, key: const u8[:], bare: const http::SfvBareItem&) {
    if key == "params" {
        state.params_type_ok = (bare.kind == http::SfvType.Boolean);
        if state.params_type_ok {
            state.nvs.ignore_all_params = bare.bool_val;
            state.nvs.params.clear();
        }
        return;
    }
    if key == "except" {
        state.has_except = true;
        state.except_type_ok = false;
        return;
    }
    if key == "key-order" {
        state.key_order_type_ok = (bare.kind == http::SfvType.Boolean);
        if state.key_order_type_ok {
            state.nvs.key_order_matters = !bare.bool_val;
        }
    }
}

// Parses one RFC 9651 dictionary member for No-Vary-Search and updates `state`.
// Leaves `cursor` unchanged on syntax error.
//
// Example:
//   raw = "params=(\"a\"), key-order", cursor = 0
//   returns: ok = true, cursor = 12 (points to ',')
fn parse_nvs_dict_member(raw: const u8[:], cursor: i64&, state: http::NvsDictParseState&) -> bool {
    let saved_cursor = cursor;
    var committed = false;
    defer if !committed { cursor = saved_cursor; };

    var key: u8[..64] = [];
    guard http::parse_sfv_key(raw, cursor, key) && record_nvs_dict_key(state.seen_keys, key) else { return false; }

    let cur = cursor;
    var has_eq = false;
    if cur >= 0 && cur < raw.len {
        has_eq = raw[cur] == '=';
    }
    if !has_eq {
        guard skip_sfv_parameters(raw, cursor) else { return false; }
        let true_item = http::SfvBareItem { kind: http::SfvType.Boolean, bool_val: true, .. };
        apply_nvs_bare_entry(state, key[..], true_item);
        committed = true;
        return true;
    }

    let val_pos = cur + 1;
    cursor = val_pos;
    guard val_pos >= 0 && val_pos < raw.len else { return false; }
    if raw[val_pos] == '(' {
        var list_vals: u8[..64][..16] = [];
        var all_strings = false;
        guard parse_nvs_inner_list(raw, cursor, list_vals, all_strings) else { return false; }
        apply_nvs_inner_list_entry(state, key[..], list_vals, all_strings);
        committed = true;
        return true;
    }
    var bare = http::SfvBareItem { .. };
    guard parse_sfv_bare_item(raw, cursor, bare) && skip_sfv_parameters(raw, cursor) else { return false; }
    apply_nvs_bare_entry(state, key[..], bare);
    committed = true;
    return true;
}

fn bytes_less_than(a: const u8[:], b: const u8[:]) -> bool {
    let min_len = min(a.len, b.len);
    for i in min_len {
        if a[i] < b[i] { return true; }
        if a[i] > b[i] { return false; }
    }
    return a.len < b.len;
}

// Parses a single key=value query string parameter.
//
// Example:
//   pair = "key=value"
//   returns: true, p.key="key", p.val="value"
fn parse_single_query_param(pair: const u8[:], p: http::QueryParam&) -> bool {
    let k, v, has_eq = pair.split_once_byte('=');
    guard p.key.try_append(k) else { return false; }
    if has_eq {
        guard p.val.try_append(v) else { return false; }
    }
    return true;
}

fn try_decode_nvs_pct_octet(raw: const u8[:], i: i64) -> u8, i64 {
    guard i >= 0 && i < raw.len else { return '%', i; }
    let next = i + 1;
    let hex_end = i + 3;
    guard hex_end <= raw.len else { return '%', next; }
    let hval, ok_h = raw[next..hex_end].parse_u8_hex();
    guard ok_h else { return '%', next; }
    return hval, hex_end;
}

// Decodes URL-encoded query parameter key bytes ('+' as space and '%HH' hex octets).
//
// Example:
//   raw = "%75tm+source", out = []
//   returns: true, out = "utm source"
fn decode_nvs_query_key(raw: const u8[:], out: u8[..128]&) -> bool {
    out.clear();
    var i: i64 = 0;
    let raw_len = raw.len;
    while i >= 0 && i < raw_len {
        guard i < raw.len else { break; }
        let b = raw[i];
        var dec:  u8  = 0;
        var next: i64 = i + 1;
        if b == '+' {
            dec = ' ';
        } else if b == '%' {
            let pct_b, pct_next = try_decode_nvs_pct_octet(raw, i);
            dec = pct_b;
            next = pct_next;
        } else {
            dec = b;
        }
        guard out.try_push(dec) else {
            out.clear();
            return false;
        }
        i = next;
    }
    return true;
}

// Parses query string and applies No-Vary-Search filtering rules.
//
// Example:
//   raw_query = "?a=1&b=2", nvs ignores "a"
//   returns: true, params contains only "b=2"
// Defense(nvs-sfv-and-filter-order): Filters ignored query keys before parsing 256 B values,
// enforces except/params dependency and boolean params, and unescapes SFV strings.
fn parse_and_filter_query_params(
    raw_query: const u8[:],
    nvs:       const http::NoVarySearch&,
    params:    http::QueryParam[..128]&,
) -> bool {
    params.clear();
    var committed = false;
    defer if !committed { params.clear(); };
    let trimmed, _ = raw_query.strip_prefix("?");
    var tok = goose_core::make_byte_tokenizer(trimmed, '&');

    loop {
        let pair, ok = tok.token_next();
        guard ok else { break; }
        if pair.len == 0 { continue; }

        let k_raw, _, _ = pair.split_once_byte('=');
        var k_dec: u8[..128] = [];
        let has_dec = decode_nvs_query_key(k_raw, k_dec);
        let key_view = if has_dec { k_dec[..] } else { k_raw };
        if http::is_param_ignored(nvs, key_view) {
            continue;
        }

        var p = http::QueryParam { .. };
        guard parse_single_query_param(pair, p) && params.try_push(p) else { return false; }
    }
    committed = true;
    return true;
}

fn serialize_normalized_query<B>(params: const http::QueryParam[:], out: B&) -> bool {
    var committed = false;
    defer if !committed { out.clear(); };
    for &p, i in params {
        if i > 0 {
            guard out.try_push('&') else { return false; }
        }
        guard out.try_append(p.key[..]) else { return false; }
        if p.val.len > 0 {
            guard out.try_push('=') && out.try_append(p.val[..]) else { return false; }
        }
    }
    committed = true;
    return true;
}

fn try_normalize_query_for_cache<B>(raw_query: const u8[:], nvs: const http::NoVarySearch&, out: B&) -> bool {
    out.clear();
    var params: http::QueryParam[..128] = [];
    guard parse_and_filter_query_params(raw_query, nvs, params) else { return false; }

    // If key-order does not matter, sort parameters alphabetically by key
    if !nvs.key_order_matters && params.len > 1 {
        sort(params) { a, b => bytes_less_than(a.key[..], b.key[..]) };
    }

    return serialize_normalized_query(params[..], out);
}

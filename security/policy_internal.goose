// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === CORS & SSRF Policy Internal Helpers ===
//
// Module map:
//   CORS helpers -> match_cors_wildcard_host / validate_cors_token_list / merge_response_vary_tokens
//   header scan  -> find_unique_cors_header[_spill] / apply_cors_preflight_headers
//   IP/DNS SSRF  -> parse_flexible_ipv4 / is_private_ipv4 / is_{private,cloud_metadata}_*_ipv6_*
//
// Usage:
//   let ok = security_internal::is_valid_cors_token("content-type");
//   let parsed = security_internal::parse_flexible_ipv4("127.0.0.1", octets);

// Internal helpers for CORS origin/header policy and SSRF IP/domain validation.
namespace wing_security_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .cors;
import rfc.http;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace security = wing_security;

// ---- CORS internal helpers -------------------------------------------------

// Validates characters in a CORS subdomain label sequence (RFC 1035 / WHATWG Fetch §3.2).
//
// Example:
//   sub = "stage.app"
//   returns: true
inline fn validate_cors_subdomain(sub: const u8[:]) -> bool {
    var prev_dot = false;
    let last_idx = goose_core::sub_sat_i64(sub.len, 1);
    for i in sub.len {
        let b = sub[i];
        if b == '.' {
            if prev_dot || i == 0 || i == last_idx { return false; }
            prev_dot = true;
        } else if b == '-' {
            if prev_dot || i == 0 || i == last_idx { return false; }
            let next_idx = i + 1;
            if next_idx < sub.len && sub[next_idx] == '.' { return false; }
            prev_dot = false;
        } else if goose_core::is_ascii_alphanumeric(b) {
            prev_dot = false;
        } else {
            return false;
        }
    }
    return true;
}

// Verifies whether candidate host matches wildcard domain suffix "*.domain.tld".
//
// Example:
//   cand_rest = "api.example.com", pat_rest = "*.example.com"
//   returns: true
inline fn match_cors_wildcard_host(cand_rest: const u8[:], pat_rest: const u8[:]) -> bool {
    guard pat_rest.len >= 2 && pat_rest.starts_with_fold("*.") else { return false; }
    let domain_suffix = pat_rest[2..];
    guard domain_suffix.contains_byte('.') else { return false; }
    guard cand_rest.len > domain_suffix.len && cand_rest.ends_with_fold(domain_suffix) else { return false; }
    let prefix_len = goose_core::sub_sat_i64(cand_rest.len, domain_suffix.len);
    let dot_idx = goose_core::sub_sat_i64(prefix_len, 1);
    guard dot_idx > 0 && dot_idx < cand_rest.len && cand_rest[dot_idx] == '.' else { return false; }

    let sub = cand_rest[..dot_idx];
    return validate_cors_subdomain(sub);
}

fn has_wildcard_origin(policy: const security::CorsPolicy&) -> bool {
    guard policy.allowed_origins.len > 0 else { return false; }
    for &orig in policy.allowed_origins {
        if orig[..].trim_lws() == "*" {
            return true;
        }
    }
    return false;
}

inline fn is_valid_cors_token(tok: const u8[:]) -> bool {
    guard tok.len > 0 else { return false; }
    for b in tok {
        guard goose_core::is_tchar(b) else { return false; }
    }
    return true;
}

inline fn validate_cors_token_list(list: const u8[:], allow_wildcard: bool) -> bool {
    guard list.trim_lws().len > 0 else { return true; }
    var tok_iter = goose_core::make_byte_tokenizer(list, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let trimmed = item.trim_lws();
        if trimmed == "*" {
            guard allow_wildcard else { return false; }
            continue;
        }
        guard !trimmed.contains_byte('*') && is_valid_cors_token(trimmed) else { return false; }
    }
    return true;
}

inline fn header_list_has_token(
    header_val:     const u8[:],
    token:          const u8[:],
    allow_wildcard: bool = true,
) -> bool {
    var tok_iter = goose_core::make_byte_tokenizer(header_val, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let trimmed = item.trim_lws();
        if (allow_wildcard && trimmed == "*") || trimmed.eq_ascii_fold(token) {
            return true;
        }
    }
    return false;
}

inline fn headers_vary_has_token<H>(headers: const H&, token: const u8[:]) -> bool {
    for &e in headers.entries {
        guard headers.entry_name(e).eq_ascii_fold(rfc::HEADER_VARY) else { continue; }
        if header_list_has_token(headers.entry_value(e), token) {
            return true;
        }
    }
    return false;
}

inline fn headers_vary_has_all_tokens<H>(headers: const H&, required_list: const u8[:]) -> bool {
    var tok_iter = goose_core::make_byte_tokenizer(required_list, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let tok = item.trim_lws();
        if tok.len > 0 && !headers_vary_has_token(headers, tok) {
            return false;
        }
    }
    return true;
}

inline fn append_missing_vary_tokens<H>(
    headers:       const H&,
    required_list: const u8[:],
    merged:        u8[..2048]&,
) -> bool {
    var tok_iter = goose_core::make_byte_tokenizer(required_list, ',');
    loop {
        let item, ok = goose_core::token_next(tok_iter);
        guard ok else { break; }
        let tok = item.trim_lws();
        if tok.len == 0 || headers_vary_has_token(headers, tok) {
            continue;
        }
        if merged.len > 0 && !merged.try_append(", ") {
            return false;
        }
        guard merged.try_append(tok) else { return false; }
    }
    return true;
}

// Merges `required_list` tokens across all existing `Vary` header lines (RFC 9110 Section 12.5.5).
// Falls back to `Vary: *` if combined `Vary` value exceeds 2048 bytes.
fn merge_response_vary_tokens<H>(headers: H&, required_list: const u8[:]) {
    if headers_vary_has_all_tokens(headers, required_list) {
        return;
    }
    var merged: u8[..2048] = [];
    for &e in headers.entries {
        guard headers.entry_name(e).eq_ascii_fold(rfc::HEADER_VARY) else { continue; }
        let val = headers.entry_value(e).trim_lws();
        guard val.len > 0 else { continue; }
        if merged.len > 0 && !merged.try_append(", ") {
            headers.set_header(rfc::HEADER_VARY, "*");
            return;
        }
        if !merged.try_append(val) {
            headers.set_header(rfc::HEADER_VARY, "*");
            return;
        }
    }
    if !append_missing_vary_tokens(headers, required_list, merged) {
        headers.set_header(rfc::HEADER_VARY, "*");
        return;
    }
    headers.set_header(rfc::HEADER_VARY, merged[..]);
}

fn apply_cors_preflight_headers<Res>(policy: const security::CorsPolicy&, res: Res&) {
    if policy.allowed_methods.len > 0 {
        res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_ALLOW_METHODS, policy.allowed_methods[..]);
    }
    if policy.allowed_headers.len > 0 {
        res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_ALLOW_HEADERS, policy.allowed_headers[..]);
    }
    if policy.max_age_sec > 0 {
        var age_str: u8[..32] = [];
        policy.max_age_sec.format_i64_dec(age_str);
        res.headers.set_header(rfc::HEADER_ACCESS_CONTROL_MAX_AGE, age_str[..]);
    }
    res.status_code = rfc::STATUS_NO_CONTENT;
}

fn find_unique_cors_header<H>(headers: const H&, target_name: const u8[:]) -> const u8[:], bool {
    guard headers.has_header(target_name) else { return headers.raw_buf[..0], true; }
    var val = headers.raw_buf[..0];
    var seen = false;
    for &e in headers.entries {
        guard headers.entry_name(e).eq_ascii_fold(target_name) else { continue; }
        guard !seen else { return headers.raw_buf[..0], false; }
        val = headers.entry_value(e).trim_lws();
        seen = true;
    }
    return val, true;
}

fn find_unique_cors_header_spill<H, A>(
    headers:     const H&,
    arena:       const A&,
    target_name: const u8[:],
) -> const u8[:], bool {
    var val = headers.raw_buf[..0];
    var seen = false;
    for i in headers.header_count_spill(arena) {
        let e, ok = headers.header_entry_at_spill(arena, i);
        guard ok && headers.entry_name_spill(arena, e).eq_ascii_fold(target_name) else { continue; }
        guard !seen else { return headers.raw_buf[..0], false; }
        val = headers.entry_value_spill(arena, e).trim_lws();
        seen = true;
    }
    return val, true;
}

// ---- SSRF IP & domain validation internal helpers --------------------------

enum MetadataIpMatch {
    NotMatched,
    Allowed,
    Blocked,
}

// Defense(cgnat-bounds): Matches 100.64.0.0/10 with 64 <= octet1 <= 127; wider masks block public
// 100.60/14 or miss 100.108/15 and 100.118/15.
fn is_private_ipv4_octets(octet0: i32, octet1: i32) -> bool {
    if octet0 == 0 { return true; }                                      // 0.0.0.0/8
    if octet0 == 10 { return true; }                                     // 10.0.0.0/8
    if octet0 == 127 { return true; }                                    // 127.0.0.0/8 Loopback
    if octet0 == 169 && octet1 == 254 { return true; }                   // 169.254.0.0/16 Link-Local / Cloud Metadata
    if octet0 == 172 && (octet1 >= 16 && octet1 <= 31) { return true; }  // 172.16.0.0/12
    if octet0 == 192 && octet1 == 168 { return true; }                   // 192.168.0.0/16
    // 198.18.0.0/15 Benchmarking (RFC 2544 / RFC 6890)
    if octet0 == 198 && (octet1 == 18 || octet1 == 19) { return true; }
    if octet0 == 100 && (octet1 >= 64 && octet1 <= 127) { return true; } // 100.64.0.0/10 CGNAT
    if octet0 >= 224 { return true; }                                    // 224.0.0.0/4 Multicast & Reserved
    return false;
}

fn is_private_ipv4_4octets(octet0: i32, octet1: i32, octet2: i32, octet3: i32) -> bool {
    if is_private_ipv4_octets(octet0, octet1) { return true; }
    if octet0 == 192 && octet1 == 0 && octet2 == 0 { return true; }    // 192.0.0.0/24 (RFC 6890 §2.1)
    if octet0 == 192 && octet1 == 0 && octet2 == 2 { return true; }    // 192.0.2.0/24 TEST-NET-1 (RFC 5737)
    if octet0 == 192 && octet1 == 88 && octet2 == 99 { return true; }  // 192.88.99.0/24 6to4 Relay Anycast (RFC 7526)
    if octet0 == 198 && octet1 == 51 && octet2 == 100 { return true; } // 198.51.100.0/24 TEST-NET-2 (RFC 5737)
    if octet0 == 203 && octet1 == 0 && octet2 == 113 { return true; }  // 203.0.113.0/24 TEST-NET-3 (RFC 5737)
    return false;
}

// Parses an IPv4 octet/part in decimal, octal (leading 0), or hex (0x prefix).
//
// Example:
//   part = "0x7f"
//   returns: val = 127, ok = true
fn parse_ipv4_part(part: const u8[:]) -> u64, bool {
    guard part.len > 0 else { return 0, false; }
    let is_hex = part.starts_with_fold("0x");
    let is_oct = !is_hex && part.len >= 2 && part[0] == '0';
    guard !is_hex || part.len > 2 else { return 0, false; }
    let base: u64 = if is_hex { 16 } else if is_oct { 8 } else { 10 };
    let digits = if is_hex && part.len > 2 {
        part[2..]
    } else if is_oct && part.len >= 2 {
        part[1..]
    } else {
        part
    };

    var val = 0 as u64;
    for b in digits {
        let hex = goose_core::hex_digit_to_val(b);
        guard hex >= 0 else { return 0, false; }
        let digit = hex as u64;
        guard digit < base else { return 0, false; }
        val = val * base + digit;
        guard val <= 0xFFFFFFFF else { return 0, false; }
    }
    return val, true;
}

inline fn pack_flexible_ipv4_octets(nums: const u64[4]&, n: i64, octets: u8[4]&) -> bool {
    var ip_u32 = 0 as u64;
    if n == 1 {
        guard nums[0] <= 0xFFFFFFFF else { return false; }
        ip_u32 = nums[0];
    } else if n == 2 {
        guard nums[0] <= 0xFF && nums[1] <= 0xFFFFFF else { return false; }
        ip_u32 = (nums[0] << 24) | nums[1];
    } else if n == 3 {
        guard nums[0] <= 0xFF && nums[1] <= 0xFF && nums[2] <= 0xFFFF else { return false; }
        ip_u32 = (nums[0] << 24) | (nums[1] << 16) | nums[2];
    } else if n == 4 {
        guard nums[0] <= 0xFF && nums[1] <= 0xFF && nums[2] <= 0xFF && nums[3] <= 0xFF else { return false; }
        ip_u32 = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3];
    } else {
        return false;
    }
    octets[0] = ((ip_u32 >> 24) & 0xFF) as u8;
    octets[1] = ((ip_u32 >> 16) & 0xFF) as u8;
    octets[2] = ((ip_u32 >> 8) & 0xFF) as u8;
    octets[3] = (ip_u32 & 0xFF) as u8;
    return true;
}

// Parses IPv4 addresses in standard dotted-decimal, octal, hex, dword, or
// shorthand notation into 4 canonical octets.
//
// Example:
//   clean_ip = "127.0.0.1"
//   returns: ok = true, octets = [127, 0, 0, 1]
fn parse_flexible_ipv4(clean_ip: const u8[:], octets: u8[4]&) -> bool {
    guard clean_ip.len > 0 && clean_ip[0] != '.' && clean_ip[clean_ip.len - 1] != '.' else {
        return false;
    }
    var nums:  u64[4] = [0, 0, 0, 0];
    var count: i64    = 0;
    var tok = goose_core::make_byte_tokenizer(clean_ip, '.');
    loop {
        let part, has_tok = goose_core::token_next(tok);
        guard has_tok else { break; }
        guard part.len > 0 && count >= 0 && count < 4 else { return false; }
        let val, ok = parse_ipv4_part(part);
        guard ok else { return false; }
        nums[count] = val;
        count++;
    }
    return pack_flexible_ipv4_octets(nums, count, octets);
}

fn is_private_ipv4(clean_ip: const u8[:]) -> bool {
    var octets: u8[4] = [0, 0, 0, 0];
    guard parse_flexible_ipv4(clean_ip, octets) else { return false; }
    return is_private_ipv4_4octets(octets[0], octets[1], octets[2], octets[3]);
}

// Parses a 1..4 digit hexadecimal IPv6 segment into a 16-bit integer.
//
// Example:
//   s = "1f90"
//   returns: 8080, ok = true
fn parse_ssrf_hex_u16(s: const u8[:]) -> u16, bool {
    guard s.len > 0 && s.len <= 4 else { return 0, false; }
    var val: u32 = 0;
    for b in s {
        let h = goose_core::hex_digit_to_val(b);
        guard h >= 0 else { return 0, false; }
        val = (val << 4) | (h as u32);
    }
    return val as u16, true;
}

fn is_private_ipv4_mapped_hex(suffix: const u8[:]) -> bool {
    let part1, part2, has_colon = suffix.split_once_byte(':');
    if !has_colon {
        let val_low, ok_low = parse_ssrf_hex_u16(suffix);
        guard ok_low else { return false; }
        let o2 = ((val_low >> 8) & 0xFF) as i32;
        let o3 = (val_low & 0xFF) as i32;
        return is_private_ipv4_4octets(0, 0, o2, o3);
    }
    guard part1.len > 0 && part2.len > 0 && !part2.contains_byte(':') else { return false; }

    let val1, ok1 = parse_ssrf_hex_u16(part1);
    let val2, ok2 = parse_ssrf_hex_u16(part2);
    guard ok1 && ok2 else { return false; }

    return is_private_ipv4_4octets(
        (val1 >> 8) & 0xFF,
        val1 & 0xFF,
        (val2 >> 8) & 0xFF,
        val2 & 0xFF,
    );
}

fn is_private_6to4_prefix(eff_ip: const u8[:]) -> bool {
    guard eff_ip.len >= 5 && goose_core::starts_with(eff_ip, "2002:") else { return false; }
    let rem = eff_ip[5..];
    let seg1, rem2, has_col = rem.split_once_byte(':');
    let p1 = if has_col { seg1 } else { rem };
    guard p1.len > 0 else { return true; }
    let hex_val1, ok1 = parse_ssrf_hex_u16(p1);
    guard ok1 else { return true; }
    let o0 = ((hex_val1 >> 8) & 0xFF) as i32;
    let o1 = (hex_val1 & 0xFF) as i32;
    if is_private_ipv4_octets(o0, o1) {
        return true;
    }
    guard has_col && rem2.len > 0 else { return false; }
    var o2: i32 = 0;
    if rem2[0] != ':' {
        let seg2, _, has_col2 = rem2.split_once_byte(':');
        let p2 = if has_col2 { seg2 } else { rem2 };
        guard p2.len > 0 else { return true; }
        let hex_val2, ok2 = parse_ssrf_hex_u16(p2);
        guard ok2 else { return true; }
        o2 = (hex_val2 >> 8) & 0xFF;
    }
    return (o0 == 192 && o1 == 0 && (o2 == 0 || o2 == 2)) ||
        (o0 == 198 && o1 == 51 && o2 == 100) ||
        (o0 == 203 && o1 == 0 && o2 == 113) ||
        (o0 == 192 && o1 == 88 && o2 == 99);
}

inline fn ipv6_octs_all_zero(slice: const u8[:]) -> bool {
    for b in slice {
        if b != 0 { return false; }
    }
    return true;
}

inline fn is_ipv4_mapped_octs(octs: const u8[16]&) -> bool {
    return ipv6_octs_all_zero(octs[..10]) && octs[10] == 0xFF && octs[11] == 0xFF;
}

inline fn is_siit_translated_octs(octs: const u8[16]&) -> bool {
    return ipv6_octs_all_zero(octs[..8]) && octs[8] == 0xFF && octs[9] == 0xFF &&
        octs[10] == 0 && octs[11] == 0;
}

// Checks parsed 16-octet IPv6 address against reserved, private, loopback, ULA, link-local,
// multicast, NAT64, SIIT, 2001::/23, 2001:db8::/32, and 6to4 private-v4 ranges.
fn is_private_or_reserved_ipv6_octets(octs: const u8[16]&) -> bool {
    if is_ipv4_mapped_octs(octs) {
        return is_private_ipv4_4octets(octs[12], octs[13], octs[14], octs[15]);
    }
    if is_siit_translated_octs(octs) || ipv6_octs_all_zero(octs[..12]) {
        return true;
    }
    let b0 = octs[0];
    let b1 = octs[1];
    // fc00::/7 (ULA), fe80::/10 (Link-Local), fec0::/10 (Site-Local), ff00::/8 (Multicast)
    if (b0 & 0xFE) == 0xFC || (b0 == 0xFE && b1 >= 0x80) || b0 == 0xFF {
        return true;
    }
    // 100::/64 (Discard-Only RFC 6666)
    if b0 == 0x01 && b1 == 0x00 && ipv6_octs_all_zero(octs[2..8]) {
        return true;
    }
    // 64:ff9b:1::/48 and 64:ff9b::/96 (NAT64 RFC 6052 / RFC 8215)
    if b0 == 0x00 && b1 == 0x64 && octs[2] == 0xFF && octs[3] == 0x9B {
        if octs[4] == 0x00 && octs[5] == 0x01 { return true; }
        if ipv6_octs_all_zero(octs[4..12]) {
            return is_private_ipv4_4octets(octs[12], octs[13], octs[14], octs[15]);
        }
    }
    // 2001::/23 (RFC 6890 / Teredo / Benchmarking / ORCHIDv2) and 2001:db8::/32 (Docs)
    if b0 == 0x20 && b1 == 0x01 && ((octs[2] & 0xFE) == 0x00 || (octs[2] == 0x0D && octs[3] == 0xB8)) {
        return true;
    }
    // 2002::/16 (6to4): inspect embedded IPv4 address in octets 2..5
    if b0 == 0x20 && b1 == 0x02 {
        return is_private_ipv4_4octets(octs[2], octs[3], octs[4], octs[5]);
    }
    return false;
}

// Strips `::ffff:` or `0:0:0:0:0:ffff:` IPv4-mapped IPv6 prefix.
//
// Example:
//   eff_ip = "::ffff:127.0.0.1"
//   returns: "127.0.0.1", true
fn strip_ipv4_mapped_prefix(eff_ip: const u8[:]) -> const u8[:], bool {
    if eff_ip.len >= 7 && goose_core::starts_with(eff_ip, "::ffff:") {
        return eff_ip[7..], true;
    }
    if eff_ip.len >= 15 && goose_core::starts_with(eff_ip, "0:0:0:0:0:ffff:") {
        return eff_ip[15..], true;
    }
    return eff_ip[..0], false;
}

fn is_private_or_reserved_ipv6_fallback(eff_ip: const u8[:]) -> bool {
    let raw_suffix, is_mapped = strip_ipv4_mapped_prefix(eff_ip);
    if is_mapped {
        if goose_core::starts_with(raw_suffix, "0:") {
            return true;
        }
        return is_private_ipv4(raw_suffix) || is_private_ipv4_mapped_hex(raw_suffix);
    }
    if eff_ip.contains_byte('.') {
        let last_colon = eff_ip.last_index_of_byte(':');
        let next_col = goose_core::add_sat_i64(last_colon, 1);
        if last_colon >= 0 && next_col >= 0 && next_col < eff_ip.len && is_private_ipv4(eff_ip[next_col..]) {
            return true;
        }
    }
    if eff_ip.len >= 2 && goose_core::starts_with(eff_ip, "::") && !goose_core::starts_with(eff_ip, "::ffff:") {
        let suffix = eff_ip[2..];
        return is_private_ipv4(suffix) || is_private_ipv4_mapped_hex(suffix);
    }
    if goose_core::starts_with(eff_ip, "64:ff9b:1:") || eff_ip == "64:ff9b:1::" {
        return true;
    }
    if eff_ip.len >= 9 && goose_core::starts_with(eff_ip, "64:ff9b::") {
        let suffix = eff_ip[9..];
        if suffix.len == 0 { return true; }
        return is_private_ipv4(suffix) || is_private_ipv4_mapped_hex(suffix);
    }
    return is_private_6to4_prefix(eff_ip);
}

inline fn is_forbidden_ipv6(host: const u8[:]) -> bool {
    let clean = strip_ssrf_ip_brackets_and_zone(host.trim_end_byte('.')).trim_end_byte('.');
    guard clean.len > 0 && clean.contains_byte(':') else { return false; }
    var lower_buf: u8[..256] = [];
    let norm, ok_norm = normalize_ssrf_ip_chars(clean, lower_buf);
    guard ok_norm else { return true; }
    let octs, ok_v6 = url::parse_ipv6_octets(norm);
    if ok_v6 {
        return is_private_or_reserved_ipv6_octets(octs);
    }
    return is_private_or_reserved_ipv6_fallback(norm);
}

inline fn is_all_digits_or_dots(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    for b in host {
        if b != '.' && !goose_core::is_ascii_digit(b) {
            return false;
        }
    }
    return true;
}

inline fn is_ipv4_numeric_or_hex_segment(seg: const u8[:]) -> bool {
    if seg.len >= 2 && seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X') {
        guard seg.len > 2 else { return false; }
        for b in seg[2..] {
            guard goose_core::is_ascii_hexdigit(b) else { return false; }
        }
        return true;
    }
    guard seg.len > 0 else { return false; }
    for b in seg {
        guard goose_core::is_ascii_digit(b) else { return false; }
    }
    return true;
}

inline fn has_hex_prefix(host: const u8[:]) -> bool {
    let trimmed = host.trim_end_byte('.');
    guard trimmed.len >= 3 else { return false; }
    var saw_hex = false;
    var seg_count: i64 = 0;
    var tok = goose_core::make_byte_tokenizer(trimmed, '.');
    loop {
        let seg, ok = goose_core::token_next(tok);
        guard ok else { break; }
        guard seg_count < 4 && is_ipv4_numeric_or_hex_segment(seg) else { return false; }
        seg_count++;
        if seg.len >= 2 && seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X') {
            saw_hex = true;
        }
    }
    return saw_hex && seg_count >= 1;
}

inline fn is_invalid_ipv4_octet_state(octet_len: i64, first_zero: bool, octet_val: i64) -> bool {
    return octet_len == 0 || (octet_len > 1 && first_zero) || octet_len > 3 || octet_val > 255;
}

inline fn is_forbidden_internal_domain(host: const u8[:]) -> bool {
    let h = host.trim_end_byte('.');
    if h.eq_ascii_fold("localhost") || h.eq_ascii_fold("metadata.google.internal") ||
        h.eq_ascii_fold("metadata.goog") || h.ends_with_fold(".metadata.goog") ||
        h.eq_ascii_fold("metadata.azure.internal") || h.eq_ascii_fold("instance-data") {
        return true;
    }
    if h.ends_with_fold(".localhost") || h.ends_with_fold(".local") { return true; }
    if h.ends_with_fold(".internal") || h.ends_with_fold(".lan") { return true; }
    return h.ends_with_fold(".corp");
}

inline fn is_cloud_metadata_or_reserved_ipv4_4octets(o0: i32, o1: i32, o2: i32, o3: i32) -> bool {
    return o0 == 0 ||
        (o0 == 169 && o1 == 254) ||
        (o0 == 100 && o1 == 100 && o2 == 100 && o3 == 200) ||
        o0 >= 224;
}

fn is_cloud_metadata_ipv4_suffix(suffix: const u8[:]) -> bool {
    var octets: u8[4] = [0, 0, 0, 0];
    if parse_flexible_ipv4(suffix, octets) {
        return is_cloud_metadata_or_reserved_ipv4_4octets(octets[0], octets[1], octets[2], octets[3]);
    }
    let p1, p2, has_colon = suffix.split_once_byte(':');
    if !has_colon {
        let val_low, ok_low = parse_ssrf_hex_u16(suffix);
        guard ok_low else { return false; }
        return is_cloud_metadata_or_reserved_ipv4_4octets(0, 0, (val_low >> 8) & 0xFF, val_low & 0xFF);
    }
    guard p1.len > 0 && p2.len > 0 && !p2.contains_byte(':') else { return false; }
    let val1, ok1 = parse_ssrf_hex_u16(p1);
    let val2, ok2 = parse_ssrf_hex_u16(p2);
    guard ok1 && ok2 else { return false; }
    return is_cloud_metadata_or_reserved_ipv4_4octets(
        (val1 >> 8) & 0xFF, val1 & 0xFF, (val2 >> 8) & 0xFF, val2 & 0xFF,
    );
}

inline fn is_cloud_metadata_mapped_or_nat64_ipv6(eff_ip: const u8[:]) -> MetadataIpMatch {
    let raw_sfx, is_mapped = strip_ipv4_mapped_prefix(eff_ip);
    if is_mapped {
        let suffix = if raw_sfx.len >= 2 && goose_core::starts_with(raw_sfx, "0:") {
            raw_sfx[2..]
        } else {
            raw_sfx
        };
        return if is_cloud_metadata_ipv4_suffix(suffix) {
            MetadataIpMatch.Blocked
        } else {
            MetadataIpMatch.Allowed
        };
    }
    if goose_core::starts_with(eff_ip, "64:ff9b:1:") || eff_ip == "64:ff9b:1::" {
        return MetadataIpMatch.Blocked;
    }
    if eff_ip.len >= 9 && goose_core::starts_with(eff_ip, "64:ff9b::") {
        let suffix = eff_ip[9..];
        let blocked = if suffix.len == 0 { true } else { is_cloud_metadata_ipv4_suffix(suffix) };
        return if blocked { MetadataIpMatch.Blocked } else { MetadataIpMatch.Allowed };
    }
    return MetadataIpMatch.NotMatched;
}

inline fn is_aws_ipv6_imds_octs(octs: const u8[16]&) -> bool {
    return octs[0] == 0xFD && octs[1] == 0x00 && octs[2] == 0x0E && octs[3] == 0xC2 &&
        ipv6_octs_all_zero(octs[4..14]) && octs[14] == 0x02 && octs[15] == 0x54;
}

fn is_cloud_metadata_or_reserved_ipv6_octets(octs: const u8[16]&) -> bool {
    let b0 = octs[0];
    let b1 = octs[1];
    // ff00::/8 (Multicast), fe80::/10 (Link-Local), fd00:ec2::254 (AWS IPv6 IMDS)
    if b0 == 0xFF || (b0 == 0xFE && (b1 & 0xC0) == 0x80) || is_aws_ipv6_imds_octs(octs) {
        return true;
    }
    if is_ipv4_mapped_octs(octs) || is_siit_translated_octs(octs) || ipv6_octs_all_zero(octs[..12]) {
        return is_cloud_metadata_or_reserved_ipv4_4octets(octs[12], octs[13], octs[14], octs[15]);
    }
    if b0 == 0x00 && b1 == 0x64 && octs[2] == 0xFF && octs[3] == 0x9B {
        if octs[4] == 0x00 && octs[5] == 0x01 { return true; }
        if ipv6_octs_all_zero(octs[4..12]) {
            return is_cloud_metadata_or_reserved_ipv4_4octets(octs[12], octs[13], octs[14], octs[15]);
        }
    }
    if b0 == 0x20 && b1 == 0x02 {
        return is_cloud_metadata_or_reserved_ipv4_4octets(octs[2], octs[3], octs[4], octs[5]);
    }
    return false;
}

fn is_cloud_metadata_or_reserved_ipv6_fallback(eff_ip: const u8[:]) -> bool {
    let map_match = is_cloud_metadata_mapped_or_nat64_ipv6(eff_ip);
    if map_match != MetadataIpMatch.NotMatched {
        return map_match == MetadataIpMatch.Blocked;
    }
    if eff_ip.len >= 2 && goose_core::starts_with(eff_ip, "::") && !goose_core::starts_with(eff_ip, "::ffff:") {
        let suffix = eff_ip[2..];
        if suffix.len > 0 && is_cloud_metadata_ipv4_suffix(suffix) {
            return true;
        }
    }
    if eff_ip.contains_byte('.') {
        let last_colon = eff_ip.last_index_of_byte(':');
        let next_col = goose_core::add_sat_i64(last_colon, 1);
        if last_colon >= 0 && next_col >= 0 && next_col < eff_ip.len &&
            is_cloud_metadata_ipv4_suffix(eff_ip[next_col..]) {
            return true;
        }
    }
    if eff_ip.len >= 5 && goose_core::starts_with(eff_ip, "2002:") {
        let rem = eff_ip[5..];
        let p1, rem2, has_col = rem.split_once_byte(':');
        if !has_col || p1.len == 0 { return true; }
        let hex_val1, ok1 = parse_ssrf_hex_u16(p1);
        guard ok1 else { return true; }
        var o2: i32 = 0;
        var o3: i32 = 0;
        if rem2.len > 0 && rem2[0] != ':' {
            let p2, _, has_col2 = rem2.split_once_byte(':');
            let seg2 = if has_col2 { p2 } else { rem2 };
            let hex_val2, ok2 = parse_ssrf_hex_u16(seg2);
            if ok2 {
                o2 = (hex_val2 >> 8) & 0xFF;
                o3 = hex_val2 & 0xFF;
            }
        }
        return is_cloud_metadata_or_reserved_ipv4_4octets((hex_val1 >> 8) & 0xFF, hex_val1 & 0xFF, o2, o3);
    }
    return false;
}

inline fn strip_ssrf_ip_brackets_and_zone(ip_str: const u8[:]) -> const u8[:] {
    var clean_ip = ip_str;
    if clean_ip.len > 2 && clean_ip[0] == '[' && clean_ip[clean_ip.len - 1] == ']' {
        clean_ip = clean_ip[1..^1];
    }
    let before_pct, _, has_pct = clean_ip.split_once_byte('%');
    if has_pct {
        clean_ip = before_pct;
    }
    return clean_ip;
}

fn normalize_ssrf_ip_chars(clean_ip: const u8[:], lower_buf: u8[..256]&) -> const u8[:], bool {
    guard clean_ip.len > 0 && clean_ip.len <= 256 else { return clean_ip[..0], false; }
    lower_buf.clear();
    clean_ip.to_lower_ascii(lower_buf);
    return lower_buf[..], true;
}

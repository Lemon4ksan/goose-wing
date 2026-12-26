// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Public Suffix List Domain Validator & Query (RFC 1034, RFC 6265) ===
//
// Module map:
//   domain -> validate_and_lowercase_psl_domain -> dafsa_find_public_suffix
//          -> is_public_suffix (exact suffix match or single-label TLD)
//
// Usage:
//   let is_pub = wing_rfc::is_public_suffix("co.uk"); // true
//   let is_reg = wing_rfc::is_public_suffix("example.com"); // false

// Public Suffix List (Mozilla PSL) DAFSA query primitives and DNS label validation (RFC 1034, RFC 6265).
namespace wing_rfc;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;

namespace core = wing_core;
namespace rfc_internal = wing_rfc_internal;

fn wing_rfc_internal::is_invalid_psl_domain_syntax(trimmed: const u8[:]) -> bool {
    if !url::is_ip_address_literal(trimmed)
        && (goose_core::contains(trimmed, "..") || trimmed.contains_byte(':')) {
        return true;
    }
    for b in trimmed {
        if b <= 0x20 || b == 0x7F || b == '/' || b == '?' || b == '#' || b == '\\' {
            return true;
        }
    }
    return false;
}

// RFC 1034 Section 3.1: Name space specifications and terminology - Total length <= 253 octets and labels 1..63 octets.
fn wing_rfc_internal::has_valid_dns_label_lengths(domain: const u8[:]) -> bool {
    guard domain.len > 0 && domain.len <= 253 else {
        return false;
    }
    var label_len: i64 = 0;
    for b in domain {
        if b == '.' {
            guard label_len >= 1 && label_len <= 63 else { return false; }
            label_len = 0;
        } else {
            label_len += 1;
            guard label_len <= 63 else { return false; }
        }
    }
    return label_len >= 1 && label_len <= 63;
}

// Validates that `domain` is non-empty, <= 253 ASCII bytes, valid UTF-8, has no leading
// or trailing '.', has no empty '..' labels, is not an IP literal, and normalizes to lowercase.
fn wing_rfc_internal::validate_and_lowercase_psl_domain(domain: const u8[:]) -> u8[..256], bool {
    var out: u8[..256] = [];
    guard domain.len > 0 && domain.len <= 256 else {
        return out, false;
    }
    if !goose_core::is_pure_ascii(domain) {
        guard url::punycode_encode_domain(domain, out)
            && !rfc_internal::is_invalid_psl_domain_syntax(out[..])
            && rfc_internal::has_valid_dns_label_lengths(out[..]) else {
            out.clear();
            return out, false;
        }
        return out, true;
    }
    let last_idx = domain.len - 1;
    guard last_idx >= 0 && last_idx < domain.len else {
        return out, false;
    }
    guard domain[0] != 0x2E && domain[last_idx] != 0x2E else {
        return out, false;
    }
    guard !url::is_ip_address_literal(domain)
        && !rfc_internal::is_invalid_psl_domain_syntax(domain)
        && rfc_internal::has_valid_dns_label_lengths(domain) else {
        return out, false;
    }
    guard out.try_set(domain) else {
        return out, false;
    }
    to_lower(out[..]);
    return out, true;
}

// Evaluates the compiled Chromium/libpsl DAFSA binary automaton in O(L) time.
// Returns `true` if `domain` is a public suffix (ICANN or Private), `false` if it is a
// registrable domain (e.g. `example.com`, `www.ck`, `city.kawasaki.jp`) or malformed
// (leading/trailing dots, empty labels, IP literal, or invalid UTF-8).
//
// Example:
//   domain = "co.uk"   -> returns true
//   domain = "foo.ck"  -> returns true (*.ck wildcard)
//   domain = "www.ck"  -> returns false (!www.ck exception)
//   domain = ".com"    -> returns false (leading dot rejected)
fn is_public_suffix(domain: const u8[:]) -> bool {
    let norm_buf, ok = rfc_internal::validate_and_lowercase_psl_domain(domain);
    guard ok else { return false; }
    let norm = norm_buf[..];
    let suffix, matched, _, _ = url::dafsa_find_public_suffix(norm);
    if matched {
        return suffix.len == norm.len;
    }
    return !norm.contains_byte('.');
}

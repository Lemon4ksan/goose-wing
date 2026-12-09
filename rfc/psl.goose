// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Public Suffix List (Mozilla PSL) DAFSA query primitives and DNS label validation (RFC 1034, RFC 6265).
namespace wing_rfc;

import std;
import core;
import .dafsa;

namespace core = wing_core;
namespace rfc_internal = wing_rfc_internal;

fn wing_rfc_internal::is_invalid_psl_domain_syntax(trimmed: const u8[:]) -> bool {
    if !core::is_ip_address_literal(trimmed)
        && (core::contains(trimmed, "..") || trimmed.contains_byte(':')) {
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
    if !core::is_pure_ascii(domain) {
        guard core::punycode_encode_domain(domain, out)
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
    guard !core::is_ip_address_literal(domain)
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
const wing_rfc_internal::PSL_FALLBACK_ICANN_SUFFIXES: const u8[:][36] = [
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "ad.jp", "ed.jp", "go.jp", "gr.jp", "lg.jp",
    "com.br", "org.br", "net.br", "gov.br", "com.cn", "net.cn", "org.cn", "gov.cn",
    "co.nz", "co.za", "co.kr", "com.sg",
];

const wing_rfc_internal::PSL_FALLBACK_PRIVATE_SUFFIXES: const u8[:][26] = [
    "s3.amazonaws.com", "compute.amazonaws.com", "amazonaws.com",
    "pages.dev", "workers.dev", "r2.dev", "netlify.app", "web.app",
    "firebaseapp.com", "eu.org", "herokuapp.com", "herokudns.com",
    "github.io", "gitlab.io", "appspot.com", "cloudfront.net",
    "fly.dev", "vercel.app", "blogspot.com", "wordpress.com",
    "azurewebsites.net", "ondigitalocean.app", "onrender.com",
    "railway.app", "trycloudflare.com", "ngrok-free.app",
];

fn wing_rfc_internal::psl_find_fallback_multi_label_suffix(
    norm: const u8[:],
) -> const u8[:], bool, bool {
    var best_len: i64 = 0;
    var best_icann = false;
    var found = false;
    for &sfx in rfc_internal::PSL_FALLBACK_ICANN_SUFFIXES {
        if (norm == sfx || core::ends_with_dot_suffix(norm, sfx)) && sfx.len > best_len {
            best_len = sfx.len;
            best_icann = true;
            found = true;
        }
    }
    for &sfx in rfc_internal::PSL_FALLBACK_PRIVATE_SUFFIXES {
        if (norm == sfx || core::ends_with_dot_suffix(norm, sfx)) && sfx.len > best_len {
            best_len = sfx.len;
            best_icann = false;
            found = true;
        }
    }
    guard found && best_len >= 0 && best_len <= norm.len else { return norm[0..0], false, false; }
    let start = norm.len - best_len;
    guard start >= 0 && start <= norm.len else { return norm[0..0], false, false; }
    return norm[start..], true, best_icann;
}

fn is_public_suffix(domain: const u8[:]) -> bool {
    let norm_buf, ok = rfc_internal::validate_and_lowercase_psl_domain(domain);
    guard ok else { return false; }
    let norm = norm_buf[..];
    var suffix, matched, _, is_exc = rfc_internal::dafsa_find_public_suffix(norm);
    if matched && is_exc {
        return suffix.len == norm.len;
    }
    let fb_suf, fb_matched, _ = rfc_internal::psl_find_fallback_multi_label_suffix(norm);
    if fb_matched && (!matched || fb_suf.len > suffix.len) {
        return fb_suf.len == norm.len;
    }
    if matched {
        return suffix.len == norm.len;
    }
    return !norm.contains_byte('.');
}

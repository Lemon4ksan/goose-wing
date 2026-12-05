// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Origin model, Public Suffix List (PSL) matching, and eTLD+1 extraction.
namespace wing_core;

import std;

// ---- origin and site derivations -------------------------------------------

inline fn is_tuple_origin_scheme(s: const u8[:]) -> bool {
    return s == "http" || s == "https" || s == "ws" || s == "wss" || s == "ftp";
}

// Formats an outgoing Host header wire string from a URL, stripping any IPv6 ZoneID (RFC 6874 §4).
//
// Example:
//   url_val = "http://[fe80::1%25eth0]:8080/path"
//   returns: out = "[fe80::1]:8080"
fn format_outgoing_host<B>(url_val: const Url&, out: B&) {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    guard url_val.valid else { return; }
    let raw_h = hostname(url_val);
    strip_ipv6_zone_id(raw_h, out);
    guard raw_h.len == 0 || out.len > 0 else { return; }
    let p_str = port_str(url_val);
    if p_str.len > 0 {
        guard out.try_push(':') && out.try_append(p_str) else { return; }
    }
    committed = true;
}

fn origin_from_url(url_val: const Url&) -> Origin {
    guard url_val.valid else { return new_opaque_origin(); }
    let scheme_str = scheme(url_val);

    if is_tuple_origin_scheme(scheme_str) {
        let eff_port = effective_port(url_val);
        var clean_h: u8[..256] = [];
        strip_ipv6_zone_id(hostname(url_val), clean_h);
        return new_origin_tuple(scheme_str, clean_h[..], eff_port);
    }

    if scheme_str == "blob" {
        // WHATWG URL Section 7.1: blob: URLs inherit the origin of the embedded URL in their path
        let inner_path = pathname(url_val);
        let inner_url, parse_err = parse_url(inner_path);
        guard inner_url.valid else { return new_opaque_origin(); }
        let inner_scheme = scheme(inner_url);
        if is_tuple_origin_scheme(inner_scheme) {
            let eff_port = effective_port(inner_url);
            var clean_inner_h: u8[..256] = [];
            strip_ipv6_zone_id(hostname(inner_url), clean_inner_h);
            return new_origin_tuple(inner_scheme, clean_inner_h[..], eff_port);
        }
        return new_opaque_origin();
    }

    if scheme_str == "file" {
        return new_opaque_origin();
    }

    // data:, about: and unknown schemes produce opaque origins
    return new_opaque_origin();
}

// ---- public suffix & etld+1 extraction -------------------------------------

fn ends_with_dot_suffix(domain: const u8[:], suffix: const u8[:]) -> bool {
    let prefix, ok = strip_suffix_fold(domain, suffix);
    return ok && prefix.len > 0 && prefix[prefix.len - 1] == '.';
}

inline fn has_domain_suffix(domain: const u8[:], suffix: const u8[:]) -> bool {
    return domain == suffix || ends_with_dot_suffix(domain, suffix);
}

// Extracts a wildcard-matched domain suffix (e.g. for *.ck or *.kawasaki.jp).
//
// Example:
//   domain = "foo.bar.kawasaki.jp", base_rule = "kawasaki.jp"
//   appends: "bar.kawasaki.jp"
fn extract_wildcard_suffix<B>(domain: const u8[:], base_rule: const u8[:], out: B&) -> bool {
    let base_len = base_rule.len;
    if domain.len > base_len && domain[domain.len - base_len - 1] == '.' {
        let prefix = domain[..sub_sat_i64(sub_sat_i64(domain.len, base_len), 1)];
        let dot_before = last_index_of_byte(prefix, '.');
        let start = max(0, dot_before + 1);
        guard out.try_append(domain[start..]) else {
            out.clear();
            return false;
        }
        return true;
    }
    guard out.try_append(domain) else {
        out.clear();
        return false;
    }
    return true;
}

enum PslMatch {
    NoMatch,
    Matched,
    Overflow,
}

struct PslException {
    pattern: const u8[:],
    suffix:  const u8[:],
}

fn is_known_exception_rule<B>(domain: const u8[:], out: B&) -> PslMatch {
    let exceptions: PslException[8] = [
        PslException { pattern: "www.ck", suffix: "ck" },
        PslException { pattern: "city.kawasaki.jp", suffix: "kawasaki.jp" },
        PslException { pattern: "city.kitakyushu.jp", suffix: "kitakyushu.jp" },
        PslException { pattern: "city.kobe.jp", suffix: "kobe.jp" },
        PslException { pattern: "city.nagoya.jp", suffix: "nagoya.jp" },
        PslException { pattern: "city.sapporo.jp", suffix: "sapporo.jp" },
        PslException { pattern: "city.sendai.jp", suffix: "sendai.jp" },
        PslException { pattern: "city.yokohama.jp", suffix: "yokohama.jp" },
    ];
    for &rule in exceptions {
        if has_domain_suffix(domain, rule.pattern) {
            guard out.try_append(rule.suffix) else {
                out.clear();
                return PslMatch.Overflow;
            }
            return PslMatch.Matched;
        }
    }
    out.clear();
    return PslMatch.NoMatch;
}

fn is_known_wildcard_rule<B>(domain: const u8[:], out: B&) -> PslMatch {
    let wildcards: const u8[:][5] = [
        "ck",
        "kawasaki.jp",
        "kobe.jp",
        "bd",
        "compute.amazonaws.com",
    ];
    for base in wildcards {
        if domain == base {
            guard out.try_append(base) else {
                out.clear();
                return PslMatch.Overflow;
            }
            return PslMatch.Matched;
        }
        if ends_with_dot_suffix(domain, base) {
            if extract_wildcard_suffix(domain, base, out) {
                return PslMatch.Matched;
            }
            return PslMatch.Overflow;
        }
    }
    out.clear();
    return PslMatch.NoMatch;
}

fn is_known_three_level_suffix(suffix_str: const u8[:], is_icann: bool&) -> bool {
    if suffix_str == "blogspot.co.uk" || suffix_str == "s3.amazonaws.com" || suffix_str == "elb.amazonaws.com" {
        is_icann = false;
        return true;
    }
    return false;
}

fn is_known_private_two_level_suffix(suffix_str: const u8[:]) -> bool {
    return suffix_str == "github.io" ||
           suffix_str == "gitlab.io" ||
           suffix_str == "alwaysdata.net" ||
           suffix_str == "amazonaws.com" ||
           suffix_str == "dyndns.org" ||
           suffix_str == "blogspot.com" ||
           suffix_str == "vercel.app" ||
           suffix_str == "pages.dev" ||
           suffix_str == "workers.dev" ||
           suffix_str == "fly.dev" ||
           suffix_str == "deno.dev" ||
           suffix_str == "netlify.app" ||
           suffix_str == "herokuapp.com" ||
           suffix_str == "azurewebsites.net" ||
           suffix_str == "cloudfront.net" ||
           suffix_str == "myshopify.com" ||
           suffix_str == "onrender.com" ||
           suffix_str == "firebaseapp.com" ||
           suffix_str == "web.app" ||
           suffix_str == "run.app" ||
           suffix_str == "ngrok.io";
}

fn find_trailing_dot_positions(
    str_val:         const u8[:],
    last_dot:        i64&,
    second_last_dot: i64&,
    third_last_dot:  i64&,
) {
    for i in str_val.len {
        let idx = str_val.len - 1 - i;
        if str_val[idx] == '.' {
            if last_dot < 0 {
                last_dot = idx;
            } else if second_last_dot < 0 {
                second_last_dot = idx;
            } else {
                third_last_dot = idx;
                break;
            }
        }
    }
}

const KNOWN_TWO_LEVEL_SUFFIXES: const u8[:][78] = [
    "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk", "me.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "com.br", "net.br", "org.br", "gov.br",
    "co.in", "net.in", "org.in", "gen.in", "gov.in", "ac.in",
    "com.ru", "net.ru", "org.ru", "pp.ru", "spb.ru", "msk.ru", "gov.ru", "edu.ru",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.tw", "org.tw", "net.tw", "gov.tw", "edu.tw",
    "co.kr", "ne.kr", "or.kr", "go.kr", "ac.kr",
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg",
    "com.tr", "edu.tr", "gov.tr", "org.tr", "net.tr",
    "co.za", "net.za", "org.za", "gov.za", "ac.za",
    "co.il", "org.il", "net.il", "ac.il", "gov.il",
    "fed.us", "state.us",
];

const KNOWN_ONE_LEVEL_SUFFIXES: const u8[:][54] = [
    "com", "org", "net", "edu", "gov", "mil", "io", "co", "ai",
    "dev", "app", "ru", "uk", "de", "fr", "nl", "eu", "us",
    "ca", "me", "xyz", "info", "biz", "online", "site", "store", "tech",
    "cloud", "pro", "su", "by", "kz", "ua", "ch", "at", "se",
    "no", "fi", "dk", "pl", "cz", "jp", "cn", "in", "br",
    "mx", "au", "nz", "za", "kr", "tw", "hk", "sg", "local",
];

fn is_known_two_level_suffix(domain_suffix: const u8[:]) -> bool {
    guard domain_suffix.len >= 5 && domain_suffix.len <= 8 else { return false; }
    for s in KNOWN_TWO_LEVEL_SUFFIXES {
        if s.len == domain_suffix.len && s == domain_suffix { return true; }
    }
    return false;
}

fn is_known_one_level_suffix(domain_suffix: const u8[:]) -> bool {
    guard domain_suffix.len >= 2 && domain_suffix.len <= 6 else { return false; }
    for s in KNOWN_ONE_LEVEL_SUFFIXES {
        if s.len == domain_suffix.len && s == domain_suffix { return true; }
    }
    return false;
}

fn check_known_explicit_suffix<B>(domain: const u8[:], out: B&, is_icann: bool&) -> PslMatch {
    var dot3 = -1;
    var dot2 = -1;
    var dot1 = -1;
    find_trailing_dot_positions(domain, dot1, dot2, dot3);

    let tail3 = if dot3 >= 0 { domain[dot3 + 1..] } else { domain };
    if is_known_three_level_suffix(tail3, is_icann) {
        guard out.try_append(tail3) else {
            out.clear();
            return PslMatch.Overflow;
        }
        return PslMatch.Matched;
    }

    let tail2 = if dot2 >= 0 { domain[dot2 + 1..] } else { domain };
    if is_known_two_level_suffix(tail2) {
        guard out.try_append(tail2) else {
            out.clear();
            return PslMatch.Overflow;
        }
        is_icann = true;
        return PslMatch.Matched;
    }
    if is_known_private_two_level_suffix(tail2) {
        guard out.try_append(tail2) else {
            out.clear();
            return PslMatch.Overflow;
        }
        is_icann = false;
        return PslMatch.Matched;
    }

    let tail1 = if dot1 >= 0 { domain[dot1 + 1..] } else { domain };
    if is_known_one_level_suffix(tail1) {
        guard out.try_append(tail1) else {
            out.clear();
            return PslMatch.Overflow;
        }
        is_icann = true;
        return PslMatch.Matched;
    }

    out.clear();
    return PslMatch.NoMatch;
}

fn compute_public_suffix<B>(clean_domain: const u8[:], out: B&) -> bool {
    out.clear();
    guard clean_domain.len > 0 && clean_domain.len <= 256 else { return false; }

    var lower_domain: u8[..256] = [];
    guard lower_domain.try_append(clean_domain) else { return false; }
    to_lower(lower_domain[..]);
    let norm_domain = lower_domain[..];

    let ex_match = is_known_exception_rule(norm_domain, out);
    if ex_match != PslMatch.NoMatch {
        return ex_match == PslMatch.Matched;
    }

    let wc_match = is_known_wildcard_rule(norm_domain, out);
    if wc_match != PslMatch.NoMatch {
        return wc_match == PslMatch.Matched;
    }

    var is_icann = true;
    let exp_match = check_known_explicit_suffix(norm_domain, out, is_icann);
    if exp_match != PslMatch.NoMatch {
        return exp_match == PslMatch.Matched && is_icann;
    }

    let last_dot_idx = last_index_of_byte(norm_domain, '.');
    let fallback = if last_dot_idx >= 0 { norm_domain[last_dot_idx + 1..] } else { norm_domain };
    guard out.try_append(fallback) else {
        out.clear();
        return false;
    }
    return false;
}

// RFC 6265 Section 5.3: Storage Model - Reject bare public suffixes as registrable domains.
//
// Example:
//   host = "sub.example.co.uk"
//   appends: "example.co.uk"
fn extract_etld_plus_one<B>(host: const u8[:], out: B&) {
    out.clear();
    let trimmed = trim_byte(host, '.');
    guard trimmed.len > 0 && trimmed.len <= 256 && !contains(trimmed, "..") else { return; }
    var no_zone: u8[..256] = [];
    strip_ipv6_zone_id(trimmed, no_zone);
    let clean_host = no_zone[..];

    if is_ip_address_literal(clean_host) {
        let _ = out.try_append(clean_host);
        to_lower(out[..]);
        return;
    }

    if count_byte(clean_host, '.') == 0 {
        var lower_lbl: u8[..256] = [];
        guard lower_lbl.try_append(clean_host) else { return; }
        to_lower(lower_lbl[..]);
        if is_known_one_level_suffix(lower_lbl[..]) || lower_lbl[..] == "ck" || lower_lbl[..] == "bd" {
            return;
        }
        let _ = out.try_append(lower_lbl[..]);
        return;
    }

    var suffix: u8[..256] = [];
    compute_public_suffix(clean_host, suffix);
    guard suffix.len > 0 && !eq_ascii_fold(clean_host, suffix[..]) else { return; }

    let suffix_len = suffix.len;
    if clean_host.len > suffix_len && clean_host[clean_host.len - suffix_len - 1] == '.' {
        let prefix = clean_host[..sub_sat_i64(sub_sat_i64(clean_host.len, suffix_len), 1)];
        let last_dot_in_prefix = last_index_of_byte(prefix, '.');
        let start_pos = max(0, last_dot_in_prefix + 1);
        let _ = out.try_append(clean_host[start_pos..]);
        to_lower(out[..]);
    }
}

fn effective_origin_port(scheme_str: const u8[:], port: i32) -> i32 {
    if port >= 0 { return port; }
    return default_port_for_scheme(scheme_str);
}

fn is_same_origin(origin_a: Origin, origin_b: Origin) -> bool {
    if origin_a.kind == OriginKind.Opaque || origin_b.kind == OriginKind.Opaque {
        return origin_a.nonce != 0 && origin_a.nonce == origin_b.nonce;
    }
    let port_a = effective_origin_port(origin_a.scheme[..], origin_a.port);
    let port_b = effective_origin_port(origin_b.scheme[..], origin_b.port);
    return eq_ascii_fold(origin_a.scheme[..], origin_b.scheme[..]) &&
           eq_ascii_fold(origin_a.host[..], origin_b.host[..]) &&
           port_a == port_b;
}

fn is_same_origin_url(url_a: const Url&, url_b: const Url&) -> bool {
    let orig_a = origin_from_url(url_a);
    let orig_b = origin_from_url(url_b);
    return is_same_origin(orig_a, orig_b);
}

inline fn append_origin_host_bracketed<B>(raw_host: const u8[:], out: B&) -> bool {
    var clean_host: u8[..256] = [];
    strip_ipv6_zone_id(raw_host, clean_host);
    let host_str = clean_host[..];
    let needs_brackets = contains_byte(host_str, ':')
        && (host_str.len < 2 || host_str[0] != '[' || host_str[sub_sat_i64(host_str.len, 1)] != ']');
    if needs_brackets {
        return out.try_push('[') && out.try_append(host_str) && out.try_push(']');
    }
    return out.try_append(host_str);
}

fn serialize_origin<B>(origin_val: Origin, out: B&) {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    if origin_val.kind == OriginKind.Opaque {
        guard out.try_append("null") else { return; }
        committed = true;
        return;
    }
    guard out.try_append(origin_val.scheme[..]) &&
          out.try_append("://") &&
          append_origin_host_bracketed(origin_val.host[..], out) else {
        return;
    }

    let def_port = default_port_for_scheme(origin_val.scheme[..]);
    let has_non_default_port = origin_val.port >= 0 && (def_port < 0 || origin_val.port != def_port);
    if has_non_default_port {
        var port_buf: u8[..16] = [];
        format_i64_dec(origin_val.port as i64, port_buf);
        guard out.try_push(':') && out.try_append(port_buf[..]) else { return; }
    }
    committed = true;
}

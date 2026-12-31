// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Public Suffix List rules, eTLD+1 extraction, and domain/path matching (RFC 6265 Section 5.1).
// ============================================================================
// Public Suffix List & Domain/Path Matching (cookie/psl.goose, RFC 6265 §5.1)
// ----------------------------------------------------------------------------
//   PslDatabase (DAFSA + dynamic PslRule[..64])
//     -> normalize_domain -> find_public_suffix / extract_etld_plus_one
//     -> domain_match / compute_default_path / path_match
//
// Usage:
//   var etld: u8[..256] = [];
//   cookie::extract_etld_plus_one("app.example.com", etld);
// ============================================================================
namespace wing_cookie;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .constants;
import .limits;
import rfc.psl;

namespace cookie = wing_cookie;
namespace cookie_internal = wing_cookie_internal;
namespace core = wing_core;
namespace rfc = wing_rfc;
namespace rfc_internal = wing_rfc_internal;

// ---- public suffix data structures and enumerations ------------------------

// PslRuleType classifies a rule line in the Mozilla Public Suffix List (PSL).
// When multiple rules match a domain, Exception beats everything; otherwise the rule with the
// most labels wins.
enum PslRuleType {
    // Exact domain suffix (for example, "co.uk" or "com"). Blocks Domain= cookies on that suffix
    // and defines the boundary for eTLD+1 ("example.co.uk").
    Normal,
    // Leading "*." rule stored without the "*." prefix (for example, "*.ck" stored as "ck").
    // Matches one extra label below the pattern, so "www.ck" is itself treated as a public suffix.
    Wildcard,
    // Leading "!" rule stored without "!" (for example, "!www.ck" stored as "www.ck"). Carves out
    // an exception from a Wildcard rule so the host can register cookies normally ("www.ck" has
    // public suffix "ck").
    Exception,
}

// PslSection separates registry-managed TLDs from privately operated multi-tenant domains in the
// Mozilla Public Suffix List. Both sections block Domain= supercookies.
enum PslSection {
    // Registry-delegated suffixes such as ".com", ".org", and ".co.uk".
    Icann,
    // Domains operated by private platforms that allow unrelated users to register subdomains
    // (such as "github.io" or "appspot.com"). Treated as public suffixes so tenant A cannot set
    // cookies for tenant B.
    Private,
}

struct PslRule {
    pattern:   u8[..64]    = [],
    rule_type: PslRuleType = PslRuleType.Normal,
    section:   PslSection  = PslSection.Icann,
}

// PslDatabase combines the compiled PSL DAFSA (provided by url::dafsa_find_public_suffix) with
// optional custom PslRule overrides added via add_rule or update_with_list.
// Defaults to use_dafsa = true so adding a custom rule does not silently drop built-in public
// suffixes (set use_dafsa = false explicitly to skip the compiled PSL once rules is non-empty;
// an empty PslDatabase still falls back to DAFSA).
// For standard lookups without custom rules, prefer the database-free overloads
// (extract_etld_plus_one(host, out) and is_public_suffix_domain).
struct PslDatabase {
    use_dafsa: bool         = true,
    rules:     PslRule[>..] = [],
}

struct wing_cookie_internal::PslMatch {
    suffix:             u8[..256] = [],
    registrable_domain: u8[..256] = [],
    is_icann:           bool      = false,
    is_private:         bool      = false,
    is_known:           bool      = false,
}

fn wing_cookie_internal::new_psl_rule(
    pattern:   const u8[:],
    rule_type: cookie::PslRuleType,
    section:   cookie::PslSection,
) -> cookie::PslRule {
    var new_rule = cookie::PslRule { rule_type: rule_type, section: section, .. };
    guard new_rule.pattern.try_set(pattern) else { return new_rule; }
    to_lower(new_rule.pattern[..]);
    return new_rule;
}

fn add_rule(db: PslDatabase&, pattern: const u8[:], rule_type: PslRuleType, section: PslSection) {
    let rule = cookie_internal::new_psl_rule(pattern, rule_type, section);
    guard rule.pattern.len > 0 else { return; }
    db.rules.push(rule);
}

fn new_psl_database() -> PslDatabase {
    return PslDatabase { rules: [], use_dafsa: true };
}

// ---- public suffix query and matching engine -------------------------------

// Validates a lowercase ASCII DNS host whose final label starts with [a-z] (cannot be IPv4/IPv6).
abortfree fn wing_cookie_internal::is_simple_cookie_host(host: const u8[:]) -> bool {
    let n = host.len;
    guard n > 0 && n <= 253 else { return false; }
    guard host[0] != '.' && host[0] != '-' && host[n - 1] != '.' && host[n - 1] != '-' else {
        return false;
    }
    var label_len: i64 = 0;
    var label_starts_alpha = false;
    var prev: u8 = 0;
    for i in n {
        let b = host[i];
        if b == '.' {
            guard label_len > 0 && label_len <= 63 && prev != '-' else { return false; }
            label_len = 0;
            label_starts_alpha = false;
        } else if b >= 'a' && b <= 'z' {
            if label_len == 0 {
                let rem = host[i..];
                if rem.len >= 4 && b == 'x' && rem[1] == 'n' && rem[2] == '-' && rem[3] == '-' {
                    return false;
                }
                label_starts_alpha = true;
            }
            label_len += 1;
        } else if (b >= '0' && b <= '9') || b == '-' {
            guard !(label_len == 0 && b == '-') else { return false; }
            label_len += 1;
        } else {
            return false;
        }
        prev = b;
    }
    return label_len > 0 && label_len <= 63 && label_starts_alpha;
}

inline fn wing_cookie_internal::is_simple_public_suffix(dom: const u8[:]) -> bool {
    let suffix, matched, _, _ = url::dafsa_find_public_suffix(dom);
    return if matched { suffix.len == dom.len } else { !dom.contains_byte('.') };
}

// Normalizes domain: strips leading/trailing dots and outer IPv6 brackets, then converts to lowercase or Punycode.
//
// Example:
//   domain = ".Example.COM.", out = []
//   returns: true, out = "example.com"
fn normalize_domain<B>(domain: const u8[:], out: B&) -> bool {
    let trimmed = domain.trim_byte('.').trim_byte('[').trim_byte(']');
    guard trimmed.len > 0 && trimmed.len <= 256
        && !rfc_internal::is_invalid_psl_domain_syntax(trimmed) else {
        return false;
    }
    if !goose_core::is_pure_ascii(trimmed) {
        var ace_buf: u8[..256] = [];
        guard url::punycode_encode_domain(trimmed, ace_buf)
            && !rfc_internal::is_invalid_psl_domain_syntax(ace_buf[..])
            && rfc_internal::has_valid_dns_label_lengths(ace_buf[..]) else {
            return false;
        }
        return out.try_set(ace_buf[..]);
    }
    if !url::is_ip_address_literal(trimmed) {
        guard rfc_internal::has_valid_dns_label_lengths(trimmed) else { return false; }
    }
    guard out.try_set(trimmed) else { return false; }
    to_lower(out[..]);
    return true;
}

fn wing_cookie_internal::psl_match_exception(rule: const cookie::PslRule&, norm: const u8[:]) -> const u8[:] {
    if rule.rule_type != cookie::PslRuleType.Exception {
        return "";
    }
    let pat = rule.pattern[..];
    if norm != pat && !cookie_internal::ends_with_dot_suffix(norm, pat) {
        return "";
    }
    let _, tail, has_dot = pat.split_once_byte('.');
    if !has_dot || tail.len == 0 {
        return pat;
    }
    return tail;
}

fn wing_cookie_internal::psl_match_normal(pat: const u8[:], norm: const u8[:]) -> i64, i32, bool {
    guard norm == pat || cookie_internal::ends_with_dot_suffix(norm, pat) else {
        return 0, 0, false;
    }
    return pat.len, goose_core::add_sat_i64(pat.count_byte('.'), 1) as i32, true;
}

fn wing_cookie_internal::psl_match_wildcard(pat: const u8[:], norm: const u8[:]) -> const u8[:], i32, bool {
    guard norm != pat && norm.len > pat.len && cookie_internal::ends_with_dot_suffix(norm, pat) else {
        return norm[0..0], 0, false;
    }
    let prefix_len = goose_core::sub_sat_i64(goose_core::sub_sat_i64(norm.len, pat.len), 1);
    guard prefix_len >= 0 && prefix_len <= norm.len else { return norm[0..0], 0, false; }
    let prefix = norm[..prefix_len];
    let last_dot = prefix.last_index_of_byte('.');
    let matched_start = goose_core::add_sat_i64(last_dot, 1);
    let matched = if last_dot >= 0 && matched_start >= 0 && matched_start <= norm.len {
        norm[matched_start..]
    } else {
        norm
    };
    return matched, goose_core::add_sat_i64(pat.count_byte('.'), 2) as i32, true;
}

fn wing_cookie_internal::psl_match_rule(rule: const cookie::PslRule&, norm: const u8[:]) -> i64, i32, bool {
    if rule.rule_type == cookie::PslRuleType.Normal {
        return cookie_internal::psl_match_normal(rule.pattern[..], norm);
    }
    if rule.rule_type == cookie::PslRuleType.Wildcard {
        let suf, labels, ok = cookie_internal::psl_match_wildcard(rule.pattern[..], norm);
        return suf.len, labels, ok;
    }
    return 0, 0, false;
}

fn wing_cookie_internal::psl_find_best_rule(
    db:   const cookie::PslDatabase&,
    norm: const u8[:],
) -> const u8[:], cookie::PslSection, bool {
    var best_labels: i32 = 0;
    var best_len:    i64 = 0;
    var best_sec = cookie::PslSection.Icann;
    var found = false;

    for &rule in db.rules {
        let matched_len, labels, matched = cookie_internal::psl_match_rule(rule, norm);
        if matched && labels > best_labels {
            best_labels = labels;
            best_len = matched_len;
            best_sec = rule.section;
            found = true;
        }
    }

    let start = goose_core::sub_sat_i64(norm.len, best_len);
    guard found && start >= 0 && start <= norm.len else {
        return norm[0..0], best_sec, false;
    }
    return norm[start..], best_sec, true;
}

// Evaluates custom exception rules in `db.rules` against `norm`.
fn wing_cookie_internal::psl_find_custom_exception(
    db:   const cookie::PslDatabase&,
    norm: const u8[:],
) -> const u8[:], bool, bool {
    for &rule in db.rules {
        let exc_suffix = cookie_internal::psl_match_exception(rule, norm);
        if exc_suffix.len > 0 {
            return exc_suffix, true, (rule.section == cookie::PslSection.Icann);
        }
    }
    return norm[0..0], false, false;
}

// Computes the public suffix for domain using db (compiled DAFSA plus any custom rules).
// Writes the suffix to out and returns (is_icann, ok). Unlike is_known_public_suffix, this falls
// back to the last DNS label (implicit "*" rule) for unknown TLDs.
fn find_public_suffix<B>(db: const PslDatabase&, domain: const u8[:], out: B&) -> bool, bool {
    let res, ok = cookie_internal::match_public_suffix(db, domain);
    guard ok && out.try_set(res.suffix[..]) else {
        return false, false;
    }
    return res.is_icann, true;
}

fn wing_cookie_internal::psl_find_known_suffix(
    db:   const cookie::PslDatabase&,
    norm: const u8[:],
) -> const u8[:], bool, bool {
    let exc_suf, exc_ok, exc_icann = cookie_internal::psl_find_custom_exception(db, norm);
    if exc_ok {
        return exc_suf, true, exc_icann;
    }
    var dafsa_suf = norm[0..0];
    var dafsa_matched = false;
    var dafsa_icann = false;
    var dafsa_is_exc = false;
    if db.use_dafsa || db.rules.len == 0 {
        let ds, dm, di, de = url::dafsa_find_public_suffix(norm);
        dafsa_suf = ds;
        dafsa_matched = dm;
        dafsa_icann = di;
        dafsa_is_exc = de;
    }
    if dafsa_matched && dafsa_is_exc {
        return dafsa_suf, true, dafsa_icann;
    }
    var best_suf, best_sec, best_matched = cookie_internal::psl_find_best_rule(db, norm);
    var best_icann = (best_sec == cookie::PslSection.Icann);
    if dafsa_matched && (!best_matched || dafsa_suf.len > best_suf.len) {
        best_suf = dafsa_suf;
        best_matched = true;
        best_icann = dafsa_icann;
    }
    return best_suf, best_matched, best_icann;
}

// Evaluates `domain` against `db` and returns a `PslMatch` distinguishing explicitly listed
// suffixes (`is_known == true`) from the implicit `*` fallback rule (`is_known == false`).
fn wing_cookie_internal::match_public_suffix(
    db:     const cookie::PslDatabase&,
    domain: const u8[:],
) -> cookie_internal::PslMatch, bool {
    var m = cookie_internal::PslMatch { .. };
    var norm_buf: u8[..256] = [];
    guard cookie::normalize_domain(domain, norm_buf) else { return m, false; }
    let norm = norm_buf[..];
    guard !url::is_ip_address_literal(norm) else { return m, false; }

    let known_suf, matched_known, is_icann = cookie_internal::psl_find_known_suffix(db, norm);
    if matched_known {
        let _ = m.suffix.try_set(known_suf);
        m.is_known = true;
        m.is_icann = is_icann;
        m.is_private = !is_icann;
    } else {
        let _, tld, has_dot = norm.rsplit_once_byte('.');
        let _ = m.suffix.try_set(if has_dot { tld } else { norm });
        m.is_known = false;
        m.is_icann = true;
        m.is_private = false;
    }

    if norm.len > m.suffix.len && norm.count_byte('.') > 0 {
        let reg = cookie_internal::psl_find_registrable_domain(norm, m.suffix.len);
        let _ = m.registrable_domain.try_set(reg);
    }
    return m, true;
}

// Checks whether domain is explicitly listed in db (excludes implicit "*" fallback matches on
// unknown TLDs or single-label intranet hosts such as "localhost").
// Compare with is_public_suffix (which treats the implicit fallback TLD as a public suffix) and
// is_public_suffix_domain (zero-alloc check against the compiled DAFSA without a PslDatabase).
fn is_known_public_suffix(db: const PslDatabase&, domain: const u8[:]) -> bool {
    var norm_buf: u8[..256] = [];
    guard normalize_domain(domain, norm_buf) else { return false; }
    let norm = norm_buf[..];
    guard !url::is_ip_address_literal(norm) else { return false; }
    let m, ok = cookie_internal::match_public_suffix(db, norm);
    guard ok && m.is_known && m.suffix.len > 0 else { return false; }
    return norm.eq_ascii_fold(m.suffix[..]);
}

// Checks whether domain is itself a public suffix under db (including implicit "*" fallback TLDs).
// Pass is_icann_only = true to ignore Private-section domains such as "github.io".
// Use is_known_public_suffix to exclude unknown TLDs, or is_public_suffix_domain when you do not
// have custom rules.
fn is_public_suffix(db: const PslDatabase&, domain: const u8[:], is_icann_only: bool = false) -> bool {
    var norm_buf: u8[..256] = [];
    guard normalize_domain(domain, norm_buf) else { return false; }
    let norm = norm_buf[..];
    guard !url::is_ip_address_literal(norm) else { return false; }

    var suffix: u8[..256] = [];
    let is_icann, ok = find_public_suffix(db, norm, suffix);
    guard ok && suffix.len > 0 else { return false; }
    if is_icann_only && !is_icann { return false; }

    return norm.eq_ascii_fold(suffix[..]);
}

fn wing_cookie_internal::psl_find_registrable_domain(clean_host: const u8[:], suffix_len: i64) -> const u8[:] {
    let prefix_len = goose_core::sub_sat_i64(goose_core::sub_sat_i64(clean_host.len, suffix_len), 1);
    guard suffix_len >= 0 && prefix_len >= 0 && prefix_len <= clean_host.len else {
        return clean_host;
    }
    let prefix = clean_host[..prefix_len];
    let last_dot = prefix.last_index_of_byte('.');
    let start = goose_core::add_sat_i64(last_dot, 1);
    if last_dot >= 0 && start >= 0 && start <= clean_host.len {
        return clean_host[start..];
    }
    return clean_host;
}

// Extracts eTLD+1 (registrable domain) using db (compiled DAFSA plus custom rules).
// Writes the result into out, or clears out if host is invalid or matches an explicit public suffix
// rule (unlisted single-label hosts such as "localhost" are written to out).
// Normalized IP literals pass through (for example, "[::1]" becomes "::1").
// Use the 2-argument overload when you have no custom rules.
//
// Example:
//   host = "sub.example.co.uk"
//   out = "example.co.uk"
fn extract_etld_plus_one<B>(db: const PslDatabase&, host: const u8[:], out: B&) {
    out.clear();
    var norm_buf: u8[..256] = [];
    guard normalize_domain(host, norm_buf) else { return; }
    let clean_host = norm_buf[..];

    if url::is_ip_address_literal(clean_host) {
        let _ = out.try_set(clean_host);
        return;
    }

    let has_dot = clean_host.count_byte('.') > 0;
    if !has_dot {
        if !is_known_public_suffix(db, clean_host) {
            let _ = out.try_set(clean_host);
        }
        return;
    }

    var suffix: u8[..256] = [];
    let _, ok = find_public_suffix(db, clean_host, suffix);
    guard ok && suffix.len > 0 && !clean_host.eq_ascii_fold(suffix[..]) else {
        return;
    }

    let _ = out.try_set(cookie_internal::psl_find_registrable_domain(clean_host, suffix.len));
}

fn wing_cookie_internal::extract_etld_plus_one_clean<B>(clean_host: const u8[:], out: B&) {
    let dafsa_suf, dafsa_matched, _, _ = url::dafsa_find_public_suffix(clean_host);
    if !clean_host.contains_byte('.') {
        if !(dafsa_matched && dafsa_suf.len == clean_host.len) {
            let _ = out.try_set(clean_host);
        }
        return;
    }

    var suffix_len: i64 = 0;
    if dafsa_matched {
        suffix_len = dafsa_suf.len;
    } else {
        let _, tld, _ = clean_host.rsplit_once_byte('.');
        suffix_len = tld.len;
    }
    guard suffix_len > 0 && suffix_len < clean_host.len else { return; }
    let _ = out.try_set(cookie_internal::psl_find_registrable_domain(clean_host, suffix_len));
}

fn wing_cookie_internal::extract_etld_plus_one_slow<B>(host: const u8[:], out: B&) {
    var norm_buf: u8[..256] = [];
    guard cookie::normalize_domain(host, norm_buf) else { return; }
    let clean_host = norm_buf[..];

    if url::is_ip_address_literal(clean_host) {
        let _ = out.try_set(clean_host);
        return;
    }
    cookie_internal::extract_etld_plus_one_clean(clean_host, out);
}

// Extracts eTLD+1 directly from the compiled DAFSA without building a PslDatabase.
// Prefer this over the PslDatabase overload unless you loaded custom rules via add_rule or
// update_with_list.
//
// Example:
//   host = "api.example.co.uk"
//   out = "example.co.uk"
fn extract_etld_plus_one<B>(host: const u8[:], out: B&) {
    out.clear();
    if cookie_internal::is_simple_cookie_host(host) {
        cookie_internal::extract_etld_plus_one_clean(host, out);
        return;
    }
    cookie_internal::extract_etld_plus_one_slow(host, out);
}

// ---- public suffix & rfc 6265 scoping api ----------------------------------

// Checks whether domain is a public suffix using the compiled DAFSA (no PslDatabase needed).
// Domain cookies must not be set on public suffixes (RFC 6265 Section 5.3).
// Use is_public_suffix(db, ...) or is_known_public_suffix(db, ...) when custom rules are loaded.
fn is_public_suffix_domain(domain: const u8[:]) -> bool {
    if cookie_internal::is_simple_cookie_host(domain) {
        return cookie_internal::is_simple_public_suffix(domain);
    }
    let clean_domain = domain.trim_byte('.').trim_byte('[').trim_byte(']');
    guard clean_domain.len > 0 else { return false; }
    return rfc::is_public_suffix(clean_domain);
}

abortfree fn wing_cookie_internal::ends_with_dot_suffix(domain: const u8[:], suffix: const u8[:]) -> bool {
    guard domain.len > suffix.len else { return false; }
    let dot_idx = domain.len - suffix.len - 1;
    guard dot_idx >= 0 && dot_idx < domain.len && domain[dot_idx] == '.' else { return false; }
    let tail_start = dot_idx + 1;
    guard tail_start >= 0 && tail_start <= domain.len else { return false; }
    return domain[tail_start..].eq_ascii_fold(suffix);
}

// Checks whether host domain-matches cookie_domain (RFC 6265 Section 5.1.3): exact match, or
// dot-bounded suffix match for DNS names (IP literals require exact match).
// Does not reject public suffixes; use the PslDatabase overload if cookie_domain is untrusted.
fn domain_match(host: const u8[:], cookie_domain: const u8[:]) -> bool {
    if cookie_internal::is_simple_cookie_host(host) && cookie_internal::is_simple_cookie_host(cookie_domain) {
        return host == cookie_domain || cookie_internal::ends_with_dot_suffix(host, cookie_domain);
    }
    let clean_host, ok_h = cookie_internal::normalize_match_domain(host);
    let clean_domain, ok_d = cookie_internal::normalize_match_domain(cookie_domain);
    guard ok_h && ok_d else { return false; }

    if clean_host.eq_ascii_fold(clean_domain) {
        return true;
    }
    guard !url::is_ip_address_literal(clean_host) && !url::is_ip_address_literal(clean_domain) else {
        return false;
    }
    return cookie_internal::ends_with_dot_suffix(clean_host, clean_domain);
}

// Same as domain_match(host, cookie_domain), but also returns false when cookie_domain is a
// public suffix in db.
fn domain_match(db: const PslDatabase&, host: const u8[:], cookie_domain: const u8[:]) -> bool {
    guard host.len > 0 && cookie_domain.len > 0 else { return false; }
    guard !is_public_suffix(db, cookie_domain) else { return false; }
    return domain_match(host, cookie_domain);
}

// Computes the default cookie path from request URI path (RFC 6265 Section 5.1.4).
fn compute_default_path<B>(uri_path: const u8[:], out: B&) {
    if uri_path.len == 0 || uri_path[0] != '/' {
        let _ = out.try_set("/");
        return;
    }
    let dir_prefix, _, has_slash = uri_path.rsplit_once_byte('/');
    if !has_slash || dir_prefix.len == 0 {
        let _ = out.try_set("/");
        return;
    }
    var prefix = dir_prefix;
    if prefix.len > out.cap && out.cap >= 0 && out.cap <= uri_path.len {
        let trunc_dir, _, has_prev = uri_path[..out.cap].rsplit_once_byte('/');
        prefix = if has_prev && trunc_dir.len > 0 { trunc_dir } else { "/" };
    }
    let _ = out.try_set(prefix);
}

// Whether request path matches cookie path prefix (RFC 6265 Section 5.1.4).
fn path_match(req_path: const u8[:], cookie_path: const u8[:]) -> bool {
    let req = if req_path.len == 0 { "/" } else { req_path };
    let cpath = if cookie_path.len == 0 { "/" } else { cookie_path };
    let rest, ok = req.strip_prefix(cpath);
    guard ok else { return false; }
    return rest.len == 0 || goose_core::ends_with(cpath, "/") || rest[0] == '/';
}

// ---- runtime updatable psl database ----------------------------------------

fn wing_cookie_internal::strip_psl_line_comment_or_space(line: const u8[:]) -> const u8[:] {
    let before_comment, _, _ = line.split_once("//");
    for i in before_comment.len {
        if goose_core::is_ascii_space(before_comment[i]) {
            return before_comment[..i];
        }
    }
    return before_comment;
}

// Parses a Public Suffix List rule line into a PslRule.
//
// Example:
//   line = "*.co.uk", sec = PslSection.Icann
//   returns: PslRule { pattern: "co.uk", rule_type: Wildcard, section: Icann }, ok = true
fn parse_rule_line(line: const u8[:], sec: PslSection) -> PslRule, bool {
    let clean = cookie_internal::strip_psl_line_comment_or_space(line.trim_ascii_space());
    guard clean.len > 0 else { return PslRule { .. }, false; }

    var r_type = PslRuleType.Normal;
    var pat = clean;
    let exc_rest, is_exc = clean.strip_prefix("!");
    if is_exc {
        r_type = PslRuleType.Exception;
        pat = exc_rest;
    } else {
        let wild_rest, is_wild = clean.strip_prefix("*.");
        if is_wild {
            r_type = PslRuleType.Wildcard;
            pat = wild_rest;
        }
    }
    guard pat.len > 0 && pat.len <= 64 && !pat.contains_byte('*')
        && !rfc_internal::is_invalid_psl_domain_syntax(pat) else {
        return PslRule { .. }, false;
    }

    let rule = cookie_internal::new_psl_rule(pat, r_type, sec);
    guard rule.pattern.len > 0 else { return PslRule { .. }, false; }
    return rule, true;
}

// Ingests official Mozilla public suffix list format, preserving ICANN vs Private sections.
// Returns `false` if rule storage capacity is exceeded.
fn update_with_list(db: PslDatabase&, psl_text: const u8[:]) -> bool {
    var current_section = PslSection.Icann;
    var tok = goose_core::make_byte_tokenizer(psl_text, '\n');
    loop {
        let raw_line, ok = goose_core::token_next(tok);
        guard ok else { break; }
        let line = raw_line.trim_ascii_space();
        if goose_core::starts_with(line, "// ===BEGIN ICANN DOMAINS===") {
            current_section = PslSection.Icann;
        } else if goose_core::starts_with(line, "// ===BEGIN PRIVATE DOMAINS===") {
            current_section = PslSection.Private;
        } else {
            let rule, rule_ok = parse_rule_line(line, current_section);
            if rule_ok {
                db.rules.push(rule);
            }
        }
    }
    return true;
}

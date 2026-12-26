// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// X.509 Subject Alternative Name (RFC 6125), Name Constraints (RFC 5280 §4.2.1.10),
// trust anchor matching, and certificate signature verification APIs.
// ============================================================================
// X.509 SAN and Name Constraints API (tls/x509_san.goose, RFC 6125, RFC 5280)
// ----------------------------------------------------------------------------
//   SAN match   -> match_cert_san_host / match_dns_san / match_ip_san
//   constraints -> parse_name_constraints / check_name_constraints
//   anchors     -> matches_trust_anchor / validate_cidr_mask / validate_san_dns_name
//
// Usage:
//   let ok = tls::match_cert_san_host(cert, raw_cert, "example.com");
//   let valid = validate_cidr_mask(mask);
// ============================================================================
namespace wing_tls;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.psl;
import .internal;
import .asn1;
import .record;
import .types;
import .pki_sig_internal;
import .pki_x509_ext_internal;
import .pki_nc_san_internal;
import .pki_ocsp_internal;
import .pki_crl_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

fn matches_trust_anchor(store: const TrustAnchorStore&, cert: const ParsedCert&, raw_cert: const u8[:]) -> bool {
    let s_slice = span_slice(raw_cert, cert.subject_raw);
    let spki_slice = span_slice(raw_cert, cert.spki_raw);
    let s_hash = core::sha256(s_slice);
    let spki_hash = core::sha256(spki_slice);
    let cert_hash = core::sha256(raw_cert);

    for &a in store.anchors {
        let dn_ok = core::ct_eq_tag32(a.subject_dn_sha256, s_hash) ||
            tls_internal::x509_dn_equal_canonical(a.subject_raw[..], s_slice);
        if a.is_valid &&
            dn_ok &&
            core::ct_eq_tag32(a.spki_sha256, spki_hash) &&
            (!a.has_cert_der_hash || core::ct_eq_tag32(a.cert_der_sha256, cert_hash)) {
            return true;
        }
    }
    return false;
}

// Matches a single DNS hostname against a SAN entry (RFC 6125 Section 6.4.3).
// - Wildcard '*' is only permitted in the leftmost label.
// - Must NOT match apex domain (e.g. *.example.com does not match example.com).
// - Must NOT match multi-level subdomains (e.g. *.example.com does not match a.b.example.com).
// - Case-insensitive comparison.
fn x509_strip_trailing_dot(s: const u8[:]) -> const u8[:] {
    if s.len > 1 && s[s.len - 1] == '.' {
        return s[..^1];
    }
    return s;
}

inline fn x509_is_ip_literal(host: const u8[:]) -> bool {
    var is_ip = true;
    for b in host {
        if (b < '0' || b > '9') && b != '.' {
            is_ip = false;
            break;
        }
    }
    return is_ip && host.contains_byte('.');
}

fn x509_match_wildcard_san(pat: const u8[:], host: const u8[:]) -> bool {
    guard pat.len >= 3 && pat[0] == '*' && pat[1] == '.' else { return false; }
    let suffix = pat[2..];
    guard !suffix.contains_byte('*') && suffix.contains_byte('.') else { return false; }
    guard !rfc::is_public_suffix(suffix) else { return false; }
    guard !x509_is_ip_literal(host) else { return false; }

    let dot_idx = host.index_of_byte('.');
    guard dot_idx > 0 && dot_idx < host.len else { return false; }
    let host_remainder = host[dot_idx + 1..];
    return host_remainder.eq_ascii_fold(suffix);
}

// Matches a single DNS hostname against a SAN entry (RFC 6125 Section 6.4.3).
// - Trailing dots in presented and reference identifiers are normalized/stripped.
// - Embedded NUL bytes rejected (CVE-2009-3555 / CVE-2021-3712).
// - Wildcard '*' is only permitted in the leftmost label.
// - Must NOT match apex domain (e.g. *.example.com does not match example.com).
// - Must NOT match multi-level subdomains (e.g. *.example.com does not match a.b.example.com).
// - Case-insensitive comparison.
fn match_dns_san(san_pattern: const u8[:], host: const u8[:]) -> bool {
    guard san_pattern.len > 0 && host.len > 0 else { return false; }
    guard !san_pattern.contains_byte(0) && !host.contains_byte(0) else { return false; }

    let pat = x509_strip_trailing_dot(san_pattern);
    let h = x509_strip_trailing_dot(host);
    guard pat.len > 0 && h.len > 0 else { return false; }
    guard !x509_is_ip_literal(h) && !h.contains_byte(':') else { return false; }

    if pat.eq_ascii_fold(h) {
        return true;
    }

    return x509_match_wildcard_san(pat, h);
}

// Matches URI SAN and enforces RFC 5280 / CVE-2024-45341 / CVE-2021-3712 defense:
// - IPv6 zone IDs (%zone) inside URIs MUST NOT bypass URI name constraints and must be rejected.
// - Embedded NUL bytes MUST be rejected.
// Defense(uri-san-zone): Rejects '%' zone IDs and NUL bytes in URI SAN comparisons (RFC 5280).
fn match_uri_san(san_uri_host: const u8[:], request_host: const u8[:]) -> bool {
    if san_uri_host.contains_byte('%') || request_host.contains_byte('%') {
        return false;
    }
    if san_uri_host.contains_byte(0) || request_host.contains_byte(0) {
        return false;
    }
    return san_uri_host.eq_ascii_fold(request_host);
}

// Validates DNS name syntax for SAN (RFC 5280 §4.2.1.6, RFC 1034 §3.5, RFC 1123 §2.1, RFC 6125 §6.4.3):
// - Length between 1 and 253 octets.
// - Must not start or end with a dot.
// - No adjacent dots ('..').
// - Each label 1..63 octets.
// - Each label chars: alphanumeric or hyphen; wildcard '*' allowed only as single character in leftmost label.
// - Hyphen must not be leading or trailing character in any label.
fn validate_san_dns_name(dns: const u8[:]) -> bool {
    guard dns.len >= 1 && dns.len <= 253 else { return false; }
    guard dns[0] != '.' && dns[dns.len - 1] != '.' else { return false; }

    var tok = goose_core::make_byte_tokenizer(dns, '.');
    var label_idx: i64 = 0;
    loop {
        let label, ok = goose_core::token_next(tok);
        if !ok { break; }
        guard tls_internal::x509_validate_dns_label(label, label_idx) else { return false; }
        label_idx++;
    }
    return label_idx > 0;
}

// RFC 5280 Section 4.2.1.6: Subject Alternative Name - Parses GeneralNames with transactional rollback.
//
// Example:
//   san_der = 0x30 0x0E 0x82 0x0C "example.com"
//   returns: ok = true, out_sans contains SanType.Dns "example.com"
fn parse_san_extension<S>(san_der: const u8[:], out_sans: S&) -> bool {
    var committed = false;
    defer if !committed { out_sans.clear(); };

    var names_seq = core::cursor_from(san_der[..0]);
    guard tls_internal::x509_open_san_sequence(san_der, names_seq) else { return false; }
    out_sans.clear();

    var count: i64 = 0;
    while names_seq.cursor_len() > 0 {
        guard tls_internal::x509_parse_single_san(names_seq, out_sans) else { return false; }
        count++;
    }
    guard count > 0 else { return false; }
    committed = true;
    return true;
}

// Streams and validates all SAN entries on `cert`, returning true iff valid and at least one
// dNSName or iPAddress SAN matches `host` (RFC 6125 / RFC 9525: URI SANs never match TLS hosts).
fn match_cert_san_host(cert: const ParsedCert&, raw_cert: const u8[:], host: const u8[:]) -> bool {
    guard cert.has_san else { return false; }
    var names_seq = core::cursor_from(raw_cert[..0]);
    guard tls_internal::x509_open_san_sequence(span_slice(raw_cert, cert.san_raw), names_seq) else { return false; }
    var matched = false;
    var seen_any = false;
    while names_seq.cursor_len() > 0 {
        let entry, ok = tls_internal::x509_next_san_entry(names_seq);
        guard ok else { return false; }
        let is_tls_host_san = entry.san_type == SanType.Dns || entry.san_type == SanType.Ip;
        if !matched && is_tls_host_san && match_san(entry, host) {
            matched = true;
        }
        seen_any = true;
    }
    return seen_any && matched;
}

// Matches an IP SAN (binary 4 or 16 octets) against a target IP host (either text IPv4/IPv6 or raw binary).
fn match_ip_san(san_ip: const u8[:], host: const u8[:]) -> bool {
    guard san_ip.len == 4 || san_ip.len == 16 else { return false; }
    if tls_internal::match_ip_san_text(san_ip, host) {
        return true;
    }
    return host.len == san_ip.len && host == san_ip;
}

// Matches any single SAN entry against target hostname or IP address.
fn match_san(san: const SanEntry&, host: const u8[:]) -> bool {
    if san.san_type == SanType.Dns {
        return match_dns_san(san.val, host);
    } else if san.san_type == SanType.Ip {
        return tls_internal::match_ip_san_text(san.val, host);
    } else if san.san_type == SanType.Uri {
        return host.contains_byte(':') && tls_internal::x509_has_valid_uri_scheme(host) && match_uri_san(san.val, host);
    }
    return false;
}

// Matches target host against an array of parsed SAN entries.
fn match_any_san<S>(sans: const S&, host: const u8[:]) -> bool {
    for &san in sans {
        if match_san(san, host) {
            return true;
        }
    }
    return false;
}

// Helper to extract and parse SAN entries from a ParsedCert descriptor.
fn get_cert_san_extension<S>(cert: const ParsedCert&, raw_cert: const u8[:], out_sans: S&) -> bool {
    guard cert.has_san else { return false; }
    let san_bytes = span_slice(raw_cert, cert.san_raw);
    return parse_san_extension(san_bytes, out_sans);
}

// Validates that an IPv4 (4-byte) or IPv6 (16-byte) subnet mask is contiguous CIDR.
// In network byte order, once a 0 bit appears, no 1 bit may follow.
fn validate_cidr_mask(mask: const u8[:]) -> bool {
    guard mask.len == 4 || mask.len == 16 else { return false; }
    var seen_zero_bit = false;
    for b in mask {
        guard tls_internal::x509_check_mask_byte(b, seen_zero_bit) else { return false; }
    }
    return true;
}

// RFC 5280 §4.2.1.10: DNS name constraint matching
// DNS name restrictions may be indicated as "example.com" or ".example.com".
// Normalizes trailing dots in candidate and constraint to prevent ExcludedSubtree bypass.
// Rejects embedded NUL bytes (CVE-2021-3712 / OpenSSL #31686).
// Defense(x509-nc-case-fold): ASCII-folds DNS and rfc822 domain comparisons against both
// permitted and excluded subtrees (RFC 5280 Section 4.2.1.10).
fn match_dns_name_constraint(candidate_dns: const u8[:], constraint: const u8[:]) -> bool {
    guard candidate_dns.len > 0 && constraint.len > 0 else { return false; }
    guard !constraint.contains_byte(0) else { return false; }

    let cand = x509_strip_trailing_dot(candidate_dns);
    let cons = x509_strip_trailing_dot(constraint);
    guard tls_internal::x509_validate_dns_candidate(cand) else { return false; }
    guard cons.len > 0 && goose_core::find(cons, "..") < 0 else { return false; }

    if cons[0] == '.' {
        return tls_internal::x509_match_dns_dotted_constraint(cand, cons);
    }
    if cand.eq_ascii_fold(cons) {
        return true;
    }
    return tls_internal::x509_match_dns_subdomain(cand, cons);
}

// RFC 5280 §4.2.1.10: IP address name constraint matching
// Candidate IP is 4 octets (IPv4) or 16 octets (IPv6).
// Constraint MUST be 8 octets (IPv4) or 32 octets (IPv6): IP || Subnet Mask.
fn match_ip_name_constraint(candidate_ip: const u8[:], constraint: const u8[:]) -> bool {
    let is_ipv4 = candidate_ip.len == 4 && constraint.len == 8;
    let is_ipv6 = candidate_ip.len == 16 && constraint.len == 32;
    guard is_ipv4 || is_ipv6 else { return false; }
    let half = candidate_ip.len;
    guard half <= constraint.len else { return false; }
    let subnet_ip = constraint[..half];
    let mask = constraint[half..];
    guard mask.len >= half else { return false; }

    for i in half {
        let cand_masked = candidate_ip[i] & mask[i];
        let sub_masked = subnet_ip[i] & mask[i];
        if cand_masked != sub_masked {
            return false;
        }
    }
    return true;
}

// RFC 5280 §4.2.1.10 & OpenSSL #31392 / CVE-2024-45341 / Go #71208: URI name constraint matching
// Extracts the host component from candidate URI and matches it against the constraint.
// Rejects candidate URIs with userinfo, path/query @ smuggling, or IPv4 literals for dNSName constraints.
// Defense(uri-nc-nul-zone): Rejects embedded NUL and strips IPv6 zone IDs during constraint
// matching so excluded subtrees cannot be bypassed (RFC 5280 Section 4.2.1.10).
fn match_uri_name_constraint(candidate_uri: const u8[:], constraint: const u8[:]) -> bool {
    return tls_internal::x509_match_uri_nc_3state(candidate_uri, constraint) == tls_internal::NcMatchResult.Match;
}

// RFC 5280 §4.2.1.10: rfc822Name (email) name constraint matching.
// - Splits on the last `@` (RFC 5321), strips trailing dots, and folds domain ASCII case.
// - With `@`: local-part matches case-sensitively and host matches case-insensitively.
// - Leading `.`: candidate host after `@` ends with `constraint` case-insensitively.
// - Otherwise: candidate host after `@` matches `constraint` case-insensitively.
fn match_email_name_constraint(candidate_email: const u8[:], constraint: const u8[:]) -> bool {
    return tls_internal::x509_match_email_nc_3state(candidate_email, constraint) == tls_internal::NcMatchResult.Match;
}

// Parses NameConstraints extension (RFC 5280 §4.2.1.10) into bounded stack storage.
// Enforces that empty NameConstraints, non-contiguous masks, non-zero minimums, or present maximums are rejected.
// Example:
//   nc_der = 0x30 ... (DER encoded NameConstraints sequence)
//   returns: ok = true, out_constraints filled with permitted/excluded subtrees
fn parse_name_constraints(nc_der: const u8[:], out_constraints: NameConstraintEntry[..16]&) -> bool {
    var committed = false;
    defer if !committed { out_constraints.clear(); };
    var c = core::cursor_from(nc_der);
    var nc_seq = core::cursor_from(nc_der[..0]);
    if !get_asn1_element(c, rfc::ASN1_TAG_SEQUENCE, nc_seq) { return false; }
    guard c.cursor_len() == 0 && nc_seq.cursor_len() > 0 else { return false; }
    out_constraints.clear();

    var count: i64 = 0;
    var seen_permitted = false;
    var seen_excluded = false;
    while nc_seq.cursor_len() > 0 {
        var tag: u8 = 0;
        var subtrees_elem = core::cursor_from(nc_seq.buf[..0]);
        if !get_any_asn1_element(nc_seq, tag, subtrees_elem) { return false; }

        let is_excluded = (tag == 0xA1);
        let is_permitted = (tag == 0xA0);
        guard (is_permitted && !seen_permitted && !seen_excluded) ||
            (is_excluded && !seen_excluded) else { return false; }
        if is_permitted { seen_permitted = true; }
        if is_excluded { seen_excluded = true; }

        guard tls_internal::x509_parse_subtrees_sequence(
            nc_der, subtrees_elem, is_excluded, out_constraints, count,
        ) else { return false; }
    }
    guard count > 0 else { return false; }
    committed = true;
    return true;
}

// Matches a single SAN against parsed Name Constraints.
fn check_name_constraints(
    constraints: const NameConstraintEntry[..16]&,
    san:         const SanEntry&,
) -> bool {
    var has_permitted = false;
    var matched_permitted = false;

    for &nc in constraints {
        guard tls_internal::x509_eval_single_nc(nc, san, has_permitted, matched_permitted) else {
            return false;
        }
    }

    return !has_permitted || matched_permitted;
}

// Defense(fail-open-sig): Returns Alert.BadCertificate when signature_value or tbs_cert is empty;
// returning CloseNotify treats unsigned certificates as valid (RFC 5280 Section 4.1.1.3).
fn x509_verify_cert_signature(
    child_cert:  const ParsedCert&,
    child_raw:   const u8[:],
    parent_cert: const ParsedCert&,
    parent_raw:  const u8[:],
) -> Alert {
    guard child_cert.signature_value.length > 0 && child_cert.tbs_cert.length > 0 else {
        return Alert.BadCertificate;
    }

    let sig_oid = span_slice(child_raw, child_cert.sig_alg_oid);
    let tbs_data = span_slice(child_raw, child_cert.tbs_cert);
    let sig_bytes = span_slice(child_raw, child_cert.signature_value);
    var parent_pubkey = span_slice(parent_raw, parent_cert.spki_pubkey);

    if parent_pubkey.len >= 2 && parent_pubkey[0] == 0 {
        parent_pubkey = parent_pubkey[1..];
    }

    return tls_internal::x509_verify_signature_by_oid(
        sig_oid, tbs_data, sig_bytes, parent_pubkey, Alert.BadCertificate, child_cert.pss_hash_id,
    );
}

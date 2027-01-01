// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal X.509 certificate chain validation, linkage, and cycle-detection helpers (RFC 5280 §6).
// ============================================================================
// Internal X.509 Chain Builder (tls/x509_chain_internal.goose, RFC 5280)
// ----------------------------------------------------------------------------
//   root check -> validate_self_signed_root_anchor / x509_validate_anchor_validity
//   path order -> x509_validate_ordered_path
//   reordering -> x509_find_valid_reordered_path (bounded DFS)
//
// Usage:
//   let alert = x509_validate_anchor_validity(anchor, now_unix);
//   let ok = validate_self_signed_root_anchor(cert, raw_der);
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .internal;
import .asn1;
import .record;
import .types;
import .pki_sig_internal;
import .pki_x509_ext_internal;
import .pki_nc_san_internal;
import .pki_ocsp_internal;
import .pki_crl_internal;
import .x509_san;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

fn validate_chain_cert_validity(
    cert:              const tls::ParsedCert&,
    now_unix:          i64,
    expired_grace_sec: i64 = 0,
) -> tls::Alert {
    // RFC 5280 §4.1.2.5: Inversion check (notBefore <= notAfter)
    if cert.validity_not_before > cert.validity_not_after {
        return tls::Alert.BadCertificate;
    }
    let bounded_grace = if expired_grace_sec > 0 {
        min(expired_grace_sec, tls::MAX_EXPIRED_LEAF_GRACE_SEC)
    } else {
        0
    };
    let effective_not_after = goose_core::add_sat_i64(cert.validity_not_after, bounded_grace);
    if now_unix < cert.validity_not_before || now_unix > effective_not_after {
        return tls::Alert.CertificateExpired;
    }
    return tls::Alert.CloseNotify;
}

inline fn required_eku_mask_for_role(role: tls::CertValidationRole) -> u8 {
    if role == tls::CertValidationRole.Server {
        return rfc::EKU_SERVER_AUTH | rfc::EKU_ANY;
    }
    if role == tls::CertValidationRole.Client {
        return rfc::EKU_CLIENT_AUTH | rfc::EKU_ANY;
    }
    return rfc::EKU_SERVER_AUTH | rfc::EKU_CLIENT_AUTH | rfc::EKU_ANY;
}

fn validate_end_entity_constraints(
    cert: const tls::ParsedCert&,
    role: tls::CertValidationRole = tls::CertValidationRole.Server,
) -> tls::Alert {
    // RFC 5280 / RFC 8446 §4.4.2: End-entity certificate MUST NOT be a CA
    if cert.is_ca {
        return tls::Alert.BadCertificate;
    }
    // End-entity MUST NOT assert keyCertSign; TLS 1.3 requires digitalSignature (RFC 8446 §4.4.2.2).
    if cert.has_key_usage {
        if (cert.key_usage & rfc::KEY_USAGE_KEY_CERT_SIGN) != 0 ||
            (cert.key_usage & rfc::KEY_USAGE_DIGITAL_SIGNATURE) == 0 {
            return tls::Alert.UnsupportedCertificate;
        }
    }
    // RFC 5280 Section 4.2.1.12 & CABF BR 7.1.2.7.10: End-entity EKU must be non-critical,
    // must not assert anyExtendedKeyUsage, and must permit the TLS peer role.
    if cert.has_eku {
        if cert.eku_is_critical || (cert.eku_mask & rfc::EKU_ANY) != 0 {
            return tls::Alert.UnsupportedCertificate;
        }
        if (cert.eku_mask & required_eku_mask_for_role(role)) == 0 {
            return tls::Alert.UnsupportedCertificate;
        }
    }
    // RFC 5280 §4.2.1.10: Name constraints MUST NOT be used in end-entity certificates
    if cert.has_name_constraints {
        return tls::Alert.BadCertificate;
    }
    return tls::Alert.CloseNotify;
}

fn validate_intermediate_ca_constraints(
    cert:  const tls::ParsedCert&,
    depth: i64,
    role:  tls::CertValidationRole = tls::CertValidationRole.Server,
) -> tls::Alert {
    // RFC 5280 Section 4.2.1.9: Basic Constraints - Conforming CA certificates MUST mark basicConstraints critical with cA=TRUE.
    if !cert.has_basic_constraints || !cert.is_ca || !cert.bc_is_critical {
        return tls::Alert.BadCertificate;
    }
    // Intermediate CA MUST assert keyCertSign if KeyUsage is present
    if cert.has_key_usage && (cert.key_usage & rfc::KEY_USAGE_KEY_CERT_SIGN) == 0 {
        return tls::Alert.UnsupportedCertificate;
    }
    // RFC 5280 Section 4.2.1.12: Extended Key Usage - Constrained intermediate CAs MUST permit the TLS peer role.
    if cert.has_eku && (cert.eku_mask & required_eku_mask_for_role(role)) == 0 {
        return tls::Alert.UnsupportedCertificate;
    }
    // RFC 5280 Section 4.2.1.9: Basic Constraints - max non-self-issued intermediate certs following this cert.
    if cert.path_len_constraint >= 0 && (depth - 1) > cert.path_len_constraint {
        return tls::Alert.BadCertificate;
    }
    return tls::Alert.CloseNotify;
}

fn x509_is_cert_duplicate(
    raw_j:  const u8[:],
    cert_j: const tls::ParsedCert&,
    raw_k:  const u8[:],
    cert_k: const tls::ParsedCert&,
) -> bool {
    let s_j = tls::span_slice(raw_j, cert_j.subject_raw);
    let spki_j = tls::span_slice(raw_j, cert_j.spki_raw);
    let s_k = tls::span_slice(raw_k, cert_k.subject_raw);
    let spki_k = tls::span_slice(raw_k, cert_k.spki_raw);
    return s_j == s_k && spki_j.len > 0 && spki_j == spki_k;
}

inline fn x509_is_self_issued(cert: const tls::ParsedCert&, raw_cert: const u8[:]) -> bool {
    let iss = tls::span_slice(raw_cert, cert.issuer_raw);
    let sub = tls::span_slice(raw_cert, cert.subject_raw);
    return iss.len > 0 && iss == sub;
}

fn x509_count_non_self_issued_below(
    chain_certs: const tls::ParsedCert[..8]&,
    raw_certs:   const u8[:][..8]&,
    up_to_idx:   i64,
) -> i64 {
    let certs = chain_certs[..];
    let raws = raw_certs[..];
    guard certs.len == raws.len else { return 0; }
    let limit = min(up_to_idx, certs.len);
    var count: i64 = 0;
    for j in limit {
        if j > 0 && !x509_is_self_issued(certs[j], raws[j]) {
            count++;
        }
    }
    return count;
}

// RFC 5280 Certificate Chain Validation.
// Returns TlsAlert.CloseNotify (0) on success, or appropriate fatal alert.
fn x509_detect_chain_cycles(chain_certs: const tls::ParsedCert[..8]&, raw_certs: const u8[:][..8]&) -> bool {
    let n = min(chain_certs.len, raw_certs.len);
    for j in n {
        for k in n {
            if j < k && x509_is_cert_duplicate(raw_certs[j], chain_certs[j], raw_certs[k], chain_certs[k]) {
                return true;
            }
        }
    }
    return false;
}

fn x509_verify_cert_sig_with_pss(
    child_cert:  const tls::ParsedCert&,
    child_raw:   const u8[:],
    parent_cert: const tls::ParsedCert&,
    parent_raw:  const u8[:],
) -> tls::Alert {
    guard child_cert.signature_value.length > 0 && child_cert.tbs_cert.length > 0 else {
        return tls::Alert.BadCertificate;
    }
    let sig_oid = tls::span_slice(child_raw, child_cert.sig_alg_oid);
    let tbs_data = tls::span_slice(child_raw, child_cert.tbs_cert);
    let sig_bytes = tls::span_slice(child_raw, child_cert.signature_value);
    var parent_pubkey = tls::span_slice(parent_raw, parent_cert.spki_pubkey);
    if parent_pubkey.len >= 2 && parent_pubkey[0] == 0 {
        parent_pubkey = parent_pubkey[1..];
    }
    return x509_verify_signature_by_oid(
        sig_oid, tbs_data, sig_bytes, parent_pubkey, tls::Alert.BadCertificate, child_cert.pss_hash_id,
    );
}

fn x509_validate_single_chain_cert(
    cert:                   const tls::ParsedCert&,
    raw_cert:               const u8[:],
    i:                      i64,
    non_self_issued_below:  i64,
    is_direct_trust_anchor: bool,
    now_unix:               i64,
    role:                   tls::CertValidationRole = tls::CertValidationRole.Server,
    expired_leaf_grace_sec: i64                     = 0,
) -> tls::Alert {
    if cert.has_unsupported_critical {
        return tls::Alert.UnsupportedExtension;
    }
    if cert.has_malformed_policy_constraints {
        return tls::Alert.BadCertificate;
    }
    guard x509_check_cert_spki_policy(cert, raw_cert) else {
        return tls::Alert.BadCertificate;
    }
    // RFC 5280 Section 4.1.2.6 & 4.2.1.6: CA and SAN-less certs require non-empty Subject DN;
    // end-entity certs with empty Subject DN MUST mark SAN critical.
    if cert.subject_raw.length == 0 {
        guard !cert.is_ca && i == 0 && cert.has_san && cert.san_is_critical else {
            return tls::Alert.BadCertificate;
        }
    }
    // CABF BR Section 7.1.2.7.12: Non-empty Subject DN forbids critical SAN on end-entity certificates.
    if i == 0 && !is_direct_trust_anchor && cert.subject_raw.length > 0 && cert.has_san && cert.san_is_critical {
        return tls::Alert.BadCertificate;
    }
    // RFC 5280 Section 4.1.2.2: Serial Number - End-entity serial MUST be strictly positive (> 0).
    let ser = tls::span_slice(raw_cert, cert.serial_number);
    if i == 0 && !is_direct_trust_anchor && ser.len == 1 && ser[0] == 0x00 {
        return tls::Alert.BadCertificate;
    }
    if cert.has_san {
        guard validate_cert_san_extension(cert, raw_cert) else {
            return tls::Alert.BadCertificate;
        }
    }

    let leaf_grace = if i == 0 && !is_direct_trust_anchor { expired_leaf_grace_sec } else { 0 };
    let val_alert = validate_chain_cert_validity(cert, now_unix, leaf_grace);
    guard val_alert == tls::Alert.CloseNotify else { return val_alert; }

    let sig_oid = tls::span_slice(raw_cert, cert.sig_alg_oid);
    if rfc::is_forbidden_cert_signature_algorithm(sig_oid) {
        return tls::Alert.UnsupportedCertificate;
    }

    if i == 0 && !is_direct_trust_anchor {
        return validate_end_entity_constraints(cert, role);
    } else if i > 0 {
        return validate_intermediate_ca_constraints(cert, goose_core::add_sat_i64(non_self_issued_below, 1), role);
    }
    return tls::Alert.CloseNotify;
}

fn x509_validate_chain_linkage(
    child_cert:  const tls::ParsedCert&,
    child_raw:   const u8[:],
    parent_cert: const tls::ParsedCert&,
    parent_raw:  const u8[:],
) -> tls::Alert {
    let issuer_slice = tls::span_slice(child_raw, child_cert.issuer_raw);
    let next_subject_slice = tls::span_slice(parent_raw, parent_cert.subject_raw);
    if !x509_dn_equal_canonical(issuer_slice, next_subject_slice) {
        return tls::Alert.UnknownCa;
    }

    if child_cert.has_akid && parent_cert.has_skid {
        let child_akid = tls::span_slice(child_raw, child_cert.akid_key_id);
        let parent_skid = tls::span_slice(parent_raw, parent_cert.skid_key_id);
        if child_akid != parent_skid {
            return tls::Alert.UnknownCa;
        }
    }
    return x509_verify_cert_sig_with_pss(child_cert, child_raw, parent_cert, parent_raw);
}

fn x509_check_nc_on_prefix(
    nc_bytes:    const u8[:],
    chain_certs: const tls::ParsedCert[..8]&,
    raw_certs:   const u8[:][..8]&,
    limit:       i64,
) -> bool {
    var nc_entries: tls::NameConstraintEntry[..16] = [];
    guard tls::parse_name_constraints(nc_bytes, nc_entries) else { return false; }
    let certs = chain_certs[..];
    let raws = raw_certs[..];
    guard certs.len == raws.len else { return false; }
    let n = min(limit, certs.len);
    for j in n {
        guard j < certs.len && j < raws.len else { return false; }
        let c .= certs[j];
        let r = raws[j];
        // RFC 5280 Section 4.2.1.10: Name Constraints - Do not apply to self-issued intermediate certificates.
        if j > 0 && x509_is_self_issued(c, r) { continue; }
        guard check_cert_sans_against_nc(nc_entries, c, r) else { return false; }
    }
    return true;
}

// Defense(x509-nc-chain-persist): Enforces every CA's NameConstraints across all non-self-issued
// certs below index k (RFC 5280 Section 4.2.1.10).
fn x509_enforce_chain_name_constraints(
    chain_certs: const tls::ParsedCert[..8]&,
    raw_certs:   const u8[:][..8]&,
) -> tls::Alert {
    let certs = chain_certs[..];
    let raws = raw_certs[..];
    guard certs.len == raws.len else { return tls::Alert.BadCertificate; }
    for k in certs.len {
        guard certs[k].has_name_constraints else { continue; }
        let nc_bytes = tls::span_slice(raws[k], certs[k].name_constraints_raw);
        guard x509_check_nc_on_prefix(nc_bytes, chain_certs, raw_certs, k) else {
            return tls::Alert.BadCertificate;
        }
    }
    return tls::Alert.CloseNotify;
}

fn x509_find_matching_trust_anchor(
    store:    const tls::TrustAnchorStore&,
    cert:     const tls::ParsedCert&,
    raw_cert: const u8[:],
) -> i64 {
    let subj_slice = tls::span_slice(raw_cert, cert.subject_raw);
    let s_hash = core::sha256(subj_slice);
    let spki_hash = core::sha256(tls::span_slice(raw_cert, cert.spki_raw));
    var idx: i64 = 0;
    for &a in store.anchors {
        let dn_ok = core::ct_eq_tag32(a.subject_dn_sha256, s_hash) ||
            x509_dn_equal_canonical(a.subject_raw[..], subj_slice);
        if a.is_valid && dn_ok && core::ct_eq_tag32(a.spki_sha256, spki_hash) {
            return idx;
        }
        idx += 1;
    }
    return -1;
}

fn x509_enforce_anchor_name_constraints(
    anchor:      const tls::TrustAnchor&,
    chain_certs: const tls::ParsedCert[..8]&,
    raw_certs:   const u8[:][..8]&,
    child_count: i64,
) -> tls::Alert {
    guard anchor.has_name_constraints else { return tls::Alert.CloseNotify; }
    guard x509_check_nc_on_prefix(anchor.name_constraints_raw[..], chain_certs, raw_certs, child_count) else {
        return tls::Alert.BadCertificate;
    }
    return tls::Alert.CloseNotify;
}

inline fn x509_validate_anchor_ca_role(
    anchor:                const tls::TrustAnchor&,
    non_self_issued_count: i64,
) -> tls::Alert {
    if anchor.has_validity {
        // RFC 5280 Section 4.2.1.9: Basic Constraints - Conforming CA anchors MUST assert critical cA=TRUE.
        if !anchor.has_basic_constraints || !anchor.is_ca || !anchor.bc_is_critical {
            return tls::Alert.BadCertificate;
        }
    } else if anchor.has_basic_constraints && !anchor.is_ca {
        return tls::Alert.BadCertificate;
    }
    if anchor.has_key_usage && (anchor.key_usage & rfc::KEY_USAGE_KEY_CERT_SIGN) == 0 {
        return tls::Alert.UnsupportedCertificate;
    }
    if anchor.path_len_constraint >= 0 && non_self_issued_count > anchor.path_len_constraint {
        return tls::Alert.BadCertificate;
    }
    return tls::Alert.CloseNotify;
}

inline fn x509_validate_anchor_validity(anchor: const tls::TrustAnchor&, now_unix: i64) -> tls::Alert {
    guard anchor.has_validity else { return tls::Alert.CloseNotify; }
    if anchor.validity_not_before > anchor.validity_not_after {
        return tls::Alert.BadCertificate;
    }
    if now_unix < anchor.validity_not_before || now_unix > anchor.validity_not_after {
        return tls::Alert.CertificateExpired;
    }
    return tls::Alert.CloseNotify;
}

fn x509_validate_anchor_constraints(
    anchor:                const tls::TrustAnchor&,
    is_signing_children:   bool,
    non_self_issued_count: i64,
    now_unix:              i64,
    role:                  tls::CertValidationRole = tls::CertValidationRole.Server,
) -> tls::Alert {
    if is_signing_children {
        let ca_alert = x509_validate_anchor_ca_role(anchor, non_self_issued_count);
        guard ca_alert == tls::Alert.CloseNotify else { return ca_alert; }
    }
    if anchor.has_eku && (anchor.eku_mask & required_eku_mask_for_role(role)) == 0 {
        return tls::Alert.UnsupportedCertificate;
    }
    return x509_validate_anchor_validity(anchor, now_unix);
}

fn x509_verify_cert_against_anchor(
    cert:                  const tls::ParsedCert&,
    raw_cert:              const u8[:],
    anchor:                const tls::TrustAnchor&,
    non_self_issued_count: i64,
    now_unix:              i64,
    role:                  tls::CertValidationRole = tls::CertValidationRole.Server,
) -> tls::Alert {
    let c_alert = x509_validate_anchor_constraints(anchor, true, non_self_issued_count, now_unix, role);
    guard c_alert == tls::Alert.CloseNotify else { return c_alert; }
    let sig_oid = tls::span_slice(raw_cert, cert.sig_alg_oid);
    let tbs_data = tls::span_slice(raw_cert, cert.tbs_cert);
    let sig_bytes = tls::span_slice(raw_cert, cert.signature_value);
    return x509_verify_signature_by_oid(
        sig_oid, tbs_data, sig_bytes, anchor.spki_pubkey[..], tls::Alert.BadCertificate, cert.pss_hash_id,
    );
}

// Defense(x509-anchor-selfsig): Verifies self-issued trust anchor signatures, resets ParsedCert
// on reuse, and rejects duplicate AKID/SKID extensions.
fn x509_validate_direct_anchor_node(
    chain_certs: const tls::ParsedCert[..8]&,
    raw_certs:   const u8[:][..8]&,
    top_idx:     i64,
    anchor:      const tls::TrustAnchor&,
    now_unix:    i64,
    role:        tls::CertValidationRole,
) -> tls::Alert {
    guard top_idx >= 0 && top_idx < chain_certs.len && top_idx < raw_certs.len else {
        return tls::Alert.BadCertificate;
    }
    let cert .= chain_certs[top_idx];
    let raw_cert = raw_certs[top_idx];
    // For directly pinned single certs, require full DER digest match when the anchor came from a cert.
    if top_idx == 0 && anchor.has_cert_der_hash {
        let cert_hash = core::sha256(raw_cert);
        guard core::ct_eq_tag32(anchor.cert_der_sha256, cert_hash) else {
            return tls::Alert.BadCertificate;
        }
    }
    let below_anchor = if top_idx > 0 {
        x509_count_non_self_issued_below(chain_certs, raw_certs, top_idx)
    } else {
        0
    };
    let anchor_alert = x509_validate_anchor_constraints(anchor, top_idx > 0, below_anchor, now_unix, role);
    guard anchor_alert == tls::Alert.CloseNotify else { return anchor_alert; }

    let issuer_slice = tls::span_slice(raw_cert, cert.issuer_raw);
    let subject_slice = tls::span_slice(raw_cert, cert.subject_raw);
    if issuer_slice == subject_slice && cert.signature_value.length > 0 {
        let self_alert = x509_verify_cert_sig_with_pss(cert, raw_cert, cert, raw_cert);
        guard self_alert == tls::Alert.CloseNotify else { return self_alert; }
    }
    return x509_enforce_anchor_name_constraints(anchor, chain_certs, raw_certs, top_idx);
}

fn x509_validate_trust_anchor_node(
    chain_certs:           const tls::ParsedCert[..8]&,
    raw_certs:             const u8[:][..8]&,
    top_idx:               i64,
    trust_store:           const tls::TrustAnchorStore&,
    non_self_issued_count: i64,
    now_unix:              i64,
    role:                  tls::CertValidationRole = tls::CertValidationRole.Server,
) -> tls::Alert {
    guard top_idx >= 0 && top_idx < chain_certs.len && top_idx < raw_certs.len else {
        return tls::Alert.BadCertificate;
    }
    let cert .= chain_certs[top_idx];
    let raw_cert = raw_certs[top_idx];
    let direct_idx = x509_find_matching_trust_anchor(trust_store, cert, raw_cert);
    if direct_idx >= 0 && direct_idx < trust_store.anchors.len {
        return x509_validate_direct_anchor_node(
            chain_certs, raw_certs, top_idx, trust_store.anchors[direct_idx], now_unix, role,
        );
    }

    guard cert.signature_value.length > 0 && cert.tbs_cert.length > 0 else {
        return tls::Alert.BadCertificate;
    }

    let issuer_slice = tls::span_slice(raw_cert, cert.issuer_raw);
    let child_count = goose_core::add_sat_i64(top_idx, 1);
    var saw_candidate = false;
    var last_alert = tls::Alert.UnknownCa;
    for &anchor in trust_store.anchors {
        guard anchor.is_valid && anchor.has_pub_material else { continue; }
        guard x509_dn_equal_canonical(anchor.subject_raw[..], issuer_slice) else { continue; }
        if cert.has_akid && anchor.has_skid {
            guard tls::span_slice(raw_cert, cert.akid_key_id) == anchor.skid_key_id[..] else { continue; }
        }
        saw_candidate = true;
        var alert = x509_verify_cert_against_anchor(cert, raw_cert, anchor, non_self_issued_count, now_unix, role);
        if alert == tls::Alert.CloseNotify {
            alert = x509_enforce_anchor_name_constraints(anchor, chain_certs, raw_certs, child_count);
        }
        if alert == tls::Alert.CloseNotify {
            return tls::Alert.CloseNotify;
        }
        last_alert = alert;
    }
    return if saw_candidate { last_alert } else { tls::Alert.UnknownCa };
}

fn x509_validate_chain_nodes(
    chain_certs:            const tls::ParsedCert[..8]&,
    raw_certs:              const u8[:][..8]&,
    trust_store:            const tls::TrustAnchorStore&,
    is_direct_trust_anchor: bool,
    now_unix:               i64,
    role:                   tls::CertValidationRole = tls::CertValidationRole.Server,
    expired_leaf_grace_sec: i64                     = 0,
) -> tls::Alert {
    let certs = chain_certs[..];
    let raws = raw_certs[..];
    guard certs.len == raws.len else { return tls::Alert.BadCertificate; }
    let n = certs.len;
    for i in n {
        guard i < certs.len && i < raws.len else { return tls::Alert.BadCertificate; }
        let c .= certs[i];
        let r = raws[i];
        let non_si_below = x509_count_non_self_issued_below(chain_certs, raw_certs, i);
        let cert_alert = x509_validate_single_chain_cert(
            c, r, i, non_si_below,
            is_direct_trust_anchor, now_unix, role, expired_leaf_grace_sec,
        );
        guard cert_alert == tls::Alert.CloseNotify else { return cert_alert; }
        if i + 1 == n {
            let total_non_si = x509_count_non_self_issued_below(chain_certs, raw_certs, n);
            let ta_alert = x509_validate_trust_anchor_node(
                chain_certs, raw_certs, i, trust_store, total_non_si, now_unix, role,
            );
            guard ta_alert == tls::Alert.CloseNotify else { return ta_alert; }
        }
    }
    if n > 1 {
        for i in n - 1 {
            guard i + 1 < certs.len && i + 1 < raws.len else { return tls::Alert.BadCertificate; }
            let link_alert = x509_validate_chain_linkage(
                certs[i], raws[i], certs[i + 1], raws[i + 1],
            );
            guard link_alert == tls::Alert.CloseNotify else { return link_alert; }
        }
    }
    return tls::Alert.CloseNotify;
}

// Validates CABF BR / RFC 5280 self-signed Root CA constraints on AKI and EKU extensions.
fn validate_self_signed_root_anchor(cert: const tls::ParsedCert&, raw_cert_der: const u8[:]) -> bool {
    guard cert.is_ca && x509_is_self_issued(cert, raw_cert_der) else { return true; }
    // CABF BR Section 7.1.2.1.2: Root CA certificates MUST NOT contain ExtendedKeyUsage.
    guard !cert.has_eku else { return false; }
    if cert.has_akid_ext {
        guard cert.has_akid && !cert.akid_has_extra_fields else { return false; }
        if cert.has_skid {
            let akid = tls::span_slice(raw_cert_der, cert.akid_key_id);
            let skid = tls::span_slice(raw_cert_der, cert.skid_key_id);
            guard akid == skid else { return false; }
        }
    }
    return true;
}

fn x509_validate_ordered_path(
    chain_certs:            const tls::ParsedCert[..8]&,
    raw_certs:              const u8[:][..8]&,
    trust_store:            const tls::TrustAnchorStore&,
    now_unix:               i64,
    role:                   tls::CertValidationRole = tls::CertValidationRole.Server,
    expired_leaf_grace_sec: i64                     = 0,
) -> tls::Alert {
    if x509_detect_chain_cycles(chain_certs, raw_certs) {
        return tls::Alert.BadCertificate;
    }
    let certs = chain_certs[..];
    let raws = raw_certs[..];
    guard certs.len > 0 && certs.len == raws.len else { return tls::Alert.BadCertificate; }
    let is_direct_trust_anchor = certs.len == 1 && tls::matches_trust_anchor(trust_store, certs[0], raws[0]);
    if certs.len == 1 && certs[0].is_ca && !is_direct_trust_anchor {
        if x509_find_matching_trust_anchor(trust_store, certs[0], raws[0]) >= 0 {
            return tls::Alert.BadCertificate;
        }
        return tls::Alert.UnknownCa;
    }
    let nodes_alert = x509_validate_chain_nodes(
        chain_certs, raw_certs, trust_store, is_direct_trust_anchor,
        now_unix, role, expired_leaf_grace_sec,
    );
    guard nodes_alert == tls::Alert.CloseNotify else { return nodes_alert; }
    return x509_enforce_chain_name_constraints(chain_certs, raw_certs);
}

fn x509_try_subpath(
    chain_certs:            const tls::ParsedCert[..8]&,
    raw_certs:              const u8[:][..8]&,
    path_idxs:              const i64[..8]&,
    trust_store:            const tls::TrustAnchorStore&,
    now_unix:               i64,
    role:                   tls::CertValidationRole,
    expired_leaf_grace_sec: i64,
) -> bool {
    var sub_certs: tls::ParsedCert[..8] = [];
    var sub_raws:  (const u8[:])[..8]   = [];
    for idx in path_idxs {
        guard idx >= 0 && idx < chain_certs.len && idx < raw_certs.len else { return false; }
        guard sub_certs.try_push(chain_certs[idx]) && sub_raws.try_push(raw_certs[idx]) else { return false; }
    }
    return x509_validate_ordered_path(
        sub_certs, sub_raws, trust_store, now_unix, role, expired_leaf_grace_sec,
    ) == tls::Alert.CloseNotify;
}

inline fn x509_node_can_anchor(
    c:                      const tls::ParsedCert&,
    r:                      const u8[:],
    u:                      i64,
    n:                      i64,
    trust_store:            const tls::TrustAnchorStore&,
    now_unix:               i64,
    role:                   tls::CertValidationRole,
    expired_leaf_grace_sec: i64,
) -> bool {
    let cert_ok = x509_validate_single_chain_cert(
        c, r, u, 0,
        n == 1 && tls::matches_trust_anchor(trust_store, c, r),
        now_unix, role, expired_leaf_grace_sec,
    ) == tls::Alert.CloseNotify;
    guard cert_ok else { return false; }
    if tls::matches_trust_anchor(trust_store, c, r) { return true; }
    var prefix_certs: tls::ParsedCert[..8] = [];
    var prefix_raws:  (const u8[:])[..8]   = [];
    guard prefix_certs.try_push(c) && prefix_raws.try_push(r) else { return false; }
    return x509_validate_trust_anchor_node(
        prefix_certs, prefix_raws, 0, trust_store, 0, now_unix, role,
    ) == tls::Alert.CloseNotify;
}

fn x509_precompute_reordered_graph(
    chain_certs:            const tls::ParsedCert[..8]&,
    raw_certs:              const u8[:][..8]&,
    trust_store:            const tls::TrustAnchorStore&,
    now_unix:               i64,
    role:                   tls::CertValidationRole,
    expired_leaf_grace_sec: i64,
    out_edges:              bool[64]&,
    out_can_anchor:         bool[8]&,
) {
    let n = min(chain_certs.len, raw_certs.len);
    for u in n {
        guard u < chain_certs.len && u < raw_certs.len && u < 8 else { break; }
        let c .= chain_certs[u];
        let r = raw_certs[u];
        out_can_anchor[u] = x509_node_can_anchor(
            c, r, u, n, trust_store, now_unix, role, expired_leaf_grace_sec,
        );
        for v in n {
            guard v < chain_certs.len && v < raw_certs.len && v < 8 else { break; }
            if u == v { continue; }
            let vc .= chain_certs[v];
            let vr = raw_certs[v];
            let u_iss = tls::span_slice(r, c.issuer_raw);
            let v_sub = tls::span_slice(vr, vc.subject_raw);
            if !x509_dn_equal_canonical(u_iss, v_sub) { continue; }
            let e_idx = u * 8 + v;
            guard e_idx >= 0 && e_idx < 64 else { continue; }
            out_edges[e_idx] = x509_validate_chain_linkage(c, r, vc, vr) == tls::Alert.CloseNotify;
        }
    }
}

recursive fn x509_dfs_reordered_path(
    chain_certs:            const tls::ParsedCert[..8]&,
    raw_certs:              const u8[:][..8]&,
    path_idxs:              i64[..8]&,
    used_mask:              u64,
    trust_store:            const tls::TrustAnchorStore&,
    now_unix:               i64,
    role:                   tls::CertValidationRole,
    expired_leaf_grace_sec: i64,
    edge_ok:                const bool[64]&,
    can_anchor:             const bool[8]&,
    budget:                 i64&,
) -> bool {
    guard budget > 0 else { return false; }
    budget -= 1;
    let last_pos = path_idxs.len - 1;
    guard last_pos >= 0 && last_pos < path_idxs.len else { return false; }
    let tail_idx = path_idxs[last_pos];
    guard tail_idx >= 0 && tail_idx < chain_certs.len && tail_idx < 8 else { return false; }
    let skip_direct_shortcut = chain_certs.len > 1 &&
        raw_certs.len > 0 &&
        path_idxs.len == 1 &&
        tls::matches_trust_anchor(trust_store, chain_certs[0], raw_certs[0]);
    if path_idxs.len >= 1 && !skip_direct_shortcut && can_anchor[tail_idx] && x509_try_subpath(
        chain_certs, raw_certs, path_idxs, trust_store, now_unix, role, expired_leaf_grace_sec,
    ) {
        return true;
    }
    guard path_idxs.len >= 1 && path_idxs.len < chain_certs.len && path_idxs.len < MAX_CHAIN_DEPTH else {
        return false;
    }
    for cand in chain_certs.len {
        let bit: u64 = 1 << (cand as u64);
        if (used_mask & bit) != 0 { continue; }
        guard cand < 8 else { break; }
        let e_idx = tail_idx * 8 + cand;
        guard e_idx >= 0 && e_idx < 64 && edge_ok[e_idx] else { continue; }
        guard path_idxs.try_push(cand) else { return false; }
        let ok = x509_dfs_reordered_path(
            chain_certs, raw_certs, path_idxs, used_mask | bit,
            trust_store, now_unix, role, expired_leaf_grace_sec,
            edge_ok, can_anchor, budget,
        );
        path_idxs.pop();
        if ok { return true; }
    }
    return false;
}

fn x509_find_valid_reordered_path(
    chain_certs:            const tls::ParsedCert[..8]&,
    raw_certs:              const u8[:][..8]&,
    trust_store:            const tls::TrustAnchorStore&,
    now_unix:               i64,
    role:                   tls::CertValidationRole = tls::CertValidationRole.Server,
    expired_leaf_grace_sec: i64                     = 0,
) -> bool {
    let n = min(chain_certs.len, raw_certs.len);
    // Reject identical DER duplicates or any chain entry duplicating the leaf (RFC 5280 cycle)
    // while keeping distinct cross-signed intermediates (different DER, same subject + SPKI).
    for j in n {
        for k in n {
            if j < k && (raw_certs[j] == raw_certs[k] ||
                (j == 0 && x509_is_cert_duplicate(raw_certs[0], chain_certs[0], raw_certs[k], chain_certs[k]))) {
                return false;
            }
        }
    }
    var edge_ok:    bool[64] = [false; 64];
    var can_anchor: bool[8]  = [false; 8];
    x509_precompute_reordered_graph(
        chain_certs, raw_certs, trust_store, now_unix, role, expired_leaf_grace_sec,
        edge_ok, can_anchor,
    );
    var path_idxs: i64[..8] = [0];
    var budget:    i64      = 64;
    return x509_dfs_reordered_path(
        chain_certs, raw_certs, path_idxs, 1,
        trust_store, now_unix, role, expired_leaf_grace_sec,
        edge_ok, can_anchor, budget,
    );
}

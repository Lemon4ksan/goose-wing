// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic zero-allocation X.509 PKI certificate parser and RFC 5280 chain validator.
// Conforms to RFC 5280, RFC 6125 (SAN matching), and RFC 8446 Section 4.4.3 (CertificateVerify).
// ============================================================================
// X.509 Certificate API and Trust Pool (tls/x509.goose, RFC 5280)
// ----------------------------------------------------------------------------
//   cert DER -> parse_x509_certificate -> verify_certificate_chain
//   anchors  -> add_trust_anchor* / trust_store_alloc / retain / release
//   signing  -> build_certificate_verify_message / verify_signature_scheme_*
//
// Usage:
//   let h, ok = trust_store_alloc();
//   defer trust_store_release(h);
// ============================================================================
namespace wing_tls;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .internal;
import .record;
import .asn1;
import .types;
import .sct;
import .pki_sig_internal;
import .pki_x509_ext_internal;
import .pki_nc_san_internal;
import .pki_ocsp_internal;
import .pki_crl_internal;
import .pki_slot_internal;
import .x509_san;
import .x509_chain_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

// Parses raw X.509 certificate DER into zero-allocation ParsedCert descriptor (RFC 5280 Section 4.1).
// Extracts spans for tbsCertificate, serial, issuer, validity, subject, SPKI, and signature.

//
// Example:
//   raw_cert = "\x30\x82\x01\x20\x30\x81\xC8..." (valid X.509 DER Certificate)
//   returns: true, out.raw_len = 292, out.signature_value.length = 64
fn parse_x509_certificate(raw_cert: const u8[:], out: ParsedCert&) -> bool {
    out = ParsedCert { .. };
    var committed = false;
    defer if !committed { out = ParsedCert { .. }; };

    out.raw_len = raw_cert.len as u32;
    var cert_seq = core::cursor_from(raw_cert[..0]);
    guard tls_internal::x509_read_outer_sequence(raw_cert, cert_seq) else { return false; }

    // TBSCertificate SEQUENCE
    let cert_seq_end = raw_cert.len;
    let tbs_raw_start = cert_seq.buf;
    var tbs_seq = core::cursor_from(raw_cert[..0]);
    if !get_asn1_element(cert_seq, rfc::ASN1_TAG_SEQUENCE, tbs_seq) { return false; }
    let tbs_tlv_len = goose_core::sub_sat_i64(tbs_raw_start.len, cert_seq.buf.len);
    let tbs_end = goose_core::sub_sat_i64(cert_seq_end, cert_seq.buf.len);
    out.tbs_cert = span_from_end(cert_seq_end, cert_seq.buf.len, tbs_tlv_len);

    let inner_sig_span, ok_tbs = tls_internal::x509_read_tbs_components(raw_cert, tbs_seq, tbs_end, out);
    guard ok_tbs else { return false; }
    let inner_sig_alg = span_slice(raw_cert, inner_sig_span);
    guard tls_internal::x509_read_outer_signature(
        raw_cert, cert_seq, cert_seq_end, inner_sig_alg, out,
    ) else {
        return false;
    }
    committed = true;
    return true;
}

fn add_trust_anchor(store: TrustAnchorStore&, subject_raw: const u8[:], spki_raw: const u8[:]) -> bool {
    var anchor = TrustAnchor {
        subject_dn_sha256: core::sha256(subject_raw),
        spki_sha256:       core::sha256(spki_raw),
        is_valid:          true,
    };
    let subj_ok = anchor.subject_raw.try_set(subject_raw);
    let pk_ok = tls_internal::extract_spki_pubkey_material(spki_raw, anchor.spki_pubkey);
    anchor.has_pub_material = subj_ok && pk_ok;
    if !anchor.has_pub_material {
        anchor.subject_raw.clear();
        anchor.spki_pubkey.clear();
    }
    return store.anchors.try_push(anchor);
}

// Parses a DER-encoded X.509 certificate and adds its Subject DN and SPKI to the trust anchor store.
fn add_trust_anchor_cert_der(store: TrustAnchorStore&, raw_cert_der: const u8[:]) -> bool {
    var cert = ParsedCert { .. };
    guard parse_x509_certificate(raw_cert_der, cert) else { return false; }
    guard !cert.has_unsupported_critical &&
        tls_internal::x509_check_cert_spki_policy(cert, raw_cert_der) &&
        tls_internal::validate_self_signed_root_anchor(cert, raw_cert_der) else {
        return false;
    }
    let subj = span_slice(raw_cert_der, cert.subject_raw);
    let spki = span_slice(raw_cert_der, cert.spki_raw);
    guard subj.len > 0 && spki.len > 0 else { return false; }

    let cert_hash = core::sha256(raw_cert_der);
    for &existing in store.anchors {
        if existing.is_valid &&
            existing.has_cert_der_hash &&
            core::ct_eq_tag32(existing.cert_der_sha256, cert_hash) {
            return true;
        }
    }

    var anchor = TrustAnchor {
        subject_dn_sha256:     core::sha256(subj),
        spki_sha256:           core::sha256(spki),
        cert_der_sha256:       cert_hash,
        has_cert_der_hash:     true,
        key_usage:             cert.key_usage,
        has_key_usage:         cert.has_key_usage,
        has_eku:               cert.has_eku,
        eku_mask:              cert.eku_mask,
        has_basic_constraints: cert.has_basic_constraints,
        bc_is_critical:        cert.bc_is_critical,
        is_ca:                 cert.is_ca,
        path_len_constraint:   cert.path_len_constraint,
        validity_not_before:   cert.validity_not_before,
        validity_not_after:    cert.validity_not_after,
        has_validity:          true,
        is_valid:              true,
    };
    var pk = span_slice(raw_cert_der, cert.spki_pubkey);
    if pk.len >= 2 && pk[0] == 0 {
        pk = pk[1..];
    }
    let subj_ok = anchor.subject_raw.try_set(subj);
    let pk_ok = anchor.spki_pubkey.try_set(pk);
    anchor.has_pub_material = subj_ok && pk_ok;
    if cert.has_skid {
        anchor.has_skid = anchor.skid_key_id.try_set(span_slice(raw_cert_der, cert.skid_key_id));
    }
    if cert.has_name_constraints {
        let nc_slice = span_slice(raw_cert_der, cert.name_constraints_raw);
        guard nc_slice.len > 0 && anchor.name_constraints_raw.try_set(nc_slice) else {
            return false;
        }
        anchor.has_name_constraints = true;
    }
    if !anchor.has_pub_material {
        anchor.subject_raw.clear();
        anchor.spki_pubkey.clear();
    }
    return store.anchors.try_push(anchor);
}

// RFC 5280 Certificate Chain Validation.
// Returns TlsAlert.CloseNotify (0) on success, or appropriate fatal alert.
fn verify_certificate_chain(
    chain_certs:            const ParsedCert[..8]&,
    raw_certs:              const u8[:][..8]&,
    trust_store:            const TrustAnchorStore&,
    now_unix:               i64,
    role:                   CertValidationRole = CertValidationRole.Server,
    expired_leaf_grace_sec: i64                = 0,
) -> Alert {
    guard chain_certs.len > 0 && chain_certs.len <= tls_internal::MAX_CHAIN_DEPTH else { return Alert.BadCertificate; }
    guard raw_certs.len > 0 && raw_certs.len == chain_certs.len else { return Alert.BadCertificate; }

    let fast_alert = tls_internal::x509_validate_ordered_path(
        chain_certs, raw_certs, trust_store, now_unix, role, expired_leaf_grace_sec,
    );
    if fast_alert == Alert.CloseNotify || chain_certs.len <= 1 {
        return fast_alert;
    }
    if tls_internal::x509_find_valid_reordered_path(
        chain_certs, raw_certs, trust_store, now_unix, role, expired_leaf_grace_sec,
    ) {
        return Alert.CloseNotify;
    }
    return fast_alert;
}

// Verifies that signature scheme is strictly bound to the public key curve/algorithm.
// Enforces that legacy PKCS#1 v1.5 RSA schemes are rejected in TLS 1.3.
fn verify_signature_scheme_curve_binding(
    sig_scheme: u16,
    spki_oid:   const u8[:],
) -> bool {
    if rfc::is_forbidden_tls13_sig_scheme(sig_scheme) {
        return false;
    }
    if sig_scheme == rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256 {
        return spki_oid == rfc::OID_SECP256R1[..];
    } else if sig_scheme == rfc::SIG_SCHEME_ECDSA_SECP384R1_SHA384 {
        return spki_oid == rfc::OID_SECP384R1[..];
    } else if sig_scheme == rfc::SIG_SCHEME_ED25519 {
        return spki_oid == rfc::OID_ED25519[..];
    } else if sig_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256 ||
        sig_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA384 ||
        sig_scheme == tls_internal::SIG_SCHEME_RSA_PSS_RSAE_SHA512 {
        return spki_oid == rfc::OID_RSA_ENCRYPTION[..];
    }
    return false; // Rejects legacy PKCS#1 (0x0401, 0x0501) and unknown schemes
}

// Builds the CertificateVerify signed message input (RFC 8446 Section 4.4.3):
// 64 spaces (0x20) || "TLS 1.3, " || context_string || 0x00 || Transcript-Hash
// Total length: 64 + 33 + 1 + hash_len = 98 + hash_len.
fn build_certificate_verify_message(
    is_server:       bool,
    transcript_hash: const u8[:],
    out:             u8[:],
) -> i64, bool {
    var buf: u8[..256] = [];
    for _ in 64 { buf.push(0x20); }
    let ctx = if is_server {
        "TLS 1.3, server CertificateVerify\x00"
    } else {
        "TLS 1.3, client CertificateVerify\x00"
    };
    guard buf.try_append(ctx) && buf.try_append(transcript_hash) else { return 0, false; }
    guard out.len >= buf.len else { return 0, false; }
    core::ct_copy_bytes(out[..buf.len], buf[..]);
    return buf.len, true;
}

// ---- Generational Refcounted TrustStoreHandle Pool API ---------------------

// Allocates an empty pooled TrustAnchorStore with ref_count = 1.
fn trust_store_alloc() -> TrustStoreHandle, bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, gen, ok = tls_internal::trust_store_alloc_slot_locked();
    guard ok else { return TrustStoreHandle { .. }, false; }
    return TrustStoreHandle { slot_idx: idx as i32, generation: gen }, true;
}

// Allocates a pooled TrustAnchorStore initialized from `store` with ref_count = 1.
fn trust_store_from(store: const TrustAnchorStore&) -> TrustStoreHandle, bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, gen, ok = tls_internal::trust_store_alloc_slot_locked();
    guard ok && idx >= 0 && idx < tls_internal::g_tls_trust_stores.len else {
        return TrustStoreHandle { .. }, false;
    }
    let slot .= tls_internal::g_tls_trust_stores[idx].value;
    slot.store = copy(store);
    slot.policy_hash = 0;
    slot.policy_hash_dirty = true;
    return TrustStoreHandle { slot_idx: idx as i32, generation: gen }, true;
}

// Increments the reference count of a live TrustStoreHandle; returns false if stale or saturated.
fn trust_store_retain(h: TrustStoreHandle) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_trust_stores.len else { return false; }
    let slot .= tls_internal::g_tls_trust_stores[idx].value;
    guard slot.ref_count < tls_internal::MAX_PKI_REF_COUNT else { return false; }
    slot.ref_count += 1;
    return true;
}

// Releases one reference to `h`; idempotent on invalid or stale generation handles.
fn trust_store_release(h: TrustStoreHandle) {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    tls_internal::trust_store_release_slot_locked(h);
}

// Returns true if `h` references a currently live TrustStoreSlot with matching generation.
fn trust_store_is_valid(h: TrustStoreHandle) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let _, ok = tls_internal::trust_store_slot_index_locked(h);
    return ok;
}

// Returns the number of anchors stored in `h`, or 0 if `h` is invalid or stale.
fn trust_store_len(h: TrustStoreHandle) -> i64 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_trust_stores.len else { return 0; }
    return tls_internal::g_tls_trust_stores[idx].value.store.anchors.len;
}

// Adds a DER-encoded trust anchor to a uniquely owned (`ref_count == 1`) TrustStoreHandle.
// Marks the cached policy hash dirty on success; fails closed if shared or stale.
fn trust_store_add_cert_der(h: TrustStoreHandle, raw_cert: const u8[:]) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_trust_stores.len else { return false; }
    let slot .= tls_internal::g_tls_trust_stores[idx].value;
    guard slot.ref_count == 1 else { return false; }
    guard add_trust_anchor_cert_der(slot.store, raw_cert) else { return false; }
    slot.policy_hash_dirty = true;
    return true;
}

// Returns the cached 64-bit policy hash for `h` (recomputed once after mutations), or 0 if empty/stale.
fn trust_store_policy_hash(h: TrustStoreHandle) -> u64 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::trust_store_slot_index_locked(h);
    guard ok else { return 0; }
    return tls_internal::trust_store_policy_hash_locked(idx);
}

// Appends a pre-built TrustAnchor to a uniquely owned (`ref_count == 1`) TrustStoreHandle.
fn trust_store_add_anchor(h: TrustStoreHandle, anchor: const TrustAnchor&) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_trust_stores.len else { return false; }
    let slot .= tls_internal::g_tls_trust_stores[idx].value;
    guard slot.ref_count == 1 && slot.store.anchors.try_push(anchor) else { return false; }
    slot.policy_hash_dirty = true;
    return true;
}

// Clears all anchors in a uniquely owned (`ref_count == 1`) TrustStoreHandle.
fn trust_store_clear(h: TrustStoreHandle) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::trust_store_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_trust_stores.len else { return false; }
    let slot .= tls_internal::g_tls_trust_stores[idx].value;
    guard slot.ref_count == 1 else { return false; }
    slot.store.anchors.clear();
    slot.policy_hash = 0;
    slot.policy_hash_dirty = true;
    return true;
}

// Clones a live TrustStoreHandle into a new independent slot with ref_count = 1.
fn trust_store_clone(h: TrustStoreHandle) -> TrustStoreHandle, bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let src_idx, ok_src = tls_internal::trust_store_slot_index_locked(h);
    guard ok_src && src_idx >= 0 && src_idx < tls_internal::g_tls_trust_stores.len else {
        return TrustStoreHandle { .. }, false;
    }
    let dst_idx, gen, ok_dst = tls_internal::trust_store_alloc_slot_locked();
    guard ok_dst && dst_idx >= 0 && dst_idx < tls_internal::g_tls_trust_stores.len &&
        src_idx < tls_internal::g_tls_trust_stores.len else {
        return TrustStoreHandle { .. }, false;
    }
    let dst .= tls_internal::g_tls_trust_stores[dst_idx].value;
    let src .= tls_internal::g_tls_trust_stores[src_idx].value;
    dst.store = copy(src.store);
    dst.policy_hash = src.policy_hash;
    dst.policy_hash_dirty = src.policy_hash_dirty;
    return TrustStoreHandle { slot_idx: dst_idx as i32, generation: gen }, true;
}

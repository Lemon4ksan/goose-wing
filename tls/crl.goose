// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 5280 Section 5 X.509 Certificate Revocation List (CRL) DER parser and O(log N) binary-search lookup.
// ============================================================================
// X.509 CRL API and Handle Pool (tls/crl.goose, RFC 5280 Section 5)
// ----------------------------------------------------------------------------
//   CRL DER  -> parse_x509_crl -> ParsedCrl -> crl_is_revoked (binary search)
//   raw CRL  -> check_crl_der_revocation / x509_verify_crl_signature
//   CrlHandle -> crl_alloc / crl_retain / crl_release / crl_len
//
// Usage:
//   var crl = tls::ParsedCrl { .. };
//   let ok = tls::parse_x509_crl(raw_crl, crl);
// ============================================================================
namespace wing_tls;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .internal;
import .record;
import .asn1;
import .types;
import .x509;
import .pki_sig_internal;
import .pki_x509_ext_internal;
import .pki_nc_san_internal;
import .pki_ocsp_internal;
import .pki_crl_internal;
import .pki_slot_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

// Inserts a 64-bit certificate serial number into `crl.serials` in ascending
// sorted order. Fails closed with `false` if `crl.serials.len >= 1024` (Invariant 13).

// Queries whether `serial` is present in `crl.serials` using O(log N) binary search.
fn crl_is_revoked(crl: const ParsedCrl&, serial: u64) -> bool {
    let _, found = tls_internal::crl_find_serial_slot(crl.serials[..], serial);
    return found;
}

// Decodes a positive ASN.1 DER INTEGER (1..20 significant bytes, RFC 5280 Section 4.1.2.2) into a
// canonical `u64` serial identifier: exact big-endian value for 1..7 significant bytes, or a 64-bit
// truncated SHA-256 digest (with high bit set) for 8..20 significant bytes so the domains never collide.
//
// Example:
//   serial_bytes = [0x01, 0x02]
//   returns: val = 0x0102, ok = true
fn parse_asn1_serial_u64(serial_bytes: const u8[:]) -> u64, bool {
    guard tls_internal::validate_crl_serial_length(serial_bytes) else {
        return 0, false;
    }
    let sig_bytes = if serial_bytes.len > 1 && serial_bytes[0] == 0x00 {
        serial_bytes[1..]
    } else {
        serial_bytes
    };
    if sig_bytes.len <= 7 {
        var val: i64 = 0;
        for b in sig_bytes {
            val = (val << 8) | b;
        }
        return val as u64, true;
    }
    let h = core::sha256(sig_bytes);
    return goose_core::read_be_u64(h[..], 0) | 0x8000000000000000, true;
}

// Parses an X.509 CertificateList (CRL) in ASN.1 DER format (RFC 5280 Section 5.1).
// Extracts the issuer Name slice and populates `out.serials` in ascending sorted order.
// Fails closed (`false`) on malformed DER or if revoked serials exceed 1024 (Invariant 13).
//
// Example:
//   raw_crl = [0x30, ...] (DER CertificateList)
//   returns: ok = true, out.issuer and out.serials populated
fn parse_x509_crl(raw_crl: const u8[:], out: ParsedCrl&) -> bool {
    out = ParsedCrl { .. };
    var committed = false;
    defer if !committed { out = ParsedCrl { .. }; };
    guard raw_crl.len > 0 && raw_crl.len <= 65535 else { return false; }

    var c = core::cursor_from(raw_crl);
    var crl_seq = core::cursor_from(raw_crl[..0]);
    guard get_asn1_element(c, rfc::ASN1_TAG_SEQUENCE, crl_seq) && c.cursor_len() == 0 else {
        return false;
    }
    let crl_seq_end = raw_crl.len;

    let tbs_raw_start = crl_seq.buf;
    var tbs_cert_list = core::cursor_from(crl_seq.buf[..0]);
    guard get_asn1_element(crl_seq, rfc::ASN1_TAG_SEQUENCE, tbs_cert_list) else {
        return false;
    }
    let tbs_tlv_len = goose_core::sub_sat_i64(tbs_raw_start.len, crl_seq.buf.len);
    out.tbs_raw = span_from_end(crl_seq_end, crl_seq.cursor_len(), tbs_tlv_len);

    var is_v2 = false;
    if tbs_cert_list.buf.len > 0 && tbs_cert_list.buf[0] == rfc::ASN1_TAG_INTEGER {
        var crl_ver: i64 = -1;
        // RFC 5280 Section 5.1.2.1: version is optional; when present it MUST be v2 (INTEGER 1).
        guard get_asn1_integer(tbs_cert_list, crl_ver) && crl_ver == 1 else {
            return false;
        }
        is_v2 = true;
    }

    var sig_alg = core::cursor_from(tbs_cert_list.buf[..0]);
    guard get_asn1_element(tbs_cert_list, rfc::ASN1_TAG_SEQUENCE, sig_alg) else { return false; }
    let inner_sig_alg_raw = sig_alg.buf;
    var inner_sig_oid = core::cursor_from(sig_alg.buf[..0]);
    guard get_asn1_element(sig_alg, rfc::ASN1_TAG_OID, inner_sig_oid) &&
        inner_sig_oid.buf.len > 0 &&
        tls_internal::validate_x509_sig_alg_params(inner_sig_oid.buf, sig_alg, out.pss_hash_id) else {
        return false;
    }

    var issuer_seq = core::cursor_from(tbs_cert_list.buf[..0]);
    guard get_asn1_element(tbs_cert_list, rfc::ASN1_TAG_SEQUENCE, issuer_seq) && issuer_seq.buf.len > 0 else {
        return false;
    }
    out.issuer = issuer_seq.buf;

    var this_up_tag: u8 = 0;
    var this_up_elem = core::cursor_from(tbs_cert_list.buf[..0]);
    guard get_any_asn1_element(tbs_cert_list, this_up_tag, this_up_elem) else { return false; }
    let this_sec, ok_this = parse_asn1_time(this_up_tag, this_up_elem.buf);
    guard ok_this else { return false; }
    out.this_update = this_sec;
    guard tls_internal::x509_crl_read_optional_next_update(
        tbs_cert_list, out.next_update, out.has_next_update,
    ) else { return false; }
    if out.has_next_update && out.this_update > out.next_update {
        return false;
    }

    if tbs_cert_list.buf.len > 0 && tbs_cert_list.buf[0] == rfc::ASN1_TAG_SEQUENCE {
        var revoked_seq = core::cursor_from(tbs_cert_list.buf[..0]);
        guard get_asn1_element(tbs_cert_list, rfc::ASN1_TAG_SEQUENCE, revoked_seq) &&
            tls_internal::parse_crl_revoked_entries(revoked_seq.buf, is_v2, out) else {
            return false;
        }
    }

    var idp_scope = tls_internal::CrlIdpScope { .. };
    guard tls_internal::x509_crl_read_optional_exts(tbs_cert_list, is_v2, idp_scope) &&
        tls_internal::x509_crl_read_outer_sig(crl_seq, crl_seq_end, inner_sig_alg_raw, out) else {
        return false;
    }
    out.has_idp = idp_scope.has_idp;
    out.idp_only_user_certs = idp_scope.only_user;
    out.idp_only_ca_certs = idp_scope.only_ca;
    committed = true;
    return true;
}

// Verifies cryptographic signature on an X.509 CRL against issuer's certificate.
fn x509_verify_crl_signature(
    crl:         const ParsedCrl&,
    raw_crl:     const u8[:],
    issuer_cert: const ParsedCert&,
    issuer_raw:  const u8[:],
) -> Alert {
    var parent_pubkey = span_slice(issuer_raw, issuer_cert.spki_pubkey);
    if parent_pubkey.len >= 2 && parent_pubkey[0] == 0 {
        parent_pubkey = parent_pubkey[1..];
    }
    return tls_internal::x509_verify_crl_signature_with_pubkey(crl, raw_crl, parent_pubkey);
}

// Streaming RFC 5280 Section 5 CRL verifier without 64 KB Span16 or 1,024-serial limits.
// Checks issuer DN, cRLSign KeyUsage, signature, validity window, and revocation status.
fn check_crl_der_revocation(
    raw_crl:       const u8[:],
    target_serial: u64,
    issuer_cert:   const ParsedCert&,
    issuer_raw:    const u8[:],
    now_unix:      i64,
) -> Alert {
    guard issuer_cert.subject_raw.length > 0 else { return Alert.UnknownCa; }
    guard issuer_cert.is_ca else { return Alert.BadCertificate; }
    var parent_pubkey = span_slice(issuer_raw, issuer_cert.spki_pubkey);
    if parent_pubkey.len >= 2 && parent_pubkey[0] == 0 {
        parent_pubkey = parent_pubkey[1..];
    }
    return tls_internal::crl_check_der_revocation_core(
        raw_crl,
        target_serial,
        "",
        span_slice(issuer_raw, issuer_cert.subject_raw),
        parent_pubkey,
        issuer_cert.has_key_usage,
        issuer_cert.key_usage,
        now_unix,
    );
}

// ---- Generational Refcounted CrlHandle Pool API ----------------------------

// Allocates a pooled CRL DER buffer (1..65536 bytes) with ref_count = 1.
fn crl_alloc(der: const u8[:]) -> CrlHandle, bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, gen, ok = tls_internal::crl_alloc_slot_locked(der);
    guard ok else { return CrlHandle { .. }, false; }
    return CrlHandle { slot_idx: idx as i32, generation: gen }, true;
}

// Increments the reference count of a live CrlHandle; returns false if stale or saturated.
fn crl_retain(h: CrlHandle) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::crl_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_crls.len else { return false; }
    let slot .= tls_internal::g_tls_crls[idx].value;
    guard slot.ref_count < tls_internal::MAX_PKI_REF_COUNT else { return false; }
    slot.ref_count += 1;
    return true;
}

// Releases one reference to `h`; idempotent on invalid or stale generation handles.
fn crl_release(h: CrlHandle) {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    tls_internal::crl_release_slot_locked(h);
}

// Returns true if `h` references a currently live CrlSlot with matching generation.
fn crl_is_valid(h: CrlHandle) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let _, ok = tls_internal::crl_slot_index_locked(h);
    return ok;
}

// Returns the DER byte length stored in `h`, or 0 if `h` is invalid or stale.
fn crl_len(h: CrlHandle) -> i64 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::crl_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_crls.len else { return 0; }
    return tls_internal::g_tls_crls[idx].value.der.len;
}

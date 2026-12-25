// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 6066 §8 & RFC 6960 Online Certificate Status Protocol (OCSP) Stapling parser and validator.
// ============================================================================
// OCSP Stapling API and Handle Pool (tls/ocsp.goose, RFC 6960)
// ----------------------------------------------------------------------------
//   OCSP DER -> parse_ocsp_response / validate_ocsp_stapling / verify signature
//   ext data -> unwrap_ocsp_response
//   handle   -> tls_ocsp_staple_retain / release / len / is_valid / read_into
//
// Usage:
//   let alert = tls::validate_ocsp_stapling(der, leaf, leaf_der, now, issuer);
//   let ok = tls_ocsp_staple_read_into(h, out);
// ============================================================================
namespace wing_tls;

import std;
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

// RFC 6960 Section 4.2.1: ASN.1 Specification of the OCSP Response - Parses DER OCSPResponse with rollback.
//
// Example:
//   raw_ocsp = 0x30 ... (DER encoded OCSPResponse)
//   returns: ok = true, out filled with status and cert status
fn parse_ocsp_response(raw_ocsp: const u8[:], out: ParsedOcspResponse&) -> bool {
    return tls_internal::parse_ocsp_response_for_serial(raw_ocsp, "", out);
}

// Validates an OCSP stapled response against the leaf certificate (RFC 6066 §8, RFC 6960).
fn validate_ocsp_stapling(
    raw_ocsp:       const u8[:],
    leaf_cert:      const ParsedCert&,
    leaf_raw:       const u8[:],
    now_unix:       i64,
    issuer_raw_der: const u8[:] = "",
) -> Alert {
    let leaf_serial = span_slice(leaf_raw, leaf_cert.serial_number);
    guard leaf_serial.len > 0 else {
        return Alert.BadCertificateStatusResponse;
    }
    var resp = ParsedOcspResponse {};
    guard tls_internal::parse_ocsp_response_for_serial(raw_ocsp, leaf_serial, resp) &&
        resp.status == OcspResponseStatus.Successful &&
        resp.signature.length > 0 &&
        resp.sig_alg_oid.length > 0 else {
        return Alert.BadCertificateStatusResponse;
    }
    if resp.cert_status == OcspCertStatus.Revoked {
        return Alert.BadCertificate;
    }
    guard resp.cert_status == OcspCertStatus.Good else {
        return Alert.BadCertificateStatusResponse;
    }

    let ocsp_serial = span_slice(raw_ocsp, resp.serial_number);
    guard ocsp_serial.len > 0 && ocsp_serial == leaf_serial else {
        return Alert.BadCertificateStatusResponse;
    }
    guard tls_internal::x509_validate_ocsp_cert_id_alg(resp, raw_ocsp) else {
        return Alert.BadCertificateStatusResponse;
    }

    // RFC 6960 Section 4.2.2.2: Never accept OCSP status without issuer authentication (PKI-06).
    guard issuer_raw_der.len > 0 else {
        return Alert.BadCertificateStatusResponse;
    }
    var issuer_cert = ParsedCert { .. };
    guard parse_x509_certificate(issuer_raw_der, issuer_cert) else {
        return Alert.BadCertificateStatusResponse;
    }
    guard tls_internal::x509_verify_ocsp_cert_id_with_issuer(
        resp, raw_ocsp, leaf_cert, leaf_raw, issuer_cert, issuer_raw_der,
    ) else {
        return Alert.BadCertificateStatusResponse;
    }
    var sig_alert = Alert.BadCertificateStatusResponse;
    if tls_internal::ocsp_responder_id_matches_cert(resp, raw_ocsp, issuer_cert, issuer_raw_der) {
        sig_alert = x509_verify_ocsp_signature(resp, raw_ocsp, issuer_cert, issuer_raw_der);
    }
    if sig_alert != Alert.CloseNotify && resp.responder_cert_der.length > 0 {
        sig_alert = tls_internal::verify_delegated_ocsp_responder(
            resp, raw_ocsp, issuer_cert, issuer_raw_der, now_unix,
        );
    }
    guard sig_alert == Alert.CloseNotify else {
        return sig_alert;
    }

    return tls_internal::x509_validate_ocsp_temporal(resp, now_unix);
}

fn x509_verify_ocsp_signature(
    resp:        const ParsedOcspResponse&,
    raw_ocsp:    const u8[:],
    issuer_cert: const ParsedCert&,
    issuer_raw:  const u8[:],
) -> Alert {
    var parent_pubkey = span_slice(issuer_raw, issuer_cert.spki_pubkey);
    if parent_pubkey.len >= 2 && parent_pubkey[0] == 0 {
        parent_pubkey = parent_pubkey[1..];
    }
    return tls_internal::x509_verify_ocsp_signature_with_pubkey(resp, raw_ocsp, parent_pubkey);
}

// RFC 6066 Section 8: Certificate Status Request - Unwraps CertificateStatus (status_type = ocsp(1) + u24 OCSPResponse).
//
// Example:
//   ext_data = [0x01, 0x00, 0x00, 0x04, 'O', 'C', 'S', 'P']
//   returns: "OCSP", ok = true
fn unwrap_ocsp_response(ext_data: const u8[:]) -> const u8[:], bool {
    var c = core::cursor_from(ext_data);
    var status_type: u8 = 0;
    guard c.get_u8(status_type) && status_type == rfc::CERT_STATUS_TYPE_OCSP else { return "", false; }
    var resp_len: u32 = 0;
    if !c.get_u24(resp_len) { return "", false; }
    guard resp_len > 0 && resp_len == c.cursor_len() else { return "", false; }
    return c.buf, true;
}

// RFC 6960 Section 4.1.1: Request Syntax - Encodes a SHA-1 CertID OCSPRequest for `leaf_cert`/`issuer_cert`.
// Rolls back `out` and returns false on invalid certificate material or buffer overflow.
//
// Example:
//   leaf_cert = parsed_leaf, issuer_cert = parsed_ca, out = []
//   returns: ok = true, out = DER OCSPRequest SEQUENCE
fn encode_ocsp_request<B>(
    leaf_cert:   const ParsedCert&,
    leaf_raw:    const u8[:],
    issuer_cert: const ParsedCert&,
    issuer_raw:  const u8[:],
    out:         B&,
) -> bool {
    return tls_internal::x509_encode_ocsp_request_core(
        leaf_cert, leaf_raw, issuer_cert, issuer_raw, out,
    );
}

// ---- Generational Refcounted OcspStapleHandle Pool API ---------------------

// Allocates a pooled stapled OCSP response handle (1..4096 DER bytes) with ref_count = 1.
// Validates that `ocsp_der` parses cleanly as a DER OCSPResponse (allows Good or Revoked statuses).
fn tls_ocsp_staple_create(ocsp_der: const u8[:]) -> OcspStapleHandle, bool {
    guard ocsp_der.len > 0 && ocsp_der.len <= tls_internal::MAX_OCSP_STAPLE_BYTES else {
        return OcspStapleHandle { .. }, false;
    }
    var parsed = ParsedOcspResponse { .. };
    guard parse_ocsp_response(ocsp_der, parsed) else { return OcspStapleHandle { .. }, false; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, gen, ok = tls_internal::ocsp_staple_alloc_slot_locked(ocsp_der);
    guard ok else { return OcspStapleHandle { .. }, false; }
    return OcspStapleHandle { slot_idx: idx as i32, generation: gen }, true;
}

// Atomically updates `h` with a new DER OCSPResponse (empty clears stapled bytes without releasing `h`).
fn tls_ocsp_staple_update(h: OcspStapleHandle, ocsp_der: const u8[:]) -> bool {
    guard ocsp_der.len <= tls_internal::MAX_OCSP_STAPLE_BYTES else { return false; }
    if ocsp_der.len > 0 {
        var parsed = ParsedOcspResponse { .. };
        guard parse_ocsp_response(ocsp_der, parsed) else { return false; }
    }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::ocsp_staple_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_ocsp_staples.len else { return false; }
    return tls_internal::g_tls_ocsp_staples[idx].value.der.try_set(ocsp_der);
}

// Copies currently stapled OCSP DER bytes into `out` transactionally; clears `out` and returns false if empty/stale.
fn tls_ocsp_staple_read_into<B>(h: OcspStapleHandle, out: B&) -> bool {
    out.clear();
    guard h.generation != 0 && h.slot_idx >= 0 else { return false; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::ocsp_staple_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_ocsp_staples.len else { return false; }
    let der .= tls_internal::g_tls_ocsp_staples[idx].value.der;
    guard der.len > 0 && out.try_set(der[..]) else {
        out.clear();
        return false;
    }
    return true;
}

// Increments the reference count of a live OcspStapleHandle; returns false if stale or saturated.
fn tls_ocsp_staple_retain(h: OcspStapleHandle) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::ocsp_staple_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_ocsp_staples.len else { return false; }
    let slot .= tls_internal::g_tls_ocsp_staples[idx].value;
    guard slot.ref_count < tls_internal::MAX_PKI_REF_COUNT else { return false; }
    slot.ref_count += 1;
    return true;
}

// Releases one reference to `h`; idempotent on invalid or stale generation handles.
fn tls_ocsp_staple_release(h: OcspStapleHandle) {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    tls_internal::ocsp_staple_release_slot_locked(h);
}

// Releases `h` and resets its descriptor idempotently.
fn tls_ocsp_staple_destroy(h: OcspStapleHandle&) {
    tls_ocsp_staple_release(h);
    h = OcspStapleHandle { .. };
}

// Returns true if `h` references a live OCSP staple slot.
fn tls_ocsp_staple_is_valid(h: OcspStapleHandle) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let _, ok = tls_internal::ocsp_staple_slot_index_locked(h);
    return ok;
}

// Returns the stapled OCSP DER byte length stored in `h`, or 0 if empty or stale.
fn tls_ocsp_staple_len(h: OcspStapleHandle) -> i64 {
    guard h.generation != 0 && h.slot_idx >= 0 else { return 0; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_PKI_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_PKI_SLOTS);
    let idx, ok = tls_internal::ocsp_staple_slot_index_locked(h);
    guard ok && idx >= 0 && idx < tls_internal::g_tls_ocsp_staples.len else { return 0; }
    return tls_internal::g_tls_ocsp_staples[idx].value.der.len;
}

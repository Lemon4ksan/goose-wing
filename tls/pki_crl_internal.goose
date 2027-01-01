// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal X.509 CRL (RFC 5280) DER parsing, serial tracking, and signature helpers.
// ============================================================================
// Internal X.509 CRL Engine (tls/pki_crl_internal.goose, RFC 5280 Section 5)
// ----------------------------------------------------------------------------
//   raw CRL -> crl_peek_issuer_dn / x509_crl_read_outer_sig
//   entries -> parse_crl_revoked_entries (sorted serial array)
//   verify  -> crl_check_der_revocation_core / x509_verify_crl_signature_with_pubkey
//
// Usage:
//   let dn, ok = crl_peek_issuer_dn(raw_crl);
//   let ok2 = parse_crl_revoked_entries(revoked_raw, true, out_crl);
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .crl;
import .internal;
import .asn1;
import .record;
import .types;
import .pki_sig_internal;
import .pki_nc_san_internal;
import .pki_x509_ext_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// RFC 5280 Section 5.2.4: Delta CRL Indicator (2.5.29.27)
const OID_DELTA_CRL_INDICATOR: const u8[3] = [0x55, 0x1D, 0x1B];
// RFC 5280 Section 5.2.5: Issuing Distribution Point (2.5.29.28)
const OID_ISSUING_DISTRIBUTION_POINT: const u8[3] = [0x55, 0x1D, 0x1C];

inline fn validate_crl_serial_length(serial_bytes: const u8[:]) -> bool {
    let is_zero = serial_bytes.len == 1 && serial_bytes[0] == 0x00;
    guard is_zero || tls::validate_asn1_integer(serial_bytes, true) else { return false; }
    var start: i64 = 0;
    if serial_bytes.len > 1 && serial_bytes[0] == 0x00 {
        start = 1;
    }
    let sig_len = goose_core::sub_sat_i64(serial_bytes.len, start);
    return sig_len > 0 && sig_len <= 20;
}

inline fn crl_record_unique_ext_oid(seen: (const u8[:])[..64]&, oid: const u8[:]) -> bool {
    for prev in seen {
        if prev == oid { return false; }
    }
    return seen.try_push(oid);
}

fn crl_next_ext(
    seq:        core::ByteCursor&,
    single_ext: core::ByteCursor&,
    out_oid:    core::ByteCursor&,
    out_oct:    core::ByteCursor&,
    out_crit:   bool&,
) -> bool {
    out_crit = false;
    guard tls::get_asn1_element(seq, rfc::ASN1_TAG_SEQUENCE, single_ext) else { return false; }
    guard tls::get_asn1_element(single_ext, rfc::ASN1_TAG_OID, out_oid) && out_oid.buf.len > 0 else {
        return false;
    }
    if single_ext.buf.len > 0 && single_ext.buf[0] == rfc::ASN1_TAG_BOOLEAN {
        var bool_el = core::cursor_from(single_ext.buf[..0]);
        guard tls::get_asn1_element(single_ext, rfc::ASN1_TAG_BOOLEAN, bool_el) else { return false; }
        guard bool_el.buf.len == 1 else { return false; }
        let crit_byte = bool_el.buf[0];
        guard crit_byte == 0x00 || crit_byte == 0xFF else { return false; }
        out_crit = crit_byte == 0xFF;
    }
    return tls::get_asn1_element(single_ext, rfc::ASN1_TAG_OCTET_STRING, out_oct) &&
        single_ext.buf.len == 0;
}

// RFC 5280 Section 5.3: CRL Entry Extensions - Rejects empty lists, critical extensions, and duplicates.
fn validate_no_critical_x509_extensions(ext_seq_raw: const u8[:]) -> bool {
    guard ext_seq_raw.len > 0 else { return false; }
    var seq = core::cursor_from(ext_seq_raw);
    var single_ext = core::cursor_from(ext_seq_raw[..0]);
    var oid = core::cursor_from(ext_seq_raw[..0]);
    var oct = core::cursor_from(ext_seq_raw[..0]);
    var seen_oids: (const u8[:])[..64] = [];
    var is_crit = false;
    while seq.buf.len > 0 {
        guard crl_next_ext(seq, single_ext, oid, oct, is_crit) && !is_crit else { return false; }
        guard crl_record_unique_ext_oid(seen_oids, oid.buf) else { return false; }
    }
    return true;
}

// RFC 5280 Section 5.1.1.2: signatureAlgorithm - Verifies full outer/inner AlgorithmIdentifier match.
// Defense(fail-open-sig): Requires unused_bits == 0 and non-empty CRL signature BIT STRING;
// removing admits empty outer CRL signatures (RFC 5280 Section 5.1).
fn x509_crl_read_outer_sig(
    crl_seq:           core::ByteCursor&,
    crl_seq_end:       i64,
    inner_sig_alg_raw: const u8[:],
    out:               tls::ParsedCrl&,
) -> bool {
    guard crl_seq.cursor_len() > 0 else { return false; }
    var outer_sig_alg = core::cursor_from(crl_seq.buf[..0]);
    guard tls::get_asn1_element(crl_seq, rfc::ASN1_TAG_SEQUENCE, outer_sig_alg) else { return false; }
    let outer_sig_alg_end = goose_core::sub_sat_i64(crl_seq_end, crl_seq.cursor_len());
    let outer_sig_alg_raw = outer_sig_alg.buf;
    var outer_sig_oid = core::cursor_from(outer_sig_alg.buf[..0]);
    guard tls::get_asn1_element(outer_sig_alg, rfc::ASN1_TAG_OID, outer_sig_oid) &&
        outer_sig_oid.buf.len > 0 else { return false; }
    guard outer_sig_alg_raw == inner_sig_alg_raw else { return false; }
    out.sig_alg_oid = tls::span_from_end(outer_sig_alg_end, outer_sig_alg.cursor_len(), outer_sig_oid.buf.len);

    guard crl_seq.cursor_len() > 0 else { return false; }
    var sig_bits = core::cursor_from(crl_seq.buf[..0]);
    var unused_bits: u8 = 0;
    guard tls::get_asn1_bit_string(crl_seq, sig_bits, unused_bits) &&
        unused_bits == 0 && sig_bits.buf.len > 0 else { return false; }
    out.signature = tls::span_from_end(crl_seq_end, crl_seq.cursor_len(), sig_bits.buf.len);
    return crl_seq.cursor_len() == 0;
}

inline fn x509_crl_read_optional_next_update(
    tbs_cert_list: core::ByteCursor&,
    out_next:      i64&,
    out_has_next:  bool&,
) -> bool {
    out_next = 0;
    out_has_next = false;
    guard tbs_cert_list.buf.len > 0 else { return true; }
    let next_tag = tbs_cert_list.buf[0];
    guard next_tag == rfc::ASN1_TAG_UTC_TIME || next_tag == rfc::ASN1_TAG_GENERALIZED_TIME else {
        return true;
    }
    var next_up_tag: u8 = 0;
    var next_up_elem = core::cursor_from(tbs_cert_list.buf[..0]);
    guard tls::get_any_asn1_element(tbs_cert_list, next_up_tag, next_up_elem) else { return false; }
    let next_sec, ok_next = tls::parse_asn1_time(next_up_tag, next_up_elem.buf);
    guard ok_next else { return false; }
    out_next = next_sec;
    out_has_next = true;
    return true;
}

inline fn crl_validate_temporal(this_sec: i64, next_sec: i64, has_next: bool, now_unix: i64) -> tls::Alert {
    if has_next && this_sec > next_sec {
        return tls::Alert.DecodeError;
    }
    if now_unix < this_sec {
        return tls::Alert.CertificateExpired;
    }
    if has_next {
        if now_unix > next_sec {
            return tls::Alert.CertificateExpired;
        }
        return tls::Alert.CloseNotify;
    }
    // RFC 5280 Section 5.1.2.5: Omitted nextUpdate MUST NOT grant eternal validity.
    if goose_core::sub_sat_i64(now_unix, this_sec) > MAX_REVOCATION_AGE_SECS {
        return tls::Alert.CertificateExpired;
    }
    return tls::Alert.CloseNotify;
}

// Compares two positive ASN.1 DER INTEGER serial values byte-for-byte after stripping any 0x00 sign pad.
inline fn crl_serials_equal_canonical(a: const u8[:], b: const u8[:]) -> bool {
    var sa = a;
    if sa.len > 1 && sa[0] == 0x00 { sa = sa[1..]; }
    var sb = b;
    if sb.len > 1 && sb[0] == 0x00 { sb = sb[1..]; }
    return sa.len > 0 && sa == sb;
}

// RFC 5280 Section 5.2.3: CRL Number - Validates non-negative canonical INTEGER (1..20 significant octets).
fn validate_crl_number_value(ext_oct_raw: const u8[:]) -> bool {
    var c = core::cursor_from(ext_oct_raw);
    var num_elem = core::cursor_from(ext_oct_raw[..0]);
    guard tls::get_asn1_element(c, rfc::ASN1_TAG_INTEGER, num_elem) && c.cursor_len() == 0 else {
        return false;
    }
    return validate_crl_serial_length(num_elem.buf);
}

struct CrlIdpScope {
    has_idp:   bool = false,
    only_user: bool = false,
    only_ca:   bool = false,
}

inline fn crl_read_idp_opt_bool(c: core::ByteCursor&, tag: u8, out_val: bool&) -> bool {
    out_val = false;
    guard c.buf.len > 0 && c.buf[0] == tag else { return true; }
    var el = core::cursor_from(c.buf[..0]);
    guard tls::get_asn1_element(c, tag, el) else { return false; }
    guard el.buf.len == 1 else { return false; }
    let flag_byte = el.buf[0];
    guard flag_byte == 0x00 || flag_byte == 0xFF else { return false; }
    out_val = flag_byte == 0xFF;
    return true;
}

// Parses RFC 5280 Section 5.2.5 IssuingDistributionPoint DER structure and scope flags.
//
// Example:
//   ext_oct_raw = [0x30, 0x03, 0x81, 0x01, 0xFF]
//   returns: ok = true, out_scope.only_user = true, out_scope.only_ca = false
fn parse_crl_issuing_dp(ext_oct_raw: const u8[:], out_scope: CrlIdpScope&) -> bool {
    out_scope = CrlIdpScope { .. };
    var c = core::cursor_from(ext_oct_raw);
    var idp_seq = core::cursor_from(ext_oct_raw[..0]);
    guard tls::get_asn1_element(c, rfc::ASN1_TAG_SEQUENCE, idp_seq) && c.cursor_len() == 0 else {
        return false;
    }
    if idp_seq.buf.len > 0 && idp_seq.buf[0] == 0xA0 {
        return false;
    }
    var indirect = false;
    var only_attr = false;
    guard crl_read_idp_opt_bool(idp_seq, 0x81, out_scope.only_user) &&
        crl_read_idp_opt_bool(idp_seq, 0x82, out_scope.only_ca) else {
        return false;
    }
    if idp_seq.buf.len > 0 && idp_seq.buf[0] == 0x83 {
        return false;
    }
    guard crl_read_idp_opt_bool(idp_seq, 0x84, indirect) &&
        crl_read_idp_opt_bool(idp_seq, 0x85, only_attr) &&
        idp_seq.cursor_len() == 0 else {
        return false;
    }
    guard !indirect && !only_attr && !(out_scope.only_user && out_scope.only_ca) else { return false; }
    out_scope.has_idp = true;
    return true;
}

// RFC 5280 Section 5.2, 5.2.3 & 5.2.5: Validates v2 CRL extensions, rejects delta/duplicates,
// and enforces mandatory cRLNumber and optional IssuingDistributionPoint.
fn validate_v2_crl_extensions(ext_seq_raw: const u8[:], out_scope: CrlIdpScope&) -> bool {
    out_scope = CrlIdpScope { .. };
    guard ext_seq_raw.len > 0 else { return false; }
    var seq = core::cursor_from(ext_seq_raw);
    var single_ext = core::cursor_from(ext_seq_raw[..0]);
    var oid = core::cursor_from(ext_seq_raw[..0]);
    var ext_oct = core::cursor_from(ext_seq_raw[..0]);
    var seen_oids: (const u8[:])[..64] = [];
    var has_crl_number = false;
    var is_crit = false;
    while seq.buf.len > 0 {
        guard crl_next_ext(seq, single_ext, oid, ext_oct, is_crit) else { return false; }
        guard oid.buf != OID_DELTA_CRL_INDICATOR[..] else { return false; }
        let is_idp = oid.buf == OID_ISSUING_DISTRIBUTION_POINT[..];
        guard is_crit == is_idp else { return false; }
        guard crl_record_unique_ext_oid(seen_oids, oid.buf) else { return false; }
        if oid.buf == rfc::OID_CRL_NUMBER[..] {
            guard validate_crl_number_value(ext_oct.buf) else { return false; }
            has_crl_number = true;
        } else if is_idp {
            guard !out_scope.has_idp && parse_crl_issuing_dp(ext_oct.buf, out_scope) else {
                return false;
            }
        }
    }
    return has_crl_number;
}

inline fn x509_crl_read_optional_exts(
    tbs_cert_list: core::ByteCursor&,
    is_v2:         bool,
    out_scope:     CrlIdpScope&,
) -> bool {
    out_scope = CrlIdpScope { .. };
    if !is_v2 {
        return tbs_cert_list.cursor_len() == 0;
    }
    guard tbs_cert_list.cursor_len() > 0 else { return false; }
    var ext_ctx = core::cursor_from(tbs_cert_list.buf[..0]);
    var ext_seq = core::cursor_from(tbs_cert_list.buf[..0]);
    guard tls::get_asn1_element(tbs_cert_list, 0xA0, ext_ctx) &&
        tls::get_asn1_element(ext_ctx, rfc::ASN1_TAG_SEQUENCE, ext_seq) &&
        ext_ctx.cursor_len() == 0 &&
        validate_v2_crl_extensions(ext_seq.buf, out_scope) else {
        return false;
    }
    return tbs_cert_list.cursor_len() == 0;
}

// Verifies cryptographic signature on an X.509 CRL against raw issuer public key material.
fn x509_verify_crl_signature_with_pubkey(
    crl:           const tls::ParsedCrl&,
    raw_crl:       const u8[:],
    parent_pubkey: const u8[:],
) -> tls::Alert {
    guard crl.signature.length > 0 && crl.tbs_raw.length > 0 && parent_pubkey.len > 0 else {
        return tls::Alert.BadCertificate;
    }
    let sig_oid = tls::span_slice(raw_crl, crl.sig_alg_oid);
    let tbs_data = tls::span_slice(raw_crl, crl.tbs_raw);
    let sig_bytes = tls::span_slice(raw_crl, crl.signature);
    return x509_verify_signature_by_oid(
        sig_oid, tbs_data, sig_bytes, parent_pubkey, tls::Alert.BadCertificate, crl.pss_hash_id,
    );
}

fn crl_shift_insert_serial(serials: u64[..1024]&, lo: i64, serial: u64) -> bool {
    guard serials.len < MAX_CRL_SERIALS && lo >= 0 && lo <= serials.len else { return false; }
    serials.push(serial);
    guard lo < serials.len else { return false; }
    var idx = serials.len - 1;
    while idx > lo && idx > 0 {
        serials[idx] = serials[idx - 1];
        idx--;
    }
    serials[lo] = serial;
    return true;
}

fn crl_insert_serial(crl: tls::ParsedCrl&, serial: u64) -> bool {
    guard crl.serials.len < MAX_CRL_SERIALS else { return false; }
    let lo, found = crl_find_serial_slot(crl.serials[..], serial);
    // RFC 5280 Section 5.1.2.6: Revoked Certificates - Reject duplicate serial entries.
    guard !found && crl_shift_insert_serial(crl.serials, lo, serial) else { return false; }
    crl.serial_count = crl.serials.len as i32;
    return true;
}

fn crl_validate_entry_tail(entry_seq: core::ByteCursor&, is_v2: bool) -> bool {
    var rev_time_tag: u8 = 0;
    var rev_time_elem = core::cursor_from(entry_seq.buf[..0]);
    guard tls::get_any_asn1_element(entry_seq, rev_time_tag, rev_time_elem) else { return false; }
    let _, ok_time = tls::parse_asn1_time(rev_time_tag, rev_time_elem.buf);
    guard ok_time else { return false; }
    if entry_seq.buf.len > 0 {
        guard is_v2 else { return false; }
        var entry_exts = core::cursor_from(entry_seq.buf[..0]);
        guard tls::get_asn1_element(entry_seq, rfc::ASN1_TAG_SEQUENCE, entry_exts) &&
            validate_no_critical_x509_extensions(entry_exts.buf) else {
            return false;
        }
    }
    return entry_seq.buf.len == 0;
}

// Parses an ASN.1 INTEGER serial from a revoked certificate entry (RFC 5280 §5.1.2.6).
//
// Example:
//   serial_bytes = [0x01, 0x02], out = ParsedCrl { .. }
//   returns: true
fn parse_crl_entry_serial(serial_bytes: const u8[:], out: tls::ParsedCrl&) -> bool {
    let serial_u64, ok_ser = tls::parse_asn1_serial_u64(serial_bytes);
    guard ok_ser else { return false; }
    return crl_insert_serial(out, serial_u64);
}

// Parses a single revoked certificate entry SEQUENCE (RFC 5280 §5.1.2.6).
//
// Example:
//   entry_raw = [0x02, 0x01, 0x05, 0x17, 0x0D], out = ParsedCrl { .. }
//   returns: true
fn parse_crl_single_entry_raw(entry_raw: const u8[:], is_v2: bool, out: tls::ParsedCrl&) -> bool {
    var entry_seq = core::cursor_from(entry_raw);
    var serial_elem = core::cursor_from(entry_seq.buf[..0]);
    guard tls::get_asn1_element(entry_seq, rfc::ASN1_TAG_INTEGER, serial_elem) else { return false; }
    guard parse_crl_entry_serial(serial_elem.buf, out) else { return false; }
    return crl_validate_entry_tail(entry_seq, is_v2);
}

// Parses a sequence of revokedCertificates entries from a TBSCertList (RFC 5280 Section 5.1.2.6).
// Supports serial numbers up to 20 octets (RFC 5280 Section 4.1.2.2).
//
// Example:
//   revoked_raw = [0x30, ...] (DER SEQUENCE OF RevokedCertificate)
//   returns: ok = true, populates out.serials in sorted order
fn parse_crl_revoked_entries(revoked_raw: const u8[:], is_v2: bool, out: tls::ParsedCrl&) -> bool {
    guard revoked_raw.len > 0 else { return false; }
    var revoked_seq = core::cursor_from(revoked_raw);
    while revoked_seq.cursor_len() > 0 {
        var entry_seq = core::cursor_from(revoked_seq.buf[..0]);
        guard tls::get_asn1_element(revoked_seq, rfc::ASN1_TAG_SEQUENCE, entry_seq) else {
            return false;
        }
        guard parse_crl_single_entry_raw(entry_seq.buf, is_v2, out) else {
            return false;
        }
    }
    return true;
}

fn crl_track_unique_serial(seen: u64[..1024]&, track_dups: bool&, ser_u64: u64) -> bool {
    guard track_dups else { return true; }
    let lo, found = crl_find_serial_slot(seen[..], ser_u64);
    guard !found else { return false; }
    guard seen.len < MAX_CRL_SERIALS else {
        track_dups = false;
        return true;
    }
    return crl_shift_insert_serial(seen, lo, ser_u64);
}

fn crl_scan_single_revoked_entry(
    entry_raw:     const u8[:],
    target_serial: u64,
    target_bytes:  const u8[:],
    is_v2:         bool,
    seen:          u64[..1024]&,
    track_dups:    bool&,
    out_revoked:   bool&,
) -> bool {
    var entry_seq = core::cursor_from(entry_raw);
    var serial_elem = core::cursor_from(entry_seq.buf[..0]);
    guard tls::get_asn1_element(entry_seq, rfc::ASN1_TAG_INTEGER, serial_elem) else { return false; }
    let ser_u64, ok_ser = tls::parse_asn1_serial_u64(serial_elem.buf);
    guard ok_ser && crl_track_unique_serial(seen, track_dups, ser_u64) else { return false; }
    if target_bytes.len > 0 {
        if crl_serials_equal_canonical(serial_elem.buf, target_bytes) {
            out_revoked = true;
        }
    } else if ser_u64 == target_serial {
        out_revoked = true;
    }
    return crl_validate_entry_tail(entry_seq, is_v2);
}

fn crl_stream_revoked_entries(
    revoked_raw:   const u8[:],
    is_v2:         bool,
    target_serial: u64,
    target_bytes:  const u8[:],
    out_revoked:   bool&,
) -> bool {
    guard revoked_raw.len > 0 else { return false; }
    var seen: u64[..1024] = [];
    var track_dups = true;
    var revoked_seq = core::cursor_from(revoked_raw);
    while revoked_seq.cursor_len() > 0 {
        var entry_seq = core::cursor_from(revoked_seq.buf[..0]);
        guard tls::get_asn1_element(revoked_seq, rfc::ASN1_TAG_SEQUENCE, entry_seq) else { return false; }
        guard crl_scan_single_revoked_entry(
            entry_seq.buf, target_serial, target_bytes, is_v2, seen, track_dups, out_revoked,
        ) else {
            return false;
        }
    }
    return true;
}

fn crl_verify_outer_signature_with_pubkey(
    crl_seq:           core::ByteCursor&,
    tbs_data:          const u8[:],
    inner_sig_alg_raw: const u8[:],
    pss_hash_id:       u8,
    parent_pubkey:     const u8[:],
) -> tls::Alert {
    var outer_sig_alg = core::cursor_from(crl_seq.buf[..0]);
    var outer_sig_oid = core::cursor_from(crl_seq.buf[..0]);
    var sig_bits = core::cursor_from(crl_seq.buf[..0]);
    var unused_bits: u8 = 0;
    guard tls::get_asn1_element(crl_seq, rfc::ASN1_TAG_SEQUENCE, outer_sig_alg) &&
        outer_sig_alg.buf == inner_sig_alg_raw &&
        tls::get_asn1_element(outer_sig_alg, rfc::ASN1_TAG_OID, outer_sig_oid) &&
        tls::get_asn1_bit_string(crl_seq, sig_bits, unused_bits) &&
        unused_bits == 0 &&
        sig_bits.buf.len > 0 &&
        crl_seq.cursor_len() == 0 else {
        return tls::Alert.DecodeError;
    }
    return x509_verify_signature_by_oid(
        outer_sig_oid.buf, tbs_data, sig_bits.buf, parent_pubkey, tls::Alert.BadCertificate, pss_hash_id,
    );
}

fn crl_parse_tbs_header(
    tbs:          core::ByteCursor&,
    iss_subj:     const u8[:],
    out_is_v2:    bool&,
    out_pss_hash: u8&,
    out_this_sec: i64&,
    out_next_sec: i64&,
    out_has_next: bool&,
) -> const u8[:], tls::Alert {
    let empty = tbs.buf[..0];
    out_is_v2 = false;
    out_has_next = false;
    if tbs.buf.len > 0 && tbs.buf[0] == rfc::ASN1_TAG_INTEGER {
        var ver: i64 = -1;
        // RFC 5280 Section 5.1.2.1: version is optional; when present it MUST be v2 (INTEGER 1).
        guard tls::get_asn1_integer(tbs, ver) && ver == 1 else { return empty, tls::Alert.DecodeError; }
        out_is_v2 = true;
    }
    var sig_alg = core::cursor_from(empty);
    var sig_oid = core::cursor_from(empty);
    guard tls::get_asn1_element(tbs, rfc::ASN1_TAG_SEQUENCE, sig_alg) else { return empty, tls::Alert.DecodeError; }
    let inner_sig_alg_raw = sig_alg.buf;
    guard tls::get_asn1_element(sig_alg, rfc::ASN1_TAG_OID, sig_oid) &&
        validate_x509_sig_alg_params(sig_oid.buf, sig_alg, out_pss_hash) else {
        return empty, tls::Alert.DecodeError;
    }
    var issuer_seq = core::cursor_from(empty);
    guard tls::get_asn1_element(tbs, rfc::ASN1_TAG_SEQUENCE, issuer_seq) else { return empty, tls::Alert.DecodeError; }
    guard issuer_seq.buf.len > 0 && iss_subj.len > 0 && x509_dn_equal_canonical(issuer_seq.buf, iss_subj) else {
        return empty, tls::Alert.UnknownCa;
    }

    var this_tag: u8 = 0;
    var this_el = core::cursor_from(empty);
    guard tls::get_any_asn1_element(tbs, this_tag, this_el) else { return empty, tls::Alert.DecodeError; }
    let this_sec, ok_this = tls::parse_asn1_time(this_tag, this_el.buf);
    guard ok_this && x509_crl_read_optional_next_update(tbs, out_next_sec, out_has_next) else {
        return empty, tls::Alert.DecodeError;
    }
    if out_has_next && this_sec > out_next_sec {
        return empty, tls::Alert.DecodeError;
    }
    out_this_sec = this_sec;
    return inner_sig_alg_raw, tls::Alert.CloseNotify;
}

fn crl_scan_optional_revoked(
    tbs:           core::ByteCursor&,
    is_v2:         bool,
    target_serial: u64,
    target_bytes:  const u8[:],
    out_revoked:   bool&,
) -> bool {
    guard tbs.buf.len > 0 && tbs.buf[0] == rfc::ASN1_TAG_SEQUENCE else { return true; }
    var rev_seq = core::cursor_from(tbs.buf[..0]);
    return tls::get_asn1_element(tbs, rfc::ASN1_TAG_SEQUENCE, rev_seq) &&
        crl_stream_revoked_entries(rev_seq.buf, is_v2, target_serial, target_bytes, out_revoked);
}

fn crl_check_der_revocation_core(
    raw_crl:        const u8[:],
    target_serial:  u64,
    target_bytes:   const u8[:],
    issuer_subject: const u8[:],
    issuer_pubkey:  const u8[:],
    issuer_has_ku:  bool,
    issuer_ku:      u16,
    now_unix:       i64,
    target_is_ca:   i32 = -1,
) -> tls::Alert {
    guard !issuer_has_ku || (issuer_ku & rfc::KEY_USAGE_CRL_SIGN) != 0 else {
        return tls::Alert.UnsupportedCertificate;
    }
    var c = core::cursor_from(raw_crl);
    var crl_seq = core::cursor_from(raw_crl[..0]);
    guard tls::get_asn1_element(c, rfc::ASN1_TAG_SEQUENCE, crl_seq) && c.buf.len == 0 else {
        return tls::Alert.DecodeError;
    }
    let tbs_raw_start = crl_seq.buf;
    var tbs = core::cursor_from(crl_seq.buf[..0]);
    guard tls::get_asn1_element(crl_seq, rfc::ASN1_TAG_SEQUENCE, tbs) else { return tls::Alert.DecodeError; }
    let tbs_len = tbs_raw_start.len - crl_seq.buf.len;
    guard tbs_len >= 0 && tbs_len <= tbs_raw_start.len else { return tls::Alert.DecodeError; }
    let tbs_tlv = tbs_raw_start[..tbs_len];

    var is_v2 = false;
    var pss_hash_id: u8  = 0;
    var this_sec:    i64 = 0;
    var next_sec:    i64 = 0;
    var has_next = false;
    let inner_sig_alg_raw, hdr_alert = crl_parse_tbs_header(
        tbs, issuer_subject, is_v2, pss_hash_id, this_sec, next_sec, has_next,
    );
    guard hdr_alert == tls::Alert.CloseNotify else { return hdr_alert; }

    var revoked = false;
    var idp_scope = CrlIdpScope { .. };
    guard crl_scan_optional_revoked(tbs, is_v2, target_serial, target_bytes, revoked) &&
        x509_crl_read_optional_exts(tbs, is_v2, idp_scope) else {
        return tls::Alert.DecodeError;
    }
    if idp_scope.has_idp {
        if (idp_scope.only_ca || idp_scope.only_user) && target_is_ca < 0 {
            return tls::Alert.UnsupportedCertificate;
        }
        if target_is_ca == 0 && idp_scope.only_ca { return tls::Alert.UnsupportedCertificate; }
        if target_is_ca == 1 && idp_scope.only_user { return tls::Alert.UnsupportedCertificate; }
    }
    let sig_alert = crl_verify_outer_signature_with_pubkey(
        crl_seq, tbs_tlv, inner_sig_alg_raw, pss_hash_id, issuer_pubkey,
    );
    guard sig_alert == tls::Alert.CloseNotify else { return sig_alert; }
    let time_alert = crl_validate_temporal(this_sec, next_sec, has_next, now_unix);
    guard time_alert == tls::Alert.CloseNotify else { return time_alert; }
    return if revoked { tls::Alert.CertificateRevoked } else { tls::Alert.CloseNotify };
}

// Streaming RFC 5280 Section 5 CRL verifier using exact DER serial bytes and explicit issuer material.
fn check_crl_der_revocation_with_material(
    raw_crl:        const u8[:],
    target_serial:  const u8[:],
    issuer_subject: const u8[:],
    issuer_pubkey:  const u8[:],
    issuer_has_ku:  bool,
    issuer_ku:      u16,
    now_unix:       i64,
    target_is_ca:   i32 = -1,
) -> tls::Alert {
    guard target_serial.len > 0 && issuer_subject.len > 0 && issuer_pubkey.len > 0 else {
        return tls::Alert.DecodeError;
    }
    return crl_check_der_revocation_core(
        raw_crl, 0, target_serial, issuer_subject, issuer_pubkey, issuer_has_ku, issuer_ku, now_unix, target_is_ca,
    );
}

// Extracts the DER issuer Name inner slice from a raw CRL without parsing its revoked list.
fn crl_peek_issuer_dn(raw_crl: const u8[:]) -> const u8[:], bool {
    let empty = raw_crl[..0];
    var c = core::cursor_from(raw_crl);
    var crl_seq = core::cursor_from(empty);
    var tbs = core::cursor_from(empty);
    guard tls::get_asn1_element(c, rfc::ASN1_TAG_SEQUENCE, crl_seq) &&
        c.cursor_len() == 0 &&
        tls::get_asn1_element(crl_seq, rfc::ASN1_TAG_SEQUENCE, tbs) else {
        return empty, false;
    }
    if tbs.buf.len > 0 && tbs.buf[0] == rfc::ASN1_TAG_INTEGER {
        var ver: i64 = -1;
        guard tls::get_asn1_integer(tbs, ver) && ver == 1 else { return empty, false; }
    }
    var sig_alg = core::cursor_from(empty);
    var issuer_seq = core::cursor_from(empty);
    guard tls::get_asn1_element(tbs, rfc::ASN1_TAG_SEQUENCE, sig_alg) &&
        tls::get_asn1_element(tbs, rfc::ASN1_TAG_SEQUENCE, issuer_seq) &&
        issuer_seq.buf.len > 0 else {
        return empty, false;
    }
    return issuer_seq.buf, true;
}

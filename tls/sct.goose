// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 6962 Certificate Transparency v1 SignedCertificateTimestamp (SCT) wire parser.
// ============================================================================
// Certificate Transparency SCT API (tls/sct.goose, RFC 6962)
// ----------------------------------------------------------------------------
//   raw bytes -> parse_sct_list -> ParsedSct[..8]
//   policy    -> verify_cert_ct_policy (quorum + operator diversity)
//   encoding  -> encode_sct_v1_entry / encode_sct_list / precert TBS
//
// Usage:
//   var scts: tls::ParsedSct[..8] = [];
//   let ok = parse_sct_list(raw_list, scts);
// ============================================================================
namespace wing_tls;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .internal;
import .asn1;
import .types;
import .sct_logs_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

// Parses a single RFC 6962 §3.2 v1 SignedCertificateTimestamp entry from `raw`.
//
// Example:
//   raw = [0x00, <32B log_id>, <8B timestamp_ms>, 0x00, 0x00, 0x04, 0x03, 0x00, 0x02, 0xAA, 0xBB]
//   returns: true, out.version = 0, out.hash_alg = 4, out.sig_alg = 3, out.signature.length = 2
fn parse_sct_entry(raw: const u8[:], out: ParsedSct&) -> bool {
    guard raw.len >= rfc::SCT_V1_HEADER_MIN_LEN && raw.len <= 65535 else { return false; }
    var c = core::cursor_from(raw);
    let ver, ok_v = c.read_u8();
    guard ok_v && ver == rfc::SCT_VERSION_V1 else { return false; }

    let log_id, ok_l = c.read_bytes(rfc::SCT_LOG_ID_LEN);
    let ts_hi, ok_th = c.read_u32();
    let ts_lo, ok_tl = c.read_u32();
    let ext_sub, ok_ext = c.read_u16_sub_cursor();
    let ext_span = span_from_end(raw.len, c.buf.len, ext_sub.buf.len);
    let hash_alg, ok_h = c.read_u8();
    let sig_alg, ok_s = c.read_u8();
    let sig_bytes, ok_sig = c.read_u16_prefixed();
    let sig_span = span_from_end(raw.len, c.buf.len, sig_bytes.len);
    let valid_algs = hash_alg == rfc::SCT_HASH_ALG_SHA256 &&
        (sig_alg == rfc::SCT_SIG_ALG_RSA || sig_alg == rfc::SCT_SIG_ALG_ECDSA);
    guard ok_l && ok_th && ok_tl && ok_ext && ok_h && ok_s && valid_algs &&
        ok_sig && sig_bytes.len > 0 && c.buf.len == 0 else { return false; }

    out.version = ver;
    core::ct_copy_bytes(out.log_id[..], log_id);
    out.timestamp_ms = tls_internal::pack_sct_timestamp_ms(ts_hi, ts_lo);
    out.hash_alg = hash_alg;
    out.sig_alg = sig_alg;
    out.extensions = ext_span;
    out.signature = sig_span;
    return true;
}

// Parses an RFC 6962 §3.3 `SignedCertificateTimestampList` into `out_scts`.
// Computes `extensions` and `signature` spans relative to `raw_list` (PKI-07).
//
// Example:
//   raw_list = [0x00, 0x31, 0x00, 0x2F, <47B v1 SerializedSCT>]
//   returns: true, out_scts.len = 1
fn parse_sct_list(raw_list: const u8[:], out_scts: ParsedSct[..8]&) -> bool {
    var committed = false;
    defer if !committed { out_scts.clear(); };
    guard raw_list.len <= 65535 else { return false; }
    var c = core::cursor_from(raw_list);
    var list_cursor, ok_l = c.read_u16_sub_cursor();
    guard ok_l && c.buf.len == 0 && list_cursor.buf.len > 0 else { return false; }

    out_scts.clear();
    while list_cursor.buf.len > 0 {
        let sct_cursor, ok_s = list_cursor.read_u16_sub_cursor();
        guard ok_s && sct_cursor.buf.len > 0 else { return false; }
        let entry_end = raw_list.len - list_cursor.buf.len;
        let entry_off = entry_end - sct_cursor.buf.len;
        guard entry_off >= 0 && entry_off <= 65535 else { return false; }
        var sct = ParsedSct { .. };
        guard parse_sct_entry(sct_cursor.buf, sct) else { return false; }
        if sct.extensions.length > 0 {
            sct.extensions.offset = (sct.extensions.offset + entry_off) as u16;
        }
        if sct.signature.length > 0 {
            sct.signature.offset = (sct.signature.offset + entry_off) as u16;
        }
        guard out_scts.try_push(sct) else { return false; }
    }
    guard out_scts.len > 0 else { return false; }
    committed = true;
    return true;
}

fn sct_entry_wire_len(cert_der: const u8[:], is_precert: bool, issuer_key_hash: const u8[:]) -> i64, bool {
    if !is_precert {
        guard cert_der.len > 0 else { return 0, false; }
        return goose_core::add_sat_i64(5, cert_der.len), true;
    }
    // RFC 6962 Section 3.2: PreCert entries MUST provide an explicit 32-byte issuer_key_hash.
    guard issuer_key_hash.len == 32 && cert_der.len > 0 else { return 0, false; }
    return goose_core::add_sat_i64(37, cert_der.len), true;
}

inline fn append_sct_signed_entry<B>(
    cert_der:        const u8[:],
    is_precert:      bool,
    issuer_key_hash: const u8[:],
    out:             B&,
) {
    if !is_precert {
        out.append_u16_be(rfc::SCT_ENTRY_TYPE_X509);
        out.append_u24_be(cert_der.len as u32);
        out.append(cert_der);
        return;
    }
    out.append_u16_be(rfc::SCT_ENTRY_TYPE_PRECERT);
    out.append(issuer_key_hash);
    out.append_u24_be(cert_der.len as u32);
    out.append(cert_der);
}

// Builds the RFC 6962 Section 3.2 digitally-signed SCT payload into `out`.
// Validates all lengths and buffer capacity before mutating `out` (Invariant 18).
//
// Example:
//   sct = ParsedSct { version: 0, timestamp_ms: 1700000000000, .. }, is_precert = false
//   returns: true, out appended with version || sig_type || timestamp || entry_type || entry || exts
fn build_sct_signed_data<B>(
    sct:             const ParsedSct&,
    raw_sct:         const u8[:],
    cert_der:        const u8[:],
    is_precert:      bool,
    out:             B&,
    issuer_key_hash: const u8[:] = "",
) -> bool {
    guard sct.version == rfc::SCT_VERSION_V1 else { return false; }
    let entry_len, ok_entry = sct_entry_wire_len(cert_der, is_precert, issuer_key_hash);
    let ext_bytes = span_slice(raw_sct, sct.extensions);
    guard ok_entry && ext_bytes.len == sct.extensions.length && ext_bytes.len <= 65535 else {
        return false;
    }

    let total_len = goose_core::add_sat_i64(
        goose_core::add_sat_i64(12, entry_len),
        ext_bytes.len,
    );
    guard goose_core::add_sat_i64(out.len, total_len) <= out.cap else { return false; }

    out.push(sct.version);
    out.push(rfc::SCT_SIG_TYPE_CERT_TIMESTAMP);
    out.append_u64_be(sct.timestamp_ms);
    append_sct_signed_entry(cert_der, is_precert, issuer_key_hash, out);
    out.append_u16_be(ext_bytes.len as u16);
    out.append(ext_bytes);
    return true;
}

inline fn sct_spki_alg_matches(spki_alg: core::ByteCursor&, expected_sig_alg: u8) -> bool {
    var alg_oid = core::cursor_from(spki_alg.buf[..0]);
    guard get_asn1_element(spki_alg, rfc::ASN1_TAG_OID, alg_oid) else { return false; }
    if expected_sig_alg == rfc::SCT_SIG_ALG_ECDSA {
        var curve_oid = core::cursor_from(spki_alg.buf[..0]);
        return alg_oid.buf == rfc::OID_EC_PUBLIC_KEY[..] &&
            get_asn1_element(spki_alg, rfc::ASN1_TAG_OID, curve_oid) &&
            curve_oid.buf == rfc::OID_SECP256R1[..] &&
            spki_alg.cursor_len() == 0;
    }
    if expected_sig_alg == rfc::SCT_SIG_ALG_RSA {
        guard alg_oid.buf == rfc::OID_RSA_ENCRYPTION[..] else { return false; }
        if spki_alg.cursor_len() == 0 { return true; }
        var null_el = core::cursor_from(spki_alg.buf[..0]);
        return get_asn1_element(spki_alg, rfc::ASN1_TAG_NULL, null_el) &&
            null_el.cursor_len() == 0 && spki_alg.cursor_len() == 0;
    }
    return false;
}

// Extracts raw key bytes from a canonical DER X.509 SPKI and enforces RFC 6962 Section 3.2
// `log_id == SHA-256(SPKI)` and algorithm-to-signature binding (PKI-07).
//
// Example:
//   log_pubkey_der = DER SPKI(P-256), expected_log_id = SHA-256(log_pubkey_der)
//   returns: true, out_key = 65-byte uncompressed P-256 public key
fn extract_sct_log_pubkey(
    log_pubkey_der:   const u8[:],
    expected_log_id:  const u8[32]&,
    expected_sig_alg: u8,
    out_key:          u8[..600]&,
) -> bool {
    out_key.clear();
    guard log_pubkey_der.len > 0 else { return false; }
    var top = core::cursor_from(log_pubkey_der);
    var spki = core::cursor_from(log_pubkey_der[..0]);
    var spki_alg = core::cursor_from(log_pubkey_der[..0]);
    var spki_pk = core::cursor_from(log_pubkey_der[..0]);
    guard get_asn1_element(top, rfc::ASN1_TAG_SEQUENCE, spki) &&
        top.buf.len == 0 &&
        get_asn1_element(spki, rfc::ASN1_TAG_SEQUENCE, spki_alg) &&
        sct_spki_alg_matches(spki_alg, expected_sig_alg) &&
        get_asn1_element(spki, rfc::ASN1_TAG_BIT_STRING, spki_pk) &&
        spki.buf.len == 0 else {
        return false;
    }
    let pk = spki_pk.buf;
    guard validate_asn1_bit_string(pk) && pk.len >= 2 && pk[0] == 0 else { return false; }
    let log_hash = core::sha256(log_pubkey_der);
    guard core::ct_eq_tag32(expected_log_id, log_hash) else { return false; }
    return out_key.try_set(pk[1..]);
}

// Verifies an RFC 6962 Section 3.2 SignedCertificateTimestamp cryptographic signature
// against a CT log DER SPKI public key (ECDSA P-256 SHA-256 or >= 2048-bit RSA PKCS#1 v1.5 SHA-256).
// When `now_ms > 0`, rejects SCTs with future timestamps (`sct.timestamp_ms > now_ms`, RFC 6962 §5.3).
fn verify_sct_signature(
    sct:             const ParsedSct&,
    raw_sct:         const u8[:],
    cert_der:        const u8[:],
    log_pubkey_der:  const u8[:],
    is_precert:      bool,
    issuer_key_hash: const u8[:] = "",
    now_ms:          u64         = 0,
) -> bool {
    guard sct.version == rfc::SCT_VERSION_V1 &&
        sct.hash_alg == rfc::SCT_HASH_ALG_SHA256 &&
        sct.signature.length > 0 else {
        return false;
    }
    if now_ms > 0 && sct.timestamp_ms > now_ms {
        return false;
    }
    let sig_bytes = span_slice(raw_sct, sct.signature);
    guard sig_bytes.len == sct.signature.length && sig_bytes.len > 0 else { return false; }

    var signed_data: u8[..8192] = [];
    guard build_sct_signed_data(sct, raw_sct, cert_der, is_precert, signed_data, issuer_key_hash) else {
        return false;
    }

    var raw_key: u8[..600] = [];
    guard extract_sct_log_pubkey(log_pubkey_der, sct.log_id, sct.sig_alg, raw_key) else {
        return false;
    }

    if sct.sig_alg == rfc::SCT_SIG_ALG_ECDSA {
        return core::ecdsa_p256_verify_der(raw_key[..], signed_data[..], sig_bytes);
    }
    if sct.sig_alg == rfc::SCT_SIG_ALG_RSA {
        let n_be, e_be, ok_rsa = core::parse_rsa_public_key_der(raw_key[..]);
        guard ok_rsa &&
            n_be.len >= tls_internal::MIN_RSA_MODULUS_BYTES &&
            (n_be[0] & 0x80) != 0 else {
            return false;
        }
        return core::rsa_pkcs1_sha256_verify(n_be, e_be, signed_data[..], sig_bytes);
    }
    return false;
}

// Summary of Certificate Transparency verification across TLS extension and embedded precert SCTs.
struct CtVerifyResult {
    valid_sct_count: u8   = 0,
    distinct_ops:    u8   = 0,
    total_scts_seen: u8   = 0,
    meets_policy:    bool = false,
}

// Returns the `idx`-th built-in Chromium CT v3 log `(operator_id, ok)` with its 32-byte `log_id`
// and canonical 91-byte P-256 DER SPKI (`0 <= idx < 12`).
fn default_ct_log_at(idx: i64, out_id: u8[32]&, out_spki: u8[..320]&) -> u16, bool {
    out_spki.clear();
    guard idx >= 0 && idx < tls_internal::CT_DEFAULT_LOG_COUNT else { return 0, false; }
    let id_off = idx * 32;
    guard id_off >= 0 && id_off + 32 <= tls_internal::CT_DEFAULT_LOG_IDS.len else { return 0, false; }
    core::ct_copy_bytes(out_id[..], tls_internal::CT_DEFAULT_LOG_IDS[id_off..id_off + 32]);
    guard tls_internal::append_default_ct_log_spki(idx, out_spki) else { return 0, false; }
    return tls_internal::CT_DEFAULT_LOG_OPS[idx], true;
}

// Adds a custom DER-encoded CT log SPKI (ECDSA P-256 or RSA) with a non-zero operator ID to `store`.
fn add_ct_log_spki(store: CtLogStore&, spki_der: const u8[:], operator_id: u16) -> bool {
    guard spki_der.len > 0 && spki_der.len <= 320 && operator_id > 0 else { return false; }
    let log_id = core::sha256(spki_der);
    var raw_key: u8[..600] = [];
    let valid_key = extract_sct_log_pubkey(spki_der, log_id, rfc::SCT_SIG_ALG_ECDSA, raw_key) ||
        extract_sct_log_pubkey(spki_der, log_id, rfc::SCT_SIG_ALG_RSA, raw_key);
    guard valid_key else { return false; }
    for &existing in store.logs {
        if existing.valid && core::ct_eq_tag32(existing.log_id, log_id) {
            return false;
        }
    }
    var entry = CtLogEntry { log_id: log_id, operator_id: operator_id, valid: true, .. };
    guard entry.spki_der.try_set(spki_der) else { return false; }
    return store.logs.try_push(entry);
}

// Looks up `log_id` in caller `store` first and then the built-in Chromium CT v3 registry.
fn lookup_ct_log_spki(
    store:            const CtLogStore&,
    use_default_logs: bool,
    log_id:           const u8[32]&,
    out_spki:         u8[..320]&,
) -> u16, bool {
    out_spki.clear();
    for &entry in store.logs {
        if entry.valid && core::ct_eq_tag32(entry.log_id, log_id) {
            guard out_spki.try_set(entry.spki_der[..]) else { return 0, false; }
            return entry.operator_id, true;
        }
    }
    if use_default_logs {
        return tls_internal::lookup_default_ct_log(log_id, out_spki);
    }
    return 0, false;
}

// Encodes a single RFC 6962 Section 3.2 v1 SignedCertificateTimestamp entry into `out`.
//
// Example:
//   log_id = [0xAA; 32], timestamp_ms = 1700000000000, sig_alg = 3, signature = [0x30, 0x06, ...]
//   returns: true, out appended with version || log_id || timestamp || ext_len(0) || hash(4) || sig_alg || sig
fn encode_sct_v1_entry<B>(
    log_id:       const u8[32]&,
    timestamp_ms: u64,
    sig_alg:      u8,
    signature:    const u8[:],
    out:          B&,
) -> bool {
    let saved = out.len;
    var committed = false;
    defer if !committed { out.resize(saved); };
    let valid_alg = sig_alg == rfc::SCT_SIG_ALG_ECDSA || sig_alg == rfc::SCT_SIG_ALG_RSA;
    guard valid_alg && signature.len > 0 && signature.len <= 1024 else { return false; }
    let wire_len = goose_core::add_sat_i64(47, signature.len);
    guard goose_core::add_sat_i64(out.len, wire_len) <= out.cap else { return false; }

    out.push(rfc::SCT_VERSION_V1);
    out.append(log_id[..]);
    out.append_u64_be(timestamp_ms);
    out.append_u16_be(0);
    out.push(rfc::SCT_HASH_ALG_SHA256);
    out.push(sig_alg);
    out.append_u16_be(signature.len as u16);
    out.append(signature);
    committed = true;
    return true;
}

// Encodes a list of serialized v1 SCT entries into an RFC 6962 Section 3.3 `SignedCertificateTimestampList`.
//
// Example:
//   entries = [sct1_bytes, sct2_bytes]
//   returns: true, out appended with u16(total_len) || u16(sct1.len) || sct1 || u16(sct2.len) || sct2
fn encode_sct_list<B>(entries: const (const u8[:])[:], out: B&) -> bool {
    let saved = out.len;
    var committed = false;
    defer if !committed { out.resize(saved); };
    guard entries.len > 0 && entries.len <= 8 else { return false; }

    var body_len: i64 = 0;
    for &sct_raw in entries {
        guard sct_raw.len >= rfc::SCT_V1_HEADER_MIN_LEN && sct_raw.len <= 65533 else { return false; }
        body_len += 2 + sct_raw.len;
    }
    guard body_len > 0 && body_len <= 65535 else { return false; }
    guard out.cap - out.len >= 2 + body_len else { return false; }

    out.append_u16_be(body_len as u16);
    for &sct_raw in entries {
        out.append_u16_be(sct_raw.len as u16);
        out.append(sct_raw);
    }
    committed = true;
    return true;
}

fn strip_sct_ext_from_extensions_seq(
    exts_wrapper: const u8[:],
    out_exts:     u8[..4096]&,
) -> bool, bool {
    out_exts.clear();
    var wc = core::cursor_from(exts_wrapper);
    var exts_seq = core::cursor_from(exts_wrapper[..0]);
    guard get_asn1_element(wc, rfc::ASN1_TAG_SEQUENCE, exts_seq) && wc.cursor_len() == 0 else {
        return false, false;
    }
    var removed = false;
    var filtered_body: u8[..4096] = [];
    while exts_seq.buf.len > 0 {
        let before = exts_seq.buf;
        var ext_body = core::cursor_from(before[..0]);
        guard get_asn1_element(exts_seq, rfc::ASN1_TAG_SEQUENCE, ext_body) else { return false, false; }
        let elem_len = before.len - exts_seq.buf.len;
        guard elem_len >= 0 && elem_len <= before.len else { return false, false; }
        var oid_c = core::cursor_from(before[..0]);
        guard get_asn1_element(ext_body, rfc::ASN1_TAG_OID, oid_c) else { return false, false; }
        if oid_c.buf == rfc::OID_CT_PRECERT_SCTS[..] {
            removed = true;
            continue;
        }
        guard filtered_body.try_append(before[..elem_len]) else { return false, false; }
    }
    guard removed else { return false, true; }
    if filtered_body.len == 0 {
        return true, true;
    }
    var seq_tlv: u8[..4096] = [];
    guard tls_internal::append_der_tlv(rfc::ASN1_TAG_SEQUENCE, filtered_body[..], seq_tlv) &&
        tls_internal::append_der_tlv(rfc::ASN1_TAG_CTX3_CONSTRUCTED, seq_tlv[..], out_exts) else {
        out_exts.clear();
        return false, false;
    }
    return true, true;
}

// Reconstructs the RFC 6962 Section 3.2 precertificate `TBSCertificate` DER by stripping the
// embedded `OID_CT_PRECERT_SCTS` extension and re-encoding enclosing DER container lengths.
//
// Example:
//   cert_der = X.509 leaf DER containing OID 1.3.6.1.4.1.11129.2.4.2
//   returns: true, out_tbs = canonical DER TBSCertificate without the CT SCT extension
fn build_precert_tbs_without_sct<B>(cert_der: const u8[:], out_tbs: B&) -> bool {
    var committed = false;
    defer if !committed { out_tbs.clear(); };
    out_tbs.clear();

    var top = core::cursor_from(cert_der);
    var cert_seq = core::cursor_from(cert_der[..0]);
    var tbs_seq = core::cursor_from(cert_der[..0]);
    guard get_asn1_element(top, rfc::ASN1_TAG_SEQUENCE, cert_seq) &&
        top.cursor_len() == 0 &&
        get_asn1_element(cert_seq, rfc::ASN1_TAG_SEQUENCE, tbs_seq) else {
        return false;
    }

    var new_tbs_body: u8[..8192] = [];
    var removed_sct = false;
    while tbs_seq.buf.len > 0 {
        let before = tbs_seq.buf;
        var tag: u8 = 0;
        var val = core::cursor_from(before[..0]);
        guard get_any_asn1_element(tbs_seq, tag, val) else { return false; }
        let elem_len = before.len - tbs_seq.buf.len;
        guard elem_len >= 0 && elem_len <= before.len else { return false; }
        if tag != rfc::ASN1_TAG_CTX3_CONSTRUCTED {
            guard new_tbs_body.try_append(before[..elem_len]) else { return false; }
            continue;
        }
        var rebuilt_exts: u8[..4096] = [];
        let removed, ok_ext = strip_sct_ext_from_extensions_seq(val.buf, rebuilt_exts);
        guard ok_ext && removed else { return false; }
        removed_sct = true;
        guard new_tbs_body.try_append(rebuilt_exts[..]) else { return false; }
    }
    guard removed_sct &&
        tls_internal::append_der_tlv(rfc::ASN1_TAG_SEQUENCE, new_tbs_body[..], out_tbs) else {
        return false;
    }
    committed = true;
    return true;
}

fn ct_seen_log_ids_contains(seen: const u8[32][..24]&, log_id: const u8[32]&) -> bool {
    for &id in seen {
        if core::ct_eq_tag32(id, log_id) { return true; }
    }
    return false;
}

fn record_verified_sct(
    log_id:       const u8[32]&,
    op_id:        u16,
    seen_log_ids: u8[32][..24]&,
    seen_ops:     u16[..24]&,
    res:          CtVerifyResult&,
) {
    guard !ct_seen_log_ids_contains(seen_log_ids, log_id) else { return; }
    guard seen_log_ids.try_push(log_id) else { return; }
    res.valid_sct_count = min(255, res.valid_sct_count as i64 + 1) as u8;
    if !seen_ops.contains(op_id) && seen_ops.try_push(op_id) {
        res.distinct_ops = min(255, res.distinct_ops as i64 + 1) as u8;
    }
}

fn evaluate_sct_list_source(
    raw_list:        const u8[:],
    target_der:      const u8[:],
    is_precert:      bool,
    issuer_key_hash: const u8[:],
    config:          const ClientHandshakeConfig&,
    now_ms:          u64,
    seen_log_ids:    u8[32][..24]&,
    seen_ops:        u16[..24]&,
    res:             CtVerifyResult&,
) -> bool {
    var scts: ParsedSct[..8] = [];
    guard parse_sct_list(raw_list, scts) else { return false; }
    var log_spki: u8[..320] = [];
    for &sct in scts {
        res.total_scts_seen = min(255, res.total_scts_seen as i64 + 1) as u8;
        if ct_seen_log_ids_contains(seen_log_ids, sct.log_id) { continue; }
        let op_id, found = lookup_ct_log_spki(
            config.ct_log_store, config.ct_use_default_logs, sct.log_id, log_spki,
        );
        if !found { continue; }
        if verify_sct_signature(sct, raw_list, target_der, log_spki[..], is_precert, issuer_key_hash, now_ms) {
            record_verified_sct(sct.log_id, op_id, seen_log_ids, seen_ops, res);
        }
    }
    return true;
}

inline fn ct_quorum_satisfied(res: const CtVerifyResult&, config: const ClientHandshakeConfig&) -> bool {
    if config.ct_policy != CtPolicy.RequireQuorum { return true; }
    let min_scts: u8 = max(1, config.ct_min_valid_scts);
    let min_ops:  u8 = if config.ct_require_operator_diversity && min_scts >= 2 { 2 } else { 1 };
    return res.valid_sct_count >= min_scts && res.distinct_ops >= min_ops;
}

fn verify_single_ocsp_sct(
    sct:             const ParsedSct&,
    ocsp_sct_list:   const u8[:],
    leaf_cert:       const ParsedCert&,
    leaf_der:        const u8[:],
    log_spki:        const u8[:],
    issuer_key_hash: const u8[:],
    now_ms:          u64,
) -> bool {
    if verify_sct_signature(sct, ocsp_sct_list, leaf_der, log_spki, false, "", now_ms) {
        return true;
    }
    guard issuer_key_hash.len == 32 else { return false; }
    var precert_tbs: u8[..8192] = [];
    if leaf_cert.has_sct_list && build_precert_tbs_without_sct(leaf_der, precert_tbs) {
        return verify_sct_signature(
            sct, ocsp_sct_list, precert_tbs[..], log_spki, true, issuer_key_hash, now_ms,
        );
    }
    let raw_tbs = span_slice(leaf_der, leaf_cert.tbs_cert);
    guard raw_tbs.len > 0 else { return false; }
    return verify_sct_signature(
        sct, ocsp_sct_list, raw_tbs, log_spki, true, issuer_key_hash, now_ms,
    );
}

fn evaluate_ocsp_sct_list_source(
    ocsp_sct_list:   const u8[:],
    leaf_cert:       const ParsedCert&,
    leaf_der:        const u8[:],
    issuer_key_hash: const u8[:],
    config:          const ClientHandshakeConfig&,
    now_ms:          u64,
    seen_log_ids:    u8[32][..24]&,
    seen_ops:        u16[..24]&,
    res:             CtVerifyResult&,
) -> bool {
    var scts: ParsedSct[..8] = [];
    guard parse_sct_list(ocsp_sct_list, scts) else { return false; }
    var log_spki: u8[..320] = [];
    for &sct in scts {
        res.total_scts_seen = min(255, res.total_scts_seen as i64 + 1) as u8;
        if ct_seen_log_ids_contains(seen_log_ids, sct.log_id) { continue; }
        let op_id, found = lookup_ct_log_spki(
            config.ct_log_store, config.ct_use_default_logs, sct.log_id, log_spki,
        );
        if !found { continue; }
        if verify_single_ocsp_sct(
            sct, ocsp_sct_list, leaf_cert, leaf_der, log_spki[..], issuer_key_hash, now_ms,
        ) {
            record_verified_sct(sct.log_id, op_id, seen_log_ids, seen_ops, res);
        }
    }
    return true;
}

// Evaluates RFC 6962 Certificate Transparency policy against TLS extension `0x0012` SCTs,
// OCSP extension `1.3.6.1.4.1.11129.2.4.5` SCTs, and embedded precertificate SCTs, enforcing quorum.
fn verify_cert_ct_policy(
    leaf_cert:       const ParsedCert&,
    leaf_der:        const u8[:],
    tls_sct_list:    const u8[:],
    issuer_key_hash: const u8[:],
    config:          const ClientHandshakeConfig&,
    now_sec:         i64,
    ocsp_sct_list:   const u8[:] = "",
) -> CtVerifyResult {
    var res = CtVerifyResult { .. };
    if config.ct_policy == CtPolicy.Disabled {
        res.meets_policy = true;
        return res;
    }
    let now_ms: u64 = if now_sec > 0 { goose_core::mul_sat_u64(now_sec as u64, 1000) } else { 0 };
    var seen_log_ids: u8[32][..24] = [];
    var seen_ops:     u16[..24]    = [];

    if tls_sct_list.len > 0 {
        // RFC 6962 Section 3.2: TLS-extension SCTs may sign the X.509 leaf entry or a
        // precertificate TBS entry; share the OCSP-style dual verification path.
        guard evaluate_ocsp_sct_list_source(
            tls_sct_list, leaf_cert, leaf_der, issuer_key_hash, config, now_ms,
            seen_log_ids, seen_ops, res,
        ) else {
            return res;
        }
    }
    if ocsp_sct_list.len > 0 {
        let _ = evaluate_ocsp_sct_list_source(
            ocsp_sct_list, leaf_cert, leaf_der, issuer_key_hash, config, now_ms, seen_log_ids, seen_ops, res,
        );
    }
    if leaf_cert.has_sct_list && leaf_cert.sct_list_raw.length > 0 && issuer_key_hash.len == 32 {
        let emb_list = span_slice(leaf_der, leaf_cert.sct_list_raw);
        var precert_tbs: u8[..8192] = [];
        if emb_list.len > 0 && build_precert_tbs_without_sct(leaf_der, precert_tbs) {
            let _ = evaluate_sct_list_source(
                emb_list, precert_tbs[..], true, issuer_key_hash, config, now_ms, seen_log_ids, seen_ops, res,
            );
        }
    }
    res.meets_policy = ct_quorum_satisfied(res, config);
    return res;
}

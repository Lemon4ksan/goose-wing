// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Goose LIT Verification Suite: RFC 6962 Certificate Transparency (CT/SCT) in PureGoose TLS 1.3.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

fn der_push_len<B>(out: B&, len: i64) {
    if len < 128 {
        assert(out.try_push(len as u8));
    } else if len < 256 {
        assert(out.try_push(0x81) && out.try_push(len as u8));
    } else {
        assert(
            out.try_push(0x82) &&
            out.try_push(((len >> 8) & 0xFF) as u8) &&
            out.try_push((len & 0xFF) as u8),
        );
    }
}

fn der_wrap<B>(tag: u8, body: const u8[:], out: B&) {
    out.clear();
    assert(out.try_push(tag));
    der_push_len(out, body.len);
    assert(out.try_append(body));
}

fn der_append_tlv<B>(out: B&, tag: u8, body: const u8[:]) {
    assert(out.try_push(tag));
    der_push_len(out, body.len);
    assert(out.try_append(body));
}

fn encode_name_cn<B>(cn: const u8[:], out: B&) {
    var atv_body: u8[..128] = [];
    der_append_tlv(atv_body, rfc::ASN1_TAG_OID, rfc::OID_COMMON_NAME[..]);
    der_append_tlv(atv_body, rfc::ASN1_TAG_UTF8_STRING, cn);
    var atv: u8[..140] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, atv_body[..], atv);
    var rdn: u8[..148] = [];
    der_wrap(rfc::ASN1_TAG_SET, atv[..], rdn);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, rdn[..], out);
}

fn encode_ext_entry<B>(out: B&, oid: const u8[:], critical: bool, val: const u8[:]) {
    var body: u8[..1024] = [];
    der_append_tlv(body, rfc::ASN1_TAG_OID, oid);
    if critical {
        let crit_val: u8[1] = [0xFF];
        der_append_tlv(body, rfc::ASN1_TAG_BOOLEAN, crit_val[..]);
    }
    der_append_tlv(body, rfc::ASN1_TAG_OCTET_STRING, val);
    der_append_tlv(out, rfc::ASN1_TAG_SEQUENCE, body[..]);
}

fn encode_ed25519_cert_with_exts<B>(
    issuer_seed: const u8[32]&,
    subj_seed:   const u8[32]&,
    issuer_cn:   const u8[:],
    subject_cn:  const u8[:],
    exts_body:   const u8[:],
    out_der:     B&,
    out_tbs:     u8[..2048]&,
) {
    let subj_pub = core::ed25519_public_key(subj_seed);
    var tbs_body: u8[..2048] = [];

    let ver_v3: u8[3] = [0x02, 0x01, 0x02];
    der_append_tlv(tbs_body, 0xA0, ver_v3[..]);
    let ser: u8[2] = [0x02, 0x19];
    der_append_tlv(tbs_body, rfc::ASN1_TAG_INTEGER, ser[..]);

    var ed_alg_inner: u8[..16] = [];
    der_append_tlv(ed_alg_inner, rfc::ASN1_TAG_OID, rfc::OID_ED25519[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, ed_alg_inner[..]);

    var iss_dn: u8[..160] = [];
    encode_name_cn(issuer_cn, iss_dn);
    assert(tbs_body.try_append(iss_dn[..]));

    var val_body: u8[..64] = [];
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "240101000000Z");
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "350101000000Z");
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, val_body[..]);

    var sub_dn: u8[..160] = [];
    encode_name_cn(subject_cn, sub_dn);
    assert(tbs_body.try_append(sub_dn[..]));

    var spki_body: u8[..64] = [];
    der_append_tlv(spki_body, rfc::ASN1_TAG_SEQUENCE, ed_alg_inner[..]);
    var pk_bits: u8[33] = [0; 33];
    for i in 32 { pk_bits[i + 1] = subj_pub[i]; }
    der_append_tlv(spki_body, rfc::ASN1_TAG_BIT_STRING, pk_bits[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, spki_body[..]);

    if exts_body.len > 0 {
        var exts_seq: u8[..1200] = [];
        der_wrap(rfc::ASN1_TAG_SEQUENCE, exts_body, exts_seq);
        der_append_tlv(tbs_body, 0xA3, exts_seq[..]);
    }

    der_wrap(rfc::ASN1_TAG_SEQUENCE, tbs_body[..], out_tbs);
    let sig = core::ed25519_sign(issuer_seed, out_tbs[..]);

    var cert_body: u8[..2400] = [];
    assert(cert_body.try_append(out_tbs[..]));
    der_append_tlv(cert_body, rfc::ASN1_TAG_SEQUENCE, ed_alg_inner[..]);
    var sig_bits: u8[65] = [0; 65];
    for i in 64 { sig_bits[i + 1] = sig[i]; }
    der_append_tlv(cert_body, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, cert_body[..], out_der);
}

fn build_p256_spki_der(priv_seed: const u8[32]&, out_spki: u8[..128]&) {
    let pub65 = core::ecdsa_p256_public_key(priv_seed);
    assert(pub65[0] == 0x04);
    out_spki.clear();
    assert(out_spki.try_append(tls_internal::CT_P256_SPKI_PREFIX[..]));
    assert(out_spki.try_append(pub65[1..65]));
}

fn sign_test_sct(
    log_priv:        const u8[32]&,
    log_spki_der:    const u8[:],
    target_der:      const u8[:],
    is_precert:      bool,
    issuer_key_hash: const u8[:],
    timestamp_ms:    u64,
    out_sct:         u8[..256]&,
) {
    out_sct.clear();
    let log_id = core::sha256(log_spki_der);
    let dummy_sct = tls::ParsedSct {
        version:      rfc::SCT_VERSION_V1,
        log_id:       log_id,
        timestamp_ms: timestamp_ms,
        hash_alg:     rfc::SCT_HASH_ALG_SHA256,
        sig_alg:      rfc::SCT_SIG_ALG_ECDSA,
        ..
    };
    var signed_data: u8[..8192] = [];
    assert(tls::build_sct_signed_data(dummy_sct, "", target_der, is_precert, signed_data, issuer_key_hash));
    let raw_sig = core::ecdsa_p256_sign(log_priv, signed_data[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));
    assert(tls::encode_sct_v1_entry(log_id, timestamp_ms, rfc::SCT_SIG_ALG_ECDSA, der_sig[..], out_sct));
}

fn run_pure_tls_handshake(
    cli_cfg: const tls::TlsBackendConfig&,
    srv_cfg: const tls::TlsBackendConfig&,
) -> bool, tls::TlsBackendKind {
    var cli, cli_open = tls::tls_endpoint_open(cli_cfg);
    var srv, srv_open = tls::tls_endpoint_open(srv_cfg);
    defer tls::tls_endpoint_close(cli);
    defer tls::tls_endpoint_close(srv);
    guard cli_open == tls::TlsBackendStatus.Ok && srv_open == tls::TlsBackendStatus.Ok else {
        return false, cli.active_kind;
    }

    var buf: u8[16640] = [0; 16640];
    for _ in 64 {
        let cst = tls::tls_endpoint_step_handshake(cli);
        let n_c2s, d1 = tls::tls_endpoint_drain_wire(cli, buf[..]);
        if d1 == tls::TlsBackendStatus.Ok && n_c2s > 0 {
            let _, _ = tls::tls_endpoint_feed_wire(srv, buf[..n_c2s]);
        }

        let sst = tls::tls_endpoint_step_handshake(srv);
        let n_s2c, d2 = tls::tls_endpoint_drain_wire(srv, buf[..]);
        if d2 == tls::TlsBackendStatus.Ok && n_s2c > 0 {
            let _, _ = tls::tls_endpoint_feed_wire(cli, buf[..n_s2c]);
        }

        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) {
            return true, cli.active_kind;
        }
        if cst == tls::TlsBackendStatus.VerifyError ||
            cst == tls::TlsBackendStatus.HandshakeError ||
            sst == tls::TlsBackendStatus.HandshakeError {
            return false, cli.active_kind;
        }
    }
    return false, cli.active_kind;
}

fn build_ca_and_leaf_exts(out_ca_exts: u8[..256]&, out_leaf_exts: u8[..256]&) {
    out_ca_exts.clear();
    let bc_ca: u8[5] = [0x30, 0x03, 0x01, 0x01, 0xFF];
    encode_ext_entry(out_ca_exts, rfc::OID_BASIC_CONSTRAINTS[..], true, bc_ca[..]);
    let ku_ca: u8[4] = [0x03, 0x02, 0x01, 0x06];
    encode_ext_entry(out_ca_exts, rfc::OID_KEY_USAGE[..], true, ku_ca[..]);

    out_leaf_exts.clear();
    let ku_leaf: u8[4] = [0x03, 0x02, 0x07, 0x80];
    encode_ext_entry(out_leaf_exts, rfc::OID_KEY_USAGE[..], true, ku_leaf[..]);

    var eku_body: u8[..32] = [];
    der_append_tlv(eku_body, rfc::ASN1_TAG_OID, rfc::OID_EKU_SERVER_AUTH[..]);
    var eku_seq: u8[..40] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, eku_body[..], eku_seq);
    encode_ext_entry(out_leaf_exts, rfc::OID_EXT_KEY_USAGE[..], false, eku_seq[..]);

    var san_body: u8[..64] = [];
    der_append_tlv(san_body, rfc::ASN1_TAG_GENERAL_NAME_DNS, "ct.example.test");
    var san_seq: u8[..72] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, san_body[..], san_seq);
    encode_ext_entry(out_leaf_exts, rfc::OID_SUBJECT_ALT_NAME[..], false, san_seq[..]);
}

fn test_builtin_chromium_ct_logs() {
    var ops_seen: u16[..16] = [];
    let empty_store = tls::CtLogStore { .. };
    for i in 12 {
        var id:   u8[32]    = [0; 32];
        var spki: u8[..320] = [];
        let op_id, ok = tls::default_ct_log_at(i, id, spki);
        assert(ok && spki.len == 91 && op_id >= 1 && op_id <= 6);
        let computed_id = core::sha256(spki[..]);
        assert(core::ct_eq_tag32(id, computed_id));

        var looked_up: u8[..320] = [];
        let op2, found = tls::lookup_ct_log_spki(empty_store, true, id, looked_up);
        assert(found && op2 == op_id && looked_up[..] == spki[..]);
        if !ops_seen.contains(op_id) {
            assert(ops_seen.try_push(op_id));
        }
    }
    assert(ops_seen.len == 6);
    print("BUILTIN_CT_V3_LOGS_VERIFIED: 12 logs, 6 operators");
}

fn main() {
    test_builtin_chromium_ct_logs();

    let ca_seed:   u8[32] = [0x41; 32];
    let leaf_seed: u8[32] = [0x42; 32];
    var ca_exts:   u8[..256] = [];
    var leaf_exts: u8[..256] = [];
    build_ca_and_leaf_exts(ca_exts, leaf_exts);

    var ca_der:   u8[..2048] = [];
    var ca_tbs:   u8[..2048] = [];
    var leaf_der: u8[..2048] = [];
    var leaf_tbs: u8[..2048] = [];
    encode_ed25519_cert_with_exts(ca_seed, ca_seed, "CT Test Root CA", "CT Test Root CA", ca_exts[..], ca_der, ca_tbs);
    encode_ed25519_cert_with_exts(ca_seed, leaf_seed, "CT Test Root CA", "ct.example.test", leaf_exts[..], leaf_der, leaf_tbs);

    var trust_store = tls::TrustAnchorStore { .. };
    assert(tls::add_trust_anchor_cert_der(trust_store, ca_der[..]));
    let issuer_key_hash = trust_store.anchors[0].spki_sha256;
    let trust_h, ok_th = tls::trust_store_from(trust_store);
    assert(ok_th);
    defer tls::trust_store_release(trust_h);

    // Create 3 ECDSA P-256 CT logs: Log A (op 101), Log B (op 102), Log C (op 101 same operator as A)
    let log_a_priv: u8[32] = [0x11; 32];
    let log_b_priv: u8[32] = [0x22; 32];
    let log_c_priv: u8[32] = [0x33; 32];
    var log_a_spki: u8[..128] = [];
    var log_b_spki: u8[..128] = [];
    var log_c_spki: u8[..128] = [];
    build_p256_spki_der(log_a_priv, log_a_spki);
    build_p256_spki_der(log_b_priv, log_b_spki);
    build_p256_spki_der(log_c_priv, log_c_spki);

    var ct_store = tls::CtLogStore { .. };
    assert(tls::add_ct_log_spki(ct_store, log_a_spki[..], 101));
    assert(tls::add_ct_log_spki(ct_store, log_b_spki[..], 102));
    assert(tls::add_ct_log_spki(ct_store, log_c_spki[..], 101));
    // Duplicate log SPKI must be rejected
    assert(!tls::add_ct_log_spki(ct_store, log_a_spki[..], 101));

    let valid_ts_ms:  u64 = 1735689600000; // 2025-01-01T00:00:00Z
    let future_ts_ms: u64 = 4102444800000; // 2100-01-01T00:00:00Z

    var sct_a:      u8[..256] = [];
    var sct_b:      u8[..256] = [];
    var sct_c:      u8[..256] = [];
    var sct_future: u8[..256] = [];
    sign_test_sct(log_a_priv, log_a_spki[..], leaf_der[..], false, "", valid_ts_ms, sct_a);
    sign_test_sct(log_b_priv, log_b_spki[..], leaf_der[..], false, "", valid_ts_ms, sct_b);
    sign_test_sct(log_c_priv, log_c_spki[..], leaf_der[..], false, "", valid_ts_ms, sct_c);
    sign_test_sct(log_b_priv, log_b_spki[..], leaf_der[..], false, "", future_ts_ms, sct_future);

    var sct_list_ab: u8[..1024] = [];
    let pair_ab: const u8[:][2] = [sct_a[..], sct_b[..]];
    assert(tls::encode_sct_list(pair_ab[..], sct_list_ab));

    var base_cli = tls::TlsBackendConfig {
        kind:                          tls::TlsBackendKind.Auto,
        is_server:                     false,
        use_system_roots:              false,
        trust_store:                   trust_h,
        ct_policy:                     tls::CtPolicy.RequireQuorum,
        ct_min_valid_scts:             2,
        ct_require_operator_diversity: true,
        ct_use_default_logs:           true,
        ct_log_store:                  ct_store,
        ..
    };
    assert(base_cli.server_name.try_set("ct.example.test"));

    var base_srv = tls::TlsBackendConfig {
        kind:      tls::TlsBackendKind.Auto,
        is_server: true,
        priv_seed: leaf_seed,
        ..
    };
    assert(base_srv.cert_der.try_set(leaf_der[..]));
    assert(base_srv.stapled_sct_list.try_set(sct_list_ab[..]));

    // 1. Valid 2-operator TLS extension SCT quorum -> PASS & Auto routes to PureGoose
    let ok_quorum, active_kind = run_pure_tls_handshake(base_cli, base_srv);
    assert(ok_quorum && active_kind == tls::TlsBackendKind.PureGoose);
    print("TLS_CT_QUORUM_STAPLED_PASS: OK");

    // 2. Missing SCTs under RequireQuorum -> FAIL
    var srv_no_sct = base_srv;
    srv_no_sct.stapled_sct_list.clear();
    let ok_none, _ = run_pure_tls_handshake(base_cli, srv_no_sct);
    assert(!ok_none);
    print("TLS_CT_MISSING_SCT_REJECTED: OK");

    // 3. Duplicate SCT from same log (A + A) -> FAIL (deduplicated to 1)
    var sct_list_aa: u8[..1024] = [];
    let pair_aa: const u8[:][2] = [sct_a[..], sct_a[..]];
    assert(tls::encode_sct_list(pair_aa[..], sct_list_aa));
    var srv_dup = base_srv;
    assert(srv_dup.stapled_sct_list.try_set(sct_list_aa[..]));
    let ok_dup, _ = run_pure_tls_handshake(base_cli, srv_dup);
    assert(!ok_dup);
    print("TLS_CT_DUPLICATE_LOG_REJECTED: OK");

    // 4. Two distinct logs from SAME operator (A + C, both op 101) -> FAIL with diversity, PASS without
    var sct_list_ac: u8[..1024] = [];
    let pair_ac: const u8[:][2] = [sct_a[..], sct_c[..]];
    assert(tls::encode_sct_list(pair_ac[..], sct_list_ac));
    var srv_same_op = base_srv;
    assert(srv_same_op.stapled_sct_list.try_set(sct_list_ac[..]));
    let ok_same_op_strict, _ = run_pure_tls_handshake(base_cli, srv_same_op);
    assert(!ok_same_op_strict);
    var cli_no_div = base_cli;
    cli_no_div.ct_require_operator_diversity = false;
    let ok_same_op_relaxed, _ = run_pure_tls_handshake(cli_no_div, srv_same_op);
    assert(ok_same_op_relaxed);
    print("TLS_CT_OPERATOR_DIVERSITY: OK");

    // 5. Tampered signature on 2nd SCT -> FAIL
    var sct_b_bad = sct_b;
    sct_b_bad[sct_b_bad.len - 1] ^= 0x01;
    var sct_list_bad: u8[..1024] = [];
    let pair_bad: const u8[:][2] = [sct_a[..], sct_b_bad[..]];
    assert(tls::encode_sct_list(pair_bad[..], sct_list_bad));
    var srv_bad = base_srv;
    assert(srv_bad.stapled_sct_list.try_set(sct_list_bad[..]));
    let ok_bad, _ = run_pure_tls_handshake(base_cli, srv_bad);
    assert(!ok_bad);
    print("TLS_CT_TAMPERED_SIG_REJECTED: OK");

    // 6. Future SCT timestamp (year 2100) -> FAIL (RFC 6962 Section 5.3)
    var sct_list_future: u8[..1024] = [];
    let pair_fut: const u8[:][2] = [sct_a[..], sct_future[..]];
    assert(tls::encode_sct_list(pair_fut[..], sct_list_future));
    var srv_fut = base_srv;
    assert(srv_fut.stapled_sct_list.try_set(sct_list_future[..]));
    let ok_fut, _ = run_pure_tls_handshake(base_cli, srv_fut);
    assert(!ok_fut);
    print("TLS_CT_FUTURE_TIMESTAMP_REJECTED: OK");

    // 7. Embedded X.509 Precertificate SCTs (OID_CT_PRECERT_SCTS, 0 TLS ext SCTs) -> PASS
    var pre_sct_a: u8[..256] = [];
    var pre_sct_b: u8[..256] = [];
    sign_test_sct(log_a_priv, log_a_spki[..], leaf_tbs[..], true, issuer_key_hash[..], valid_ts_ms, pre_sct_a);
    sign_test_sct(log_b_priv, log_b_spki[..], leaf_tbs[..], true, issuer_key_hash[..], valid_ts_ms, pre_sct_b);
    var emb_sct_list: u8[..1024] = [];
    let pre_pair: const u8[:][2] = [pre_sct_a[..], pre_sct_b[..]];
    assert(tls::encode_sct_list(pre_pair[..], emb_sct_list));

    var emb_sct_oct: u8[..1040] = [];
    der_wrap(rfc::ASN1_TAG_OCTET_STRING, emb_sct_list[..], emb_sct_oct);
    var emb_exts: u8[..1400] = [];
    assert(emb_exts.try_append(leaf_exts[..]));
    encode_ext_entry(emb_exts, rfc::OID_CT_PRECERT_SCTS[..], false, emb_sct_oct[..]);

    var emb_leaf_der: u8[..3072] = [];
    var emb_leaf_tbs: u8[..2048] = [];
    encode_ed25519_cert_with_exts(
        ca_seed, leaf_seed, "CT Test Root CA", "ct.example.test", emb_exts[..], emb_leaf_der, emb_leaf_tbs,
    );
    var stripped_tbs: u8[..2048] = [];
    assert(tls::build_precert_tbs_without_sct(emb_leaf_der[..], stripped_tbs));
    assert(stripped_tbs[..] == leaf_tbs[..]);

    var srv_emb = base_srv;
    srv_emb.stapled_sct_list.clear();
    assert(srv_emb.cert_der.try_set(emb_leaf_der[..]));
    let ok_emb, _ = run_pure_tls_handshake(base_cli, srv_emb);
    assert(ok_emb);
    print("TLS_CT_EMBEDDED_PRECERT_PASS: OK");

    // 7b. TLS-extension SCTs signed over a precertificate TBS (leaf contains an SCT extension
    // whose embedded list is invalid) must verify like OCSP-delivered precert SCTs.
    var emb_bad_list: u8[..1024] = [];
    let fut_pair: const u8[:][2] = [sct_future[..], sct_future[..]];
    assert(tls::encode_sct_list(fut_pair[..], emb_bad_list));
    var emb_bad_oct: u8[..1040] = [];
    der_wrap(rfc::ASN1_TAG_OCTET_STRING, emb_bad_list[..], emb_bad_oct);
    var emb_bad_exts: u8[..1400] = [];
    assert(emb_bad_exts.try_append(leaf_exts[..]));
    encode_ext_entry(emb_bad_exts, rfc::OID_CT_PRECERT_SCTS[..], false, emb_bad_oct[..]);
    var emb_bad_leaf_der: u8[..3072] = [];
    var emb_bad_leaf_tbs: u8[..2048] = [];
    encode_ed25519_cert_with_exts(
        ca_seed, leaf_seed, "CT Test Root CA", "ct.example.test",
        emb_bad_exts[..], emb_bad_leaf_der, emb_bad_leaf_tbs,
    );
    var precert_sct_a: u8[..256] = [];
    var precert_sct_b: u8[..256] = [];
    sign_test_sct(log_a_priv, log_a_spki[..], stripped_tbs[..], true, issuer_key_hash[..], valid_ts_ms, precert_sct_a);
    sign_test_sct(log_b_priv, log_b_spki[..], stripped_tbs[..], true, issuer_key_hash[..], valid_ts_ms, precert_sct_b);
    var precert_sct_list: u8[..1024] = [];
    let precert_pair: const u8[:][2] = [precert_sct_a[..], precert_sct_b[..]];
    assert(tls::encode_sct_list(precert_pair[..], precert_sct_list));

    var srv_tls_precert = base_srv;
    assert(srv_tls_precert.cert_der.try_set(emb_bad_leaf_der[..]));
    assert(srv_tls_precert.stapled_sct_list.try_set(precert_sct_list[..]));
    let ok_tls_precert, _ = run_pure_tls_handshake(base_cli, srv_tls_precert);
    assert(ok_tls_precert);
    print("TLS_CT_TLS_EXT_PRECERT_PASS: OK");

    // 8. Audit mode (CtPolicy.LogValid) accepts 0 SCTs without failing handshake
    var cli_audit = base_cli;
    cli_audit.ct_policy = tls::CtPolicy.LogValid;
    let ok_audit, _ = run_pure_tls_handshake(cli_audit, srv_no_sct);
    assert(ok_audit);
    print("TLS_CT_LOG_VALID_AUDIT_PASS: OK");
}

// CHECK: BUILTIN_CT_V3_LOGS_VERIFIED: 12 logs, 6 operators
// CHECK: TLS_CT_QUORUM_STAPLED_PASS: OK
// CHECK: TLS_CT_MISSING_SCT_REJECTED: OK
// CHECK: TLS_CT_DUPLICATE_LOG_REJECTED: OK
// CHECK: TLS_CT_OPERATOR_DIVERSITY: OK
// CHECK: TLS_CT_TAMPERED_SIG_REJECTED: OK
// CHECK: TLS_CT_FUTURE_TIMESTAMP_REJECTED: OK
// CHECK: TLS_CT_EMBEDDED_PRECERT_PASS: OK
// CHECK: TLS_CT_TLS_EXT_PRECERT_PASS: OK
// CHECK: TLS_CT_LOG_VALID_AUDIT_PASS: OK

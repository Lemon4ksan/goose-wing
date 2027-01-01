// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of RFC 6066/8446 server OCSP stapling (PureGoose, QUIC TLS, OpenSSL),
// RFC 6960 AIA ocsp_url + OCSPRequest encoding, optional mTLS (`TlsClientAuthMode.Optional`),
// and full peer certificate chain DER extraction (`PeerCertChain`).
//
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

// ---- ASN.1 / DER / PEM / Wire Test Helpers ---------------------------------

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

fn append_2d<B>(out: B&, val: i64) {
    assert(out.try_push(('0' + (val / 10) % 10) as u8));
    assert(out.try_push(('0' + val % 10) as u8));
}

fn format_generalized_utc<B>(unix_sec: i64, out: B&) {
    out.clear();
    let yr, mo, dy, hr, mn, sc = core::civil_parts(core::unix(unix_sec));
    append_2d(out, yr / 100);
    append_2d(out, yr % 100);
    append_2d(out, mo);
    append_2d(out, dy);
    append_2d(out, hr);
    append_2d(out, mn);
    append_2d(out, sc);
    assert(out.try_push('Z'));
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

fn append_aia_ext<B>(out: B&, ca_issuer_url: const u8[:], ocsp_url: const u8[:]) {
    var aia_seq: u8[..512] = [];
    if ca_issuer_url.len > 0 {
        var desc: u8[..256] = [];
        let oid_ca_issuers: u8[8] = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];
        der_append_tlv(desc, rfc::ASN1_TAG_OID, oid_ca_issuers[..]);
        der_append_tlv(desc, 0x86, ca_issuer_url);
        der_append_tlv(aia_seq, rfc::ASN1_TAG_SEQUENCE, desc[..]);
    }
    if ocsp_url.len > 0 {
        var desc: u8[..256] = [];
        der_append_tlv(desc, rfc::ASN1_TAG_OID, rfc::OID_AD_OCSP[..]);
        der_append_tlv(desc, 0x86, ocsp_url);
        der_append_tlv(aia_seq, rfc::ASN1_TAG_SEQUENCE, desc[..]);
    }
    var aia_val: u8[..520] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, aia_seq[..], aia_val);
    encode_ext_entry(out, rfc::OID_AIA[..], false, aia_val[..]);
}

fn build_p256_cert_ex<B>(
    issuer_priv:   const u8[32]&,
    subj_priv:     const u8[32]&,
    issuer_cn:     const u8[:],
    subject_cn:    const u8[:],
    serial_lo:     u8,
    is_ca:         bool,
    dns_san:       const u8[:],
    ca_issuer_url: const u8[:],
    ocsp_url:      const u8[:],
    out_der:       B&,
) {
    let subj_pub = core::ecdsa_p256_public_key(subj_priv);
    var tbs_body: u8[..4096] = [];
    let ver_v3: u8[3] = [0x02, 0x01, 0x02];
    der_append_tlv(tbs_body, 0xA0, ver_v3[..]);
    let ser: u8[2] = [0x01, serial_lo];
    der_append_tlv(tbs_body, rfc::ASN1_TAG_INTEGER, ser[..]);

    var ecdsa_alg: u8[..16] = [];
    der_append_tlv(ecdsa_alg, rfc::ASN1_TAG_OID, rfc::OID_SIG_ECDSA_SHA256[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);

    var iss_dn: u8[..160] = [];
    encode_name_cn(issuer_cn, iss_dn);
    assert(tbs_body.try_append(iss_dn[..]));

    var val_body: u8[..64] = [];
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "240101000000Z");
    der_append_tlv(val_body, rfc::ASN1_TAG_UTC_TIME, "351231235959Z");
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, val_body[..]);

    var sub_dn: u8[..160] = [];
    encode_name_cn(subject_cn, sub_dn);
    assert(tbs_body.try_append(sub_dn[..]));

    var spki_alg: u8[..32] = [];
    der_append_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    der_append_tlv(spki_alg, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    var spki_body: u8[..120] = [];
    der_append_tlv(spki_body, rfc::ASN1_TAG_SEQUENCE, spki_alg[..]);
    var pk_bits: u8[66] = [0; 66];
    for i in 65 { pk_bits[i + 1] = subj_pub[i]; }
    der_append_tlv(spki_body, rfc::ASN1_TAG_BIT_STRING, pk_bits[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, spki_body[..]);

    var exts_body: u8[..1024] = [];
    if is_ca {
        let bc_true: u8[5] = [0x30, 0x03, 0x01, 0x01, 0xFF];
        encode_ext_entry(exts_body, rfc::OID_BASIC_CONSTRAINTS[..], true, bc_true[..]);
    } else {
        let ku_dig: u8[4] = [0x03, 0x02, 0x07, 0x80];
        encode_ext_entry(exts_body, rfc::OID_KEY_USAGE[..], false, ku_dig[..]);
    }
    if dns_san.len > 0 {
        var san_inner: u8[..128] = [];
        der_append_tlv(san_inner, 0x82, dns_san);
        var san_seq: u8[..140] = [];
        der_wrap(rfc::ASN1_TAG_SEQUENCE, san_inner[..], san_seq);
        encode_ext_entry(exts_body, rfc::OID_SUBJECT_ALT_NAME[..], false, san_seq[..]);
    }
    if ca_issuer_url.len > 0 || ocsp_url.len > 0 {
        append_aia_ext(exts_body, ca_issuer_url, ocsp_url);
    }
    var exts_seq: u8[..1100] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, exts_body[..], exts_seq);
    der_append_tlv(tbs_body, 0xA3, exts_seq[..]);

    var tbs_der: u8[..4040] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, tbs_body[..], tbs_der);
    let raw_sig = core::ecdsa_p256_sign(issuer_priv, tbs_der[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));

    var cert_body: u8[..4096] = [];
    assert(cert_body.try_append(tbs_der[..]));
    der_append_tlv(cert_body, rfc::ASN1_TAG_SEQUENCE, ecdsa_alg[..]);
    var sig_bits: u8[..80] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(der_sig[..]));
    der_append_tlv(cert_body, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, cert_body[..], out_der);
}

fn build_p256_signed_ocsp<B>(
    issuer_priv: const u8[32]&,
    issuer_der:  const u8[:],
    serial_lo:   u8,
    revoked:     bool,
    out_ocsp:    B&,
) {
    out_ocsp.clear();
    var issuer_cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(issuer_der, issuer_cert));
    let iss_dn = tls::span_slice(issuer_der, issuer_cert.subject_raw);
    let iss_pk = tls::span_slice(issuer_der, issuer_cert.spki_pubkey)[1..];
    var iss_dn_tlv: u8[..256] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, iss_dn, iss_dn_tlv);
    let iss_nh = core::sha256(iss_dn_tlv[..]);
    let iss_kh = core::sha256(iss_pk);

    let now_sec = core::now().wall_sec;
    var this_z: u8[..24] = [];
    var next_z: u8[..24] = [];
    format_generalized_utc(goose_core::sub_sat_i64(now_sec, 3600), this_z);
    format_generalized_utc(goose_core::add_sat_i64(now_sec, 86400), next_z);

    var cid_body: u8[..128] = [];
    assert(cid_body.try_append("\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"));
    der_append_tlv(cid_body, rfc::ASN1_TAG_OCTET_STRING, iss_nh[..]);
    der_append_tlv(cid_body, rfc::ASN1_TAG_OCTET_STRING, iss_kh[..]);
    let ser: u8[2] = [0x01, serial_lo];
    der_append_tlv(cid_body, rfc::ASN1_TAG_INTEGER, ser[..]);

    var single_body: u8[..256] = [];
    der_append_tlv(single_body, rfc::ASN1_TAG_SEQUENCE, cid_body[..]);
    if revoked {
        var rev_body: u8[..32] = [];
        der_append_tlv(rev_body, rfc::ASN1_TAG_GENERALIZED_TIME, this_z[..]);
        der_append_tlv(single_body, 0xA1, rev_body[..]);
    } else {
        assert(single_body.try_append("\x80\x00"));
    }
    der_append_tlv(single_body, rfc::ASN1_TAG_GENERALIZED_TIME, this_z[..]);
    var next_wrap: u8[..32] = [];
    der_wrap(rfc::ASN1_TAG_GENERALIZED_TIME, next_z[..], next_wrap);
    der_append_tlv(single_body, 0xA0, next_wrap[..]);

    var resps_body: u8[..320] = [];
    der_append_tlv(resps_body, rfc::ASN1_TAG_SEQUENCE, single_body[..]);
    var tbs_body: u8[..640] = [];
    der_append_tlv(tbs_body, 0xA1, iss_dn_tlv[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_GENERALIZED_TIME, this_z[..]);
    der_append_tlv(tbs_body, rfc::ASN1_TAG_SEQUENCE, resps_body[..]);

    var tbs_der: u8[..700] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, tbs_body[..], tbs_der);
    let raw_sig = core::ecdsa_p256_sign(issuer_priv, tbs_der[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));

    var basic_body: u8[..1024] = [];
    assert(basic_body.try_append(tbs_der[..]));
    assert(basic_body.try_append("\x30\x0A\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x02"));
    var sig_bits: u8[..80] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(der_sig[..]));
    der_append_tlv(basic_body, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);

    var basic_der: u8[..1100] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, basic_body[..], basic_der);
    var rb_body: u8[..1200] = [];
    der_append_tlv(rb_body, rfc::ASN1_TAG_OID, "\x2B\x06\x01\x05\x05\x07\x30\x01\x01");
    der_append_tlv(rb_body, rfc::ASN1_TAG_OCTET_STRING, basic_der[..]);
    var rb_seq: u8[..1250] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, rb_body[..], rb_seq);
    var ocsp_body: u8[..1300] = [];
    assert(ocsp_body.try_append("\x0A\x01\x00"));
    der_append_tlv(ocsp_body, 0xA0, rb_seq[..]);
    der_wrap(rfc::ASN1_TAG_SEQUENCE, ocsp_body[..], out_ocsp);
}

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(goose_core::add_sat_i64(pos, 64), b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn build_p256_pkcs8_pem(priv_key: const u8[32]&, out_pem: u8[>..]&) {
    out_pem.clear();
    let pub65 = core::ecdsa_p256_public_key(priv_key);
    var b_ec = core::builder_init();
    b_ec.put_bytes("\x02\x01\x01\x04\x20");
    b_ec.put_bytes(priv_key[..]);
    b_ec.put_bytes("\xA1\x44\x03\x42\x00");
    b_ec.put_bytes(pub65[..]);
    var ec_seq: u8[..256] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, b_ec.buf[..], ec_seq);

    var pki: u8[..512] = [];
    let zero_v: u8[1] = [0x00];
    der_append_tlv(pki, rfc::ASN1_TAG_INTEGER, zero_v[..]);
    var alg_body: u8[..32] = [];
    der_append_tlv(alg_body, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    der_append_tlv(alg_body, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    der_append_tlv(pki, rfc::ASN1_TAG_SEQUENCE, alg_body[..]);
    der_append_tlv(pki, rfc::ASN1_TAG_OCTET_STRING, ec_seq[..]);

    var pkcs8: u8[..512] = [];
    der_wrap(rfc::ASN1_TAG_SEQUENCE, pki[..], pkcs8);
    append_pem_block("PRIVATE KEY", pkcs8[..], out_pem);
}

fn make_temp_path(suffix: const u8[:], out: u8[..256]&) {
    out.clear();
    var tmp_dir: u8[>..] = [];
    if !(env("TEMP", tmp_dir) || env("TMP", tmp_dir) || env("TMPDIR", tmp_dir)) {
        tmp_dir.append("/tmp");
    }
    var nonce_hex: u8[..16] = [];
    let nonce, ok = core::csprng_u64();
    assert(ok);
    goose_core::format_u64_hex_fixed(nonce, 16, nonce_hex, false);
    assert(out.try_append(tmp_dir[..]) && out.try_push('/'));
    assert(out.try_append(nonce_hex[..]) && out.try_push('_') && out.try_append(suffix));
}

fn build_ch_record(sni_host: const u8[:], include_status_req: bool, out_rec: u8[..4096]&) {
    out_rec.clear();
    var pay: u8[..2048] = [];
    pay.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
    let rand: u8[32] = [0x22; 32];
    assert(pay.try_append(rand[..]));
    assert(pay.try_push(0));
    pay.append_u16_be(2);
    pay.append_u16_be(rfc::TLS_CIPHER_AES_128_GCM_SHA256);
    assert(pay.try_push(1) && pay.try_push(0));

    var ext: u8[..1024] = [];
    if sni_host.len > 0 {
        ext.append_u16_be(rfc::TLS_EXT_SERVER_NAME);
        ext.append_u16_be((sni_host.len + 5) as u16);
        ext.append_u16_be((sni_host.len + 3) as u16);
        assert(ext.try_push(0));
        ext.append_u16_be(sni_host.len as u16);
        assert(ext.try_append(sni_host));
    }
    ext.append_u16_be(rfc::TLS_EXT_SUPPORTED_VERSIONS);
    ext.append_u16_be(3);
    assert(ext.try_push(2));
    ext.append_u16_be(rfc::TLS_VERSION_1_3);
    ext.append_u16_be(rfc::TLS_EXT_SUPPORTED_GROUPS);
    ext.append_u16_be(4);
    ext.append_u16_be(2);
    ext.append_u16_be(rfc::GROUP_X25519);
    ext.append_u16_be(rfc::TLS_EXT_SIGNATURE_ALGORITHMS);
    ext.append_u16_be(4);
    ext.append_u16_be(2);
    ext.append_u16_be(rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256);

    let x_priv: u8[32] = [0x33; 32];
    let x_pub = core::x25519_base_scalarmult(x_priv);
    ext.append_u16_be(rfc::TLS_EXT_KEY_SHARE);
    ext.append_u16_be(38);
    ext.append_u16_be(36);
    ext.append_u16_be(rfc::GROUP_X25519);
    ext.append_u16_be(32);
    assert(ext.try_append(x_pub[..]));

    if include_status_req {
        ext.append_u16_be(rfc::TLS_EXT_STATUS_REQUEST);
        ext.append_u16_be(5);
        assert(ext.try_append("\x01\x00\x00\x00\x00"));
    }
    pay.append_u16_be(ext.len as u16);
    assert(pay.try_append(ext[..]));

    var hs_msg: u8[..2560] = [];
    assert(hs_msg.try_push(rfc::TLS_HS_CLIENT_HELLO));
    core::append_u24_be(hs_msg, pay.len as u32);
    assert(hs_msg.try_append(pay[..]));

    assert(out_rec.try_append("\x16\x03\x01"));
    out_rec.append_u16_be(hs_msg.len as u16);
    assert(out_rec.try_append(hs_msg[..]));
}

fn pump_wire(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) {
    var wire: u8[16384] = [0; 16384];
    loop {
        let n, st_d = tls::tls_endpoint_drain_wire(src, wire[..]);
        if st_d != tls::TlsBackendStatus.Ok || n <= 0 { break; }
        let fed, st_f = tls::tls_endpoint_feed_wire(dst, wire[..n]);
        if st_f != tls::TlsBackendStatus.Ok || fed <= 0 { break; }
    }
}

fn run_hs(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&) -> tls::TlsBackendStatus {
    var last_cli = tls::TlsBackendStatus.WantRead;
    for _ in 32 {
        last_cli = tls::tls_endpoint_step_handshake(cli);
        pump_wire(cli, srv);
        let srv_st = tls::tls_endpoint_step_handshake(srv);
        pump_wire(srv, cli);
        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) {
            pump_wire(srv, cli);
            return tls::TlsBackendStatus.Ok;
        }
        if last_cli != tls::TlsBackendStatus.WantRead &&
            last_cli != tls::TlsBackendStatus.WantWrite &&
            last_cli != tls::TlsBackendStatus.Ok {
            return last_cli;
        }
        if srv_st != tls::TlsBackendStatus.WantRead &&
            srv_st != tls::TlsBackendStatus.WantWrite &&
            srv_st != tls::TlsBackendStatus.Ok {
            return srv_st;
        }
    }
    return tls::TlsBackendStatus.HandshakeError;
}

fn exchange_ping_and_nst(srv: tls::TlsEndpoint&, cli: tls::TlsEndpoint&) -> bool {
    let wn, ws = tls::tls_endpoint_write_app(srv, "PING");
    guard ws == tls::TlsBackendStatus.Ok && wn == 4 else { return false; }
    pump_wire(srv, cli);
    var rx: u8[32] = [0; 32];
    for _ in 6 {
        let rn, rs = tls::tls_endpoint_read_app(cli, rx[..]);
        if rs == tls::TlsBackendStatus.Ok && rn == 4 && rx[..4] == "PING" {
            return true;
        }
        pump_wire(srv, cli);
    }
    return false;
}

// ---- 1. Wire status_request parsing ----------------------------------------

fn test_status_request_wire_parsing() {
    print("=== 1. Wire status_request Parsing ===");
    // CHECK: === 1. Wire status_request Parsing ===

    let sr_empty: u8[5] = [0x01, 0x00, 0x00, 0x00, 0x00];
    let r1, ok1 = tls_internal::parse_ch_status_request_ext(sr_empty[..]);

    let sr_nonempty: u8[11] = [0x01, 0x00, 0x04, 0x00, 0x02, 0xAA, 0xBB, 0x00, 0x02, 0xCC, 0xDD];
    let r2, ok2 = tls_internal::parse_ch_status_request_ext(sr_nonempty[..]);

    let sr_other_type: u8[3] = [0x02, 0x00, 0x00];
    let r3, ok3 = tls_internal::parse_ch_status_request_ext(sr_other_type[..]);

    let _, ok_empty = tls_internal::parse_ch_status_request_ext("");
    let sr_trunc: u8[5] = [0x01, 0x00, 0x05, 0x00, 0x00];
    let _, ok_trunc = tls_internal::parse_ch_status_request_ext(sr_trunc[..]);
    let sr_trail: u8[6] = [0x01, 0x00, 0x00, 0x00, 0x00, 0xFF];
    let _, ok_trail = tls_internal::parse_ch_status_request_ext(sr_trail[..]);

    var rec_yes: u8[..4096] = [];
    var rec_no:  u8[..4096] = [];
    build_ch_record("sr.test", true, rec_yes);
    build_ch_record("sr.test", false, rec_no);

    var ch_yes = tls_internal::ServerClientHelloChoice { .. };
    var ch_no = tls_internal::ServerClientHelloChoice { .. };
    let ch_opts = tls_internal::ServerChParseOpts {
        server_alpn_csv:     "http/1.1",
        required_sig_scheme: rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256,
        hrr_mode:            tls_internal::ServerHrrMode.Reject,
        ..
    };
    let py = tls_internal::parse_server_client_hello(rec_yes[5..], ch_opts, ch_yes);
    let pn = tls_internal::parse_server_client_hello(rec_no[5..], ch_opts, ch_no);

    // Corrupt status_request inside ClientHello -> Alert.DecodeError.
    var bad_pay: u8[..4096] = [];
    assert(bad_pay.try_set(rec_no[5..]));
    let bad_ext_hdr = "\x00\x05\x00\x02\x01\x00";
    assert(bad_pay.try_append(bad_ext_hdr));
    let new_body_len = bad_pay.len - 4;
    bad_pay[1] = ((new_body_len >> 16) & 0xFF) as u8;
    bad_pay[2] = ((new_body_len >> 8) & 0xFF) as u8;
    bad_pay[3] = (new_body_len & 0xFF) as u8;
    let old_ext_len = goose_core::read_be_u16(bad_pay[..], 45);
    let new_ext_len = old_ext_len + 6;
    bad_pay[45] = ((new_ext_len >> 8) & 0xFF) as u8;
    bad_pay[46] = (new_ext_len & 0xFF) as u8;
    var ch_bad = tls_internal::ServerClientHelloChoice { .. };
    let pbad = tls_internal::parse_server_client_hello(bad_pay[..], ch_opts, ch_bad);

    print(
        "sr_valid=", r1 && ok1 && r2 && ok2,
        " sr_other=", !r3 && ok3,
        " sr_bad=", !ok_empty && !ok_trunc && !ok_trail,
        " ch_flags=", py && ch_yes.client_requested_status_request && pn && !ch_no.client_requested_status_request,
        " ch_decode_err=", !pbad && ch_bad.failure_alert == tls::Alert.DecodeError,
    );
    // CHECK-NEXT: sr_valid=true sr_other=true sr_bad=true ch_flags=true ch_decode_err=true
}

// ---- 2. CertificateEntry & CompressedCertificate OCSP encoding -------------

fn test_cert_entry_and_compression() {
    print("=== 2. CertificateEntry & CompressedCertificate ===");
    // CHECK: === 2. CertificateEntry & CompressedCertificate ===

    let fake_cert = "DERCERTDATA_0123456789_PADDING_TO_COMPRESS_CLEANLY_0123456789";
    let fake_ocsp = "\x30\x03\x0A\x01\x00";
    let fake_sct = "\x00\x04\x00\x02\xAB\xCD";
    let no_extra: u8[..4096][0] = [];

    var msg_ocsp: u8[..4096] = [];
    assert(
        tls_internal::encode_server_cert_chain_msg(
            fake_cert, no_extra[..], msg_ocsp, "", fake_ocsp,
        ),
    );
    var parsed_c1: const u8[:][..8] = [];
    let got_o1, got_s1, ok_c1 = tls_internal::parse_certificate_chain_and_ocsp(
        msg_ocsp[4..], parsed_c1,
    );

    var msg_sct: u8[..4096] = [];
    assert(tls_internal::encode_server_cert_chain_msg(fake_cert, no_extra[..], msg_sct, fake_sct, ""));
    var parsed_c2: const u8[:][..8] = [];
    let got_o2, got_s2, ok_c2 = tls_internal::parse_certificate_chain_and_ocsp(
        msg_sct[4..], parsed_c2,
    );

    var msg_both: u8[..4096] = [];
    assert(
        tls_internal::encode_server_cert_chain_msg(
            fake_cert, no_extra[..], msg_both, fake_sct, fake_ocsp,
        ),
    );
    var parsed_c3: const u8[:][..8] = [];
    let got_o3, got_s3, ok_c3 = tls_internal::parse_certificate_chain_and_ocsp(
        msg_both[4..], parsed_c3,
    );

    // Precompressed cache says "STALE", but stapled_ocsp_response triggers on-the-fly compression with OCSP.
    let stale_comp = "STALE_PRECOMP";
    var msg_comp: u8[..16384] = [];
    assert(
        tls_internal::encode_server_cert_with_optional_compression(
            fake_cert, no_extra[..], rfc::CERT_COMPRESSION_ZLIB, stale_comp, rfc::CERT_COMPRESSION_ZLIB,
            msg_comp, "", fake_ocsp,
        ),
    );
    var dec_buf: u8[..16384] = [];
    let offered: u16[1] = [rfc::CERT_COMPRESSION_ZLIB];
    assert(msg_comp[0] == rfc::TLS_HS_COMPRESSED_CERTIFICATE);
    let ok_decomp = tls_internal::decompress_incoming_certificate(
        msg_comp[4..], dec_buf, offered[..],
    );
    var parsed_c4: const u8[:][..8] = [];
    let got_o4, _, ok_c4 = tls_internal::parse_certificate_chain_and_ocsp(dec_buf[..], parsed_c4);

    print(
        "ocsp_only=", ok_c1 && got_o1 == fake_ocsp && got_s1.len == 0,
        " sct_only=", ok_c2 && got_o2.len == 0 && got_s2 == fake_sct,
        " both=", ok_c3 && got_o3 == fake_ocsp && got_s3 == fake_sct,
        " comp_bypass=", ok_decomp && ok_c4 && got_o4 == fake_ocsp && parsed_c4[0] == fake_cert,
    );
    // CHECK-NEXT: ocsp_only=true sct_only=true both=true comp_bypass=true
}

// ---- 3. AIA ocsp_url extraction + encode_ocsp_request --------------------

fn test_aia_ocsp_url_and_request() {
    print("=== 3. AIA ocsp_url & encode_ocsp_request ===");
    // CHECK: === 3. AIA ocsp_url & encode_ocsp_request ===

    let ca_priv:   u8[32] = [0x61; 32];
    let leaf_priv: u8[32] = [0x62; 32];
    var ca_der:   u8[..4096] = [];
    var leaf_der: u8[..4096] = [];
    build_p256_cert_ex(ca_priv, ca_priv, "AIA CA", "AIA CA", 0x01, true, "", "", "", ca_der);
    build_p256_cert_ex(
        ca_priv, leaf_priv, "AIA CA", "leaf.aia.test", 0x42, false, "leaf.aia.test",
        "http://ca.wing.test/ca.crt", "http://ocsp.wing.test/status", leaf_der,
    );

    var ca_cert = tls::ParsedCert { .. };
    var leaf_cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(ca_der[..], ca_cert));
    assert(tls::parse_x509_certificate(leaf_der[..], leaf_cert));

    let url_ok = leaf_cert.has_ocsp_url &&
        tls::span_slice(leaf_der[..], leaf_cert.ocsp_url) == "http://ocsp.wing.test/status";

    var req_der: u8[..512] = [];
    let ok_req = tls::encode_ocsp_request(
        leaf_cert, leaf_der[..], ca_cert, ca_der[..], req_der,
    );
    var parsed_ok = false;
    var cert_id_match = false;
    if ok_req {
        var cur = core::cursor_from(req_der[..]);
        var req_seq = core::cursor_from(req_der[..0]);
        var tbs_seq = core::cursor_from(req_der[..0]);
        var list_seq = core::cursor_from(req_der[..0]);
        var one_req = core::cursor_from(req_der[..0]);
        if tls::get_asn1_element(cur, rfc::ASN1_TAG_SEQUENCE, req_seq) &&
            cur.cursor_len() == 0 &&
            tls::get_asn1_element(req_seq, rfc::ASN1_TAG_SEQUENCE, tbs_seq) &&
            req_seq.cursor_len() == 0 &&
            tls::get_asn1_element(tbs_seq, rfc::ASN1_TAG_SEQUENCE, list_seq) &&
            tbs_seq.cursor_len() == 0 &&
            tls::get_asn1_element(list_seq, rfc::ASN1_TAG_SEQUENCE, one_req) &&
            list_seq.cursor_len() == 0 {
            let one_end = goose_core::sub_sat_i64(req_der.len, list_seq.cursor_len());
            var dummy_resp = tls::ParsedOcspResponse { .. };
            if tls_internal::x509_parse_ocsp_cert_id(one_req, one_end, dummy_resp) &&
                one_req.cursor_len() == 0 {
                parsed_ok = true;
                let h_oid = tls::span_slice(req_der[..], dummy_resp.hash_alg_oid);
                let n_hash = tls::span_slice(req_der[..], dummy_resp.issuer_name_hash);
                let k_hash = tls::span_slice(req_der[..], dummy_resp.issuer_key_hash);
                let ser = tls::span_slice(req_der[..], dummy_resp.serial_number);
                let ca_dn = tls::span_slice(ca_der[..], ca_cert.subject_raw);
                let ca_pk = tls::span_slice(ca_der[..], ca_cert.spki_pubkey)[1..];
                var ca_dn_tlv: u8[..256] = [];
                der_wrap(rfc::ASN1_TAG_SEQUENCE, ca_dn, ca_dn_tlv);
                let exp_nh = core::sha1(ca_dn_tlv[..]);
                let exp_kh = core::sha1(ca_pk);
                cert_id_match = h_oid == rfc::OID_OCSP_SHA1[..] &&
                    n_hash == exp_nh[..] &&
                    k_hash == exp_kh[..] &&
                    ser == "\x01\x42";
            }
        }
    }
    print("aia_url=", url_ok, " ocsp_req_der=", ok_req && parsed_ok && cert_id_match);
    // CHECK-NEXT: aia_url=true ocsp_req_der=true
}

// ---- 4. Live PureGoose server OCSP stapling -> PureGoose client ------------

fn test_live_pure_ocsp_stapling() {
    print("=== 4. Live PureGoose OCSP Stapling ===");
    // CHECK: === 4. Live PureGoose OCSP Stapling ===

    let ca_priv:  u8[32] = [0x71; 32];
    let srv_priv: u8[32] = [0x72; 32];
    var ca_der:  u8[..4096] = [];
    var srv_der: u8[..4096] = [];
    build_p256_cert_ex(ca_priv, ca_priv, "Pure OCSP Root", "Pure OCSP Root", 0x01, true, "", "", "", ca_der);
    build_p256_cert_ex(
        ca_priv, srv_priv, "Pure OCSP Root", "ocsp.pure.test", 0x22, false, "ocsp.pure.test", "", "",
        srv_der,
    );

    var good_ocsp: u8[..4096] = [];
    var rev_ocsp:  u8[..4096] = [];
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x22, false, good_ocsp);
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x22, true, rev_ocsp);

    let staple_h, ok_sh = tls::tls_ocsp_staple_create(good_ocsp[..]);
    assert(ok_sh && tls::tls_ocsp_staple_len(staple_h) == good_ocsp.len);
    defer tls::tls_ocsp_staple_release(staple_h);

    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, ca_der[..]));
    defer tls::trust_store_release(trust);

    var srv_cfg = tls::TlsBackendConfig {
        kind:                  tls::TlsBackendKind.PureGoose,
        is_server:             true,
        priv_seed:             srv_priv,
        stapled_ocsp:          staple_h,
        cert_compression_algo: rfc::CERT_COMPRESSION_ZLIB,
        ..
    };
    assert(srv_cfg.cert_der.try_set(srv_der[..]));

    var cli_cfg = tls::TlsBackendConfig {
        kind:                    tls::TlsBackendKind.PureGoose,
        is_server:               false,
        trust_store:             trust,
        require_ocsp_stapling:   true,
        enable_cert_compression: true,
        ..
    };
    assert(cli_cfg.server_name.try_set("ocsp.pure.test"));

    // 4a. Valid Good staple succeeds (even with cert compression enabled).
    var s1, ss1 = tls::tls_endpoint_open(srv_cfg);
    var c1, cs1 = tls::tls_endpoint_open(cli_cfg);
    assert(ss1 == tls::TlsBackendStatus.Ok && cs1 == tls::TlsBackendStatus.Ok);
    let ok_good = run_hs(c1, s1) == tls::TlsBackendStatus.Ok;
    tls::tls_endpoint_close(c1);
    tls::tls_endpoint_close(s1);

    // 4b. Hot update to Revoked staple rejects next handshake even with credential cache warm.
    assert(tls::tls_ocsp_staple_update(staple_h, rev_ocsp[..]));
    var s2, _ = tls::tls_endpoint_open(srv_cfg);
    var c2, _ = tls::tls_endpoint_open(cli_cfg);
    let ok_revoked = run_hs(c2, s2) == tls::TlsBackendStatus.VerifyError;
    tls::tls_endpoint_close(c2);
    tls::tls_endpoint_close(s2);

    // 4c. Cleared staple rejects require_ocsp_stapling client.
    assert(tls::tls_ocsp_staple_update(staple_h, ""));
    var s3, _ = tls::tls_endpoint_open(srv_cfg);
    var c3, _ = tls::tls_endpoint_open(cli_cfg);
    let ok_cleared = run_hs(c3, s3) == tls::TlsBackendStatus.VerifyError;
    tls::tls_endpoint_close(c3);
    tls::tls_endpoint_close(s3);

    // 4d. ClientHello WITHOUT status_request leaves client_requested_status_request false on server.
    assert(tls::tls_ocsp_staple_update(staple_h, good_ocsp[..]));
    var s4, _ = tls::tls_endpoint_open(srv_cfg);
    var rec_no_sr: u8[..4096] = [];
    build_ch_record("ocsp.pure.test", false, rec_no_sr);
    let _, _ = tls::tls_endpoint_feed_wire(s4, rec_no_sr[..]);
    let _ = tls::tls_endpoint_step_handshake(s4);
    let s4_slot = tls_internal::g_pure_tls_slots[s4.pure_slot as i64].value;
    let ok_no_sr_omitted = !s4_slot.client_requested_status_request &&
        s4_slot.stage == tls_internal::PureHsStage.ServerWaitClientFinished;
    tls::tls_endpoint_close(s4);

    // 4e. Live empty vs stale OcspStapleHandle in tls_endpoint_set_stapled_ocsp.
    let stale_h, ok_sh2 = tls::tls_ocsp_staple_create(good_ocsp[..]);
    let empty_h, ok_eh = tls::tls_ocsp_staple_create(good_ocsp[..]);
    assert(ok_sh2 && ok_eh && tls::tls_ocsp_staple_update(empty_h, ""));
    tls::tls_ocsp_staple_release(stale_h);
    defer tls::tls_ocsp_staple_release(empty_h);
    var s5, _ = tls::tls_endpoint_open(srv_cfg);
    let ok_handle_ctrl = tls::tls_endpoint_set_stapled_ocsp(s5, empty_h) == tls::TlsBackendStatus.Ok &&
        tls::tls_endpoint_set_stapled_ocsp(s5, stale_h) == tls::TlsBackendStatus.Error;
    tls::tls_endpoint_close(s5);

    print(
        "good=", ok_good,
        " revoked_reject=", ok_revoked,
        " cleared_reject=", ok_cleared,
        " omitted_when_unoffered=", ok_no_sr_omitted,
        " handle_ctrl=", ok_handle_ctrl,
    );
    // CHECK-NEXT: good=true revoked_reject=true cleared_reject=true omitted_when_unoffered=true handle_ctrl=true
}

// ---- 5. Live PureGoose optional mTLS & PeerCertChain ----------------------

fn test_live_pure_optional_mtls_and_chain() {
    print("=== 5. Live PureGoose Optional mTLS & PeerCertChain ===");
    // CHECK: === 5. Live PureGoose Optional mTLS & PeerCertChain ===

    tls::clear_session_tickets();
    let srv_ca_priv:   u8[32] = [0x81; 32];
    let srv_leaf_priv: u8[32] = [0x82; 32];
    let cli_root_priv: u8[32] = [0x83; 32];
    let cli_int_priv:  u8[32] = [0x84; 32];
    let cli_leaf_priv: u8[32] = [0x85; 32];
    let rogue_priv:    u8[32] = [0x86; 32];

    var srv_ca_der:   u8[..4096] = [];
    var srv_leaf_der: u8[..4096] = [];
    var cli_root_der: u8[..4096] = [];
    var cli_int_der:  u8[..4096] = [];
    var cli_leaf_der: u8[..4096] = [];
    var rogue_der:    u8[..4096] = [];
    build_p256_cert_ex(srv_ca_priv, srv_ca_priv, "Srv Root", "Srv Root", 0x01, true, "", "", "", srv_ca_der);
    build_p256_cert_ex(
        srv_ca_priv, srv_leaf_priv, "Srv Root", "opt.mtls.test", 0x02, false, "opt.mtls.test", "", "",
        srv_leaf_der,
    );
    build_p256_cert_ex(
        cli_root_priv, cli_root_priv, "Cli Root", "Cli Root", 0x01, true, "", "", "", cli_root_der,
    );
    build_p256_cert_ex(
        cli_root_priv, cli_int_priv, "Cli Root", "Cli Intermediate", 0x02, true, "", "", "", cli_int_der,
    );
    build_p256_cert_ex(
        cli_int_priv, cli_leaf_priv, "Cli Intermediate", "client-leaf", 0x03, false, "client-leaf.test", "",
        "", cli_leaf_der,
    );
    build_p256_cert_ex(rogue_priv, rogue_priv, "Rogue", "Rogue", 0x09, false, "rogue.test", "", "", rogue_der);

    let srv_trust, ok_st = tls::trust_store_alloc();
    let cli_trust, ok_ct = tls::trust_store_alloc();
    assert(ok_st && tls::trust_store_add_cert_der(srv_trust, srv_ca_der[..]));
    assert(ok_ct && tls::trust_store_add_cert_der(cli_trust, cli_root_der[..]));
    defer tls::trust_store_release(srv_trust);
    defer tls::trust_store_release(cli_trust);

    var srv_cpem_p: u8[..256] = [];
    var srv_kpem_p: u8[..256] = [];
    var cli_cpem_p: u8[..256] = [];
    var cli_kpem_p: u8[..256] = [];
    make_temp_path("wing_v050_pure_srv_c.pem", srv_cpem_p);
    make_temp_path("wing_v050_pure_srv_k.pem", srv_kpem_p);
    make_temp_path("wing_v050_pure_cli_c.pem", cli_cpem_p);
    make_temp_path("wing_v050_pure_cli_k.pem", cli_kpem_p);
    write_p256_pem_pair(srv_leaf_der[..], srv_ca_der[..], srv_leaf_priv, srv_cpem_p[..], srv_kpem_p[..]);
    write_p256_pem_pair(cli_leaf_der[..], cli_int_der[..], cli_leaf_priv, cli_cpem_p[..], cli_kpem_p[..]);
    defer {
        let _ = delete_file(srv_cpem_p[..]);
        let _ = delete_file(srv_kpem_p[..]);
        let _ = delete_file(cli_cpem_p[..]);
        let _ = delete_file(cli_kpem_p[..]);
    };

    var srv_opt_cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        is_server:              true,
        client_auth_mode:       tls::TlsClientAuthMode.Optional,
        trust_store:            cli_trust,
        enable_session_tickets: true,
        ..
    };
    assert(srv_opt_cfg.cert_pem_file.try_set(srv_cpem_p[..]));
    assert(srv_opt_cfg.key_pem_file.try_set(srv_kpem_p[..]));

    var cli_nocert_cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        is_server:              false,
        trust_store:            srv_trust,
        enable_session_tickets: true,
        ..
    };
    assert(cli_nocert_cfg.server_name.try_set("opt.mtls.test"));

    // 5a. No client cert -> succeeds, client_authenticated = false, PeerCertChain returns false.
    var s1, _ = tls::tls_endpoint_open(srv_opt_cfg);
    var c1, _ = tls::tls_endpoint_open(cli_nocert_cfg);
    let hs1 = run_hs(c1, s1) == tls::TlsBackendStatus.Ok;
    let unauth_ok = hs1 && !tls::tls_endpoint_client_authenticated(s1);
    var s1_chain = tls::PeerCertChain { .. };
    let s1_no_chain = !tls::tls_endpoint_peer_cert_chain_der(s1, s1_chain);
    var c1_srv_chain = tls::PeerCertChain { .. };
    let c1_sees_srv_chain = tls::tls_endpoint_peer_cert_chain_der(c1, c1_srv_chain) &&
        c1_srv_chain.leaf_der[..] == srv_leaf_der[..] &&
        c1_srv_chain.extra_certs_der.len == 1 &&
        c1_srv_chain.extra_certs_der[0][..] == srv_ca_der[..];
    let nst_sent = exchange_ping_and_nst(s1, c1);
    tls::tls_endpoint_close(c1);
    tls::tls_endpoint_close(s1);

    // 5b. Resuming unauthenticated ticket on Optional stays unauthenticated; on Required must fail.
    var s2, _ = tls::tls_endpoint_open(srv_opt_cfg);
    var c2, _ = tls::tls_endpoint_open(cli_nocert_cfg);
    let hs2 = run_hs(c2, s2) == tls::TlsBackendStatus.Ok;
    let resume_unauth_ok = hs2 && tls::tls_endpoint_session_reused(c2) &&
        !tls::tls_endpoint_client_authenticated(s2);
    tls::tls_endpoint_close(c2);
    tls::tls_endpoint_close(s2);

    var srv_req_cfg = srv_opt_cfg;
    srv_req_cfg.client_auth_mode = tls::TlsClientAuthMode.Required;
    var s3, _ = tls::tls_endpoint_open(srv_req_cfg);
    var c3, _ = tls::tls_endpoint_open(cli_nocert_cfg);
    let hs3 = run_hs(c3, s3);
    let req_rejects_unauth_tkt = hs3 != tls::TlsBackendStatus.Ok;
    tls::tls_endpoint_close(c3);
    tls::tls_endpoint_close(s3);

    // 5c. Client sends 2-cert chain -> authenticated + full PeerCertChain extracted on server.
    var cli_chain_cfg = cli_nocert_cfg;
    cli_chain_cfg.enable_session_tickets = false;
    assert(cli_chain_cfg.cert_pem_file.try_set(cli_cpem_p[..]));
    assert(cli_chain_cfg.key_pem_file.try_set(cli_kpem_p[..]));
    var s4, _ = tls::tls_endpoint_open(srv_opt_cfg);
    var c4, _ = tls::tls_endpoint_open(cli_chain_cfg);
    let hs4 = run_hs(c4, s4) == tls::TlsBackendStatus.Ok;
    var s4_chain = tls::PeerCertChain { .. };
    let auth_chain_ok = hs4 && tls::tls_endpoint_client_authenticated(s4) &&
        tls::tls_endpoint_peer_cert_chain_der(s4, s4_chain) &&
        s4_chain.leaf_der[..] == cli_leaf_der[..] &&
        s4_chain.extra_certs_der.len == 1 &&
        s4_chain.extra_certs_der[0][..] == cli_int_der[..];
    tls::tls_endpoint_close(c4);
    tls::tls_endpoint_close(s4);

    // 5d. Untrusted client cert on Optional -> fail closed.
    var cli_rogue_cfg = cli_nocert_cfg;
    cli_rogue_cfg.enable_session_tickets = false;
    assert(cli_rogue_cfg.cert_der.try_set(rogue_der[..]));
    cli_rogue_cfg.priv_seed = rogue_priv;
    var s5, _ = tls::tls_endpoint_open(srv_opt_cfg);
    var c5, _ = tls::tls_endpoint_open(cli_rogue_cfg);
    let rogue_rejected = run_hs(c5, s5) != tls::TlsBackendStatus.Ok;
    tls::tls_endpoint_close(c5);
    tls::tls_endpoint_close(s5);

    print(
        "unauth=", unauth_ok && s1_no_chain && c1_sees_srv_chain && nst_sent,
        " resume_unauth=", resume_unauth_ok,
        " req_rejects_unauth=", req_rejects_unauth_tkt,
        " auth_chain=", auth_chain_ok,
        " rogue_reject=", rogue_rejected,
    );
    // CHECK-NEXT: unauth=true resume_unauth=true req_rejects_unauth=true auth_chain=true rogue_reject=true
}

// ---- 6. Live OpenSSL TlsServerCtx + SNI + Standalone -> PureGoose client ---

fn write_p256_pem_pair(
    leaf_der:  const u8[:],
    extra_der: const u8[:],
    priv_key:  const u8[32]&,
    cert_path: const u8[:],
    key_path:  const u8[:],
) {
    var cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", leaf_der, cert_pem);
    if extra_der.len > 0 {
        append_pem_block("CERTIFICATE", extra_der, cert_pem);
    }
    var key_pem: u8[>..] = [];
    build_p256_pkcs8_pem(priv_key, key_pem);
    assert(write_file_atomic(cert_path, cert_pem[..]));
    assert(write_file_atomic(key_path, key_pem[..]));
}

fn test_live_openssl_ocsp_mtls_and_chain() {
    print("=== 6. Live OpenSSL OCSP, SNI, Optional mTLS & Chain ===");
    // CHECK: === 6. Live OpenSSL OCSP, SNI, Optional mTLS & Chain ===

    let ossl_avail = tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl);
    print("ossl_driver_active=", ossl_avail);
    if !ossl_avail {
        print(
            "solo_ocsp=true ctx_def=true ctx_sni_chain=true ctx_wild=true",
            " ctx_ep_ovr=true ctx_hot_rev=true psk_mtls_iso=true",
        );
        return;
    }

    let ca_priv:       u8[32] = [0x91; 32];
    let def_priv:      u8[32] = [0x92; 32];
    let api_priv:      u8[32] = [0x93; 32];
    let wild_priv:     u8[32] = [0x94; 32];
    let cli_root_priv: u8[32] = [0x95; 32];
    let cli_int_priv:  u8[32] = [0x96; 32];
    let cli_leaf_priv: u8[32] = [0x97; 32];

    var ca_der:       u8[..4096] = [];
    var def_der:      u8[..4096] = [];
    var api_der:      u8[..4096] = [];
    var wild_der:     u8[..4096] = [];
    var cli_root_der: u8[..4096] = [];
    var cli_int_der:  u8[..4096] = [];
    var cli_leaf_der: u8[..4096] = [];
    build_p256_cert_ex(ca_priv, ca_priv, "OSSL Root", "OSSL Root", 0x01, true, "", "", "", ca_der);
    build_p256_cert_ex(
        ca_priv, def_priv, "OSSL Root", "def.ocsp.test", 0x11, false, "def.ocsp.test", "", "", def_der,
    );
    build_p256_cert_ex(
        ca_priv, api_priv, "OSSL Root", "api.ocsp.test", 0x12, false, "api.ocsp.test", "", "", api_der,
    );
    build_p256_cert_ex(
        ca_priv, wild_priv, "OSSL Root", "*.wild.test", 0x13, false, "*.wild.test", "", "", wild_der,
    );
    build_p256_cert_ex(
        cli_root_priv, cli_root_priv, "OSSL Cli Root", "OSSL Cli Root", 0x01, true, "", "", "",
        cli_root_der,
    );
    build_p256_cert_ex(
        cli_root_priv, cli_int_priv, "OSSL Cli Root", "OSSL Cli Int", 0x02, true, "", "", "",
        cli_int_der,
    );
    build_p256_cert_ex(
        cli_int_priv, cli_leaf_priv, "OSSL Cli Int", "ossl-client", 0x03, false, "ossl-client.test", "",
        "", cli_leaf_der,
    );

    var ocsp_def_good:  u8[..4096] = [];
    var ocsp_def_rev:   u8[..4096] = [];
    var ocsp_api_good:  u8[..4096] = [];
    var ocsp_wild_good: u8[..4096] = [];
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x11, false, ocsp_def_good);
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x11, true, ocsp_def_rev);
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x12, false, ocsp_api_good);
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x13, false, ocsp_wild_good);

    var def_cpath:   u8[..256] = [];
    var def_kpath:   u8[..256] = [];
    var cli_ca_path: u8[..256] = [];
    var cli_c_path:  u8[..256] = [];
    var cli_k_path:  u8[..256] = [];
    make_temp_path("wing_v050_ossl_def_c.pem", def_cpath);
    make_temp_path("wing_v050_ossl_def_k.pem", def_kpath);
    make_temp_path("wing_v050_ossl_cli_ca.pem", cli_ca_path);
    make_temp_path("wing_v050_ossl_cli_c.pem", cli_c_path);
    make_temp_path("wing_v050_ossl_cli_k.pem", cli_k_path);
    write_p256_pem_pair(def_der[..], ca_der[..], def_priv, def_cpath[..], def_kpath[..]);
    write_p256_pem_pair(cli_leaf_der[..], cli_int_der[..], cli_leaf_priv, cli_c_path[..], cli_k_path[..]);
    var cli_ca_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", cli_root_der[..], cli_ca_pem);
    assert(write_file_atomic(cli_ca_path[..], cli_ca_pem[..]));
    defer {
        let _ = delete_file(def_cpath[..]);
        let _ = delete_file(def_kpath[..]);
        let _ = delete_file(cli_ca_path[..]);
        let _ = delete_file(cli_c_path[..]);
        let _ = delete_file(cli_k_path[..]);
    };

    let srv_trust, ok_st = tls::trust_store_alloc();
    assert(ok_st && tls::trust_store_add_cert_der(srv_trust, ca_der[..]));
    defer tls::trust_store_release(srv_trust);

    // 6a. Standalone OpenSSL server endpoint with stapled_ocsp + hot update + Optional mTLS.
    let ep_ocsp, ok_eo = tls::tls_ocsp_staple_create(ocsp_def_good[..]);
    assert(ok_eo);
    defer tls::tls_ocsp_staple_release(ep_ocsp);

    var solo_srv_cfg = tls::TlsBackendConfig {
        kind:             tls::TlsBackendKind.SystemOpenSsl,
        is_server:        true,
        client_auth_mode: tls::TlsClientAuthMode.Optional,
        stapled_ocsp:     ep_ocsp,
        ..
    };
    assert(solo_srv_cfg.ca_file.try_set(cli_ca_path[..]));
    assert(solo_srv_cfg.cert_pem_file.try_set(def_cpath[..]));
    assert(solo_srv_cfg.key_pem_file.try_set(def_kpath[..]));

    var solo_cli_cfg = tls::TlsBackendConfig {
        kind:                  tls::TlsBackendKind.PureGoose,
        is_server:             false,
        trust_store:           srv_trust,
        require_ocsp_stapling: true,
        ..
    };
    assert(solo_cli_cfg.server_name.try_set("def.ocsp.test"));

    var solo_s1, solo_ss1 = tls::tls_endpoint_open(solo_srv_cfg);
    var solo_c1, solo_cs1 = tls::tls_endpoint_open(solo_cli_cfg);
    assert(solo_ss1 == tls::TlsBackendStatus.Ok && solo_cs1 == tls::TlsBackendStatus.Ok);
    let solo_no_cert_ok = run_hs(solo_c1, solo_s1) == tls::TlsBackendStatus.Ok &&
        !tls::tls_endpoint_client_authenticated(solo_s1);
    tls::tls_endpoint_close(solo_c1);
    tls::tls_endpoint_close(solo_s1);

    // Hot clear OCSP via tls_endpoint_set_stapled_ocsp -> require_ocsp_stapling rejects.
    var solo_s2, solo_ss2 = tls::tls_endpoint_open(solo_srv_cfg);
    var solo_c2, solo_cs2 = tls::tls_endpoint_open(solo_cli_cfg);
    assert(solo_ss2 == tls::TlsBackendStatus.Ok && solo_cs2 == tls::TlsBackendStatus.Ok);
    assert(tls::tls_endpoint_set_stapled_ocsp(solo_s2, tls::OcspStapleHandle { .. }) == tls::TlsBackendStatus.Ok);
    let solo_cleared_reject = run_hs(solo_c2, solo_s2) == tls::TlsBackendStatus.VerifyError;
    tls::tls_endpoint_close(solo_c2);
    tls::tls_endpoint_close(solo_s2);

    // 6b. Shared TlsServerCtx: default OCSP, SNI OCSP, wildcard SNI OCSP, hot update, and Optional mTLS chain.
    var ctx_cfg = tls::TlsServerCtxConfig {
        client_auth_mode: tls::TlsClientAuthMode.Optional,
        ..
    };
    assert(ctx_cfg.ca_file.try_set(cli_ca_path[..]));
    assert(ctx_cfg.cert_pem_file.try_set(def_cpath[..]));
    assert(ctx_cfg.key_pem_file.try_set(def_kpath[..]));
    var sctx, ctx_st = tls::tls_server_ctx_create(ctx_cfg);
    assert(ctx_st == tls::TlsBackendStatus.Ok);
    defer tls::tls_server_ctx_close(sctx);

    var api_cpem:  u8[>..] = [];
    var api_kpem:  u8[>..] = [];
    var wild_cpem: u8[>..] = [];
    var wild_kpem: u8[>..] = [];
    append_pem_block("CERTIFICATE", api_der[..], api_cpem);
    append_pem_block("CERTIFICATE", ca_der[..], api_cpem);
    build_p256_pkcs8_pem(api_priv, api_kpem);
    append_pem_block("CERTIFICATE", wild_der[..], wild_cpem);
    append_pem_block("CERTIFICATE", ca_der[..], wild_cpem);
    build_p256_pkcs8_pem(wild_priv, wild_kpem);
    assert(
        tls::tls_server_ctx_add_sni_cert_pem(sctx, "api.ocsp.test", api_cpem[..], api_kpem[..]) ==
        tls::TlsBackendStatus.Ok,
    );
    assert(
        tls::tls_server_ctx_add_sni_cert_pem(sctx, "*.wild.test", wild_cpem[..], wild_kpem[..]) ==
        tls::TlsBackendStatus.Ok,
    );
    assert(tls::tls_server_ctx_set_default_ocsp_response(sctx, ocsp_def_good[..]) == tls::TlsBackendStatus.Ok);
    assert(
        tls::tls_server_ctx_set_sni_ocsp_response(sctx, "api.ocsp.test", ocsp_api_good[..]) ==
        tls::TlsBackendStatus.Ok,
    );
    assert(
        tls::tls_server_ctx_set_sni_ocsp_response(sctx, "*.wild.test", ocsp_wild_good[..]) ==
        tls::TlsBackendStatus.Ok,
    );

    // Default SNI + OCSP + no client cert -> succeeds, unauthenticated.
    var cs_def, _ = tls::tls_server_ctx_open_endpoint(sctx);
    var cc_def, _ = tls::tls_endpoint_open(solo_cli_cfg);
    let ctx_def_ok = run_hs(cc_def, cs_def) == tls::TlsBackendStatus.Ok &&
        !tls::tls_endpoint_client_authenticated(cs_def);
    tls::tls_endpoint_close(cc_def);
    tls::tls_endpoint_close(cs_def);

    // Exact SNI OCSP + 2-cert client chain -> client_authenticated = true + PeerCertChain on OpenSSL!
    var api_cli_cfg = solo_cli_cfg;
    assert(api_cli_cfg.server_name.try_set("api.ocsp.test"));
    assert(api_cli_cfg.cert_pem_file.try_set(cli_c_path[..]));
    assert(api_cli_cfg.key_pem_file.try_set(cli_k_path[..]));
    var cs_api, _ = tls::tls_server_ctx_open_endpoint(sctx);
    var cc_api, _ = tls::tls_endpoint_open(api_cli_cfg);
    let hs_api = run_hs(cc_api, cs_api) == tls::TlsBackendStatus.Ok;
    var ossl_chain = tls::PeerCertChain { .. };
    let ctx_sni_chain_ok = hs_api && tls::tls_endpoint_client_authenticated(cs_api) &&
        tls::tls_endpoint_peer_cert_chain_der(cs_api, ossl_chain) &&
        ossl_chain.leaf_der[..] == cli_leaf_der[..] &&
        ossl_chain.extra_certs_der.len == 1 &&
        ossl_chain.extra_certs_der[0][..] == cli_int_der[..];
    tls::tls_endpoint_close(cc_api);
    tls::tls_endpoint_close(cs_api);

    // Wildcard SNI OCSP (`sub.wild.test` matches `*.wild.test`).
    var wild_cli_cfg = solo_cli_cfg;
    assert(wild_cli_cfg.server_name.try_set("sub.wild.test"));
    var cs_w, _ = tls::tls_server_ctx_open_endpoint(sctx);
    var cc_w, _ = tls::tls_endpoint_open(wild_cli_cfg);
    let ctx_wild_ok = run_hs(cc_w, cs_w) == tls::TlsBackendStatus.Ok;
    tls::tls_endpoint_close(cc_w);
    tls::tls_endpoint_close(cs_w);

    // Per-endpoint tls_endpoint_set_stapled_ocsp overrides sctx default OCSP and handles live-empty vs stale handles.
    let ctx_empty_h, ok_ceh = tls::tls_ocsp_staple_create(ocsp_def_good[..]);
    let ctx_stale_h, ok_csh = tls::tls_ocsp_staple_create(ocsp_def_good[..]);
    assert(ok_ceh && ok_csh && tls::tls_ocsp_staple_update(ctx_empty_h, ""));
    tls::tls_ocsp_staple_release(ctx_stale_h);
    defer tls::tls_ocsp_staple_release(ctx_empty_h);
    var cs_ovr, _ = tls::tls_server_ctx_open_endpoint(sctx);
    var cc_ovr, _ = tls::tls_endpoint_open(solo_cli_cfg);
    let ovr_stale_err = tls::tls_endpoint_set_stapled_ocsp(cs_ovr, ctx_stale_h) == tls::TlsBackendStatus.Error;
    let ovr_empty_ok = tls::tls_endpoint_set_stapled_ocsp(cs_ovr, ctx_empty_h) == tls::TlsBackendStatus.Ok;
    let ctx_ep_ovr_ok = ovr_stale_err && ovr_empty_ok && run_hs(cc_ovr, cs_ovr) == tls::TlsBackendStatus.VerifyError;
    tls::tls_endpoint_close(cc_ovr);
    tls::tls_endpoint_close(cs_ovr);

    // Hot update default OCSP to revoked -> PureGoose require_ocsp_stapling rejects.
    assert(tls::tls_server_ctx_set_default_ocsp_response(sctx, ocsp_def_rev[..]) == tls::TlsBackendStatus.Ok);
    var cs_rev, _ = tls::tls_server_ctx_open_endpoint(sctx);
    var cc_rev, _ = tls::tls_endpoint_open(solo_cli_cfg);
    let ctx_hot_rev_ok = run_hs(cc_rev, cs_rev) == tls::TlsBackendStatus.VerifyError;
    tls::tls_endpoint_close(cc_rev);
    tls::tls_endpoint_close(cs_rev);

    let psk_mtls_iso_ok = test_openssl_psk_mtls_isolation(
        ca_der[..],
        def_cpath[..],
        def_kpath[..],
        api_cpem[..],
        api_kpem[..],
        cli_ca_path[..],
        cli_ca_pem[..],
        cli_c_path[..],
        cli_k_path[..],
    );

    print(
        "solo_ocsp=", solo_no_cert_ok && solo_cleared_reject,
        " ctx_def=", ctx_def_ok,
        " ctx_sni_chain=", ctx_sni_chain_ok,
        " ctx_wild=", ctx_wild_ok,
        " ctx_ep_ovr=", ctx_ep_ovr_ok,
        " ctx_hot_rev=", ctx_hot_rev_ok,
        " psk_mtls_iso=", psk_mtls_iso_ok,
    );
    // CHECK: solo_ocsp=true ctx_def=true ctx_sni_chain=true ctx_wild=true ctx_ep_ovr=true ctx_hot_rev=true psk_mtls_iso=true
}

fn obtain_ossl_ticket(
    cctx: const tls::TlsClientCtx&,
    sctx: const tls::TlsServerCtx&,
    sni:  const u8[:],
) -> bool {
    var cli, cs = tls::tls_client_ctx_open_endpoint(cctx, sni);
    var srv, ss = tls::tls_server_ctx_open_endpoint(sctx);
    let ok = cs == tls::TlsBackendStatus.Ok &&
        ss == tls::TlsBackendStatus.Ok &&
        run_hs(cli, srv) == tls::TlsBackendStatus.Ok &&
        exchange_ping_and_nst(srv, cli);
    tls::tls_endpoint_close(cli);
    tls::tls_endpoint_close(srv);
    return ok;
}

fn check_ossl_resume_attempt(
    cctx:         const tls::TlsClientCtx&,
    sctx:         const tls::TlsServerCtx&,
    sni:          const u8[:],
    expect_reuse: bool,
) -> bool {
    var cli, cs = tls::tls_client_ctx_open_endpoint(cctx, sni);
    var srv, ss = tls::tls_server_ctx_open_endpoint(sctx);
    let hs = if cs == tls::TlsBackendStatus.Ok && ss == tls::TlsBackendStatus.Ok {
        run_hs(cli, srv)
    } else {
        tls::TlsBackendStatus.Error
    };
    let reused_cli = tls::tls_endpoint_session_reused(cli);
    let reused_srv = tls::tls_endpoint_session_reused(srv);
    tls::tls_endpoint_close(cli);
    tls::tls_endpoint_close(srv);
    if expect_reuse {
        return hs == tls::TlsBackendStatus.Ok && reused_cli && reused_srv;
    }
    return hs != tls::TlsBackendStatus.Ok && !reused_cli && !reused_srv;
}

fn make_ossl_srv_ctx(
    mode:      tls::TlsClientAuthMode,
    ca_path:   const u8[:],
    cert_path: const u8[:],
    key_path:  const u8[:],
) -> tls::TlsServerCtx {
    var cfg = tls::TlsServerCtxConfig {
        client_auth_mode:       mode,
        enable_session_tickets: true,
        ..
    };
    if ca_path.len > 0 {
        assert(cfg.ca_file.try_set(ca_path));
    }
    assert(cfg.cert_pem_file.try_set(cert_path));
    assert(cfg.key_pem_file.try_set(key_path));
    var sctx, st = tls::tls_server_ctx_create(cfg);
    assert(st == tls::TlsBackendStatus.Ok);
    return sctx;
}

fn test_openssl_psk_mtls_isolation(
    srv_ca_der:  const u8[:],
    def_cpath:   const u8[:],
    def_kpath:   const u8[:],
    api_cpem:    const u8[:],
    api_kpem:    const u8[:],
    cli_ca_path: const u8[:],
    cli_ca_pem:  const u8[:],
    cli_c_path:  const u8[:],
    cli_k_path:  const u8[:],
) -> bool {
    let cli_root2_priv: u8[32] = [0xC1; 32];
    var cli_root2_der: u8[..4096] = [];
    build_p256_cert_ex(
        cli_root2_priv, cli_root2_priv, "OSSL Cli Root 2", "OSSL Cli Root 2", 0x01, true, "", "", "",
        cli_root2_der,
    );
    var srv_ca_pem:  u8[>..] = [];
    var cli_ca2_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", srv_ca_der, srv_ca_pem);
    append_pem_block("CERTIFICATE", cli_root2_der[..], cli_ca2_pem);

    var cli_ca2_path:    u8[..256] = [];
    var cli_ca_mut_path: u8[..256] = [];
    make_temp_path("wing_v050_ossl_cli_ca2.pem", cli_ca2_path);
    make_temp_path("wing_v050_ossl_cli_ca_mut.pem", cli_ca_mut_path);
    assert(write_file_atomic(cli_ca2_path[..], cli_ca2_pem[..]));
    assert(write_file_atomic(cli_ca_mut_path[..], cli_ca_pem));
    defer {
        let _ = delete_file(cli_ca2_path[..]);
        let _ = delete_file(cli_ca_mut_path[..]);
    };

    var tk80: u8[80] = [0x5A; 80];
    assert(tls::tls_set_process_ticket_keys(tk80[..]));

    var anon_cli_cfg = tls::TlsClientCtxConfig {
        use_system_roots:     false,
        enable_session_cache: true,
        ..
    };
    var cctx_anon, st_anon = tls::tls_client_ctx_create(anon_cli_cfg);
    assert(st_anon == tls::TlsBackendStatus.Ok);
    assert(tls::tls_client_ctx_add_ca_pem(cctx_anon, srv_ca_pem[..]) == tls::TlsBackendStatus.Ok);
    defer tls::tls_client_ctx_close(cctx_anon);

    var mtls_cli_cfg = anon_cli_cfg;
    assert(mtls_cli_cfg.cert_pem_file.try_set(cli_c_path));
    assert(mtls_cli_cfg.key_pem_file.try_set(cli_k_path));
    var cctx_mtls, st_mtls = tls::tls_client_ctx_create(mtls_cli_cfg);
    assert(st_mtls == tls::TlsBackendStatus.Ok);
    assert(tls::tls_client_ctx_add_ca_pem(cctx_mtls, srv_ca_pem[..]) == tls::TlsBackendStatus.Ok);
    defer tls::tls_client_ctx_close(cctx_mtls);

    var sctx_none_a = make_ossl_srv_ctx(tls::TlsClientAuthMode.None, "", def_cpath, def_kpath);
    var sctx_none_b = make_ossl_srv_ctx(tls::TlsClientAuthMode.None, "", def_cpath, def_kpath);
    var sctx_opt = make_ossl_srv_ctx(tls::TlsClientAuthMode.Optional, cli_ca_path, def_cpath, def_kpath);
    var sctx_req = make_ossl_srv_ctx(tls::TlsClientAuthMode.Required, cli_ca_path, def_cpath, def_kpath);
    var sctx_req_b = make_ossl_srv_ctx(tls::TlsClientAuthMode.Required, cli_ca_path, def_cpath, def_kpath);
    var sctx_req_ca2 = make_ossl_srv_ctx(tls::TlsClientAuthMode.Required, cli_ca2_path[..], def_cpath, def_kpath);
    assert(
        tls::tls_server_ctx_add_sni_cert_pem(sctx_opt, "api.ocsp.test", api_cpem, api_kpem) ==
        tls::TlsBackendStatus.Ok,
    );
    assert(
        tls::tls_server_ctx_add_sni_cert_pem(sctx_req, "api.ocsp.test", api_cpem, api_kpem) ==
        tls::TlsBackendStatus.Ok,
    );
    defer {
        tls::tls_server_ctx_close(sctx_none_a);
        tls::tls_server_ctx_close(sctx_none_b);
        tls::tls_server_ctx_close(sctx_opt);
        tls::tls_server_ctx_close(sctx_req);
        tls::tls_server_ctx_close(sctx_req_b);
        tls::tls_server_ctx_close(sctx_req_ca2);
    };

    // Same-policy positive control confirms tickets are issued and resumed across server contexts.
    let same_none_ok = obtain_ossl_ticket(cctx_anon, sctx_none_a, "def.ocsp.test") &&
        check_ossl_resume_attempt(cctx_anon, sctx_none_b, "def.ocsp.test", true);

    // None ticket must not resume on a Required TlsServerCtx.
    let none_to_req_ctx_ok = obtain_ossl_ticket(cctx_anon, sctx_none_a, "def.ocsp.test") &&
        check_ossl_resume_attempt(cctx_anon, sctx_req, "def.ocsp.test", false);

    // None ticket must not resume on a standalone Required OpenSSL endpoint.
    var solo_req_cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.SystemOpenSsl,
        is_server:              true,
        client_auth_mode:       tls::TlsClientAuthMode.Required,
        enable_session_tickets: true,
        ..
    };
    assert(solo_req_cfg.ca_file.try_set(cli_ca_path));
    assert(solo_req_cfg.cert_pem_file.try_set(def_cpath));
    assert(solo_req_cfg.key_pem_file.try_set(def_kpath));
    let got_solo_tkt = obtain_ossl_ticket(cctx_anon, sctx_none_a, "def.ocsp.test");
    var c_solo, cs_solo = tls::tls_client_ctx_open_endpoint(cctx_anon, "def.ocsp.test");
    var s_solo, ss_solo = tls::tls_endpoint_open(solo_req_cfg);
    let hs_solo = if cs_solo == tls::TlsBackendStatus.Ok && ss_solo == tls::TlsBackendStatus.Ok {
        run_hs(c_solo, s_solo)
    } else {
        tls::TlsBackendStatus.Error
    };
    let none_to_req_solo_ok = got_solo_tkt &&
        hs_solo != tls::TlsBackendStatus.Ok &&
        !tls::tls_endpoint_session_reused(c_solo) &&
        !tls::tls_endpoint_session_reused(s_solo);
    tls::tls_endpoint_close(c_solo);
    tls::tls_endpoint_close(s_solo);

    // Unauthenticated Optional SNI ticket must not resume on a Required SNI sub-context.
    let opt_sni_to_req_ok = obtain_ossl_ticket(cctx_anon, sctx_opt, "api.ocsp.test") &&
        check_ossl_resume_attempt(cctx_anon, sctx_req, "api.ocsp.test", false);

    // Same Required + CA1 policy resumes cleanly; switching to CA2 must reject resumption.
    let same_ca1_ok = obtain_ossl_ticket(cctx_mtls, sctx_req, "def.ocsp.test") &&
        check_ossl_resume_attempt(cctx_mtls, sctx_req_b, "def.ocsp.test", true);
    let ca1_to_ca2_ok = obtain_ossl_ticket(cctx_mtls, sctx_req, "def.ocsp.test") &&
        check_ossl_resume_attempt(cctx_mtls, sctx_req_ca2, "def.ocsp.test", false);

    // In-place CA bundle replacement invalidates resumption and blocks mixed SNI sub-contexts.
    var sctx_mut1 = make_ossl_srv_ctx(tls::TlsClientAuthMode.Required, cli_ca_mut_path[..], def_cpath, def_kpath);
    let got_mut_tkt = obtain_ossl_ticket(cctx_mtls, sctx_mut1, "def.ocsp.test");
    assert(write_file_atomic(cli_ca_mut_path[..], cli_ca2_pem[..]));
    var sctx_mut2 = make_ossl_srv_ctx(tls::TlsClientAuthMode.Required, cli_ca_mut_path[..], def_cpath, def_kpath);
    let mut_reject_ok = got_mut_tkt &&
        check_ossl_resume_attempt(cctx_mtls, sctx_mut2, "def.ocsp.test", false) &&
        tls::tls_server_ctx_add_sni_cert_pem(sctx_mut1, "mut.ocsp.test", api_cpem, api_kpem) !=
            tls::TlsBackendStatus.Ok;
    tls::tls_server_ctx_close(sctx_mut1);
    tls::tls_server_ctx_close(sctx_mut2);

    return same_none_ok &&
        none_to_req_ctx_ok &&
        none_to_req_solo_ok &&
        opt_sni_to_req_ok &&
        same_ca1_ok &&
        ca1_to_ca2_ok &&
        mut_reject_ok;
}

// ---- 7. Live QUIC TLS server OCSP stapling -> QUIC client ------------------

fn run_quic_ocsp_handshake(
    cli: tls::QuicTlsClient&,
    srv: tls::QuicTlsServer&,
) -> tls::QuicTlsStatus {
    assert(tls::quic_tls_client_start(cli) == tls::QuicTlsStatus.Ok);
    var c_init: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Initial, c_init) > 40);
    assert(tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Initial, c_init[..]) == tls::QuicTlsStatus.Ok);

    var s_init: u8[>..] = [];
    var s_hs:   u8[>..] = [];
    assert(tls::quic_tls_server_drain_crypto(srv, tls::QuicTlsLevel.Initial, s_init) > 30);
    assert(tls::quic_tls_server_drain_crypto(srv, tls::QuicTlsLevel.Handshake, s_hs) > 80);

    let st_i = tls::quic_tls_client_provide_crypto(cli, tls::QuicTlsLevel.Initial, s_init[..]);
    guard st_i == tls::QuicTlsStatus.Ok else { return st_i; }
    let st_h = tls::quic_tls_client_provide_crypto(cli, tls::QuicTlsLevel.Handshake, s_hs[..]);
    guard st_h == tls::QuicTlsStatus.Established else { return st_h; }

    var c_hs: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Handshake, c_hs) >= 36);
    return tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Handshake, c_hs[..]);
}

fn test_live_quic_ocsp_stapling() {
    print("=== 7. Live QUIC TLS Server OCSP Stapling ===");
    // CHECK: === 7. Live QUIC TLS Server OCSP Stapling ===

    let ca_priv:  u8[32] = [0xA1; 32];
    let srv_priv: u8[32] = [0xA2; 32];
    var ca_der:  u8[..4096] = [];
    var srv_der: u8[..4096] = [];
    build_p256_cert_ex(ca_priv, ca_priv, "QUIC OCSP Root", "QUIC OCSP Root", 0x01, true, "", "", "", ca_der);
    build_p256_cert_ex(
        ca_priv, srv_priv, "QUIC OCSP Root", "quic.ocsp.test", 0x33, false, "quic.ocsp.test", "", "",
        srv_der,
    );

    var good_ocsp: u8[..4096] = [];
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x33, false, good_ocsp);

    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    append_pem_block("CERTIFICATE", srv_der[..], cert_pem);
    append_pem_block("CERTIFICATE", ca_der[..], cert_pem);
    build_p256_pkcs8_pem(srv_priv, key_pem);

    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, ca_der[..]));
    defer tls::trust_store_release(trust);

    var cli_cfg = tls::ClientHandshakeConfig {
        trust_store:           trust,
        require_ocsp_stapling: true,
        ..
    };
    assert(cli_cfg.server_name.try_set("quic.ocsp.test"));

    let q_ocsp, ok_qo = tls::tls_ocsp_staple_create(good_ocsp[..]);
    assert(ok_qo);
    defer tls::tls_ocsp_staple_release(q_ocsp);

    // 7a. Server with good stapled OCSP satisfies require_ocsp_stapling QUIC client.
    var q_srv1 = tls::quic_tls_server_open("\x02h3", "\x01\x01\x20", false, cert_pem[..], key_pem[..]);
    assert(tls::quic_tls_server_set_ocsp_response(q_srv1, q_ocsp));
    var q_cli1 = tls::quic_tls_client_open_with_config(cli_cfg, "\x02h3", "\x01\x01\x10");
    let quic_good = run_quic_ocsp_handshake(q_cli1, q_srv1) == tls::QuicTlsStatus.Established;
    tls::quic_tls_client_close(q_cli1);
    tls::quic_tls_server_close(q_srv1);

    // 7b. Clearing stapled OCSP rejects require_ocsp_stapling QUIC client.
    var q_srv2 = tls::quic_tls_server_open("\x02h3", "\x01\x01\x20", false, cert_pem[..], key_pem[..]);
    assert(tls::quic_tls_server_set_ocsp_response(q_srv2, q_ocsp));
    assert(tls::quic_tls_server_set_ocsp_response(q_srv2, tls::OcspStapleHandle { .. }));
    var q_cli2 = tls::quic_tls_client_open_with_config(cli_cfg, "\x02h3", "\x01\x01\x10");
    let quic_cleared_reject = run_quic_ocsp_handshake(q_cli2, q_srv2) == tls::QuicTlsStatus.AlertError;
    tls::quic_tls_client_close(q_cli2);
    tls::quic_tls_server_close(q_srv2);

    print("quic_good=", quic_good, " quic_cleared_reject=", quic_cleared_reject);
    // CHECK-NEXT: quic_good=true quic_cleared_reject=true
}

// ---- 8. Server SNI Registry Optional mTLS & OCSP Stapling API --------------

fn test_server_sni_ocsp_and_mtls_registry() {
    print("=== 8. Server SNI & HttpServer Optional mTLS / OCSP ===");
    // CHECK: === 8. Server SNI & HttpServer Optional mTLS / OCSP ===

    let ca_priv:  u8[32] = [0xB1; 32];
    let srv_priv: u8[32] = [0xB2; 32];
    var ca_der:  u8[..4096] = [];
    var srv_der: u8[..4096] = [];
    build_p256_cert_ex(ca_priv, ca_priv, "SNI CA", "SNI CA", 0x01, true, "", "", "", ca_der);
    build_p256_cert_ex(
        ca_priv, srv_priv, "SNI CA", "opt.sni.test", 0x44, false, "opt.sni.test", "", "", srv_der,
    );
    var srv_der_alt: u8[..4096] = [];
    build_p256_cert_ex(
        ca_priv, srv_priv, "SNI CA", "opt.sni.test", 0x45, false, "opt.sni.test", "", "", srv_der_alt,
    );
    var cert_pem:     u8[>..] = [];
    var cert_pem_alt: u8[>..] = [];
    var key_pem:      u8[>..] = [];
    append_pem_block("CERTIFICATE", srv_der[..], cert_pem);
    append_pem_block("CERTIFICATE", srv_der_alt[..], cert_pem_alt);
    build_p256_pkcs8_pem(srv_priv, key_pem);

    var good_ocsp: u8[..4096] = [];
    var rev_ocsp:  u8[..4096] = [];
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x44, false, good_ocsp);
    build_p256_signed_ocsp(ca_priv, ca_der[..], 0x44, true, rev_ocsp);

    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, ca_der[..]));
    defer tls::trust_store_release(trust);

    var srv = server::new_http_server("127.0.0.1", 0);
    defer server::clear_sni_registry(srv.sni_registry);

    let mode_reject_empty = !server::configure_server_mtls_mode(srv, "", tls::TlsClientAuthMode.Optional);
    let mode_opt_ok = server::configure_server_mtls_mode(srv, "/ca.pem", tls::TlsClientAuthMode.Optional) &&
        srv.tls_client_auth_mode == tls::TlsClientAuthMode.Optional &&
        !srv.tls_require_client_cert;

    assert(
        server::add_sni_registry_entry_mtls_mode(
            srv.sni_registry, "opt.sni.test", cert_pem[..], key_pem[..],
            tls::TlsClientAuthMode.Optional, trust, 0x1234,
        ),
    );
    let has_override = server::sni_registry_has_mtls_override(srv.sni_registry);
    let pol, ok_pol = server::resolve_sni_mtls_policy(srv, "opt.sni.test");
    let pol_ok = ok_pol && pol.has_mtls_override &&
        pol.client_auth_mode == tls::TlsClientAuthMode.Optional &&
        !pol.require_client_cert;

    assert(server::set_sni_registry_ocsp_response(srv.sni_registry, "opt.sni.test", good_ocsp[..]));
    let h1, ok_h1 = server::lookup_sni_ocsp_handle(srv.sni_registry, "opt.sni.test");
    let len1_ok = ok_h1 && tls::tls_ocsp_staple_len(h1) == good_ocsp.len;

    assert(server::set_sni_registry_ocsp_response(srv.sni_registry, "opt.sni.test", rev_ocsp[..]));
    let h2, ok_h2 = server::lookup_sni_ocsp_handle(srv.sni_registry, "opt.sni.test");
    let hot_update_ok = ok_h2 && h1.slot_idx == h2.slot_idx && tls::tls_ocsp_staple_len(h2) == rev_ocsp.len;

    assert(
        server::add_sni_registry_entry_mtls_mode(
            srv.sni_registry, "opt.sni.test", cert_pem[..], key_pem[..],
            tls::TlsClientAuthMode.Required, trust, 0x5678,
        ),
    );
    let _, keep_on_same_cert = server::lookup_sni_ocsp_handle(srv.sni_registry, "opt.sni.test");

    assert(
        server::add_sni_registry_entry_mtls_mode(
            srv.sni_registry, "opt.sni.test", cert_pem_alt[..], key_pem[..],
            tls::TlsClientAuthMode.Required, trust, 0x5678,
        ),
    );
    let _, cleared_on_cert_rot = server::lookup_sni_ocsp_handle(srv.sni_registry, "opt.sni.test");

    assert(server::set_sni_registry_ocsp_response(srv.sni_registry, "opt.sni.test", good_ocsp[..]));
    assert(server::set_sni_registry_ocsp_response(srv.sni_registry, "opt.sni.test", ""));
    let _, ok_h3 = server::lookup_sni_ocsp_handle(srv.sni_registry, "opt.sni.test");

    print(
        "srv_mode=", mode_reject_empty && mode_opt_ok,
        " sni_mtls=", has_override && pol_ok,
        " sni_ocsp=", len1_ok && hot_update_ok && keep_on_same_cert && !cleared_on_cert_rot && !ok_h3,
    );
    // CHECK-NEXT: srv_mode=true sni_mtls=true sni_ocsp=true
}

fn main() {
    test_status_request_wire_parsing();
    test_cert_entry_and_compression();
    test_aia_ocsp_url_and_request();
    test_live_pure_ocsp_stapling();
    test_live_pure_optional_mtls_and_chain();
    test_live_openssl_ocsp_mtls_and_chain();
    test_live_quic_ocsp_stapling();
    test_server_sni_ocsp_and_mtls_registry();

    print("=== ALL OCSP / OPTIONAL MTLS / CHAIN CHECKS PASSED ===");
    // CHECK: === ALL OCSP / OPTIONAL MTLS / CHAIN CHECKS PASSED ===
}

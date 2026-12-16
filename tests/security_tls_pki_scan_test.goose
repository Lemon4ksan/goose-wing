// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Security Scan Regression Tests: TLS PKI Cert/CRL/OCSP Alerts (#400, #409, #410, #418).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

const TEST_NOW_UNIX:   i64         = 1770000000;
const OID_REASON_CODE: const u8[3] = [0x55, 0x1D, 0x15];
const OID_DELTA_CRL:   const u8[3] = [0x55, 0x1D, 0x1B];
const OID_IDP:         const u8[3] = [0x55, 0x1D, 0x1C];

struct CertSpec {
    serial:     const u8[:],
    issuer_cn:  const u8[:],
    subject_cn: const u8[:],
    is_ca:      bool        = false,
    san_dns:    const u8[:] = "",
}

enum CrlExtAnomaly {
    None,
    ValidEntryExt,
    DeltaCrlNonCrit,
    IdpNonCrit,
    DupCrlNumber,
    DupCustomCrlExt,
    DupEntryExt,
}

struct CrlSpec {
    issuer_cn:      const u8[:]   = "ValidCA",
    crl_num:        const u8[:]   = "\x01",
    revoked_serial: const u8[:]   = "",
    extra_serial:   const u8[:]   = "",
    anomaly:        CrlExtAnomaly = CrlExtAnomaly.None,
}

fn push_der_len<B>(out: B&, len: i64) {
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

fn append_tlv<B>(out: B&, tag: u8, body: const u8[:]) {
    assert(out.try_push(tag));
    push_der_len(out, body.len);
    assert(out.try_append(body));
}

fn make_tlv<B>(tag: u8, body: const u8[:], out: B&) {
    out.clear();
    append_tlv(out, tag, body);
}

fn append_alg_id<B>(out: B&, oid: const u8[:], with_null: bool) {
    var inner: u8[..64] = [];
    append_tlv(inner, rfc::ASN1_TAG_OID, oid);
    if with_null {
        append_tlv(inner, rfc::ASN1_TAG_NULL, "");
    }
    append_tlv(out, rfc::ASN1_TAG_SEQUENCE, inner[..]);
}

fn append_ext<B>(out: B&, oid: const u8[:], critical: bool, val: const u8[:]) {
    var inner: u8[..128] = [];
    append_tlv(inner, rfc::ASN1_TAG_OID, oid);
    if critical {
        append_tlv(inner, rfc::ASN1_TAG_BOOLEAN, "\xFF");
    }
    append_tlv(inner, rfc::ASN1_TAG_OCTET_STRING, val);
    append_tlv(out, rfc::ASN1_TAG_SEQUENCE, inner[..]);
}

fn append_cn_dn<B>(out: B&, cn: const u8[:]) {
    if cn.len == 0 {
        append_tlv(out, rfc::ASN1_TAG_SEQUENCE, "");
        return;
    }
    var atv: u8[..64] = [];
    append_tlv(atv, rfc::ASN1_TAG_OID, rfc::OID_COMMON_NAME[..]);
    append_tlv(atv, rfc::ASN1_TAG_UTF8_STRING, cn);
    var rdn_set: u8[..80] = [];
    append_tlv(rdn_set, rfc::ASN1_TAG_SEQUENCE, atv[..]);
    var dn_body: u8[..96] = [];
    append_tlv(dn_body, rfc::ASN1_TAG_SET, rdn_set[..]);
    append_tlv(out, rfc::ASN1_TAG_SEQUENCE, dn_body[..]);
}

fn make_p256_spki<B>(priv_key: const u8[32]&, out: B&) {
    let pub = core::ecdsa_p256_public_key(priv_key);
    var alg_in: u8[..32] = [];
    append_tlv(alg_in, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    append_tlv(alg_in, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    var bits: u8[..70] = [];
    assert(bits.try_push(0x00) && bits.try_append(pub[..]));
    var spki_in: u8[..128] = [];
    append_tlv(spki_in, rfc::ASN1_TAG_SEQUENCE, alg_in[..]);
    append_tlv(spki_in, rfc::ASN1_TAG_BIT_STRING, bits[..]);
    make_tlv(rfc::ASN1_TAG_SEQUENCE, spki_in[..], out);
}

fn make_signed_p256_cert(
    spec:        CertSpec,
    subj_priv:   const u8[32]&,
    issuer_priv: const u8[32]&,
    out:         u8[..4096]&,
) {
    var tbs_in: u8[..1024] = [];
    append_tlv(tbs_in, 0xA0, "\x02\x01\x02");
    append_tlv(tbs_in, rfc::ASN1_TAG_INTEGER, spec.serial);
    append_alg_id(tbs_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_cn_dn(tbs_in, spec.issuer_cn);

    var val_in: u8[..48] = [];
    append_tlv(val_in, rfc::ASN1_TAG_UTC_TIME, "250101000000Z");
    append_tlv(val_in, rfc::ASN1_TAG_UTC_TIME, "300101000000Z");
    append_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, val_in[..]);
    append_cn_dn(tbs_in, spec.subject_cn);

    var spki: u8[..160] = [];
    make_p256_spki(subj_priv, spki);
    assert(tbs_in.try_append(spki[..]));

    var exts_in: u8[..256] = [];
    if spec.is_ca {
        append_ext(exts_in, rfc::OID_BASIC_CONSTRAINTS[..], true, "\x30\x03\x01\x01\xFF");
    }
    if spec.san_dns.len > 0 {
        var gn: u8[..128] = [];
        append_tlv(gn, rfc::ASN1_TAG_GENERAL_NAME_DNS, spec.san_dns);
        var san_seq: u8[..160] = [];
        append_tlv(san_seq, rfc::ASN1_TAG_SEQUENCE, gn[..]);
        append_ext(exts_in, rfc::OID_SUBJECT_ALT_NAME[..], false, san_seq[..]);
    }
    if exts_in.len > 0 {
        var ext_seq: u8[..300] = [];
        append_tlv(ext_seq, rfc::ASN1_TAG_SEQUENCE, exts_in[..]);
        append_tlv(tbs_in, 0xA3, ext_seq[..]);
    }

    var tbs_tlv: u8[..1200] = [];
    make_tlv(rfc::ASN1_TAG_SEQUENCE, tbs_in[..], tbs_tlv);
    let raw_sig = core::ecdsa_p256_sign(issuer_priv, tbs_tlv[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));
    var sig_bits: u8[..80] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(der_sig[..]));

    var cert_in: u8[..1600] = [];
    assert(cert_in.try_append(tbs_tlv[..]));
    append_alg_id(cert_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_tlv(cert_in, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    make_tlv(rfc::ASN1_TAG_SEQUENCE, cert_in[..], out);
}

fn append_crl_revoked_entry<B>(out: B&, serial: const u8[:], anomaly: CrlExtAnomaly) {
    var entry_in: u8[..160] = [];
    append_tlv(entry_in, rfc::ASN1_TAG_INTEGER, serial);
    append_tlv(entry_in, rfc::ASN1_TAG_UTC_TIME, "250601000000Z");
    if anomaly == CrlExtAnomaly.ValidEntryExt || anomaly == CrlExtAnomaly.DupEntryExt {
        var e_exts: u8[..96] = [];
        append_ext(e_exts, OID_REASON_CODE[..], false, "\x0A\x01\x01");
        if anomaly == CrlExtAnomaly.DupEntryExt {
            append_ext(e_exts, OID_REASON_CODE[..], false, "\x0A\x01\x02");
        }
        append_tlv(entry_in, rfc::ASN1_TAG_SEQUENCE, e_exts[..]);
    }
    append_tlv(out, rfc::ASN1_TAG_SEQUENCE, entry_in[..]);
}

fn append_crl_v2_exts<B>(out: B&, crl_num: const u8[:], anomaly: CrlExtAnomaly) {
    var num_tlv: u8[..32] = [];
    append_tlv(num_tlv, rfc::ASN1_TAG_INTEGER, crl_num);
    var exts_in: u8[..256] = [];
    append_ext(exts_in, rfc::OID_CRL_NUMBER[..], false, num_tlv[..]);
    if anomaly == CrlExtAnomaly.DeltaCrlNonCrit {
        append_ext(exts_in, OID_DELTA_CRL[..], false, "\x02\x01\x01");
    } else if anomaly == CrlExtAnomaly.IdpNonCrit {
        append_ext(exts_in, OID_IDP[..], false, "\x30\x00");
    } else if anomaly == CrlExtAnomaly.DupCrlNumber {
        append_ext(exts_in, rfc::OID_CRL_NUMBER[..], false, num_tlv[..]);
    } else if anomaly == CrlExtAnomaly.DupCustomCrlExt {
        append_ext(exts_in, rfc::OID_AUTH_KEY_IDENTIFIER[..], false, "\x30\x00");
        append_ext(exts_in, rfc::OID_AUTH_KEY_IDENTIFIER[..], false, "\x30\x00");
    }
    var ext_seq: u8[..300] = [];
    append_tlv(ext_seq, rfc::ASN1_TAG_SEQUENCE, exts_in[..]);
    append_tlv(out, 0xA0, ext_seq[..]);
}

fn make_signed_v2_crl(priv_key: const u8[32]&, spec: CrlSpec, out: u8[..4096]&) {
    var tbs_in: u8[..1024] = [];
    append_tlv(tbs_in, rfc::ASN1_TAG_INTEGER, "\x01");
    append_alg_id(tbs_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_cn_dn(tbs_in, spec.issuer_cn);
    append_tlv(tbs_in, rfc::ASN1_TAG_UTC_TIME, "250101000000Z");
    append_tlv(tbs_in, rfc::ASN1_TAG_UTC_TIME, "300101000000Z");

    if spec.revoked_serial.len > 0 {
        var rev_in: u8[..400] = [];
        append_crl_revoked_entry(rev_in, spec.revoked_serial, spec.anomaly);
        if spec.extra_serial.len > 0 {
            append_crl_revoked_entry(rev_in, spec.extra_serial, CrlExtAnomaly.None);
        }
        append_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, rev_in[..]);
    }
    append_crl_v2_exts(tbs_in, spec.crl_num, spec.anomaly);

    var tbs_tlv: u8[..1200] = [];
    make_tlv(rfc::ASN1_TAG_SEQUENCE, tbs_in[..], tbs_tlv);
    let raw_sig = core::ecdsa_p256_sign(priv_key, tbs_tlv[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));
    var sig_bits: u8[..80] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(der_sig[..]));

    var crl_in: u8[..1500] = [];
    assert(crl_in.try_append(tbs_tlv[..]));
    append_alg_id(crl_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_tlv(crl_in, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    make_tlv(rfc::ASN1_TAG_SEQUENCE, crl_in[..], out);
}

fn make_ocsp_resp(serial: const u8[:], out: u8[..4096]&) {
    let nh = core::sha256("ocsp-issuer-name");
    let kh = core::sha256("ocsp-issuer-key");

    var cid_in: u8[..256] = [];
    append_alg_id(cid_in, rfc::OID_OCSP_SHA256[..], true);
    append_tlv(cid_in, rfc::ASN1_TAG_OCTET_STRING, nh[..]);
    append_tlv(cid_in, rfc::ASN1_TAG_OCTET_STRING, kh[..]);
    append_tlv(cid_in, rfc::ASN1_TAG_INTEGER, serial);

    var sr_in: u8[..512] = [];
    append_tlv(sr_in, rfc::ASN1_TAG_SEQUENCE, cid_in[..]);
    append_tlv(sr_in, 0x80, "");
    append_tlv(sr_in, rfc::ASN1_TAG_GENERALIZED_TIME, "20260101000000Z");
    var nu_in: u8[..32] = [];
    append_tlv(nu_in, rfc::ASN1_TAG_GENERALIZED_TIME, "20300101000000Z");
    append_tlv(sr_in, 0xA0, nu_in[..]);

    var resps_in: u8[..600] = [];
    append_tlv(resps_in, rfc::ASN1_TAG_SEQUENCE, sr_in[..]);

    var tbs_in: u8[..1024] = [];
    append_tlv(tbs_in, 0xA0, "\x02\x01\x00");
    var kh_tlv: u8[..32] = [];
    append_tlv(kh_tlv, rfc::ASN1_TAG_OCTET_STRING, kh[..20]);
    append_tlv(tbs_in, 0xA2, kh_tlv[..]);
    append_tlv(tbs_in, rfc::ASN1_TAG_GENERALIZED_TIME, "20260101000000Z");
    append_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, resps_in[..]);

    var basic_in: u8[..1200] = [];
    append_tlv(basic_in, rfc::ASN1_TAG_SEQUENCE, tbs_in[..]);
    append_alg_id(basic_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_tlv(basic_in, rfc::ASN1_TAG_BIT_STRING, "\x00\x30\x06\x02\x01\x01\x02\x01\x01");

    var oct_body: u8[..1300] = [];
    append_tlv(oct_body, rfc::ASN1_TAG_SEQUENCE, basic_in[..]);
    var rb_in: u8[..1400] = [];
    append_tlv(rb_in, rfc::ASN1_TAG_OID, rfc::OID_OCSP_BASIC[..]);
    append_tlv(rb_in, rfc::ASN1_TAG_OCTET_STRING, oct_body[..]);

    var ctx0: u8[..1500] = [];
    append_tlv(ctx0, rfc::ASN1_TAG_SEQUENCE, rb_in[..]);
    var top_in: u8[..1600] = [];
    append_tlv(top_in, rfc::ASN1_TAG_ENUMERATED, "\x00");
    append_tlv(top_in, 0xA0, ctx0[..]);
    make_tlv(rfc::ASN1_TAG_SEQUENCE, top_in[..], out);
}

fn test_alert_418_serial_zero_handling(t: lit::T&) {
    let priv_root: u8[32] = [0x11; 32];
    let priv_int:  u8[32] = [0x22; 32];
    let priv_leaf: u8[32] = [0x33; 32];

    var root_der:  u8[..4096] = [];
    var int_der:   u8[..4096] = [];
    var leaf1_der: u8[..4096] = [];
    var leaf0_der: u8[..4096] = [];
    make_signed_p256_cert(
        CertSpec { serial: "\x01", issuer_cn: "RootCA", subject_cn: "RootCA", is_ca: true },
        priv_root, priv_root, root_der,
    );
    make_signed_p256_cert(
        CertSpec { serial: "\x00", issuer_cn: "RootCA", subject_cn: "IntCA", is_ca: true },
        priv_int, priv_root, int_der,
    );
    make_signed_p256_cert(
        CertSpec {
            serial:  "\x01", issuer_cn: "IntCA", subject_cn: "Leaf1",
            san_dns: "leaf1.example.com",
        },
        priv_leaf, priv_int, leaf1_der,
    );
    make_signed_p256_cert(
        CertSpec {
            serial:  "\x00", issuer_cn: "IntCA", subject_cn: "Leaf0",
            san_dns: "leaf0.example.com",
        },
        priv_leaf, priv_int, leaf0_der,
    );

    var store = tls::TrustAnchorStore {};
    assert(tls::add_trust_anchor_cert_der(store, root_der[..]));

    var int_parsed = tls::ParsedCert { .. };
    var leaf1_parsed = tls::ParsedCert { .. };
    var leaf0_parsed = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(int_der[..], int_parsed));
    assert(tls::parse_x509_certificate(leaf1_der[..], leaf1_parsed));
    assert(tls::parse_x509_certificate(leaf0_der[..], leaf0_parsed));

    var ok_certs: tls::ParsedCert[..8] = [];
    assert(ok_certs.try_push(leaf1_parsed) && ok_certs.try_push(int_parsed));
    var ok_raws: (const u8[:])[..8] = [];
    assert(ok_raws.try_push(leaf1_der[..]) && ok_raws.try_push(int_der[..]));
    assert(tls::verify_certificate_chain(ok_certs, ok_raws, store, TEST_NOW_UNIX) == tls::Alert.CloseNotify);

    var bad_certs: tls::ParsedCert[..8] = [];
    assert(bad_certs.try_push(leaf0_parsed) && bad_certs.try_push(int_parsed));
    var bad_raws: (const u8[:])[..8] = [];
    assert(bad_raws.try_push(leaf0_der[..]) && bad_raws.try_push(int_der[..]));
    assert(
        tls::verify_certificate_chain(bad_certs, bad_raws, store, TEST_NOW_UNIX) ==
            tls::Alert.BadCertificate,
    );

    var crl_buf: u8[..4096] = [];
    make_signed_v2_crl(
        priv_int,
        CrlSpec { issuer_cn: "IntCA", crl_num: "\x00", revoked_serial: "\x00", extra_serial: "\x05" },
        crl_buf,
    );
    var parsed_crl = tls::ParsedCrl { .. };
    assert(tls::parse_x509_crl(crl_buf[..], parsed_crl));
    assert(tls::crl_is_revoked(parsed_crl, 0) && tls::crl_is_revoked(parsed_crl, 5));
    assert(!tls::crl_is_revoked(parsed_crl, 9));
    assert(tls_internal::validate_crl_serial_length("\x00"));
    assert(!tls_internal::validate_crl_serial_length("\x00\x01"));

    var ocsp_zero: u8[..4096] = [];
    var ocsp_one:  u8[..4096] = [];
    var ocsp_bad:  u8[..4096] = [];
    make_ocsp_resp("\x00", ocsp_zero);
    make_ocsp_resp("\x05", ocsp_one);
    make_ocsp_resp("\x00\x05", ocsp_bad);

    var out_zero = tls::ParsedOcspResponse {};
    var out_one = tls::ParsedOcspResponse {};
    var out_bad = tls::ParsedOcspResponse {};
    assert(tls::parse_ocsp_response(ocsp_zero[..], out_zero));
    assert(tls::span_slice(ocsp_zero[..], out_zero.serial_number) == "\x00");
    t.assert_true(tls::parse_ocsp_response(ocsp_one[..], out_one));
    t.assert_true(tls::span_slice(ocsp_one[..], out_one.serial_number) == "\x05");
    t.assert_false(tls::parse_ocsp_response(ocsp_bad[..], out_bad));
}

fn test_alert_410_crl_extensions_and_duplicates(t: lit::T&) {
    let priv_ca: u8[32] = [0x44; 32];
    var ca_der: u8[..4096] = [];
    make_signed_p256_cert(
        CertSpec { serial: "\x01", issuer_cn: "CrlCA", subject_cn: "CrlCA", is_ca: true },
        priv_ca, priv_ca, ca_der,
    );
    var ca_cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(ca_der[..], ca_cert));

    var valid_crl: u8[..4096] = [];
    make_signed_v2_crl(
        priv_ca,
        CrlSpec { issuer_cn: "CrlCA", revoked_serial: "\x07", anomaly: CrlExtAnomaly.ValidEntryExt },
        valid_crl,
    );
    var parsed = tls::ParsedCrl { .. };
    assert(tls::parse_x509_crl(valid_crl[..], parsed));
    assert(
        tls::check_crl_der_revocation(valid_crl[..], 99, ca_cert, ca_der[..], TEST_NOW_UNIX) ==
            tls::Alert.CloseNotify,
    );

    let bad_anomalies: CrlExtAnomaly[5] = [
        CrlExtAnomaly.DeltaCrlNonCrit,
        CrlExtAnomaly.IdpNonCrit,
        CrlExtAnomaly.DupCrlNumber,
        CrlExtAnomaly.DupCustomCrlExt,
        CrlExtAnomaly.DupEntryExt,
    ];
    var bad_crl: u8[..4096] = [];
    for anom in bad_anomalies {
        bad_crl.clear();
        make_signed_v2_crl(
            priv_ca,
            CrlSpec { issuer_cn: "CrlCA", revoked_serial: "\x07", anomaly: anom },
            bad_crl,
        );
        assert(!tls::parse_x509_crl(bad_crl[..], parsed));
        assert(
            tls::check_crl_der_revocation(bad_crl[..], 99, ca_cert, ca_der[..], TEST_NOW_UNIX) !=
                tls::Alert.CloseNotify,
        );
    }

    var idp_scope = tls_internal::CrlIdpScope { .. };
    var ext_delta: u8[..64] = [];
    append_ext(ext_delta, rfc::OID_CRL_NUMBER[..], false, "\x02\x01\x01");
    append_ext(ext_delta, OID_DELTA_CRL[..], false, "\x02\x01\x01");
    assert(!tls_internal::validate_v2_crl_extensions(ext_delta[..], idp_scope));

    var ext_idp: u8[..64] = [];
    append_ext(ext_idp, rfc::OID_CRL_NUMBER[..], false, "\x02\x01\x01");
    append_ext(ext_idp, OID_IDP[..], false, "\x30\x00");
    assert(!tls_internal::validate_v2_crl_extensions(ext_idp[..], idp_scope));

    var ext_dup_entry: u8[..64] = [];
    append_ext(ext_dup_entry, OID_REASON_CODE[..], false, "\x0A\x01\x01");
    append_ext(ext_dup_entry, OID_REASON_CODE[..], false, "\x0A\x01\x02");
    t.assert_false(tls_internal::validate_no_critical_x509_extensions(ext_dup_entry[..]));
}

fn test_alert_409_crl_issuer_subject_and_ca(t: lit::T&) {
    let priv_ca: u8[32] = [0x55; 32];
    var valid_ca_der:   u8[..4096] = [];
    var empty_subj_der: u8[..4096] = [];
    var non_ca_der:     u8[..4096] = [];

    make_signed_p256_cert(
        CertSpec { serial: "\x01", issuer_cn: "IssuerCA", subject_cn: "IssuerCA", is_ca: true },
        priv_ca, priv_ca, valid_ca_der,
    );
    make_signed_p256_cert(
        CertSpec { serial: "\x02", issuer_cn: "IssuerCA", subject_cn: "", is_ca: true },
        priv_ca, priv_ca, empty_subj_der,
    );
    make_signed_p256_cert(
        CertSpec {
            serial:  "\x03", issuer_cn: "IssuerCA", subject_cn: "IssuerCA",
            san_dns: "not-a-ca.example.com",
        },
        priv_ca, priv_ca, non_ca_der,
    );

    var valid_ca = tls::ParsedCert { .. };
    var empty_subj_ca = tls::ParsedCert { .. };
    var non_ca_cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(valid_ca_der[..], valid_ca));
    assert(tls::parse_x509_certificate(empty_subj_der[..], empty_subj_ca));
    assert(tls::parse_x509_certificate(non_ca_der[..], non_ca_cert));
    assert(empty_subj_ca.subject_raw.length == 0);
    assert(!non_ca_cert.is_ca);

    var crl_der: u8[..4096] = [];
    make_signed_v2_crl(
        priv_ca,
        CrlSpec { issuer_cn: "IssuerCA", revoked_serial: "\x42" },
        crl_der,
    );

    assert(
        tls::check_crl_der_revocation(crl_der[..], 99, empty_subj_ca, empty_subj_der[..], TEST_NOW_UNIX) ==
            tls::Alert.UnknownCa,
    );
    let pub_ca = core::ecdsa_p256_public_key(priv_ca);
    assert(
        tls_internal::crl_check_der_revocation_core(
            crl_der[..], 99, "", "", pub_ca[..], false, 0, TEST_NOW_UNIX,
        ) == tls::Alert.UnknownCa,
    );
    assert(
        tls::check_crl_der_revocation(crl_der[..], 99, non_ca_cert, non_ca_der[..], TEST_NOW_UNIX) ==
            tls::Alert.BadCertificate,
    );
    assert(
        tls::check_crl_der_revocation(crl_der[..], 99, valid_ca, valid_ca_der[..], TEST_NOW_UNIX) ==
            tls::Alert.CloseNotify,
    );
    t.assert_true(
        tls::check_crl_der_revocation(crl_der[..], 0x42, valid_ca, valid_ca_der[..], TEST_NOW_UNIX) ==
            tls::Alert.CertificateRevoked,
    );
}

fn test_alert_400_spki_raw_full_tlv(t: lit::T&) {
    let priv_ca:   u8[32] = [0x66; 32];
    let priv_leaf: u8[32] = [0x77; 32];

    var expected_ca_spki: u8[..160] = [];
    make_p256_spki(priv_ca, expected_ca_spki);
    assert(expected_ca_spki.len > 2 && expected_ca_spki[0] == rfc::ASN1_TAG_SEQUENCE);

    var ca_der:   u8[..4096] = [];
    var leaf_der: u8[..4096] = [];
    make_signed_p256_cert(
        CertSpec { serial: "\x01", issuer_cn: "SpkiRoot", subject_cn: "SpkiRoot", is_ca: true },
        priv_ca, priv_ca, ca_der,
    );
    make_signed_p256_cert(
        CertSpec {
            serial:  "\x02", issuer_cn: "SpkiRoot", subject_cn: "SpkiLeaf",
            san_dns: "spki.example.com",
        },
        priv_leaf, priv_ca, leaf_der,
    );

    var ca_parsed = tls::ParsedCert { .. };
    var leaf_parsed = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(ca_der[..], ca_parsed));
    assert(tls::parse_x509_certificate(leaf_der[..], leaf_parsed));

    let ca_spki_slice = tls::span_slice(ca_der[..], ca_parsed.spki_raw);
    assert(ca_spki_slice.len > 0 && ca_spki_slice[0] == rfc::ASN1_TAG_SEQUENCE);
    assert(ca_spki_slice == expected_ca_spki[..]);

    let ca_subj_slice = tls::span_slice(ca_der[..], ca_parsed.subject_raw);
    var store_manual = tls::TrustAnchorStore {};
    var store_cert = tls::TrustAnchorStore {};
    assert(tls::add_trust_anchor(store_manual, ca_subj_slice, ca_spki_slice));
    assert(tls::add_trust_anchor_cert_der(store_cert, ca_der[..]));

    let expected_spki_hash = core::sha256(expected_ca_spki[..]);
    assert(store_manual.anchors[0].has_pub_material);
    assert(store_manual.anchors[0].spki_sha256 == expected_spki_hash);
    assert(store_cert.anchors[0].spki_sha256 == expected_spki_hash);

    var certs_2: tls::ParsedCert[..8] = [];
    assert(certs_2.try_push(leaf_parsed) && certs_2.try_push(ca_parsed));
    var raws_2: (const u8[:])[..8] = [];
    assert(raws_2.try_push(leaf_der[..]) && raws_2.try_push(ca_der[..]));
    var hash_from_chain: u8[32] = [0; 32];
    assert(tls_internal::resolve_leaf_issuer_key_hash(certs_2, raws_2, store_manual, hash_from_chain));
    assert(hash_from_chain == expected_spki_hash);

    var certs_1: tls::ParsedCert[..8] = [];
    assert(certs_1.try_push(leaf_parsed));
    var raws_1: (const u8[:])[..8] = [];
    assert(raws_1.try_push(leaf_der[..]));
    var hash_from_anchor: u8[32] = [0; 32];
    assert(tls_internal::resolve_leaf_issuer_key_hash(certs_1, raws_1, store_manual, hash_from_anchor));
    assert(hash_from_anchor == expected_spki_hash);
    assert(tls::verify_certificate_chain(certs_1, raws_1, store_manual, TEST_NOW_UNIX) == tls::Alert.CloseNotify);

    var sct_key: u8[..600] = [];
    t.assert_true(tls::extract_sct_log_pubkey(ca_spki_slice, expected_spki_hash, rfc::SCT_SIG_ALG_ECDSA, sct_key));
    t.assert_true(sct_key[..] == core::ecdsa_p256_public_key(priv_ca)[..]);
}

fn main() {
    let runner = lit::new_runner("TLS PKI Cert/CRL/OCSP Security Scan Suite");
    lit::run_case(runner, "1. Alert #418: Serial 0x00 intermediate/CRL/OCSP vs leaf", test_alert_418_serial_zero_handling);
    lit::run_case(runner, "2. Alert #410: CRL delta/IDP and duplicate extensions", test_alert_410_crl_extensions_and_duplicates);
    lit::run_case(runner, "3. Alert #409: CRL empty subject and non-CA issuer", test_alert_409_crl_issuer_subject_and_ca);
    lit::run_case(runner, "4. Alert #400: ParsedCert.spki_raw full TLV and SPKI hashes", test_alert_400_spki_raw_full_tlv);
    assert(lit::finish(runner));
}

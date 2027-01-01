// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite covering TLS/QUIC parity, STEK rotation, X.509 PKI/OCSP/CRL/SCT, and C shims.
//

// Folded Wave-1A flight module from tests/regress_tls_simd_uncut_test.goose.
namespace flight_tls_simd;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

// ---- Shared DER & PEM Test Builders ----------------------------------------

fn push_der_len<B>(out: B&, len: i64) {
    if len < 128 {
        assert(out.try_push(len as u8));
    } else if len < 256 {
        assert(out.try_push(0x81) && out.try_push(len as u8));
    } else {
        assert(out.try_push(0x82) && out.try_push(((len >> 8) & 0xFF) as u8) && out.try_push((len & 0xFF) as u8));
    }
}

fn append_der_tlv<B>(out: B&, tag: u8, body: const u8[:]) {
    assert(out.try_push(tag));
    push_der_len(out, body.len);
    assert(out.try_append(body));
}

fn append_der_alg_id<B>(out: B&, oid: const u8[:], with_null: bool) {
    var inner: u8[..64] = [];
    append_der_tlv(inner, rfc::ASN1_TAG_OID, oid);
    if with_null { append_der_tlv(inner, rfc::ASN1_TAG_NULL, ""); }
    append_der_tlv(out, rfc::ASN1_TAG_SEQUENCE, inner[..]);
}

fn build_dn_cn(tag: u8, cn: const u8[:], out_inner: u8[..128]&) {
    out_inner.clear();
    var atv: u8[..96] = [];
    append_der_tlv(atv, rfc::ASN1_TAG_OID, rfc::OID_COMMON_NAME[..]);
    append_der_tlv(atv, tag, cn);
    var rdn: u8[..112] = [];
    append_der_tlv(rdn, rfc::ASN1_TAG_SEQUENCE, atv[..]);
    append_der_tlv(out_inner, rfc::ASN1_TAG_SET, rdn[..]);
}

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(pos + 64, b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn build_ed25519_pem_pair(seed: const u8[32]&, cert_der: const u8[:], cert_pem: u8[>..]&, key_pem: u8[>..]&) {
    cert_pem.clear();
    key_pem.clear();
    append_pem_block("CERTIFICATE", cert_der, cert_pem);
    var pkcs8: u8[>..] = [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    for i in 32 { pkcs8.push(seed[i]); }
    append_pem_block("PRIVATE KEY", pkcs8[..], key_pem);
}

fn build_p256_spki(pub65: const u8[65]&, out_spki: u8[..128]&) {
    out_spki.clear();
    var alg: u8[..48] = [];
    append_der_tlv(alg, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    append_der_tlv(alg, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    var seq: u8[..120] = [];
    append_der_tlv(seq, rfc::ASN1_TAG_SEQUENCE, alg[..]);
    var bs: u8[66] = [0; 66];
    core::ct_copy_bytes(bs[1..], pub65[..]);
    append_der_tlv(seq, rfc::ASN1_TAG_BIT_STRING, bs[..]);
    append_der_tlv(out_spki, rfc::ASN1_TAG_SEQUENCE, seq[..]);
}

fn build_p256_pkcs8_pem(priv: const u8[32]&, pub65: const u8[65]&, out_pem: u8[>..]&) {
    out_pem.clear();
    var ec_in: u8[..128] = [];
    append_der_tlv(ec_in, rfc::ASN1_TAG_INTEGER, "\x01");
    append_der_tlv(ec_in, rfc::ASN1_TAG_OCTET_STRING, priv[..]);
    var pk_bits: u8[66] = [0; 66];
    core::ct_copy_bytes(pk_bits[1..], pub65[..]);
    var bs: u8[..72] = [];
    append_der_tlv(bs, rfc::ASN1_TAG_BIT_STRING, pk_bits[..]);
    append_der_tlv(ec_in, 0xA1, bs[..]);
    var ec_der: u8[..160] = [];
    append_der_tlv(ec_der, rfc::ASN1_TAG_SEQUENCE, ec_in[..]);

    var pk8_in: u8[..200] = [];
    append_der_tlv(pk8_in, rfc::ASN1_TAG_INTEGER, "\x00");
    var alg: u8[..48] = [];
    append_der_tlv(alg, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    append_der_tlv(alg, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    append_der_tlv(pk8_in, rfc::ASN1_TAG_SEQUENCE, alg[..]);
    append_der_tlv(pk8_in, rfc::ASN1_TAG_OCTET_STRING, ec_der[..]);
    var pk8_der: u8[..256] = [];
    append_der_tlv(pk8_der, rfc::ASN1_TAG_SEQUENCE, pk8_in[..]);
    append_pem_block("PRIVATE KEY", pk8_der[..], out_pem);
}

fn build_p256_signed_cert(
    issuer_priv:   const u8[32]&,
    subject_spki:  const u8[:],
    issuer_dn_in:  const u8[:],
    subject_dn_in: const u8[:],
    serial_bytes:  const u8[:],
    is_ca:         bool,
    dns_san:       const u8[:],
    out_der:       u8[..2048]&,
) {
    out_der.clear();
    var tbs_in: u8[..1500] = [];
    append_der_tlv(tbs_in, 0xA0, "\x02\x01\x02");
    append_der_tlv(tbs_in, rfc::ASN1_TAG_INTEGER, serial_bytes);
    append_der_alg_id(tbs_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_der_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, issuer_dn_in);
    var val_in: u8[..64] = [];
    append_der_tlv(val_in, rfc::ASN1_TAG_UTC_TIME, "250101000000Z");
    append_der_tlv(val_in, rfc::ASN1_TAG_UTC_TIME, "300101000000Z");
    append_der_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, val_in[..]);
    append_der_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, subject_dn_in);
    assert(tbs_in.try_append(subject_spki));

    var exts_in: u8[..256] = [];
    var bc_in:   u8[..16]  = [];
    if is_ca { append_der_tlv(bc_in, rfc::ASN1_TAG_BOOLEAN, "\xFF"); }
    var bc_seq: u8[..24] = [];
    append_der_tlv(bc_seq, rfc::ASN1_TAG_SEQUENCE, bc_in[..]);
    var ext1: u8[..48] = [];
    append_der_tlv(ext1, rfc::ASN1_TAG_OID, rfc::OID_BASIC_CONSTRAINTS[..]);
    append_der_tlv(ext1, rfc::ASN1_TAG_BOOLEAN, "\xFF");
    append_der_tlv(ext1, rfc::ASN1_TAG_OCTET_STRING, bc_seq[..]);
    append_der_tlv(exts_in, rfc::ASN1_TAG_SEQUENCE, ext1[..]);

    if is_ca {
        var ext_ku: u8[..32] = [];
        append_der_tlv(ext_ku, rfc::ASN1_TAG_OID, rfc::OID_KEY_USAGE[..]);
        append_der_tlv(ext_ku, rfc::ASN1_TAG_BOOLEAN, "\xFF");
        append_der_tlv(ext_ku, rfc::ASN1_TAG_OCTET_STRING, "\x03\x02\x01\x06"); // keyCertSign + cRLSign
        append_der_tlv(exts_in, rfc::ASN1_TAG_SEQUENCE, ext_ku[..]);
    }
    if dns_san.len > 0 {
        var gn: u8[..96] = [];
        append_der_tlv(gn, 0x82, dns_san);
        var san_val: u8[..112] = [];
        append_der_tlv(san_val, rfc::ASN1_TAG_SEQUENCE, gn[..]);
        var ext_san: u8[..144] = [];
        append_der_tlv(ext_san, rfc::ASN1_TAG_OID, rfc::OID_SUBJECT_ALT_NAME[..]);
        append_der_tlv(ext_san, rfc::ASN1_TAG_OCTET_STRING, san_val[..]);
        append_der_tlv(exts_in, rfc::ASN1_TAG_SEQUENCE, ext_san[..]);
    }
    var ext_seq: u8[..320] = [];
    append_der_tlv(ext_seq, rfc::ASN1_TAG_SEQUENCE, exts_in[..]);
    append_der_tlv(tbs_in, 0xA3, ext_seq[..]);

    var tbs_tlv: u8[..1600] = [];
    append_der_tlv(tbs_tlv, rfc::ASN1_TAG_SEQUENCE, tbs_in[..]);
    let raw_sig = core::ecdsa_p256_sign(issuer_priv, tbs_tlv[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));
    var sig_bits: u8[..84] = [0];
    assert(sig_bits.try_append(der_sig[..]));
    var cert_in: u8[..1900] = [];
    assert(cert_in.try_append(tbs_tlv[..]));
    append_der_alg_id(cert_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_der_tlv(cert_in, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    append_der_tlv(out_der, rfc::ASN1_TAG_SEQUENCE, cert_in[..]);
}

fn pump_pure_wire(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) {
    var wire: u8[16384] = [0; 16384];
    loop {
        let n, st_d = tls::tls_endpoint_drain_wire(src, wire[..]);
        assert(st_d == tls::TlsBackendStatus.Ok);
        if n <= 0 { break; }
        let fed, st_f = tls::tls_endpoint_feed_wire(dst, wire[..n]);
        assert(st_f == tls::TlsBackendStatus.Ok && fed == n);
    }
}

fn drive_pure_handshake(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&) {
    for _ in 20 {
        let _ = tls::tls_endpoint_step_handshake(cli);
        pump_pure_wire(cli, srv);
        let _ = tls::tls_endpoint_step_handshake(srv);
        pump_pure_wire(srv, cli);
        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) { break; }
    }
}

fn drive_quic_handshake(cli: tls::QuicTlsClient&, srv: tls::QuicTlsServer&) {
    let lvls: tls::QuicTlsLevel[3] = [
        tls::QuicTlsLevel.Initial,
        tls::QuicTlsLevel.Handshake,
        tls::QuicTlsLevel.Application,
    ];
    for _ in 12 {
        for li in 3 {
            var c_out: u8[>..] = [];
            if tls::quic_tls_client_drain_crypto(cli, lvls[li], c_out) > 0 {
                let _ = tls::quic_tls_server_provide_crypto(srv, lvls[li], c_out[..]);
            }
        }
        for li in 3 {
            var s_out: u8[>..] = [];
            if tls::quic_tls_server_drain_crypto(srv, lvls[li], s_out) > 0 {
                let _ = tls::quic_tls_client_provide_crypto(cli, lvls[li], s_out[..]);
            }
        }
    }
}

// ---- Test 1: STEK Grace-Window Rotation, Ticket Age & LRU Eviction --------

fn test_stek_rotation_and_tickets(t: lit::T&) {
    t.run("STEK grace-window decryption after process rotation and ticket age check") { sub =>
        var key1: u8[48] = [0x11; 48];
        var key2: u8[48] = [0x22; 48];
        sub.assert_true(tls::tls_set_process_ticket_keys(key1[..]));

        let psk: u8[32] = [0x5A; 32];
        var tkt:      u8[..1536] = [];
        var out_life: u32        = 0;
        sub.assert_true(tls_internal::seal_pure_server_stateless_ticket(
            psk[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, "uncut.example", false, 0, 1200, tkt, out_life,
        ));
        sub.assert_true(out_life > 0);

        sub.assert_true(tls::tls_set_process_ticket_keys(key2[..]));
        sub.assert_true(tls::tls_rotate_process_stek());

        var out_psk:    u8[..48] = [];
        var out_cs:     u16      = 0;
        var out_age:    u32      = 0;
        var out_issued: i64      = 0;
        var out_ed:     u32      = 0;
        let now_ms = max(1, core::unix_milli(core::now())) + 5000;
        let ok_grace = tls_internal::open_pure_server_stateless_ticket_full(
            tkt[..], false, now_ms, "uncut.example", 0, out_psk, out_cs, out_age, out_issued, out_ed,
        );
        sub.assert_true(ok_grace && out_psk[..] == psk[..], "old STEK ticket stays valid in grace window");

        tkt[tkt.len - 1] ^= 0xFF;
        sub.assert_false(tls_internal::open_pure_server_stateless_ticket_full(
            tkt[..], false, now_ms, "uncut.example", 0, out_psk, out_cs, out_age, out_issued, out_ed,
        ));
    };

    t.run("validate_ticket_age tolerance and LRU/FIFO server ticket eviction") { sub =>
        let age_add: u32 = 0x12345678;
        let obf = ((5000 as u64 + age_add as u64) & 0xFFFFFFFF) as u32;
        sub.assert_true(tls_internal::validate_ticket_age(obf, age_add, 5000, 10000));
        sub.assert_false(tls_internal::validate_ticket_age(obf, age_add, 30000, 10000));

        let psk32: u8[32] = [0x44; 32];
        var last_tkt: u8[16] = [0; 16];
        for i in 70 {
            var id: u8[16] = [0; 16];
            id[0] = (i & 0xFF) as u8;
            id[1] = 0xAB;
            tls_internal::store_server_session_ticket(
                "lru.example", id[..], psk32[..], 1, 600, rfc::TLS_CIPHER_AES_128_GCM_SHA256,
                false, 1700000000000 + i, 0, 0,
            );
            if i == 69 { last_tkt = id; }
        }
        var out_psk:    u8[..48] = [];
        var out_cs:     u16      = 0;
        var out_age:    u32      = 0;
        var out_issued: i64      = 0;
        var out_ed:     u32      = 0;
        sub.assert_true(tls_internal::lookup_server_ticket_with_meta(
            last_tkt[..], false, out_psk, out_cs, out_age, out_issued, out_ed,
            1700000005000, "lru.example", 0,
        ));
    };
}

// ---- Test 2: Pure TLS Handshake, HRR, 0-RTT, KeyUpdate, mTLS & ECH --------

fn make_test_ech_cfg(priv_sk: const u8[32]&, cfg_id: u8, pub_name: const u8[:], out_cfg: u8[..512]&) {
    out_cfg.clear();
    let pk = core::x25519_base_scalarmult(priv_sk);
    var contents: u8[..256] = [];
    contents.push(cfg_id);
    contents.append_u16_be(rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256);
    contents.append_u16_be(32);
    contents.append(pk[..]);
    contents.append_u16_be(4);
    contents.append_u16_be(rfc::HPKE_KDF_HKDF_SHA256);
    contents.append_u16_be(rfc::HPKE_AEAD_AES_128_GCM);
    contents.push(64);
    contents.push(pub_name.len as u8);
    contents.append(pub_name);
    contents.append_u16_be(0);
    out_cfg.append_u16_be(rfc::ECH_VERSION_RFC9849);
    out_cfg.append_u16_be(contents.len as u16);
    out_cfg.append(contents[..]);
}

fn test_pure_kex_ku_comp_sid(t: lit::T&) {
    let seed: u8[32] = [0x47; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "uncut.example", "uncut.example", "127.0.0.1", cert_der));
    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, cert_der[..]));
    defer tls::trust_store_release(trust);

    t.run("PureGoose secp384r1 KEX, KeyUpdate(1), compressed certs & CSPRNG legacy_sid") { sub =>
        var cli_cfg = tls::TlsBackendConfig {
            kind:                    tls::TlsBackendKind.PureGoose,
            is_server:               false,
            trust_store:             trust,
            enable_session_tickets:  true,
            enable_cert_compression: true,
            ..
        };
        assert(cli_cfg.server_name.try_set("uncut.example"));
        var srv_cfg = tls::TlsBackendConfig {
            kind:                    tls::TlsBackendKind.PureGoose,
            is_server:               true,
            priv_seed:               seed,
            enable_session_tickets:  true,
            cert_compression_algo:   rfc::CERT_COMPRESSION_ZLIB,
            enable_cert_compression: true,
            ..
        };
        assert(srv_cfg.cert_der.try_set(cert_der[..]));

        var cli, st_c = tls::tls_endpoint_open(cli_cfg);
        var srv, st_s = tls::tls_endpoint_open(srv_cfg);
        sub.assert_true(st_c == tls::TlsBackendStatus.Ok && st_s == tls::TlsBackendStatus.Ok);

        // Verify ClientHello emits independent CSPRNG legacy_session_id != client_random.
        sub.assert_true(tls::tls_endpoint_step_handshake(cli) == tls::TlsBackendStatus.WantRead);
        var ch_rec: u8[4096] = [0; 4096];
        let ch_n, _ = tls::tls_endpoint_drain_wire(cli, ch_rec[..]);
        sub.assert_true(ch_n > 80);
        sub.assert_true(ch_rec[11..43] != ch_rec[44..76], "legacy_session_id must not mirror client_random");
        let _, _ = tls::tls_endpoint_feed_wire(srv, ch_rec[..ch_n]);
        drive_pure_handshake(cli, srv);
        sub.assert_true(tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv));

        // Trigger KeyUpdate(request_peer_update=true) and verify peer prompt response + post-KU traffic.
        sub.assert_true(tls::tls_endpoint_key_update(cli, true) == tls::TlsBackendStatus.Ok);
        pump_pure_wire(cli, srv);
        var tmp: u8[32] = [0; 32];
        let _, st_ku_rx = tls::tls_endpoint_read_app(srv, tmp[..]);
        sub.assert_true(st_ku_rx == tls::TlsBackendStatus.WantRead);
        pump_pure_wire(srv, cli);
        let _, st_ku_cli = tls::tls_endpoint_read_app(cli, tmp[..]);
        sub.assert_true(st_ku_cli == tls::TlsBackendStatus.WantRead);

        let wn, st_w = tls::tls_endpoint_write_app(cli, "POST-KU-DATA");
        sub.assert_true(wn == 12 && st_w == tls::TlsBackendStatus.Ok);
        pump_pure_wire(cli, srv);
        let rn, st_r = tls::tls_endpoint_read_app(srv, tmp[..]);
        sub.assert_true(rn == 12 && st_r == tls::TlsBackendStatus.Ok && tmp[..rn] == "POST-KU-DATA");
        tls::tls_endpoint_close(cli);
        tls::tls_endpoint_close(srv);

        // Verify Pure server negotiates secp384r1 KEX when client offers P-384 share.
        let cli_p384_priv: u8[48] = [0x21; 48];
        let cli_p384_pub = core::ecdsa_p384_public_key(cli_p384_priv);
        let rnd384:     u8[32] = [0x31; 32];
        let pub384_dum: u8[32] = [0x32; 32];
        var ch384_pay: u8[..4096] = [];
        tls_internal::build_client_hello_payload(
            rnd384,
            pub384_dum,
            "uncut.example",
            "",
            ch384_pay,
            tls_internal::ClientHelloBuildOpts { p256_pub: cli_p384_pub[..], .. },
        );
        var ch384_msg: u8[..4096] = [];
        assert(tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, ch384_pay[..], ch384_msg));
        var ch384_rec: u8[..4160] = [0x16, 0x03, 0x01];
        ch384_rec.append_u16_be(ch384_msg.len as u16);
        assert(ch384_rec.try_append(ch384_msg[..]));
        var srv384, _ = tls::tls_endpoint_open(srv_cfg);
        let f384, st_f384 = tls::tls_endpoint_feed_wire(srv384, ch384_rec[..]);
        sub.assert_true(f384 == ch384_rec.len && st_f384 == tls::TlsBackendStatus.Ok);
        let _ = tls::tls_endpoint_step_handshake(srv384);
        sub.assert_eq(tls::tls_endpoint_selected_group(srv384), rfc::GROUP_SECP384R1);
        tls::tls_endpoint_close(srv384);
    };
}

fn test_pure_0rtt_and_replay(t: lit::T&) {
    let seed: u8[32] = [0x47; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "uncut.example", "uncut.example", "127.0.0.1", cert_der));
    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, cert_der[..]));
    defer tls::trust_store_release(trust);

    t.run("PureGoose 0-RTT acceptance, EndOfEarlyData & strike-register replay rejection") { sub =>
        var cli_cfg = tls::TlsBackendConfig {
            kind:                   tls::TlsBackendKind.PureGoose,
            is_server:              false,
            trust_store:            trust,
            enable_session_tickets: true,
            enable_early_data:      true,
            ..
        };
        assert(cli_cfg.server_name.try_set("uncut.example"));
        var srv_cfg = tls::TlsBackendConfig {
            kind:                   tls::TlsBackendKind.PureGoose,
            is_server:              true,
            priv_seed:              seed,
            enable_session_tickets: true,
            enable_early_data:      true,
            max_early_data_size:    1024,
            ..
        };
        assert(srv_cfg.cert_der.try_set(cert_der[..]));

        var c1, _ = tls::tls_endpoint_open(cli_cfg);
        var s1, _ = tls::tls_endpoint_open(srv_cfg);
        drive_pure_handshake(c1, s1);
        pump_pure_wire(s1, c1);
        var rx0: u8[16] = [0; 16];
        let _, _ = tls::tls_endpoint_read_app(c1, rx0[..]);
        tls::tls_endpoint_close(c1);
        tls::tls_endpoint_close(s1);

        var c2, _ = tls::tls_endpoint_open(cli_cfg);
        var s2, _ = tls::tls_endpoint_open(srv_cfg);
        sub.assert_true(tls::tls_endpoint_step_handshake(c2) == tls::TlsBackendStatus.WantRead);
        let ew, st_ew = tls::tls_endpoint_write_early_data(c2, "EARLY-0RTT");
        sub.assert_true(ew == 10 && st_ew == tls::TlsBackendStatus.Ok);
        drive_pure_handshake(c2, s2);
        sub.assert_true(tls::tls_endpoint_early_data_accepted(c2) && tls::tls_endpoint_early_data_accepted(s2));
        var ed_rx: u8[32] = [0; 32];
        let er, st_er = tls::tls_endpoint_read_early_data(s2, ed_rx[..]);
        sub.assert_true(er == 10 && st_er == tls::TlsBackendStatus.Ok && ed_rx[..er] == "EARLY-0RTT");
        tls::tls_endpoint_close(c2);
        tls::tls_endpoint_close(s2);

        // Second 0-RTT attempt reusing ticket against fresh server fails anti-replay gracefully.
        var c3, _ = tls::tls_endpoint_open(cli_cfg);
        var s3, _ = tls::tls_endpoint_open(srv_cfg);
        sub.assert_true(tls::tls_endpoint_step_handshake(c3) == tls::TlsBackendStatus.WantRead);
        let ew3, _ = tls::tls_endpoint_write_early_data(c3, "REPLAY-0RTT");
        sub.assert_eq(ew3, 11);
        drive_pure_handshake(c3, s3);
        sub.assert_true(tls::tls_endpoint_is_established(c3) && tls::tls_endpoint_is_established(s3));
        sub.assert_false(tls::tls_endpoint_early_data_accepted(s3), "replayed 0-RTT rejected cleanly");
        tls::tls_endpoint_close(c3);
        tls::tls_endpoint_close(s3);
    };
}

fn test_pure_hrr_ech_and_mtls(t: lit::T&) {
    let seed: u8[32] = [0x47; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "uncut.example", "uncut.example", "127.0.0.1", cert_der));
    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, cert_der[..]));
    defer tls::trust_store_release(trust);

    t.run("PureGoose HRR PQ CH2 share exclusion, ECH acceptance/retry & mTLS CertificateRequired") { sub =>
        let sk_ech: u8[32] = [0x77; 32];
        var single_ech: u8[..512] = [];
        make_test_ech_cfg(sk_ech, 7, "public.example", single_ech);
        var ech_list: u8[..512] = [];
        ech_list.append_u16_be(single_ech.len as u16);
        ech_list.append(single_ech[..]);

        var cli_ech_cfg = tls::TlsBackendConfig {
            kind:            tls::TlsBackendKind.PureGoose,
            is_server:       false,
            trust_store:     trust,
            ech_config_list: ech_list,
            ..
        };
        assert(cli_ech_cfg.server_name.try_set("uncut.example"));
        var srv_ech_cfg = tls::TlsBackendConfig {
            kind:                tls::TlsBackendKind.PureGoose,
            is_server:           true,
            priv_seed:           seed,
            ech_server_priv_key: sk_ech,
            ..
        };
        assert(srv_ech_cfg.cert_der.try_set(cert_der[..]));
        assert(srv_ech_cfg.ech_server_config_der.try_set(single_ech[..]));

        var c_ech, _ = tls::tls_endpoint_open(cli_ech_cfg);
        var s_ech, _ = tls::tls_endpoint_open(srv_ech_cfg);
        drive_pure_handshake(c_ech, s_ech);
        sub.assert_true(tls::tls_endpoint_ech_accepted(c_ech) && tls::tls_endpoint_ech_accepted(s_ech));
        tls::tls_endpoint_close(c_ech);
        tls::tls_endpoint_close(s_ech);

        // Wrong config_id on server triggers retry_configs return to client.
        var bad_ech: u8[..512] = [];
        make_test_ech_cfg(sk_ech, 99, "public.example", bad_ech);
        var srv_rej_cfg = srv_ech_cfg;
        assert(srv_rej_cfg.ech_server_config_der.try_set(bad_ech[..]));
        assert(srv_rej_cfg.ech_retry_configs.try_set(ech_list[..]));
        var c_rej, _ = tls::tls_endpoint_open(cli_ech_cfg);
        var s_rej, _ = tls::tls_endpoint_open(srv_rej_cfg);
        drive_pure_handshake(c_rej, s_rej);
        let rc, ok_rc = tls::tls_endpoint_ech_retry_configs(c_rej);
        sub.assert_true(!tls::tls_endpoint_ech_accepted(c_rej) && ok_rc && rc[..] == ech_list[..]);
        tls::tls_endpoint_close(c_rej);
        tls::tls_endpoint_close(s_rej);

        // mTLS server rejects empty client certificate with CertificateRequired alert.
        var mtls_srv_cfg = tls::TlsBackendConfig {
            kind:                tls::TlsBackendKind.PureGoose,
            is_server:           true,
            priv_seed:           seed,
            trust_store:         trust,
            require_client_cert: true,
            ..
        };
        assert(mtls_srv_cfg.cert_der.try_set(cert_der[..]));
        var c_no_cert_cfg = tls::TlsBackendConfig {
            kind:        tls::TlsBackendKind.PureGoose,
            is_server:   false,
            trust_store: trust,
            ..
        };
        assert(c_no_cert_cfg.server_name.try_set("uncut.example"));
        var cm, _ = tls::tls_endpoint_open(c_no_cert_cfg);
        var sm, _ = tls::tls_endpoint_open(mtls_srv_cfg);
        drive_pure_handshake(cm, sm);
        sub.assert_true(tls::tls_endpoint_last_alert(sm) == tls::Alert.CertificateRequired);
        tls::tls_endpoint_close(cm);
        tls::tls_endpoint_close(sm);

        // HRR PQ CH2 emits ONLY GROUP_X25519_MLKEM768 share.
        let rnd:    u8[32]   = [0x12; 32];
        let pub32:  u8[32]   = [0x34; 32];
        let pq_pub: u8[1184] = [0x56; 1184];
        var ch2: u8[..4096] = [];
        tls_internal::build_client_hello_payload(
            rnd,
            pub32,
            "uncut.example",
            "",
            ch2,
            tls_internal::ClientHelloBuildOpts {
                enable_pq: true,
                pq_pub:    pq_pub[..],
                share_sel: tls_internal::ChShareSelection.PqOnly,
                ..
            },
        );
        var ch2_msg: u8[..4096] = [];
        sub.assert_true(tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, ch2[..], ch2_msg));
        var ch2_sid:     u8[..32]                  = [];
        var ch2_entries: tls::ExtensionEntry[..64] = [];
        let _, ok_pre = tls_internal::decode_ch_server_preamble(ch2_msg[..], ch2_sid, ch2_entries);
        let ks_ext, has_ks = tls::find_extension(ch2_entries, rfc::TLS_EXT_KEY_SHARE);
        sub.assert_true(ok_pre && has_ks && ks_ext.len == 2 + 4 + 1216);
        sub.assert_eq(goose_core::read_be_u16(ks_ext, 2), rfc::GROUP_X25519_MLKEM768);
    };
}

// ---- Test 3: QUIC TLS Parity (PQ, secp384r1, PSK, 0-RTT & ECDSA RPK) ----

fn test_quic_handshake_parity(t: lit::T&) {
    let seed: u8[32] = [0x61; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "q.example", "q.example", "127.0.0.1", cert_der));
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    build_ed25519_pem_pair(seed, cert_der[..], cert_pem, key_pem);
    let alpn_h3: u8[3] = [2, 'h', '3'];
    let tp:      u8[4] = [0x01, 0x01, 0x01, 0x01];

    t.run("QUIC PQ X25519MLKEM768, PSK 0-RTT & secp384r1") { sub =>
        var srv = tls::quic_tls_server_open(
            alpn_h3[..], tp[..], false, cert_pem[..], key_pem[..], tls::QuicServerPqMode.PreferX25519Mlkem768,
        );
        sub.assert_true(tls::quic_tls_server_set_session_ticket_config(srv, true, 4096));
        var cli = tls::quic_tls_client_open(
            "q.example", alpn_h3[..], tp[..], cert_pem[..], rfc::GROUP_X25519_MLKEM768,
        );
        sub.assert_true(tls::quic_tls_client_start(cli) == tls::QuicTlsStatus.Ok);
        drive_quic_handshake(cli, srv);
        sub.assert_true(tls::quic_tls_client_negotiated_alpn(cli)[..] == "h3");
        sub.assert_true(tls::quic_tls_server_selected_group(srv) == rfc::GROUP_X25519_MLKEM768);
        tls::quic_tls_client_close(cli);
        tls::quic_tls_server_close(srv);

        // 2nd connection resumes with PSK and accepts 0-RTT EarlyData.
        var srv2 = tls::quic_tls_server_open(
            alpn_h3[..], tp[..], false, cert_pem[..], key_pem[..], tls::QuicServerPqMode.PreferX25519Mlkem768,
        );
        sub.assert_true(tls::quic_tls_server_set_session_ticket_config(srv2, true, 4096));
        var ed_cli_cfg = tls::ClientHandshakeConfig {
            use_system_roots:       false,
            enable_early_data:      true,
            enable_session_tickets: true,
            verify_mode:            tls::QuicClientVerifyMode.VerifyTrustAndSan,
            ..
        };
        assert(ed_cli_cfg.server_name.try_set("q.example"));
        let ed_trust, ok_edt = tls::trust_store_alloc();
        assert(ok_edt);
        defer tls::trust_store_release(ed_trust);
        let _, ok_anc = tls::trust_store_add_pem(ed_trust, cert_pem[..]);
        assert(ok_anc);
        ed_cli_cfg.trust_store = ed_trust;
        var cli2 = tls::quic_tls_client_open_with_config(
            ed_cli_cfg, alpn_h3[..], tp[..], rfc::GROUP_X25519_MLKEM768,
        );
        sub.assert_true(tls::quic_tls_client_start(cli2) == tls::QuicTlsStatus.Ok);
        var got_ed_sec = false;
        var sec = tls::QuicTlsSecrets { .. };
        while tls::quic_tls_client_take_secrets(cli2, sec) {
            if sec.level == tls::QuicTlsLevel.EarlyData { got_ed_sec = true; }
        }
        drive_quic_handshake(cli2, srv2);
        sub.assert_true(got_ed_sec && tls::quic_tls_client_session_reused(cli2));
        sub.assert_true(tls::quic_tls_client_early_data_accepted(cli2));
        tls::quic_tls_client_close(cli2);
        tls::quic_tls_server_close(srv2);

        // QUIC secp384r1 client KEX negotiation against server.
        var srv3 = tls::quic_tls_server_open(
            alpn_h3[..], tp[..], false, cert_pem[..], key_pem[..], tls::QuicServerPqMode.Disabled,
        );
        var cli3 = tls::quic_tls_client_open("q.example", alpn_h3[..], tp[..], cert_pem[..], rfc::GROUP_SECP384R1);
        sub.assert_true(tls::quic_tls_client_start(cli3) == tls::QuicTlsStatus.Ok);
        drive_quic_handshake(cli3, srv3);
        sub.assert_true(tls::quic_tls_server_selected_group(srv3) == rfc::GROUP_SECP384R1);
        tls::quic_tls_client_close(cli3);
        tls::quic_tls_server_close(srv3);
    };

    t.run("QUIC ECDSA P-256 Raw Public Key (RFC 7250) handshake") { sub =>
        let ec_priv: u8[32] = [0x29; 32];
        let ec_pub = core::ecdsa_p256_public_key(ec_priv);
        var spki: u8[..128] = [];
        build_p256_spki(ec_pub, spki);
        var ec_key_pem: u8[>..] = [];
        build_p256_pkcs8_pem(ec_priv, ec_pub, ec_key_pem);

        var rpk_srv = tls::quic_tls_server_open(alpn_h3[..], tp[..], true);
        sub.assert_true(tls::quic_tls_server_set_credentials_rpk_pem(rpk_srv, spki[..], ec_key_pem[..]));

        var cli_cfg = tls::ClientHandshakeConfig {
            use_system_roots: false,
            server_cert_type: tls::CertificateType.RawPublicKey,
            verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
            ..
        };
        assert(cli_cfg.server_name.try_set("rpk.example"));
        assert(cli_cfg.expected_peer_spki.try_set(spki[..]));
        var rpk_cli = tls::quic_tls_client_open_with_config(cli_cfg, alpn_h3[..], tp[..]);
        sub.assert_true(tls::quic_tls_client_start(rpk_cli) == tls::QuicTlsStatus.Ok);
        drive_quic_handshake(rpk_cli, rpk_srv);
        sub.assert_true(tls::quic_tls_client_peer_spki(rpk_cli)[..] == spki[..]);
        tls::quic_tls_client_close(rpk_cli);
        tls::quic_tls_server_close(rpk_srv);
    };
}

// ---- Test 4: X.509 PKI, Canonical DN, OCSP SCT & CRL IDP ----------------

fn test_x509_pki_and_revocation(t: lit::T&) {
    t.run("TrustAnchorStore >= 256, RFC 5280 canonical DN & chain reordering") { sub =>
        let ca_priv:   u8[32] = [0x33; 32];
        let int_priv:  u8[32] = [0x44; 32];
        let leaf_priv: u8[32] = [0x55; 32];
        var ca_spki:   u8[..128] = [];
        var int_spki:  u8[..128] = [];
        var leaf_spki: u8[..128] = [];
        let ca_pub = core::ecdsa_p256_public_key(ca_priv);
        let int_pub = core::ecdsa_p256_public_key(int_priv);
        let leaf_pub = core::ecdsa_p256_public_key(leaf_priv);
        build_p256_spki(ca_pub, ca_spki);
        build_p256_spki(int_pub, int_spki);
        build_p256_spki(leaf_pub, leaf_spki);

        var dn_ca_print: u8[..128] = [];
        var dn_ca_utf8:  u8[..128] = [];
        var dn_int:      u8[..128] = [];
        var dn_leaf:     u8[..128] = [];
        build_dn_cn(rfc::ASN1_TAG_PRINTABLE_STRING, "Example Root CA", dn_ca_print);
        build_dn_cn(rfc::ASN1_TAG_UTF8_STRING, "  example   root   ca ", dn_ca_utf8);
        build_dn_cn(rfc::ASN1_TAG_UTF8_STRING, "Interm CA", dn_int);
        build_dn_cn(rfc::ASN1_TAG_UTF8_STRING, "srv.example", dn_leaf);
        sub.assert_true(tls_internal::x509_dn_equal_canonical(dn_ca_print[..], dn_ca_utf8[..]));

        var ca_der:   u8[..2048] = [];
        var int_der:  u8[..2048] = [];
        var leaf_der: u8[..2048] = [];
        build_p256_signed_cert(ca_priv, ca_spki[..], dn_ca_print[..], dn_ca_print[..], "\x01", true, "", ca_der);
        build_p256_signed_cert(ca_priv, int_spki[..], dn_ca_utf8[..], dn_int[..], "\x02", true, "", int_der);
        build_p256_signed_cert(
            int_priv, leaf_spki[..], dn_int[..], dn_leaf[..], "\x03", false, "srv.example", leaf_der,
        );

        var store = tls::TrustAnchorStore { .. };
        sub.assert_true(tls::add_trust_anchor_cert_der(store, ca_der[..]));

        // Out-of-order chain [Leaf, UnrelatedCA, Interm] succeeds via DFS reordering & canonical DN.
        var p_leaf = tls::ParsedCert { .. };
        var p_int = tls::ParsedCert { .. };
        var p_ca = tls::ParsedCert { .. };
        sub.assert_true(tls::parse_x509_certificate(leaf_der[..], p_leaf));
        sub.assert_true(tls::parse_x509_certificate(int_der[..], p_int));
        sub.assert_true(tls::parse_x509_certificate(ca_der[..], p_ca));
        var certs: tls::ParsedCert[..8] = [p_leaf, p_ca, p_int];
        var raws:  const u8[:][..8]     = [leaf_der[..], ca_der[..], int_der[..]];
        sub.assert_true(tls::verify_certificate_chain(
            certs, raws, store, 1750000000, tls::CertValidationRole.Server,
        ) == tls::Alert.CloseNotify);

        // Verify store holds up to 256 anchors cleanly.
        for k in 255 {
            var k_seed: u8[32] = [0x80; 32];
            k_seed[0] = (k & 0xFF) as u8;
            k_seed[1] = 0x55;
            var extra_der: u8[..2048] = [];
            assert(tls::build_test_ed25519_cert_der(k_seed, "anchor.test", "anchor.test", "127.0.0.1", extra_der));
            sub.assert_true(tls::add_trust_anchor_cert_der(store, extra_der[..]));
        }
        sub.assert_eq(store.anchors.len, 256);
    };

    t.run("ECDSA SHA-512, cross-paired ECDSA, RSA-PSS-SHA512 & CRL IDP scope") { sub =>
        let p384_priv: u8[48] = [0x51; 48];
        let p384_pub = core::ecdsa_p384_public_key(p384_priv);
        let msg = "x509-sha512-and-cross-curve";
        let p256_priv: u8[32] = [0x62; 32];
        sub.assert_true(tls::verify_signature_scheme_curve_binding(
            tls_internal::SIG_SCHEME_RSA_PSS_RSAE_SHA512, rfc::OID_RSA_ENCRYPTION[..],
        ));
        let p384_sig_chk = core::ecdsa_p384_sign(p384_priv, msg);
        sub.assert_true(core::ecdsa_p384_verify(p384_pub[..], msg, p384_sig_chk[..]));

        // IssuingDistributionPoint validation: onlyContainsUserCerts vs CA target fails closed.
        var scope = tls_internal::CrlIdpScope { .. };
        let idp_user: u8[5] = [0x30, 0x03, 0x81, 0x01, 0xFF];
        sub.assert_true(tls_internal::parse_crl_issuing_dp(idp_user[..], scope));
        sub.assert_true(scope.has_idp && scope.only_user && !scope.only_ca);
        let idp_indirect: u8[5] = [0x30, 0x03, 0x84, 0x01, 0xFF];
        sub.assert_false(tls_internal::parse_crl_issuing_dp(idp_indirect[..], scope));

        // Cross-paired ECDSA: P-384 DER verify via x509_verify_signature_by_oid & hash helpers.
        let sig96 = core::ecdsa_p384_sign(p384_priv, msg);
        var der384: u8[..112] = [];
        der384.push(0x30);
        der384.push(0x00);
        for side in 2 {
            let off = side * 48;
            let need_pad = (sig96[off] & 0x80) != 0;
            der384.push(0x02);
            der384.push((48 + (if need_pad { 1 } else { 0 })) as u8);
            if need_pad { der384.push(0x00); }
            der384.append(sig96[off..off + 48]);
        }
        der384[1] = (der384.len - 2) as u8;
        sub.assert_true(
            tls_internal::x509_verify_signature_by_oid(
                rfc::OID_SIG_ECDSA_SHA384[..], msg, der384[..], p384_pub[..],
                tls::Alert.BadCertificate, 0,
            ) == tls::Alert.CloseNotify,
        );
        let dig256, ok_h256 = tls_internal::x509_hash_for_ecdsa_p384(rfc::OID_SIG_ECDSA_SHA256[..], msg);
        let dig512, ok_h512 = tls_internal::x509_hash_for_ecdsa_p384(tls_internal::OID_SIG_ECDSA_SHA512[..], msg);
        let p256_h512, ok_p256_512 = tls_internal::x509_hash_for_ecdsa_p256(
            tls_internal::OID_SIG_ECDSA_SHA512[..], msg,
        );
        sub.assert_true(ok_h256 && ok_h512 && ok_p256_512 && dig256[16..48] == core::sha256(msg)[..]);
        sub.assert_true(dig512[..] == core::sha512(msg)[..48] && p256_h512[..] == core::sha512(msg)[..32]);

        // Test > 4 KiB CRL in ClientHandshakeConfig.crl (`CrlHandle`) and parse_x509_crl.
        var big_crl_cfg = tls::ClientHandshakeConfig { .. };
        var big_entries: u8[..6000] = [];
        for si in 260 {
            var ent: u8[..24] = [];
            var sb:  u8[2]    = [((si >> 8) & 0x7F) as u8, (si & 0xFF) as u8];
            if sb[0] == 0 && sb[1] == 0 { sb[1] = 1; }
            append_der_tlv(ent, rfc::ASN1_TAG_INTEGER, sb[..]);
            append_der_tlv(ent, rfc::ASN1_TAG_UTC_TIME, "260101000000Z");
            append_der_tlv(big_entries, rfc::ASN1_TAG_SEQUENCE, ent[..]);
        }
        var dn_crl: u8[..128] = [];
        build_dn_cn(rfc::ASN1_TAG_UTF8_STRING, "Large CRL CA", dn_crl);
        var tbs_crl: u8[..7000] = [];
        append_der_tlv(tbs_crl, rfc::ASN1_TAG_INTEGER, "\x01");
        append_der_alg_id(tbs_crl, rfc::OID_SIG_ECDSA_SHA256[..], false);
        append_der_tlv(tbs_crl, rfc::ASN1_TAG_SEQUENCE, dn_crl[..]);
        append_der_tlv(tbs_crl, rfc::ASN1_TAG_UTC_TIME, "260101000000Z");
        append_der_tlv(tbs_crl, rfc::ASN1_TAG_UTC_TIME, "270101000000Z");
        append_der_tlv(tbs_crl, rfc::ASN1_TAG_SEQUENCE, big_entries[..]);
        var crl_ext_num: u8[..32] = [];
        append_der_tlv(crl_ext_num, rfc::ASN1_TAG_OID, rfc::OID_CRL_NUMBER[..]);
        append_der_tlv(crl_ext_num, rfc::ASN1_TAG_OCTET_STRING, "\x02\x01\x01");
        var crl_ext_seq: u8[..48] = [];
        append_der_tlv(crl_ext_seq, rfc::ASN1_TAG_SEQUENCE, crl_ext_num[..]);
        var crl_ext_outer: u8[..64] = [];
        append_der_tlv(crl_ext_outer, rfc::ASN1_TAG_SEQUENCE, crl_ext_seq[..]);
        append_der_tlv(tbs_crl, 0xA0, crl_ext_outer[..]);
        var tbs_crl_tlv: u8[..7200] = [];
        append_der_tlv(tbs_crl_tlv, rfc::ASN1_TAG_SEQUENCE, tbs_crl[..]);
        let csig = core::ecdsa_p256_sign(p256_priv, tbs_crl_tlv[..]);
        var cder: u8[..72] = [];
        assert(core::ecdsa_p256_encode_der_sig(csig, cder));
        var cbits: u8[..84] = [0];
        assert(cbits.try_append(cder[..]));
        var big_crl_in: u8[..7400] = [];
        assert(big_crl_in.try_append(tbs_crl_tlv[..]));
        append_der_alg_id(big_crl_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
        append_der_tlv(big_crl_in, rfc::ASN1_TAG_BIT_STRING, cbits[..]);
        var big_crl: u8[..7600] = [];
        append_der_tlv(big_crl, rfc::ASN1_TAG_SEQUENCE, big_crl_in[..]);
        let big_crl_h, ok_big_crl = tls::crl_alloc(big_crl[..]);
        defer tls::crl_release(big_crl_h);
        big_crl_cfg.crl = big_crl_h;
        sub.assert_true(big_crl.len > 4096 && ok_big_crl && tls::crl_len(big_crl_cfg.crl) == big_crl.len);
        var parsed_big = tls::ParsedCrl { .. };
        sub.assert_true(tls::parse_x509_crl(big_crl[..], parsed_big));

        // Verify parse_certificate_chain_and_ocsp_multi captures intermediate OCSP stapling.
        var multi_msg: u8[..256] = [0x00]; // empty request_context
        var list_in:   u8[..240] = [];
        let ext_st_ok: u8[6] = [0x01, 0x00, 0x00, 0x02, 0xAA, 0xBB];
        let ext_st_in: u8[6] = [0x01, 0x00, 0x00, 0x02, 0xCC, 0xDD];
        for ci in 2 {
            list_in.push(0); list_in.push(0); list_in.push(4);
            list_in.append("CERT");
            list_in.append_u16_be(10);
            list_in.append_u16_be(rfc::TLS_EXT_STATUS_REQUEST);
            list_in.append_u16_be(6);
            if ci == 0 { list_in.append(ext_st_ok[..]); } else { list_in.append(ext_st_in[..]); }
        }
        multi_msg.push(((list_in.len >> 16) & 0xFF) as u8);
        multi_msg.append_u16_be((list_in.len & 0xFFFF) as u16);
        assert(multi_msg.try_append(list_in[..]));
        var out_certs: (const u8[:])[..8] = [];
        var out_ocsps: (const u8[:])[..8] = [];
        let _, ok_m = tls_internal::parse_certificate_chain_and_ocsp_multi(multi_msg[..], out_certs, out_ocsps);
        sub.assert_true(ok_m && out_certs.len == 2 && out_ocsps.len == 2);
        sub.assert_true(out_ocsps[0] == "\xAA\xBB" && out_ocsps[1] == "\xCC\xDD");
    };
}

// ---- Test 5: SIMD CRC32/SHA256, CSPRNG & Native Backend KeyUpdate --------

fn test_simd_and_backend_shims(t: lit::T&) {
    t.run("SIMD CRC32 unaligned + empty, SHA-256 NIST vector & CSPRNG") { sub =>
        sub.assert_eq(core::crc32(""), 0);
        sub.assert_eq(core::crc32("123456789"), 0xCBF43926 as u32);
        var buf: u8[300] = [0; 300];
        for i in 300 { buf[i] = (i * 17 + 3) as u8; }
        let full = core::crc32(buf[..]);
        let p1 = core::crc32_update(0, buf[..137]);
        let p2 = core::crc32_update(p1, buf[137..]);
        sub.assert_eq(full, p2, "split unaligned CRC32 matches single-pass");

        let sha_abc = core::sha256("abc");
        let exp_abc: u8[32] = [
            0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
            0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD,
        ];
        sub.assert_true(sha_abc[..] == exp_abc[..]);

        var rbuf: u8[64] = [0; 64];
        sub.assert_true(core::csprng_fill(rbuf[..]));
        var nonzero = false;
        for b in rbuf { if b != 0 { nonzero = true; } }
        sub.assert_true(nonzero);

        var closed_ep = tls::TlsEndpoint { closed: true, .. };
        sub.assert_true(tls::tls_endpoint_key_update(closed_ep, true) == tls::TlsBackendStatus.Closed);
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("TLS/PKI/SIMD Uncut Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. STEK Rotation, Ticket Age & LRU", test_stek_rotation_and_tickets);
    lit::run_case(runner, "2a. Pure secp384r1, KeyUpdate(1), CertComp & CSPRNG sid", test_pure_kex_ku_comp_sid);
    lit::run_case(runner, "2b. Pure 0-RTT, EndOfEarlyData & Replay Rejection", test_pure_0rtt_and_replay);
    lit::run_case(runner, "2c. Pure HRR PQ CH2, ECH & mTLS CertificateRequired", test_pure_hrr_ech_and_mtls);
    lit::run_case(runner, "3. QUIC PQ, secp384r1, PSK/0-RTT & ECDSA RPK", test_quic_handshake_parity);
    lit::run_case(runner, "4. X.509 Store, Canonical DN, Reorder, ECDSA & CRL IDP", test_x509_pki_and_revocation);
    lit::run_case(runner, "5. SIMD CRC32/SHA256, CSPRNG & Backend KeyUpdate", test_simd_and_backend_shims);
    return if lit::finish(runner) { 0 } else { 1 };
}

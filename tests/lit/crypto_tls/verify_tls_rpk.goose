// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of RFC 7250 Raw Public Keys (CertificateType 2) over QUIC TLS 1.3.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: CHECK_TLS_RPK_CH_EE_OK

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

const ED25519_SPKI_PFX: const u8[12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn make_ed25519_spki(seed: const u8[32]&, out_spki: u8[44]&) {
    let pk = core::ed25519_public_key(seed);
    for i in 12 { out_spki[i] = ED25519_SPKI_PFX[i]; }
    for i in 32 { out_spki[12 + i] = pk[i]; }
}

fn find_ext(entries: const tls::ExtensionEntry[..64]&, ext_type: u16) -> const u8[:], bool {
    for &e in entries {
        if e.ext_type == ext_type {
            return e.data, true;
        }
    }
    return "", false;
}

fn append_ext(out: u8[>..]&, ext_type: u16, body: const u8[:]) {
    out.append_u16_be(ext_type);
    out.append_u16_be(body.len as u16);
    let _ = out.try_append(body);
}

fn build_synthetic_rpk_ch(
    include_srv_ext: bool,
    srv_ext_body:    const u8[:],
    include_cli_ext: bool,
    cli_ext_body:    const u8[:],
    dup_srv_ext:     bool,
    out_msg:         u8[..4096]&,
) {
    out_msg.clear();
    var pay: u8[>..] = [];
    pay.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
    for i in 32 { let _ = pay.try_push((i + 1) as u8); }
    let _ = pay.try_push(0);
    pay.append_u16_be(2);
    pay.append_u16_be(rfc::TLS_CIPHER_AES_128_GCM_SHA256);
    let _ = pay.try_push(1);
    let _ = pay.try_push(0);

    var ext: u8[>..] = [];
    let sv: u8[3] = [0x02, 0x03, 0x04];
    append_ext(ext, rfc::TLS_EXT_SUPPORTED_VERSIONS, sv[..]);
    let grps: u8[4] = [0x00, 0x02, 0x00, 0x1D];
    append_ext(ext, rfc::TLS_EXT_SUPPORTED_GROUPS, grps[..]);
    let sigs: u8[4] = [0x00, 0x02, 0x08, 0x07];
    append_ext(ext, rfc::TLS_EXT_SIGNATURE_ALGORITHMS, sigs[..]);
    let x_priv: u8[32] = [0x33; 32];
    let kp_pub = core::x25519_base_scalarmult(x_priv);
    var ks: u8[>..] = [];
    ks.append_u16_be(36);
    ks.append_u16_be(rfc::GROUP_X25519);
    ks.append_u16_be(32);
    let _ = ks.try_append(kp_pub[..]);
    append_ext(ext, rfc::TLS_EXT_KEY_SHARE, ks[..]);
    let alpn: u8[11] = [0x00, 0x09, 0x08, 'i', 'r', 'o', 'h', '/', 'p', '2', 'p'];
    append_ext(ext, rfc::TLS_EXT_ALPN, alpn[..]);
    let tp: u8[3] = [0x01, 0x01, 0x00];
    append_ext(ext, rfc::TLS_EXT_QUIC_TRANSPORT_PARAMETERS, tp[..]);
    if include_srv_ext {
        append_ext(ext, rfc::TLS_EXT_SERVER_CERTIFICATE_TYPE, srv_ext_body);
    }
    if dup_srv_ext {
        append_ext(ext, rfc::TLS_EXT_SERVER_CERTIFICATE_TYPE, srv_ext_body);
    }
    if include_cli_ext {
        append_ext(ext, rfc::TLS_EXT_CLIENT_CERTIFICATE_TYPE, cli_ext_body);
    }
    pay.append_u16_be(ext.len as u16);
    let _ = pay.try_append(ext[..]);
    let _ = tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, pay[..], out_msg);
}

fn test_client_sni_omission_and_rpk_ch() {
    var spki: u8[44] = [0; 44];
    let cli_seed: u8[32] = [0x12; 32];
    make_ed25519_spki(cli_seed, spki);
    var cfg = tls::ClientHandshakeConfig {
        client_priv_seed: cli_seed,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyAny,
        ..
    };
    assert(cfg.server_name.try_set("hidden.iroh.invalid"));
    assert(cfg.client_cert_der.try_set(spki[..]));

    var cli = tls::quic_tls_client_open_with_config(cfg, "\x08iroh/p2p", "\x01\x01\x00");
    assert(tls::quic_tls_client_start(cli) == tls::QuicTlsStatus.Ok);
    var ch: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Initial, ch) > 40);

    var sid:     u8[..32]                  = [];
    var entries: tls::ExtensionEntry[..64] = [];
    let _, ok_ch = tls_internal::decode_ch_server_preamble(ch[..], sid, entries);
    assert(ok_ch);
    let _, has_sni = find_ext(entries, rfc::TLS_EXT_SERVER_NAME);
    assert(!has_sni);
    let srv_ct, has_srv_ct = find_ext(entries, rfc::TLS_EXT_SERVER_CERTIFICATE_TYPE);
    assert(has_srv_ct && srv_ct.len == 2 && srv_ct[0] == 1);
    assert(srv_ct[1] == rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY);
    let cli_ct, has_cli_ct = find_ext(entries, rfc::TLS_EXT_CLIENT_CERTIFICATE_TYPE);
    assert(has_cli_ct && cli_ct.len == 2 && cli_ct[0] == 1);
    assert(cli_ct[1] == rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY);
    tls::quic_tls_client_close(cli);
}

fn test_server_ch_rpk_negative_cases() {
    var srv_spki: u8[44] = [0; 44];
    let srv_seed: u8[32] = [0x44; 32];
    make_ed25519_spki(srv_seed, srv_spki);

    let rpk_list:  u8[2] = [1, rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY];
    let x509_list: u8[2] = [1, rfc::TLS_CERT_TYPE_X509];
    let bad_empty: u8[1] = [0];

    // 1. Missing ext 20 -> UnsupportedCertificate
    var ch1: u8[..4096] = [];
    build_synthetic_rpk_ch(false, "", true, rpk_list[..], false, ch1);
    var s1 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x00", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        s1, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_server_provide_crypto(s1, tls::QuicTlsLevel.Initial, ch1[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(s1) == tls::Alert.UnsupportedCertificate);
    tls::quic_tls_server_close(s1);

    // 2. Client offers X509-only [0] -> UnsupportedCertificate
    var ch2: u8[..4096] = [];
    build_synthetic_rpk_ch(true, x509_list[..], true, rpk_list[..], false, ch2);
    var s2 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x00", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        s2, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_server_provide_crypto(s2, tls::QuicTlsLevel.Initial, ch2[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(s2) == tls::Alert.UnsupportedCertificate);
    tls::quic_tls_server_close(s2);

    // 3. Missing client_cert_type under RequireRawPublicKey -> UnsupportedCertificate
    var ch3: u8[..4096] = [];
    build_synthetic_rpk_ch(true, rpk_list[..], false, "", false, ch3);
    var s3 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x00", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        s3, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_server_provide_crypto(s3, tls::QuicTlsLevel.Initial, ch3[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(s3) == tls::Alert.UnsupportedCertificate);
    tls::quic_tls_server_close(s3);

    // 4. Zero-length list and duplicate extension -> DecodeError
    var ch4: u8[..4096] = [];
    build_synthetic_rpk_ch(true, bad_empty[..], true, rpk_list[..], false, ch4);
    var s4 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x00", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        s4, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_server_provide_crypto(s4, tls::QuicTlsLevel.Initial, ch4[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(s4) == tls::Alert.DecodeError);
    tls::quic_tls_server_close(s4);

    var ch5: u8[..4096] = [];
    build_synthetic_rpk_ch(true, rpk_list[..], true, rpk_list[..], true, ch5);
    var s5 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x00", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        s5, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_server_provide_crypto(s5, tls::QuicTlsLevel.Initial, ch5[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(s5) == tls::Alert.DecodeError);
    tls::quic_tls_server_close(s5);
}

fn test_client_ee_negative_cases() {
    var seed:     u8[32]     = [0x55; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "x509.test", "x509.test", "127.0.0.1", cert_der));
    var cert_pem: u8[>..] = [];
    var hdr_b:    u8[>..] = "-----BEGIN CERTIFICATE-----\n";
    let _ = cert_pem.try_append(hdr_b[..]);
    core::base64_encode(cert_der[..], cert_pem);
    let _ = cert_pem.try_append("\n-----END CERTIFICATE-----\n");

    var pkcs8_der: u8[>..] = [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    for i in 32 { pkcs8_der.push(seed[i]); }
    var key_pem: u8[>..] = [];
    let _ = key_pem.try_append("-----BEGIN PRIVATE KEY-----\n");
    core::base64_encode(pkcs8_der[..], key_pem);
    let _ = key_pem.try_append("\n-----END PRIVATE KEY-----\n");

    // RPK client against X.509 server rejecting client's RPK offer -> UnsupportedCertificate
    var cfg = tls::ClientHandshakeConfig {
        server_cert_type: tls::CertificateType.RawPublicKey,
        sni_mode:         tls::TlsSniMode.Omit,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyAny,
        ..
    };
    var cli = tls::quic_tls_client_open_with_config(cfg, "\x02h3", "\x01\x01\x00");
    var srv = tls::quic_tls_server_open("\x02h3", "\x01\x01\x00", false, cert_pem[..], key_pem[..]);
    assert(tls::quic_tls_client_start(cli) == tls::QuicTlsStatus.Ok);
    var ch: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Initial, ch) > 0);
    assert(tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Initial, ch[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(srv) == tls::Alert.UnsupportedCertificate);
    tls::quic_tls_server_close(srv);
    tls::quic_tls_client_close(cli);

    // Client expecting RawPublicKey receiving synthetic EE missing ext 20 -> UnsupportedCertificate
    var cli2 = tls::quic_tls_client_open_with_config(cfg, "\x02h3", "\x01\x01\x00");
    assert(tls::quic_tls_client_start(cli2) == tls::QuicTlsStatus.Ok);
    var ch2: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli2, tls::QuicTlsLevel.Initial, ch2) > 0);
    var sh_buf:   u8[>..]                   = [];
    var cli2_sid: u8[..32]                  = [];
    var cli2_ext: tls::ExtensionEntry[..64] = [];
    let _, ok_c2 = tls_internal::decode_ch_server_preamble(ch2[..], cli2_sid, cli2_ext);
    assert(ok_c2);
    let s_priv: u8[32] = [0x7A; 32];
    let kp_s_pub = core::x25519_base_scalarmult(s_priv);
    var sh_pay: u8[>..] = [];
    sh_pay.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
    for i in 32 { let _ = sh_pay.try_push((0x90 + i) as u8); }
    let _ = sh_pay.try_push(0);
    sh_pay.append_u16_be(rfc::TLS_CIPHER_AES_128_GCM_SHA256);
    let _ = sh_pay.try_push(0);
    var sh_ext: u8[>..] = [];
    let sv_s: u8[2] = [0x03, 0x04];
    append_ext(sh_ext, rfc::TLS_EXT_SUPPORTED_VERSIONS, sv_s[..]);
    var ks_s: u8[>..] = [];
    ks_s.append_u16_be(rfc::GROUP_X25519);
    ks_s.append_u16_be(32);
    let _ = ks_s.try_append(kp_s_pub[..]);
    append_ext(sh_ext, rfc::TLS_EXT_KEY_SHARE, ks_s[..]);
    sh_pay.append_u16_be(sh_ext.len as u16);
    let _ = sh_pay.try_append(sh_ext[..]);
    var sh_msg: u8[..1024] = [];
    assert(tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_SERVER_HELLO, sh_pay[..], sh_msg));
    let _ = sh_buf.try_append(sh_msg[..]);
    assert(tls::quic_tls_client_provide_crypto(cli2, tls::QuicTlsLevel.Initial, sh_buf[..]) == tls::QuicTlsStatus.Ok);

    // EE with ALPN + TP but omitting ext 20 -> UnsupportedCertificate
    var ee_ext: u8[>..] = [];
    let alpn_ee: u8[5] = [0x00, 0x03, 0x02, 'h', '3'];
    append_ext(ee_ext, rfc::TLS_EXT_ALPN, alpn_ee[..]);
    append_ext(ee_ext, rfc::TLS_EXT_QUIC_TRANSPORT_PARAMETERS, "\x01\x01\x00");
    var ee_pay: u8[>..] = [];
    ee_pay.append_u16_be(ee_ext.len as u16);
    let _ = ee_pay.try_append(ee_ext[..]);
    var ee_msg: u8[..1024] = [];
    assert(tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_ENCRYPTED_EXTENSIONS, ee_pay[..], ee_msg));
    assert(tls::quic_tls_client_provide_crypto(cli2, tls::QuicTlsLevel.Handshake, ee_msg[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_client_last_alert(cli2) == tls::Alert.UnsupportedCertificate);
    tls::quic_tls_client_close(cli2);

    // Same setup but EE carries ext 20 = [0x00] (X509 instead of RPK) -> UnsupportedCertificate
    var cli3 = tls::quic_tls_client_open_with_config(cfg, "\x02h3", "\x01\x01\x00");
    assert(tls::quic_tls_client_start(cli3) == tls::QuicTlsStatus.Ok);
    var ch3: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli3, tls::QuicTlsLevel.Initial, ch3) > 0);
    assert(tls::quic_tls_client_provide_crypto(cli3, tls::QuicTlsLevel.Initial, sh_buf[..]) == tls::QuicTlsStatus.Ok);
    let bad_ct: u8[1] = [rfc::TLS_CERT_TYPE_X509];
    append_ext(ee_ext, rfc::TLS_EXT_SERVER_CERTIFICATE_TYPE, bad_ct[..]);
    ee_pay.clear();
    ee_pay.append_u16_be(ee_ext.len as u16);
    let _ = ee_pay.try_append(ee_ext[..]);
    ee_msg.clear();
    assert(tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_ENCRYPTED_EXTENSIONS, ee_pay[..], ee_msg));
    assert(tls::quic_tls_client_provide_crypto(cli3, tls::QuicTlsLevel.Handshake, ee_msg[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_client_last_alert(cli3) == tls::Alert.UnsupportedCertificate);
    tls::quic_tls_client_close(cli3);
}

fn build_rpk_cert_msg(ctx: const u8[:], spki: const u8[:], second_spki: const u8[:], out: u8[..4096]&) {
    var payload: u8[..3000] = [];
    var b = core::builder_init();
    b.put_u8(ctx.len as u8);
    b.put_bytes(ctx);
    assert(b.start_u24_prefix());
    if spki.len > 0 {
        assert(b.start_u24_prefix());
        b.put_bytes(spki);
        assert(b.finish_u24_prefix());
        b.put_u16(0);
    }
    if second_spki.len > 0 {
        assert(b.start_u24_prefix());
        b.put_bytes(second_spki);
        assert(b.finish_u24_prefix());
        b.put_u16(0);
    }
    assert(b.finish_u24_prefix());
    assert(payload.try_set(b.buf[..]));
    assert(tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE, payload[..], out));
}

fn feed_chunked_srv_hs(srv: tls::QuicTlsServer&, data: const u8[:], chunk: i64) -> tls::QuicTlsStatus {
    var pos: i64 = 0;
    var last = tls::QuicTlsStatus.WantMore;
    while pos < data.len {
        let end = min(pos + chunk, data.len);
        last = tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Handshake, data[pos..end]);
        pos = end;
        if last == tls::QuicTlsStatus.AlertError { return last; }
    }
    return last;
}

fn feed_chunked_cli_hs(cli: tls::QuicTlsClient&, data: const u8[:], chunk: i64) -> tls::QuicTlsStatus {
    var pos: i64 = 0;
    var last = tls::QuicTlsStatus.WantMore;
    while pos < data.len {
        let end = min(pos + chunk, data.len);
        last = tls::quic_tls_client_provide_crypto(cli, tls::QuicTlsLevel.Handshake, data[pos..end]);
        pos = end;
        if last == tls::QuicTlsStatus.AlertError { return last; }
    }
    return last;
}

fn test_mutual_rpk_handshake_fragmented() {
    let srv_seed: u8[32] = [0x21; 32];
    let cli_seed: u8[32] = [0x57; 32];
    var srv_spki: u8[44] = [0; 44];
    var cli_spki: u8[44] = [0; 44];
    make_ed25519_spki(srv_seed, srv_spki);
    make_ed25519_spki(cli_seed, cli_spki);

    var cfg = tls::ClientHandshakeConfig {
        client_priv_seed: cli_seed,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    assert(cfg.client_cert_der.try_set(cli_spki[..]));
    assert(cfg.expected_peer_spki.try_set(srv_spki[..]));

    var cli = tls::quic_tls_client_open_with_config(cfg, "\x08iroh/p2p", "\x01\x01\x0A");
    var srv = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x0B", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));

    assert(tls::quic_tls_client_start(cli) == tls::QuicTlsStatus.Ok);
    var ch: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Initial, ch) > 0);
    assert(tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Initial, ch[..]) == tls::QuicTlsStatus.Ok);

    var sh:     u8[>..] = [];
    var srv_hs: u8[>..] = [];
    assert(tls::quic_tls_server_drain_crypto(srv, tls::QuicTlsLevel.Initial, sh) > 0);
    assert(tls::quic_tls_server_drain_crypto(srv, tls::QuicTlsLevel.Handshake, srv_hs) > 0);
    assert(tls::quic_tls_client_provide_crypto(cli, tls::QuicTlsLevel.Initial, sh[..]) == tls::QuicTlsStatus.Ok);
    assert(feed_chunked_cli_hs(cli, srv_hs[..], 23) == tls::QuicTlsStatus.Established);

    var cli_hs: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Handshake, cli_hs) > 100);
    assert(feed_chunked_srv_hs(srv, cli_hs[..], 23) == tls::QuicTlsStatus.Established);

    assert(tls::quic_tls_client_negotiated_alpn(cli)[..] == "iroh/p2p");
    assert(tls::quic_tls_server_negotiated_alpn(srv)[..] == "iroh/p2p");
    let got_srv_spki = tls::quic_tls_client_peer_spki(cli);
    let got_cli_spki = tls::quic_tls_server_peer_spki(srv);
    assert(got_srv_spki.len == 44 && core::ct_eq_bytes(got_srv_spki[..], srv_spki[..]));
    assert(got_cli_spki.len == 44 && core::ct_eq_bytes(got_cli_spki[..], cli_spki[..]));

    var c_hs = tls::QuicTlsSecrets { .. };
    var c_app = tls::QuicTlsSecrets { .. };
    var s_hs = tls::QuicTlsSecrets { .. };
    var s_app = tls::QuicTlsSecrets { .. };
    assert(tls::quic_tls_client_take_secrets(cli, c_hs));
    assert(tls::quic_tls_client_take_secrets(cli, c_app));
    assert(tls::quic_tls_server_take_secrets(srv, s_hs));
    assert(tls::quic_tls_server_take_secrets(srv, s_app));
    assert(c_app.level == tls::QuicTlsLevel.Application && s_app.level == tls::QuicTlsLevel.Application);
    assert(core::ct_eq_bytes(c_app.read_secret[..c_app.hash_len], s_app.write_secret[..s_app.hash_len]));
    assert(core::ct_eq_bytes(c_app.write_secret[..c_app.hash_len], s_app.read_secret[..s_app.hash_len]));
    tls::quic_tls_server_close(srv);
    tls::quic_tls_client_close(cli);
}

fn test_rpk_negative_mutual_auth_alerts() {
    let srv_seed:   u8[32] = [0x31; 32];
    let wrong_seed: u8[32] = [0x32; 32];
    let cli_seed:   u8[32] = [0x33; 32];
    var srv_spki:   u8[44] = [0; 44];
    var wrong_spki: u8[44] = [0; 44];
    var cli_spki:   u8[44] = [0; 44];
    make_ed25519_spki(srv_seed, srv_spki);
    make_ed25519_spki(wrong_seed, wrong_spki);
    make_ed25519_spki(cli_seed, cli_spki);

    // 1. Client expected_peer_spki mismatch -> BadCertificate before emitting client Cert/Finished
    var bad_cfg = tls::ClientHandshakeConfig {
        client_priv_seed: cli_seed,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    assert(bad_cfg.client_cert_der.try_set(cli_spki[..]));
    assert(bad_cfg.expected_peer_spki.try_set(wrong_spki[..]));
    var cli1 = tls::quic_tls_client_open_with_config(bad_cfg, "\x08iroh/p2p", "\x01\x01\x01");
    var srv1 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x02", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv1, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_client_start(cli1) == tls::QuicTlsStatus.Ok);
    var ch1: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli1, tls::QuicTlsLevel.Initial, ch1) > 0);
    assert(tls::quic_tls_server_provide_crypto(srv1, tls::QuicTlsLevel.Initial, ch1[..]) == tls::QuicTlsStatus.Ok);
    var sh1: u8[>..] = [];
    var hs1: u8[>..] = [];
    assert(tls::quic_tls_server_drain_crypto(srv1, tls::QuicTlsLevel.Initial, sh1) > 0);
    assert(tls::quic_tls_server_drain_crypto(srv1, tls::QuicTlsLevel.Handshake, hs1) > 0);
    assert(tls::quic_tls_client_provide_crypto(cli1, tls::QuicTlsLevel.Initial, sh1[..]) == tls::QuicTlsStatus.Ok);
    assert(tls::quic_tls_client_provide_crypto(cli1, tls::QuicTlsLevel.Handshake, hs1[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_client_last_alert(cli1) == tls::Alert.BadCertificate);
    var leak_hs: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli1, tls::QuicTlsLevel.Handshake, leak_hs) == 0);
    tls::quic_tls_server_close(srv1);
    tls::quic_tls_client_close(cli1);

    // 2. Empty client Certificate -> CertificateRequired
    var cfg_ok = bad_cfg;
    assert(cfg_ok.expected_peer_spki.try_set(srv_spki[..]));
    var cli2 = tls::quic_tls_client_open_with_config(cfg_ok, "\x08iroh/p2p", "\x01\x01\x01");
    var srv2 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x02", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv2, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_client_start(cli2) == tls::QuicTlsStatus.Ok);
    var ch2: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli2, tls::QuicTlsLevel.Initial, ch2) > 0);
    assert(tls::quic_tls_server_provide_crypto(srv2, tls::QuicTlsLevel.Initial, ch2[..]) == tls::QuicTlsStatus.Ok);
    var empty_cert: u8[..4096] = [];
    build_rpk_cert_msg("", "", "", empty_cert);
    assert(tls::quic_tls_server_provide_crypto(srv2, tls::QuicTlsLevel.Handshake, empty_cert[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(srv2) == tls::Alert.CertificateRequired);
    tls::quic_tls_server_close(srv2);

    // 3. 2 CertificateEntry items -> DecodeError
    var srv3 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x02", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv3, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_server_provide_crypto(srv3, tls::QuicTlsLevel.Initial, ch2[..]) == tls::QuicTlsStatus.Ok);
    var two_cert: u8[..4096] = [];
    build_rpk_cert_msg("", cli_spki[..], srv_spki[..], two_cert);
    assert(tls::quic_tls_server_provide_crypto(srv3, tls::QuicTlsLevel.Handshake, two_cert[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(srv3) == tls::Alert.DecodeError);
    tls::quic_tls_server_close(srv3);

    // 4. Non-Ed25519 SPKI -> UnsupportedCertificate
    var srv4 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x02", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv4, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_server_provide_crypto(srv4, tls::QuicTlsLevel.Initial, ch2[..]) == tls::QuicTlsStatus.Ok);
    var p256_spki: u8[44] = [0; 44];
    for i in 44 { p256_spki[i] = cli_spki[i]; }
    p256_spki[10] = 0x71;
    var bad_oid_cert: u8[..4096] = [];
    build_rpk_cert_msg("", p256_spki[..], "", bad_oid_cert);
    assert(tls::quic_tls_server_provide_crypto(srv4, tls::QuicTlsLevel.Handshake, bad_oid_cert[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(srv4) == tls::Alert.UnsupportedCertificate);
    tls::quic_tls_server_close(srv4);

    // 5. Corrupted client CertificateVerify signature -> DecryptError
    var srv5 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x02", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv5, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_server_provide_crypto(srv5, tls::QuicTlsLevel.Initial, ch2[..]) == tls::QuicTlsStatus.Ok);
    var sh5: u8[>..] = [];
    var hs5: u8[>..] = [];
    assert(tls::quic_tls_server_drain_crypto(srv5, tls::QuicTlsLevel.Initial, sh5) > 0);
    assert(tls::quic_tls_server_drain_crypto(srv5, tls::QuicTlsLevel.Handshake, hs5) > 0);
    assert(tls::quic_tls_client_provide_crypto(cli2, tls::QuicTlsLevel.Initial, sh5[..]) == tls::QuicTlsStatus.Ok);
    assert(tls::quic_tls_client_provide_crypto(cli2, tls::QuicTlsLevel.Handshake, hs5[..]) == tls::QuicTlsStatus.Established);
    var cli_hs5: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli2, tls::QuicTlsLevel.Handshake, cli_hs5) > 100);
    // Corrupt one byte of client CertificateVerify signature (after client Certificate msg)
    let cert_total = 4 + (((cli_hs5[1] as i64) << 16) | ((cli_hs5[2] as i64) << 8) | cli_hs5[3]);
    cli_hs5[cert_total + 10] ^= 0xFF;
    assert(tls::quic_tls_server_provide_crypto(srv5, tls::QuicTlsLevel.Handshake, cli_hs5[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(srv5) == tls::Alert.DecryptError);
    tls::quic_tls_server_close(srv5);
    tls::quic_tls_client_close(cli2);

    // 6. Wrong ALPN on RPK server -> NoApplicationProtocol
    var cli_bad_alpn = tls::quic_tls_client_open_with_config(cfg_ok, "\x05other", "\x01\x01\x01");
    var srv6 = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x02", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv6, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_client_start(cli_bad_alpn) == tls::QuicTlsStatus.Ok);
    var ch6: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli_bad_alpn, tls::QuicTlsLevel.Initial, ch6) > 0);
    assert(tls::quic_tls_server_provide_crypto(srv6, tls::QuicTlsLevel.Initial, ch6[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(srv6) == tls::Alert.NoApplicationProtocol);
    tls::quic_tls_server_close(srv6);
    tls::quic_tls_client_close(cli_bad_alpn);
}

fn build_rpk_cert_with_entry_ext(spki: const u8[:], ext_bytes: const u8[:], out: u8[..4096]&) {
    var b = core::builder_init();
    b.put_u8(0);
    assert(b.start_u24_prefix());
    assert(b.start_u24_prefix());
    b.put_bytes(spki);
    assert(b.finish_u24_prefix());
    b.put_u16(ext_bytes.len as u16);
    b.put_bytes(ext_bytes);
    assert(b.finish_u24_prefix());
    assert(tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE, b.buf[..], out));
}

fn build_ch_with_unsupported_cs(out_ch: u8[..4096]&) {
    let rpk_list: u8[2] = [0x01, rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY];
    build_synthetic_rpk_ch(true, rpk_list[..], true, rpk_list[..], false, out_ch);
    assert(out_ch.len > 43 && out_ch[41] == 0x13 && out_ch[42] == 0x01);
    out_ch[41] = 0x00;
    out_ch[42] = 0x2F;
}

fn test_rpk_audit_regressions() {
    let srv_seed: u8[32] = [0x91; 32];
    let cli_seed: u8[32] = [0x92; 32];
    var srv_spki: u8[44] = [0; 44];
    var cli_spki: u8[44] = [0; 44];
    make_ed25519_spki(srv_seed, srv_spki);
    make_ed25519_spki(cli_seed, cli_spki);

    // 1. Fail-closed: RPK with default VerifyTrustAndSan must be rejected at client open
    var bad_cfg = tls::ClientHandshakeConfig {
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        ..
    };
    assert(bad_cfg.expected_peer_spki.try_set(srv_spki[..]));
    let bad_cli = tls::quic_tls_client_open_with_config(bad_cfg, "\x08iroh/p2p", "\x01\x01\x01");
    assert(bad_cli.generation == 0);

    // 2. Non-empty CertificateEntry.extensions on RPK Certificate -> UnsupportedExtension
    var cfg_ok = tls::ClientHandshakeConfig {
        client_priv_seed: cli_seed,
        sni_mode:         tls::TlsSniMode.Omit,
        server_cert_type: tls::CertificateType.RawPublicKey,
        client_cert_type: tls::CertificateType.RawPublicKey,
        verify_mode:      tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
        ..
    };
    assert(cfg_ok.client_cert_der.try_set(cli_spki[..]));
    assert(cfg_ok.expected_peer_spki.try_set(srv_spki[..]));
    var cli = tls::quic_tls_client_open_with_config(cfg_ok, "\x08iroh/p2p", "\x01\x01\x01");
    var srv = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x02", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    assert(tls::quic_tls_client_start(cli) == tls::QuicTlsStatus.Ok);
    var ch: u8[>..] = [];
    assert(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Initial, ch) > 0);
    assert(tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Initial, ch[..]) == tls::QuicTlsStatus.Ok);
    var ext_cert: u8[..4096] = [];
    build_rpk_cert_with_entry_ext(cli_spki[..], "\x00\x14\x00\x01\x02", ext_cert);
    assert(tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Handshake, ext_cert[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(srv) == tls::Alert.UnsupportedExtension);
    tls::quic_tls_server_close(srv);
    tls::quic_tls_client_close(cli);

    // 3. Unsupported cipher suite -> HandshakeFailure (not DecodeError)
    var srv_cs = tls::quic_tls_server_open("\x08iroh/p2p", "\x01\x01\x02", true);
    assert(tls::quic_tls_server_set_credentials_rpk(
        srv_cs, srv_spki[..], srv_seed, tls::QuicClientAuthMode.RequireRawPublicKey,
    ));
    var bad_ch: u8[..4096] = [];
    build_ch_with_unsupported_cs(bad_ch);
    assert(tls::quic_tls_server_provide_crypto(srv_cs, tls::QuicTlsLevel.Initial, bad_ch[..]) == tls::QuicTlsStatus.AlertError);
    assert(tls::quic_tls_server_last_alert(srv_cs) == tls::Alert.HandshakeFailure);
    tls::quic_tls_server_close(srv_cs);
}

fn main() {
    test_client_sni_omission_and_rpk_ch();
    test_server_ch_rpk_negative_cases();
    test_client_ee_negative_cases();
    test_mutual_rpk_handshake_fragmented();
    test_rpk_negative_mutual_auth_alerts();
    test_rpk_audit_regressions();
    print("CHECK_TLS_RPK_CH_EE_OK\n");
}

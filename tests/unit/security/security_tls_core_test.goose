// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for tls_core security alerts:
//   Batch 1 (#392, #393, #395, #396, #401, #406, #411, #413, #416):
//   - #392 (tls/backend_pure_hs_internal.goose): handshake error wipes pq_priv/pq_pub/ephemeral/HS secrets before release.
//   - #393 (tls/pq_mlkem_internal.goose, session_wire_internal.goose, handshake_io_client_internal.goose):
//     mlkem768_keygen_checked and non-zero ek modulus checks fail closed.
//   - #395 (tls/backend_pure_hs_internal.goose): require_alpn_match client rejects EE omitting ALPN (0x0010).
//   - #396 (tls/handshake_io_server_internal.goose): require_alpn_match TCP server rejects CH omitting ALPN (0x0010).
//   - #401 (tls/backend_pure_internal.goose): wire_in plaintext wiped on read/drain/compact and up to cap on pool release.
//   - #406 (tls/backend_pure_internal.goose): fatal close_notify [0x02, 0x00] yields Error, not Closed.
//   - #411 (tls/handshake_io_server_internal.goose): pre_shared_key syntax/position validated when resumption disabled.
//   - #413 (tls/handshake_io_server_internal.goose): 48-byte SHA-384 PSK preserved in full helper and rejected by 32-byte helpers.
//   - #416 (tls/handshake_internal.goose): duplicate empty-nonce ("") tickets rejected by has_conflicting_ticket.
//   Batch 2A (#412, #414, #415, #417, #419):
//   - #412 (tls/quic_handshake.goose): validate_quic_post_hs_nst enforces 0xFFFFFFFF early_data, lifetime > 0, no forbidden exts.
//   - #414 (tls/ech_internal.goose): build_encoded_client_hello_inner zeroizes scratch buffers and fails closed.
//   - #415 (tls/ech.goose): seal_ech_inner validates config version, KEM ID, KDF ID, and allowed cipher suites.
//   - #417 (tls/quic_handshake.goose): IP-literal server_name omits CH SNI and sets SniOfferState.Omitted for EE check.
//   - #419 (tls/pq_ntt_internal.goose): ml_kem_j computes FIPS 203 J(z || ct) and wipes SHAKE256 state + callee stack.
//   Batch 2B (#420, #421, #422, #423):
//   - #420 (tls/record_internal.goose): prepared AES-GCM seal/decrypt dispatch enforces cipher suite key_len match.
//   - #421 (tls/record_internal.goose): record_seal_aes_gcm_prepared_into rejects empty handshake/alert control records.
//   - #422 (tls/io_stream.goose): TlsIoStream send/recv_slice cap to 0x7FFFFFFF without 31-bit bitmask wraparound.
//   - #423 (tls/backend_net_transport.goose): endpoint_transport send/recv_slice cap to 0x7FFFFFFF without wraparound.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.sha3;
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

struct TestCertBundle {
    seed:     u8[32]                = [0; 32],
    cert_der: u8[..2048]            = [],
    trust:    tls::TrustAnchorStore = tls::TrustAnchorStore { .. },
}

fn make_cert_bundle(seed_byte: u8, host: const u8[:]) -> TestCertBundle {
    var out = TestCertBundle { seed: [seed_byte; 32], .. };
    assert(tls::build_test_ed25519_cert_der(out.seed, host, host, "127.0.0.1", out.cert_der));
    assert(tls::add_trust_anchor_cert_der(out.trust, out.cert_der[..]));
    return out;
}

fn make_pure_server(
    bundle:             const TestCertBundle&,
    alpn:               const u8[:],
    require_alpn_match: bool,
) -> tls::TlsEndpoint {
    var cfg = tls::TlsBackendConfig {
        kind:                  tls::TlsBackendKind.PureGoose,
        is_server:             true,
        defer_sni_credentials: false,
        require_alpn_match:    require_alpn_match,
        priv_seed:             bundle.seed,
        ..
    };
    assert(cfg.cert_der.try_set(bundle.cert_der[..]));
    assert(cfg.alpn_wire.try_set(alpn));
    let ep, st = tls::tls_endpoint_open(cfg);
    assert(st == tls::TlsBackendStatus.Ok);
    return ep;
}

struct PureClientTestOpts {
    host:               const u8[:] = "edge.example.test",
    alpn:               const u8[:] = "",
    require_alpn_match: bool        = false,
    enable_pq_hybrid:   bool        = false,
}

fn make_pure_client(
    trust: const tls::TrustAnchorStore&,
    opts:  const PureClientTestOpts&,
) -> tls::TlsEndpoint {
    let th, ok_th = tls::trust_store_from(trust);
    assert(ok_th);
    defer tls::trust_store_release(th);
    var cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        is_server:              false,
        trust_store:            th,
        use_system_roots:       false,
        enable_session_tickets: false,
        require_alpn_match:     opts.require_alpn_match,
        enable_pq_hybrid:       opts.enable_pq_hybrid,
        ..
    };
    assert(cfg.server_name.try_set(opts.host));
    assert(cfg.alpn_wire.try_set(opts.alpn));
    let ep, st = tls::tls_endpoint_open(cfg);
    assert(st == tls::TlsBackendStatus.Ok);
    return ep;
}

fn drain_to_peer(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) -> bool {
    var buf: u8[32768] = [0; 32768];
    loop {
        let n, st = tls::tls_endpoint_drain_wire(src, buf[..]);
        guard st == tls::TlsBackendStatus.Ok else { return false; }
        if n == 0 { return true; }
        let fed, fst = tls::tls_endpoint_feed_wire(dst, buf[..n]);
        guard fst == tls::TlsBackendStatus.Ok && fed == n else { return false; }
    }
    return true;
}

fn pump_pure_handshake(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&) -> bool {
    for _ in 32 {
        let cst = tls::tls_endpoint_step_handshake(cli);
        guard cst == tls::TlsBackendStatus.Ok ||
            cst == tls::TlsBackendStatus.WantRead ||
            cst == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        guard drain_to_peer(cli, srv) else { return false; }
        let sst = tls::tls_endpoint_step_handshake(srv);
        guard sst == tls::TlsBackendStatus.Ok ||
            sst == tls::TlsBackendStatus.WantRead ||
            sst == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        guard drain_to_peer(srv, cli) else { return false; }
        if cli.established && srv.established { return true; }
    }
    return false;
}

// Serializes a minimal TLS 1.3 ClientHello handshake message with configurable cipher suite and extensions.
//
// Example:
//   suite = 0x1302, extra_ext = [...]
//   returns: framed ClientHello in out_msg
fn build_custom_ch_msg(
    suite:     u16,
    sni:       const u8[:],
    alpn:      const u8[:],
    extra_ext: const u8[:],
    out_msg:   u8[..4096]&,
) {
    out_msg.clear();
    var pay: u8[..4096] = [];
    let rand_b: u8[32] = [0x21; 32];
    let pub_b:  u8[32] = [0x31; 32];
    pay.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
    pay.append(rand_b[..]);
    pay.push(0);
    pay.append_u16_be(2);
    pay.append_u16_be(suite);
    pay.push(1);
    pay.push(0);

    var ext: u8[..4096] = [];
    tls_internal::encode_ch_core_extensions(ext, false);
    tls_internal::encode_ch_key_share_entries(ext, pub_b, false, "", "");
    if sni.len > 0 {
        ext.append_u16_be(rfc::TLS_EXT_SERVER_NAME);
        let sni_len = (sni.len + 3) as u16;
        ext.append_u16_be(sni_len + 2);
        ext.append_u16_be(sni_len);
        ext.push(0);
        ext.append_u16_be(sni.len as u16);
        ext.append(sni);
    }
    if alpn.len > 0 { tls_internal::encode_alpn_extension_from_csv(ext, alpn); }
    let _ = ext.try_append(extra_ext);
    pay.append_u16_be(ext.len as u16);
    let _ = pay.try_append(ext[..]);
    assert(tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, pay[..], out_msg));
}

fn test_alert_392_hs_error_wipes_secrets(t: lit::T&) {
    let srv_b = make_cert_bundle(0x41, "edge.example.test");
    let bad_trust_b = make_cert_bundle(0x42, "other.example.test");
    var srv = make_pure_server(srv_b, "h2", false);
    defer tls::tls_endpoint_close(srv);

    let opts = PureClientTestOpts {
        host:             "edge.example.test",
        alpn:             "h2",
        enable_pq_hybrid: true,
        ..
    };
    var cli = make_pure_client(bad_trust_b.trust, opts);
    defer tls::tls_endpoint_close(cli);

    t.require_true(
        tls::tls_endpoint_step_handshake(cli) == tls::TlsBackendStatus.WantRead,
        "client emits CH",
    );
    let cli_i = cli.pure_slot as i64;
    let hs_i = tls_internal::g_pure_tls_slots[cli_i].value.hs_scratch_idx as i64;
    let ext_i = tls_internal::g_pure_tls_hs_pool[hs_i].value.ext_idx as i64;
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_hs_ext_pool[ext_i].pq_priv[..]),
        0,
        "pq_priv populated before error",
    );
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_slots[cli_i].value.eph_priv[..]),
        0,
        "eph_priv populated before error",
    );

    t.require_true(drain_to_peer(cli, srv), "feed CH to server");
    let _ = tls::tls_endpoint_step_handshake(srv);
    t.require_true(drain_to_peer(srv, cli), "feed SH..Fin to client");

    let fail_st = tls::tls_endpoint_step_handshake(cli);
    t.assert_true(fail_st == tls::TlsBackendStatus.VerifyError, "untrusted cert triggers VerifyError");
    t.assert_eq(tls_internal::g_pure_tls_slots[cli_i].value.hs_scratch_idx, -1, "hs_scratch released");
    t.assert_true(
        tls_internal::g_pure_tls_hs_pool[hs_i].molt.phase != core::MoltPhase.Live,
        "hs slot returned",
    );
    t.assert_false(tls_internal::g_pure_tls_hs_ext_pool[ext_i].in_use, "ext slot returned");
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_hs_ext_pool[ext_i].pq_priv[..]),
        1,
        "pq_priv zeroized on handshake error",
    );
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_hs_ext_pool[ext_i].pq_pub[..]),
        1,
        "pq_pub zeroized on handshake error",
    );
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_slots[cli_i].value.eph_priv[..]),
        1,
        "eph_priv zeroized on handshake error",
    );
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_slots[cli_i].value.hs_tx_key[..]),
        1,
        "hs_tx_key zeroized on handshake error",
    );
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_slots[cli_i].value.hs_rx_key[..]),
        1,
        "hs_rx_key zeroized on handshake error",
    );
}

fn test_alert_393_mlkem768_keygen_checked(t: lit::T&) {
    let d_seed: u8[32] = [0x11; 32];
    let z_seed: u8[32] = [0x22; 32];
    let ek, dk, ok_kg = tls_internal::mlkem768_keygen_checked(d_seed, z_seed);
    t.require_true(ok_kg, "mlkem768_keygen_checked passes PCT");
    t.assert_true(tls_internal::verify_ek768_poly_modulus(ek[..]), "valid ek passes modulus check");
    t.assert_eq(core::ct_is_zero_bit(dk[..]), 0, "dk non-zero");

    let zero_ek768:  u8[1184] = [0; 1184];
    let zero_ek1024: u8[1568] = [0; 1568];
    t.assert_false(
        tls_internal::verify_ek768_poly_modulus(zero_ek768[..]),
        "all-zero ML-KEM-768 ek must be rejected",
    );
    t.assert_false(
        tls_internal::verify_ek1024_poly_modulus(zero_ek1024[..]),
        "all-zero ML-KEM-1024 ek must be rejected",
    );

    var rand_b:  u8[32]   = [0; 32];
    var x_priv:  u8[32]   = [0; 32];
    var x_pub:   u8[32]   = [0; 32];
    var pq_priv: u8[2400] = [0; 2400];
    var pq_pub:  u8[1184] = [0; 1184];
    t.require_true(
        tls_internal::generate_client_handshake_keys(true, rand_b, x_priv, x_pub, pq_priv, pq_pub),
        "generate_client_handshake_keys succeeds",
    );
    t.assert_true(
        tls_internal::verify_ek768_poly_modulus(pq_pub[..]),
        "generated pq_pub passes non-zero ek validation",
    );
}

fn test_alert_395_client_rejects_omitted_ee_alpn(t: lit::T&) {
    let srv_b = make_cert_bundle(0x43, "edge.example.test");
    var srv = make_pure_server(srv_b, "", false);
    defer tls::tls_endpoint_close(srv);

    let opts = PureClientTestOpts {
        host:               "edge.example.test",
        alpn:               "h2",
        require_alpn_match: true,
        ..
    };
    var cli = make_pure_client(srv_b.trust, opts);
    defer tls::tls_endpoint_close(cli);

    t.require_true(tls::tls_endpoint_step_handshake(cli) == tls::TlsBackendStatus.WantRead);
    t.require_true(drain_to_peer(cli, srv));
    let _ = tls::tls_endpoint_step_handshake(srv);
    t.require_true(drain_to_peer(srv, cli));

    let cst = tls::tls_endpoint_step_handshake(cli);
    t.assert_true(
        cst == tls::TlsBackendStatus.HandshakeError,
        "require_alpn_match client rejects EE omitting ALPN",
    );
    var alert_out: u8[128] = [0; 128];
    let al_n, al_st = tls::tls_endpoint_drain_wire(cli, alert_out[..]);
    t.assert_true(al_st == tls::TlsBackendStatus.Ok && al_n > 0, "client queued fatal alert record");
}

fn test_alert_396_server_rejects_omitted_ch_alpn(t: lit::T&) {
    let srv_b = make_cert_bundle(0x44, "edge.example.test");
    var srv_non_empty = make_pure_server(srv_b, "h2,http/1.1", true);
    defer tls::tls_endpoint_close(srv_non_empty);
    var srv_empty = make_pure_server(srv_b, "", true);
    defer tls::tls_endpoint_close(srv_empty);

    let cli_opts = PureClientTestOpts { host: "edge.example.test", alpn: "", .. };
    var cli1 = make_pure_client(srv_b.trust, cli_opts);
    defer tls::tls_endpoint_close(cli1);
    t.require_true(tls::tls_endpoint_step_handshake(cli1) == tls::TlsBackendStatus.WantRead);
    t.require_true(drain_to_peer(cli1, srv_non_empty));
    t.assert_true(
        tls::tls_endpoint_step_handshake(srv_non_empty) == tls::TlsBackendStatus.HandshakeError,
        "TCP server with ALPN CSV rejects ClientHello omitting ALPN",
    );
    var al: u8[64] = [0; 64];
    let al_n, _ = tls::tls_endpoint_drain_wire(srv_non_empty, al[..]);
    t.assert_eq(al_n, 7, "fatal alert record length 7");
    t.assert_true(
        al[0] == rfc::TLS_CONTENT_ALERT && al[5] == 2 && al[6] == rfc::TLS_ALERT_NO_APPLICATION_PROTOCOL,
        "server sends fatal no_application_protocol (120)",
    );

    var cli2 = make_pure_client(srv_b.trust, cli_opts);
    defer tls::tls_endpoint_close(cli2);
    t.require_true(tls::tls_endpoint_step_handshake(cli2) == tls::TlsBackendStatus.WantRead);
    t.require_true(drain_to_peer(cli2, srv_empty));
    t.assert_true(
        tls::tls_endpoint_step_handshake(srv_empty) == tls::TlsBackendStatus.HandshakeError,
        "TCP server with empty ALPN CSV and require_alpn_match also rejects omitted ALPN",
    );
}

fn check_pooled_wire_in_zeroed(t: lit::T&, io_i: i64, label: const u8[:]) {
    let io .= tls_internal::g_pure_tls_io_pool[io_i];
    t.assert_false(io.in_use, label);
    t.assert_eq(io.wire_in.len, 0, "pooled wire_in length is 0");
    t.assert_eq(io.wire_out.len, 0, "pooled wire_out length is 0");
}

fn test_alert_401_wire_in_zeroized(t: lit::T&) {
    let srv_b = make_cert_bundle(0x45, "edge.example.test");
    var srv = make_pure_server(srv_b, "h2", true);
    defer tls::tls_endpoint_close(srv);
    let cli_opts = PureClientTestOpts { host: "edge.example.test", alpn: "h2", .. };
    var cli = make_pure_client(srv_b.trust, cli_opts);
    defer tls::tls_endpoint_close(cli);
    t.require_true(pump_pure_handshake(cli, srv), "handshake establishes");

    let secret_msg = "TOP_SECRET_401_APP_DATA_MUST_NOT_LINGER_IN_POOLED_WIRE_IN_BUFFER_AFTER_READ_AND_DRAIN";
    let wn, wst = tls::tls_endpoint_write_app(cli, secret_msg);
    t.require_true(wst == tls::TlsBackendStatus.Ok && wn == secret_msg.len);
    t.require_true(drain_to_peer(cli, srv));

    let srv_slot_i = srv.pure_slot as i64;
    let io_i = tls_internal::g_pure_tls_slots[srv_slot_i].value.io_buf_idx as i64;
    t.require_true(io_i >= 0, "server allocated IO buf");

    var part1: u8[16] = [0; 16];
    let r1, rs1 = tls::tls_endpoint_read_app(srv, part1[..]);
    t.require_true(rs1 == tls::TlsBackendStatus.Ok && r1 == 16);
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_io_pool[io_i].wire_in[5..21]),
        1,
        "inplace read zeroizes consumed plaintext bytes",
    );

    let r1b, rs1b = tls::tls_endpoint_read_app(srv, part1[..]);
    t.require_true(rs1b == tls::TlsBackendStatus.Ok && r1b == 16);
    t.assert_eq(
        core::ct_is_zero_bit(tls_internal::g_pure_tls_io_pool[io_i].wire_in[21..37]),
        1,
        "staged drain zeroizes consumed plaintext bytes",
    );

    var part2: u8[128] = [0; 128];
    let r2, rs2 = tls::tls_endpoint_read_app(srv, part2[..]);
    t.require_true(rs2 == tls::TlsBackendStatus.Ok && r1 + r1b + r2 == secret_msg.len);
    check_pooled_wire_in_zeroed(t, io_i, "IO buf returned after full staged drain");

    // Mid-stream close with unread staged plaintext in wire_in must also zeroize and release.
    let wn2, wst2 = tls::tls_endpoint_write_app(cli, secret_msg);
    t.require_true(wst2 == tls::TlsBackendStatus.Ok && wn2 == secret_msg.len);
    t.require_true(drain_to_peer(cli, srv));
    let io_i2 = tls_internal::g_pure_tls_slots[srv_slot_i].value.io_buf_idx as i64;
    let r3, rs3 = tls::tls_endpoint_read_app(srv, part1[..]);
    t.require_true(rs3 == tls::TlsBackendStatus.Ok && r3 == 16);
    tls::tls_endpoint_close(srv);
    check_pooled_wire_in_zeroed(t, io_i2, "IO buf returned after mid-stream close");
}

fn test_alert_406_fatal_close_notify(t: lit::T&) {
    let fatal_al: u8[2] = [0x02, 0x00];
    let lvl, code, is_fatal, ok_p = tls::parse_alert_message(fatal_al[..]);
    t.assert_true(ok_p && lvl == 2 && code == tls::Alert.CloseNotify && is_fatal, "fatal close_notify parsed");

    let srv_b = make_cert_bundle(0x46, "edge.example.test");
    var srv = make_pure_server(srv_b, "h2", true);
    defer tls::tls_endpoint_close(srv);
    let cli_opts = PureClientTestOpts { host: "edge.example.test", alpn: "h2", .. };
    var cli = make_pure_client(srv_b.trust, cli_opts);
    defer tls::tls_endpoint_close(cli);
    t.require_true(pump_pure_handshake(cli, srv), "handshake establishes");

    let cli_slot_i = cli.pure_slot as i64;
    let cs_i = tls_internal::g_pure_tls_slots[cli_slot_i].value.cipher_slot as i64;
    t.require_true(cs_i >= 0 && cs_i < tls::g_tls_cipher_slots.len);
    let cs .= tls::g_tls_cipher_slots[cs_i].value;
    let klen = cs.key_len as i64;
    var sealed: u8[64] = [0; 64];
    let slen, _, ok_s = tls_internal::record_seal_prepared_into(
        cs.cipher_suite,
        cs.tx_key[..klen],
        cs.tx_aes_key,
        cs.tx_iv,
        cs.tx_seq,
        rfc::TLS_CONTENT_ALERT,
        fatal_al[..],
        sealed[..],
    );
    t.require_true(ok_s && slen > 0);
    let fed, fst = tls::tls_endpoint_feed_wire(srv, sealed[..slen]);
    t.require_true(fst == tls::TlsBackendStatus.Ok && fed == slen);

    var app_buf: u8[64] = [0; 64];
    let rn, rst = tls::tls_endpoint_read_app(srv, app_buf[..]);
    t.assert_eq(rn, 0, "no app bytes returned on fatal close_notify");
    t.assert_true(rst == tls::TlsBackendStatus.Error, "fatal close_notify [0x02, 0x00] maps to Error");

    // Warning close_notify [0x01, 0x00] via shutdown maps to Closed.
    var srv2 = make_pure_server(srv_b, "h2", true);
    defer tls::tls_endpoint_close(srv2);
    var cli2 = make_pure_client(srv_b.trust, cli_opts);
    defer tls::tls_endpoint_close(cli2);
    t.require_true(pump_pure_handshake(cli2, srv2));
    t.require_true(tls::tls_endpoint_shutdown(cli2) == tls::TlsBackendStatus.Ok);
    t.require_true(drain_to_peer(cli2, srv2));
    let rn2, rst2 = tls::tls_endpoint_read_app(srv2, app_buf[..]);
    t.assert_true(rn2 == 0 && rst2 == tls::TlsBackendStatus.Closed, "warning close_notify maps to Closed");
}

fn append_dummy_quic_tp(ext: u8[..512]&) {
    ext.append_u16_be(rfc::TLS_EXT_QUIC_TRANSPORT_PARAMETERS);
    ext.append_u16_be(2);
    ext.append_u16_be(0x0000);
}

fn test_alert_411_psk_checked_when_disabled(t: lit::T&) {
    let fake_tkt: u8[16] = [0x5A; 16];
    // 1. Non-final pre_shared_key (trailing supported_versions extension after PSK).
    var non_final_ext: u8[..512] = [];
    tls_internal::encode_psk_client_extensions(non_final_ext, fake_tkt[..], 0, 32);
    non_final_ext.append_u16_be(0x0015);
    non_final_ext.append_u16_be(2);
    non_final_ext.append_u16_be(0x0000);
    var ch_non_final: u8[..4096] = [];
    build_custom_ch_msg(rfc::TLS_CIPHER_AES_128_GCM_SHA256, "edge.example.test", "", non_final_ext[..], ch_non_final);

    var out = tls_internal::ServerClientHelloChoice { .. };
    let dis_opts = tls_internal::ServerChParseOpts {
        hrr_mode:   tls_internal::ServerHrrMode.Reject,
        psk_policy: tls_internal::ServerPskPolicy.DisableResumption,
        ..
    };
    let ok_nf = tls_internal::parse_server_client_hello(ch_non_final[..], dis_opts, out);
    t.assert_false(ok_nf, "non-final PSK rejected when DisableResumption");
    t.assert_true(out.failure_alert == tls::Alert.IllegalParameter, "non-final PSK sets IllegalParameter");

    // 2. Missing psk_key_exchange_modes with pre_shared_key on QUIC DisableResumption.
    var no_modes_ext: u8[..512] = [];
    append_dummy_quic_tp(no_modes_ext);
    no_modes_ext.append_u16_be(rfc::TLS_EXT_PRE_SHARED_KEY);
    no_modes_ext.append_u16_be(59);
    no_modes_ext.append_u16_be(22);
    no_modes_ext.append_u16_be(16);
    no_modes_ext.append(fake_tkt[..]);
    no_modes_ext.append_u32_be(0);
    no_modes_ext.append_u16_be(33);
    no_modes_ext.push(32);
    for _ in 32 { no_modes_ext.push(0x11); }
    var ch_no_modes: u8[..4096] = [];
    build_custom_ch_msg(rfc::TLS_CIPHER_AES_128_GCM_SHA256, "edge.example.test", "h3", no_modes_ext[..], ch_no_modes);
    let quic_dis_opts = tls_internal::ServerChParseOpts {
        server_alpn_csv: "h3",
        hrr_mode:        tls_internal::ServerHrrMode.Reject,
        psk_policy:      tls_internal::ServerPskPolicy.DisableResumption,
        alpn_policy:     tls_internal::ServerAlpnPolicy.RequireMatch,
        quic_mode:       tls::QuicExtensionMode.Quic,
        ..
    };
    let ok_nm = tls_internal::parse_server_client_hello(ch_no_modes[..], quic_dis_opts, out);
    t.assert_false(ok_nm, "QUIC CH missing psk_key_exchange_modes rejected");
    t.assert_true(out.failure_alert == tls::Alert.IllegalParameter, "missing modes sets IllegalParameter");

    // 3. Malformed OfferedPsks (truncated binder length = 15) rejected when DisableResumption.
    var bad_psk_ext: u8[..512] = [];
    bad_psk_ext.append_u16_be(rfc::TLS_EXT_PSK_KEY_EXCHANGE_MODES);
    bad_psk_ext.append_u16_be(2);
    bad_psk_ext.push(1);
    bad_psk_ext.push(1);
    bad_psk_ext.append_u16_be(rfc::TLS_EXT_PRE_SHARED_KEY);
    bad_psk_ext.append_u16_be(42);
    bad_psk_ext.append_u16_be(22);
    bad_psk_ext.append_u16_be(16);
    bad_psk_ext.append(fake_tkt[..]);
    bad_psk_ext.append_u32_be(0);
    bad_psk_ext.append_u16_be(16);
    bad_psk_ext.push(15);
    for _ in 15 { bad_psk_ext.push(0x22); }
    var ch_bad_psk: u8[..4096] = [];
    build_custom_ch_msg(rfc::TLS_CIPHER_AES_128_GCM_SHA256, "edge.example.test", "", bad_psk_ext[..], ch_bad_psk);
    let ok_bp = tls_internal::parse_server_client_hello(ch_bad_psk[..], dis_opts, out);
    t.assert_false(ok_bp, "malformed OfferedPsks rejected when DisableResumption");
    t.assert_true(out.failure_alert == tls::Alert.IllegalParameter, "malformed OfferedPsks sets IllegalParameter");

    // 4. Well-formed final PSK + modes succeeds with psk_resumed = false under DisableResumption.
    var good_ext: u8[..512] = [];
    tls_internal::encode_psk_client_extensions(good_ext, fake_tkt[..], 0, 32);
    var ch_good: u8[..4096] = [];
    build_custom_ch_msg(rfc::TLS_CIPHER_AES_128_GCM_SHA256, "edge.example.test", "", good_ext[..], ch_good);
    let ok_good = tls_internal::parse_server_client_hello(ch_good[..], dis_opts, out);
    t.assert_true(ok_good && !out.psk_resumed, "well-formed PSK ignored cleanly when DisableResumption");
}

fn test_alert_413_sha384_48byte_psk(t: lit::T&) {
    var psk48: u8[48] = [0; 48];
    for i in 48 { psk48[i] = (0xA0 + i) as u8; }

    var ticket:   u8[..128] = [];
    var lifetime: u32       = 0;
    t.require_true(
        tls_internal::seal_pure_server_stateless_ticket(
            psk48[..], rfc::TLS_CIPHER_AES_256_GCM_SHA384, "edge.example.test", false, 0, 0, ticket, lifetime,
        ),
        "seal SHA-384 stateless ticket",
    );

    var psk_ext: u8[..512] = [];
    tls_internal::encode_psk_client_extensions(psk_ext, ticket[..], 0, 48);
    var ch_msg: u8[..4096] = [];
    build_custom_ch_msg(rfc::TLS_CIPHER_AES_256_GCM_SHA384, "edge.example.test", "h2", psk_ext[..], ch_msg);

    var ks_early, ok_ke = tls_internal::ks_init(rfc::TLS_CIPHER_AES_256_GCM_SHA384);
    t.require_true(ok_ke && tls_internal::ks_init_early_secret(ks_early, psk48[..]));
    let trunc_ch, ok_tr = tls_internal::truncate_client_hello_for_binder(ch_msg[..], 49);
    t.require_true(ok_tr);
    var binder48: u8[..48] = [];
    t.require_true(
        tls_internal::compute_tls13_psk_binder_for_hash(
            tls_internal::HASH_SHA384, ks_early.binder_key[..48], trunc_ch, binder48,
        ) && binder48.len == 48,
        "compute 48-byte SHA-384 binder",
    );
    let b_start = ch_msg.len - 48;
    core::ct_copy_bytes(ch_msg[b_start..ch_msg.len], binder48[..]);

    var sid:     u8[..32]  = [];
    var cpub:    u8[32]    = [0; 32];
    var alpn:    u8[..32]  = [];
    var sni:     u8[..255] = [];
    var cs:      u16       = 0;
    var resumed: bool      = false;
    var out_psk: u8[..48]  = [];
    var sel_id:  u16       = 0;
    t.require_true(
        tls_internal::parse_client_hello_for_server_full(
            ch_msg[..], "h2", 0, sid, cpub, alpn, sni, cs, resumed, out_psk, sel_id,
        ),
        "full helper accepts SHA-384 resumption",
    );
    t.assert_eq(cs, rfc::TLS_CIPHER_AES_256_GCM_SHA384, "cipher suite 0x1302 preserved");
    t.assert_true(resumed && out_psk.len == 48, "48-byte PSK preserved");
    t.assert_true(core::ct_eq_bytes(out_psk[..], psk48[..]), "all 48 PSK bytes match");

    var psk32: u8[32] = [0xFF; 32];
    var res_sni = true;
    t.assert_false(
        tls_internal::parse_client_hello_for_server_sni(
            ch_msg[..], "h2", sid, cpub, alpn, sni, res_sni, psk32,
        ),
        "32-byte sni helper fails closed on 48-byte SHA-384 PSK",
    );
    t.assert_false(res_sni, "sni helper clears out_psk_resumed");
    t.assert_eq(core::ct_is_zero_bit(psk32[..]), 1, "sni helper zeroizes out_psk_secret");

    var psk32_b: u8[32] = [0xFF; 32];
    var res_srv = true;
    t.assert_false(
        tls_internal::parse_client_hello_for_server(
            ch_msg[..], "h2", sid, cpub, alpn, res_srv, psk32_b,
        ),
        "32-byte server helper fails closed on 48-byte SHA-384 PSK",
    );
    t.assert_false(res_srv, "server helper clears out_psk_resumed");
    t.assert_eq(core::ct_is_zero_bit(psk32_b[..]), 1, "server helper zeroizes out_psk_secret");
}

fn test_alert_416_empty_nonce_ticket_conflict(t: lit::T&) {
    var cache = tls::SessionTicketCache { .. };

    var t1 = tls::NewSessionTicketMsg { ticket_lifetime: 3600, ticket_age_add: 10, .. };
    t1.ticket.append([0xA1, 0xB2, 0xC3]);
    t.assert_false(tls_internal::has_conflicting_ticket(cache, t1), "first empty-nonce ticket accepted");
    t.require_true(tls::cache_session_ticket(cache, t1), "cache first empty-nonce ticket");

    var t2 = tls::NewSessionTicketMsg { ticket_lifetime: 3600, ticket_age_add: 20, .. };
    t2.ticket.append([0xD4, 0xE5, 0xF6]);
    t.assert_true(
        tls_internal::has_conflicting_ticket(cache, t2),
        "duplicate empty ticket_nonce detected as conflicting",
    );
    t.assert_false(tls::cache_session_ticket(cache, t2), "second empty-nonce ticket rejected");
    t.assert_eq(cache.tickets.len, 1, "cache retains single entry");

    var t3 = tls::NewSessionTicketMsg { ticket_lifetime: 3600, ticket_age_add: 30, .. };
    t3.ticket_nonce.push(0x01);
    t3.ticket.append([0x77, 0x88, 0x99]);
    t.assert_true(tls::cache_session_ticket(cache, t3), "distinct non-empty nonce caches");
    t.assert_eq(cache.tickets.len, 2, "cache grows to 2 entries");
}

fn build_quic_nst_body(lifetime: u32, ext_bytes: const u8[:]) -> u8[..256] {
    var out: u8[..256] = [];
    out.append_u32_be(lifetime);
    out.append_u32_be(0x11223344);
    out.push(4);
    out.append([0x01, 0x02, 0x03, 0x04]);
    out.append_u16_be(4);
    out.append([0xAA, 0xBB, 0xCC, 0xDD]);
    out.append_u16_be(ext_bytes.len as u16);
    assert(out.try_append(ext_bytes));
    return out;
}

fn test_alert_412_quic_nst_validation(t: lit::T&) {
    let ed_ok:       u8[8] = [0x00, 0x2A, 0x00, 0x04, 0xFF, 0xFF, 0xFF, 0xFF];
    let ed_non_ffff: u8[8] = [0x00, 0x2A, 0x00, 0x04, 0x00, 0x00, 0x10, 0x00];
    let ed_zero:     u8[8] = [0x00, 0x2A, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    let ext_ks:      u8[6] = [0x00, 0x33, 0x00, 0x02, 0x00, 0x1D];
    let ext_tp:      u8[6] = [0x00, 0x39, 0x00, 0x02, 0x00, 0x00];

    let nst_ok = build_quic_nst_body(3600, ed_ok[..]);
    t.assert_true(tls::validate_quic_post_hs_nst(nst_ok[..]), "valid early_data 0xFFFFFFFF accepted");

    let nst_zero_lt_plain = build_quic_nst_body(0, "");
    t.assert_true(
        tls::validate_quic_post_hs_nst(nst_zero_lt_plain[..]),
        "zero lifetime without early_data accepted",
    );

    let nst_zero_lt_ed = build_quic_nst_body(0, ed_ok[..]);
    t.assert_false(
        tls::validate_quic_post_hs_nst(nst_zero_lt_ed[..]),
        "early_data with lifetime == 0 rejected",
    );

    let nst_bad_max = build_quic_nst_body(3600, ed_non_ffff[..]);
    t.assert_false(
        tls::validate_quic_post_hs_nst(nst_bad_max[..]),
        "early_data max_early_data_size != 0xFFFFFFFF rejected",
    );

    let nst_zero_max = build_quic_nst_body(3600, ed_zero[..]);
    t.assert_false(
        tls::validate_quic_post_hs_nst(nst_zero_max[..]),
        "early_data max_early_data_size == 0 rejected",
    );

    let nst_ks = build_quic_nst_body(3600, ext_ks[..]);
    t.assert_false(tls::validate_quic_post_hs_nst(nst_ks[..]), "forbidden key_share in NST rejected");

    let nst_tp = build_quic_nst_body(3600, ext_tp[..]);
    t.assert_false(
        tls::validate_quic_post_hs_nst(nst_tp[..]),
        "forbidden quic_transport_parameters in NST rejected",
    );
}

fn test_alert_414_ech_inner_builder_fail_closed(t: lit::T&) {
    let inner_rand: u8[32] = [0x17; 32];
    let outer_exts: u16[2] = [0x000A, 0x0033];
    var out: u8[..1280] = [];
    t.assert_true(
        tls_internal::build_encoded_client_hello_inner(
            out, inner_rand, "secret.example.test", "h2", outer_exts[..], 64,
        ),
        "valid EncodedClientHelloInner succeeds",
    );
    t.assert_eq(out.len % 32, 0, "EncodedClientHelloInner is 32-byte aligned");

    var long_sni: u8[256]    = ['a'; 256];
    var out_err:  u8[..1280] = [];
    t.assert_false(
        tls_internal::build_encoded_client_hello_inner(
            out_err, inner_rand, long_sni[..], "h2", outer_exts[..], 64,
        ),
        "oversized inner_sni (> 255) fails closed",
    );
    t.assert_eq(out_err.len, 0, "out untouched on oversized SNI failure");

    let bad_outer_exts: u16[1] = [rfc::EXT_ENCRYPTED_CLIENT_HELLO];
    t.assert_false(
        tls_internal::build_encoded_client_hello_inner(
            out_err, inner_rand, "secret.example.test", "h2", bad_outer_exts[..], 64,
        ),
        "forbidden ech_outer_extensions entry fails after ext_buf write",
    );
    t.assert_eq(out_err.len, 0, "out untouched on outer_extensions failure");

    var tiny_out: u8[..64] = [];
    t.assert_false(
        tls_internal::build_encoded_client_hello_inner(
            tiny_out, inner_rand, "secret.example.test", "h2", outer_exts[..], 64,
        ),
        "undersized out buffer fails closed at pad_ech_inner",
    );
    t.assert_eq(tiny_out.len, 0, "tiny_out remains clean on capacity failure");
}

fn test_alert_415_ech_seal_validates_config(t: lit::T&) {
    let srv_sk: u8[32] = [0x51; 32];
    let srv_pk = core::x25519_base_scalarmult(srv_sk);
    let eph_sk: u8[32] = [0x61; 32];

    var cfg = tls::EchConfig {
        version:             rfc::ECH_VERSION_RFC9849,
        config_id:           9,
        kem_id:              rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256,
        public_key:          srv_pk,
        maximum_name_length: 64,
        ..
    };
    cfg.raw_bytes.append([0xFE, 0x0D, 0x00, 0x20, 0x09, 0x00, 0x20]);
    let cs_aes = tls::EchCipherSuite {
        kdf_id:  rfc::HPKE_KDF_HKDF_SHA256,
        aead_id: rfc::HPKE_AEAD_AES_128_GCM,
    };
    assert(cfg.cipher_suites.try_push(cs_aes));

    let aad:   u8[8]  = [0x41; 8];
    let inner: u8[32] = [0x42; 32];
    var enc: u8[32]    = [0; 32];
    var ct:  u8[..128] = [];
    t.assert_true(
        tls::seal_ech_inner(cfg, cs_aes, aad[..], inner[..], eph_sk, enc, ct),
        "matching ECHConfig and HPKE cipher suite seals cleanly",
    );
    t.assert_eq(ct.len, 48, "AES-128-GCM ciphertext includes 16-byte tag");

    var bad_ver = copy(cfg);
    bad_ver.version = 0xFE0C;
    enc = [0xAA; 32];
    t.assert_false(
        tls::seal_ech_inner(bad_ver, cs_aes, aad[..], inner[..], eph_sk, enc, ct),
        "mismatched config.version rejected",
    );
    t.assert_true(ct.len == 0 && core::ct_is_zero_bit(enc[..]) == 1, "outputs wiped on version mismatch");

    var bad_kem = copy(cfg);
    bad_kem.kem_id = 0x0010;
    enc = [0xBB; 32];
    assert(ct.try_push(0x99));
    t.assert_false(
        tls::seal_ech_inner(bad_kem, cs_aes, aad[..], inner[..], eph_sk, enc, ct),
        "mismatched config.kem_id rejected",
    );
    t.assert_true(ct.len == 0 && core::ct_is_zero_bit(enc[..]) == 1, "outputs wiped on KEM mismatch");

    let bad_kdf = tls::EchCipherSuite { kdf_id: 0x0002, aead_id: rfc::HPKE_AEAD_AES_128_GCM };
    t.assert_false(
        tls::seal_ech_inner(cfg, bad_kdf, aad[..], inner[..], eph_sk, enc, ct),
        "unsupported cs.kdf_id rejected",
    );

    let unlisted_cs = tls::EchCipherSuite {
        kdf_id:  rfc::HPKE_KDF_HKDF_SHA256,
        aead_id: rfc::HPKE_AEAD_CHACHA20_POLY1305,
    };
    t.assert_false(
        tls::seal_ech_inner(cfg, unlisted_cs, aad[..], inner[..], eph_sk, enc, ct),
        "cipher suite absent from config.cipher_suites rejected",
    );
}

fn build_quic_ee_body(include_sni: bool) -> u8[..64] {
    var exts: u8[..60] = [];
    if include_sni {
        exts.append_u16_be(rfc::TLS_EXT_SERVER_NAME);
        exts.append_u16_be(0);
    }
    exts.append_u16_be(rfc::TLS_EXT_ALPN);
    exts.append_u16_be(5);
    exts.append_u16_be(3);
    exts.push(2);
    exts.append("h3");
    exts.append_u16_be(rfc::TLS_EXT_QUIC_TRANSPORT_PARAMETERS);
    exts.append_u16_be(2);
    exts.append_u16_be(0x0100);

    var body: u8[..64] = [];
    body.append_u16_be(exts.len as u16);
    assert(body.try_append(exts[..]));
    return body;
}

fn check_quic_sni_ee_case(
    t:          lit::T&,
    sni:        const u8[:],
    ee_with_sn: const u8[:],
    expect_ok:  bool,
    label:      const u8[:],
) {
    var cli = tls::quic_tls_client_open(sni, "\x02h3", "\x01\x01\x00");
    defer tls::quic_tls_client_close(cli);
    t.require_true(tls::quic_tls_client_start(cli) == tls::QuicTlsStatus.Ok);

    var ch_buf: u8[>..] = [];
    t.require_true(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Initial, ch_buf) > 40);
    var srv = tls::quic_tls_server_open("h3", "\x01\x01\x00", true);
    defer tls::quic_tls_server_close(srv);
    t.require_true(
        tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Initial, ch_buf[..]) ==
        tls::QuicTlsStatus.NeedSniCredentials,
    );
    let parsed_sni = tls::quic_tls_server_client_sni(srv);
    if expect_ok {
        t.assert_true(parsed_sni[..] == sni, "hostname SNI sent in QUIC ClientHello");
    } else {
        t.assert_eq(parsed_sni.len, 0, "IP-literal server_name omitted from QUIC ClientHello");
    }

    let idx = tls::lookup_live_cli_slot_idx(cli);
    t.require_true(idx >= 0);
    let al, ok_ee = tls::parse_cli_ee_for_slot(tls::g_quic_tls_cli_slots[idx].value, ee_with_sn);
    if expect_ok {
        t.assert_true(ok_ee && al == tls::Alert.CloseNotify, label);
    } else {
        t.assert_true(!ok_ee && al == tls::Alert.UnsupportedExtension, label);
    }
}

fn test_alert_417_quic_ip_literal_sni_omitted(t: lit::T&) {
    let ee_sni = build_quic_ee_body(true);
    check_quic_sni_ee_case(
        t, "127.0.0.1", ee_sni[..], false, "IPv4 literal rejects unsolicited EE server_name",
    );
    check_quic_sni_ee_case(
        t, "::1", ee_sni[..], false, "IPv6 literal rejects unsolicited EE server_name",
    );
    check_quic_sni_ee_case(
        t, "edge.example.test", ee_sni[..], true, "valid DNS hostname accepts EE server_name",
    );
}

fn test_alert_419_ml_kem_j_and_scrub(t: lit::T&) {
    let z:  u8[32] = [0x3A; 32];
    let ct: u8[48] = [0x7C; 48];
    let got = tls_internal::ml_kem_j(z[..], ct[..]);

    var ref_st = bignum::shake_init(256);
    bignum::sha3_update(ref_st, z[..]);
    bignum::sha3_update(ref_st, ct[..]);
    var expected: u8[32] = [0; 32];
    bignum::shake_read(ref_st, expected[..]);
    t.assert_true(core::ct_eq_bytes(got[..], expected[..]), "ml_kem_j matches SHAKE256(z || ct, 32)");

    var z_alt = z;
    z_alt[0] ^= 0x01;
    let got_alt = tls_internal::ml_kem_j(z_alt[..], ct[..]);
    t.assert_false(core::ct_eq_bytes(got[..], got_alt[..]), "ml_kem_j depends on z");

    let d_seed: u8[32] = [0x12; 32];
    let ek, dk, ok_kg = tls_internal::mlkem768_keygen_checked(d_seed, z);
    t.require_true(ok_kg, "mlkem768_keygen_checked succeeds");
    let m_seed: u8[32] = [0x34; 32];
    var kem_ct, _, ok_enc = tls_internal::mlkem768_encapsulate(ek, m_seed);
    t.require_true(ok_enc, "mlkem768_encapsulate succeeds");
    kem_ct[0] ^= 0xFF;
    var ss_rej: u8[32] = [0; 32];
    let ok_dec = tls_internal::mlkem768_decapsulate(kem_ct[..], dk[..], ss_rej[..]);
    let j_rej = tls_internal::ml_kem_j(dk[2368..2400], kem_ct[..]);
    t.assert_true(ok_dec && core::ct_eq_bytes(ss_rej[..], j_rej[..]), "implicit rejection matches ml_kem_j");
}

fn test_alert_420_prepared_aes_key_len_match(t: lit::T&) {
    var k16: u8[16] = [0; 16];
    for i in 16 { k16[i] = (0x10 + i) as u8; }
    var k32: u8[32] = [0; 32];
    for i in 32 { k32[i] = (0x40 + i) as u8; }
    let iv: u8[12] = [0x9A; 12];

    var aes128_ctx = core::AesGcmKey { .. };
    var aes256_ctx = core::AesGcmKey { .. };
    t.require_true(core::aes_gcm_prepare_key(k16[..], aes128_ctx), "prepare AES-128 context");
    t.require_true(core::aes_gcm_prepare_key(k32[..], aes256_ctx), "prepare AES-256 context");
    defer core::zeroize_aes_gcm_key(aes128_ctx);
    defer core::zeroize_aes_gcm_key(aes256_ctx);

    let msg = "prepared-key-suite-match";
    var ct128: u8[64] = [0; 64];
    var ct256: u8[64] = [0; 64];
    let n128, al128, ok128 = tls_internal::record_seal_prepared_into(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], aes128_ctx, iv, 0,
        rfc::TLS_CONTENT_APPLICATION_DATA, msg, ct128[..],
    );
    t.require_true(ok128 && al128 == tls::Alert.CloseNotify && n128 == msg.len + 22);
    let n256, al256, ok256 = tls_internal::record_seal_prepared_into(
        rfc::TLS_CIPHER_AES_256_GCM_SHA384, k32[..], aes256_ctx, iv, 0,
        rfc::TLS_CONTENT_APPLICATION_DATA, msg, ct256[..],
    );
    t.require_true(ok256 && al256 == tls::Alert.CloseNotify && n256 == msg.len + 22);

    var scratch: u8[64] = [0; 64];
    let sn1, sal1, sok1 = tls_internal::record_seal_prepared_into(
        rfc::TLS_CIPHER_AES_256_GCM_SHA384, k32[..], aes128_ctx, iv, 0,
        rfc::TLS_CONTENT_APPLICATION_DATA, msg, scratch[..],
    );
    t.assert_true(!sok1 && sn1 == 0 && sal1 == tls::Alert.InternalError, "seal rejects AES-128 ctx for 256 suite");

    let sn2, sal2, sok2 = tls_internal::record_seal_prepared_into(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], aes256_ctx, iv, 0,
        rfc::TLS_CONTENT_APPLICATION_DATA, msg, scratch[..],
    );
    t.assert_true(!sok2 && sn2 == 0 && sal2 == tls::Alert.InternalError, "seal rejects AES-256 ctx for 128 suite");

    var bad_ctx = aes128_ctx;
    bad_ctx.key_len = 24;
    let sn3, sal3, sok3 = tls_internal::record_seal_prepared_into(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], bad_ctx, iv, 0,
        rfc::TLS_CONTENT_APPLICATION_DATA, msg, scratch[..],
    );
    t.assert_true(!sok3 && sn3 == 0 && sal3 == tls::Alert.InternalError, "seal rejects bogus key_len=24");

    var pt: u8[64] = [0; 64];
    let dn1, _, dal1, dok1 = tls_internal::record_decrypt_prepared_into(
        rfc::TLS_CIPHER_AES_256_GCM_SHA384, k32[..], aes128_ctx, iv, 0,
        ct128[..5], ct128[5..n128], pt[..],
    );
    t.assert_true(!dok1 && dn1 == 0 && dal1 == tls::Alert.InternalError, "decrypt_into rejects 128 ctx on 256");

    let dn2, _, dal2, dok2 = tls_internal::record_decrypt_prepared_into(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], aes256_ctx, iv, 0,
        ct256[..5], ct256[5..n256], pt[..],
    );
    t.assert_true(!dok2 && dn2 == 0 && dal2 == tls::Alert.InternalError, "decrypt_into rejects 256 ctx on 128");

    var ip1: u8[64] = [0; 64];
    core::ct_copy_bytes(ip1[..n128], ct128[..n128]);
    let in1, _, ial1, iok1 = tls_internal::record_decrypt_prepared_inplace(
        rfc::TLS_CIPHER_AES_256_GCM_SHA384, k32[..], aes128_ctx, iv, 0,
        ip1[..5], ip1[5..n128],
    );
    t.assert_true(!iok1 && in1 == 0 && ial1 == tls::Alert.InternalError, "inplace rejects 128 ctx on 256");

    var ip2: u8[64] = [0; 64];
    core::ct_copy_bytes(ip2[..n256], ct256[..n256]);
    let in2, _, ial2, iok2 = tls_internal::record_decrypt_prepared_inplace(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], aes256_ctx, iv, 0,
        ip2[..5], ip2[5..n256],
    );
    t.assert_true(!iok2 && in2 == 0 && ial2 == tls::Alert.InternalError, "inplace rejects 256 ctx on 128");

    let ok_d1, typ1, _, ok_m1 = tls_internal::record_decrypt_prepared_into(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], aes128_ctx, iv, 0,
        ct128[..5], ct128[5..n128], pt[..],
    );
    t.assert_true(ok_m1 && typ1 == rfc::TLS_CONTENT_APPLICATION_DATA && pt[..ok_d1] == msg);
    let ok_d2, typ2, _, ok_m2 = tls_internal::record_decrypt_prepared_inplace(
        rfc::TLS_CIPHER_AES_256_GCM_SHA384, k32[..], aes256_ctx, iv, 0,
        ip2[..5], ip2[5..n256],
    );
    t.assert_true(ok_m2 && typ2 == rfc::TLS_CONTENT_APPLICATION_DATA && ip2[5..5 + ok_d2] == msg);
}

fn test_alert_421_empty_control_record_rejected(t: lit::T&) {
    let k16: u8[16] = [0x31; 16];
    let k32: u8[32] = [0x52; 32];
    let iv:  u8[12] = [0x73; 12];
    var aes_ctx = core::AesGcmKey { .. };
    t.require_true(core::aes_gcm_prepare_key(k16[..], aes_ctx));
    defer core::zeroize_aes_gcm_key(aes_ctx);

    var out: u8[64] = [0; 64];
    let n_hs, al_hs, ok_hs = tls_internal::record_seal_aes_gcm_prepared_into(
        aes_ctx, iv, 0, rfc::TLS_CONTENT_HANDSHAKE, "", out[..],
    );
    t.assert_true(!ok_hs && n_hs == 0 && al_hs == tls::Alert.UnexpectedMessage, "empty handshake rejected");

    let n_al, al_al, ok_al = tls_internal::record_seal_aes_gcm_prepared_into(
        aes_ctx, iv, 0, rfc::TLS_CONTENT_ALERT, "", out[..],
    );
    t.assert_true(!ok_al && n_al == 0 && al_al == tls::Alert.UnexpectedMessage, "empty alert rejected");

    let n_phs, al_phs, ok_phs = tls_internal::record_seal_prepared_into(
        rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], aes_ctx, iv, 0, rfc::TLS_CONTENT_HANDSHAKE, "", out[..],
    );
    t.assert_true(!ok_phs && n_phs == 0 && al_phs == tls::Alert.UnexpectedMessage, "prepared rejects empty HS");

    let empty_ctx = core::AesGcmKey { .. };
    let n_cal, al_cal, ok_cal = tls_internal::record_seal_prepared_into(
        rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256, k32[..], empty_ctx, iv, 0, rfc::TLS_CONTENT_ALERT, "", out[..],
    );
    t.assert_true(!ok_cal && n_cal == 0 && al_cal == tls::Alert.UnexpectedMessage, "chacha rejects empty alert");

    let n_app, al_app, ok_app = tls_internal::record_seal_aes_gcm_prepared_into(
        aes_ctx, iv, 0, rfc::TLS_CONTENT_APPLICATION_DATA, "", out[..],
    );
    t.require_true(ok_app && al_app == tls::Alert.CloseNotify && n_app == 22, "empty app_data permitted");

    var plain: u8[16] = [0; 16];
    let dlen, inner_t, dal, dok = tls_internal::record_decrypt_aes_gcm_prepared_into(
        aes_ctx, iv, 0, out[..5], out[5..n_app], plain[..],
    );
    t.assert_true(
        dok && dlen == 0 && inner_t == rfc::TLS_CONTENT_APPLICATION_DATA && dal == tls::Alert.CloseNotify,
        "empty app_data round-trips cleanly",
    );
}

fn test_alert_422_io_stream_no_31bit_wrap(t: lit::T&) {
    t.assert_eq(tls::MAX_TLS_IO_STREAM_BYTES, 0x7FFFFFFF, "io_stream caps at i32::MAX");

    let srv_b = make_cert_bundle(0x47, "edge.example.test");
    var srv_cfg = tls::TlsBackendConfig {
        kind:      tls::TlsBackendKind.PureGoose,
        is_server: true,
        priv_seed: srv_b.seed,
        ..
    };
    t.require_true(srv_cfg.cert_der.try_set(srv_b.cert_der[..]));
    let th, ok_th = tls::trust_store_from(srv_b.trust);
    t.require_true(ok_th);
    defer tls::trust_store_release(th);
    var cli_cfg = tls::TlsBackendConfig {
        kind:                   tls::TlsBackendKind.PureGoose,
        is_server:              false,
        trust_store:            th,
        use_system_roots:       false,
        enable_session_tickets: false,
        ..
    };
    t.require_true(cli_cfg.server_name.try_set("edge.example.test"));

    let vslot, ok_vp = net::alloc_virtual_pipe_slot();
    t.require_true(ok_vp, "alloc virtual pipe for TlsIoStream");
    let vp_gen = net::g_virtual_pipes[vslot as i64].generation;
    let tr_cli = net::Transport.Virtual { pipe_slot: vslot, gen: vp_gen, is_b_end: false };
    let tr_srv = net::Transport.Virtual { pipe_slot: vslot, gen: vp_gen, is_b_end: true };

    var cli_s, st_c = tls::tls_io_open(tr_cli, cli_cfg);
    var srv_s, st_s = tls::tls_io_open(tr_srv, srv_cfg);
    t.require_true(st_c == tls::TlsBackendStatus.Ok && st_s == tls::TlsBackendStatus.Ok);
    defer tls::close(cli_s);
    defer tls::close(srv_s);

    for _ in 16 {
        let _ = tls::tls_io_handshake(cli_s, 0);
        let _ = tls::tls_io_handshake(srv_s, 0);
        if tls::tls_endpoint_is_established(cli_s.ep) && tls::tls_endpoint_is_established(srv_s.ep) {
            break;
        }
    }
    t.require_true(tls::tls_endpoint_is_established(cli_s.ep) && tls::tls_endpoint_is_established(srv_s.ep));

    t.assert_eq(tls::send(cli_s, ""), 0, "empty io_stream send returns 0");
    var empty_dst: u8[1] = [0; 1];
    t.assert_eq(tls::recv_slice(srv_s, empty_dst[..0], 0), -1, "empty io_stream dst returns -1");

    var payload: u8[2048] = [0; 2048];
    for i in payload.len { payload[i] = ((i * 7 + 3) & 0xFF) as u8; }
    let sent = tls::send(cli_s, payload[..]);
    t.assert_eq(sent, payload.len as i32, "io_stream send returns exact byte count");

    var recvd: u8[4096] = [0; 4096];
    let nr = tls::recv_slice(srv_s, recvd[..], 0);
    t.assert_eq(nr, payload.len as i32, "io_stream recv_slice returns exact byte count");
    t.assert_true(core::ct_eq_bytes(recvd[..payload.len], payload[..]), "io_stream payload intact");

    tls::close(cli_s);
    t.assert_eq(tls::recv_slice(srv_s, recvd[..64], 0), 0, "clean CloseNotify returns 0");
}

fn test_alert_423_backend_transport_no_31bit_wrap(t: lit::T&) {
    t.assert_eq(tls::MAX_BACKEND_TRANSPORT_IO_BYTES, 0x7FFFFFFF, "backend_transport caps at i32::MAX");
    t.assert_eq(tls::endpoint_transport_send(0, -1, ""), 0, "empty send returns 0");
    t.assert_eq(tls::endpoint_transport_send(0, -1, "x"), -1, "invalid fd/slot send returns -1");

    var empty_dst: u8[1] = [0; 1];
    t.assert_eq(
        tls::endpoint_transport_recv_slice(1, 0, empty_dst[..0], 0),
        -1,
        "empty dst recv returns -1",
    );

    let srv_b = make_cert_bundle(0x48, "edge.example.test");
    var srv = make_pure_server(srv_b, "h2", true);
    let cli_opts = PureClientTestOpts { host: "edge.example.test", alpn: "h2", .. };
    var cli = make_pure_client(srv_b.trust, cli_opts);
    t.require_true(pump_pure_handshake(cli, srv), "handshake establishes for backend transport");

    let vslot, ok_vp = net::alloc_virtual_pipe_slot();
    t.require_true(ok_vp, "alloc virtual pipe slot");
    let fd_cli = net::virtual_pipe_to_fd(vslot, false);
    let fd_srv = net::virtual_pipe_to_fd(vslot, true);

    let cli_slot = tls_internal::alloc_backend_transport_slot(cli);
    let srv_slot = tls_internal::alloc_backend_transport_slot(srv);
    t.require_true(cli_slot >= 0 && srv_slot >= 0, "alloc backend transport slots");
    defer tls::endpoint_transport_close(fd_cli, cli_slot);
    defer tls::endpoint_transport_close(fd_srv, srv_slot);

    var msg: u8[2048] = [0; 2048];
    for i in msg.len { msg[i] = ((i * 11 + 5) & 0xFF) as u8; }
    let sent = tls::endpoint_transport_send(fd_cli, cli_slot, msg[..]);
    t.assert_eq(sent, msg.len as i32, "endpoint_transport_send returns exact byte count");

    var rx: u8[4096] = [0; 4096];
    let recvd = tls::endpoint_transport_recv_slice(fd_srv, srv_slot, rx[..], 0);
    t.assert_eq(recvd, msg.len as i32, "endpoint_transport_recv_slice returns exact byte count");
    t.assert_true(core::ct_eq_bytes(rx[..msg.len], msg[..]), "endpoint_transport payload intact");

    t.require_true(
        tls::tls_endpoint_shutdown(tls_internal::g_backend_transport_slots[cli_slot].value.ep) ==
        tls::TlsBackendStatus.Ok,
    );
    t.require_true(
        tls_internal::endpoint_drain_to_fd(
            tls_internal::g_backend_transport_slots[cli_slot].value.ep, fd_cli,
        ),
    );
    t.assert_eq(
        tls::endpoint_transport_recv_slice(fd_srv, srv_slot, rx[..], 0),
        0,
        "endpoint_transport_recv_slice returns 0 on clean CloseNotify",
    );
    tls::endpoint_transport_close(fd_cli, cli_slot);
    tls::endpoint_transport_close(fd_cli, cli_slot);
}

fn scan480_ch_extensions_slice(ch_msg: const u8[:]) -> const u8[:], bool {
    guard ch_msg.len >= 39 else { return "", false; }
    let sid_len = ch_msg[38] as i64;
    let cs_off = 39 + sid_len;
    guard sid_len <= 32 && cs_off + 2 <= ch_msg.len else { return "", false; }
    let cs_len = ((ch_msg[cs_off] as i64) << 8) | (ch_msg[cs_off + 1] as i64);
    let comp_off = cs_off + 2 + cs_len;
    guard comp_off + 1 <= ch_msg.len else { return "", false; }
    let comp_len = ch_msg[comp_off] as i64;
    let exts_off = comp_off + 1 + comp_len;
    guard exts_off + 2 <= ch_msg.len else { return "", false; }
    let exts_len = ((ch_msg[exts_off] as i64) << 8) | (ch_msg[exts_off + 1] as i64);
    let start = exts_off + 2;
    guard exts_len >= 0 && start + exts_len <= ch_msg.len else { return "", false; }
    return ch_msg[exts_off..start + exts_len], true;
}

fn scan480_has_ext(exts: const tls::ExtensionEntry[..64]&, ext_type: u16) -> bool {
    for i in exts.len {
        if exts[i].ext_type == ext_type { return true; }
    }
    return false;
}

fn test_alert_480_ech_reconstructed_inner_and_no_outer_pha(t: lit::T&) {
    t.run("Alert #480: ClientHelloOuter omits post_handshake_auth & inner_tr hashes reconstructed CHInner") { sub =>
        let bob_sk: u8[32] = [0x42; 32];
        let bob_pk = core::x25519_base_scalarmult(bob_sk);

        var contents: u8[..256] = [];
        contents.push(7);
        contents.push(0x00); contents.push(0x20);
        contents.push(0x00); contents.push(32);
        contents.append(bob_pk[..]);
        contents.push(0x00); contents.push(4);
        contents.push(0x00); contents.push(0x01);
        contents.push(0x00); contents.push(0x01);
        contents.push(64);
        let pub_name = "public.example";
        contents.push(pub_name.len as u8);
        contents.append(pub_name);
        contents.push(0x00); contents.push(0x00);

        var raw_cfg: u8[..300] = [];
        raw_cfg.push(0xFE); raw_cfg.push(0x0D);
        raw_cfg.push(((contents.len >> 8) & 0xFF) as u8);
        raw_cfg.push((contents.len & 0xFF) as u8);
        raw_cfg.append(contents[..]);

        var raw_list: u8[..320] = [];
        raw_list.push(((raw_cfg.len >> 8) & 0xFF) as u8);
        raw_list.push((raw_cfg.len & 0xFF) as u8);
        raw_list.append(raw_cfg[..]);

        var cfg = tls::ClientHandshakeConfig { .. };
        sub.assert_true(cfg.server_name.try_set("secret.example"), "set inner SNI");
        sub.assert_true(cfg.alpn.try_set("http/1.1"), "set ALPN");
        sub.assert_true(cfg.ech_config_list.try_set(raw_list[..]), "set ECHConfigList");
        let dummy_cert: u8[5] = [0x30, 0x03, 0x02, 0x01, 0x00];
        sub.assert_true(cfg.client_cert_der.try_set(dummy_cert[..]), "set client_cert_der");

        let client_random: u8[32] = [0xA5; 32];
        let client_pub:    u8[32] = [0x5A; 32];
        var ech_state = tls_internal::EchClientState { .. };
        var ch_outer_msg: u8[..4096] = [];
        let ok_ech = tls_internal::build_ech_sealed_client_hello(
            cfg, client_random, client_pub, false, "", "", "", false, ech_state, ch_outer_msg,
        );
        sub.assert_true(ok_ech, "build_ech_sealed_client_hello succeeds");
        if !ok_ech { return; }

        let outer_exts_raw, ok_oe = scan480_ch_extensions_slice(ch_outer_msg[..]);
        sub.assert_true(ok_oe, "slice ClientHelloOuter extensions");
        var outer_exts: tls::ExtensionEntry[..64] = [];
        sub.assert_true(tls::parse_extensions_block(outer_exts_raw, outer_exts), "parse ClientHelloOuter extensions");
        sub.assert_false(scan480_has_ext(outer_exts, rfc::TLS_EXT_POST_HANDSHAKE_AUTH), "ClientHelloOuter omits post_handshake_auth");
        sub.assert_true(scan480_has_ext(outer_exts, rfc::EXT_ENCRYPTED_CLIENT_HELLO), "ClientHelloOuter carries ECH extension");

        sub.assert_true(ech_state.ch_inner_msg.len >= 71, "reconstructed ch_inner_msg populated");
        sub.assert_eq(ech_state.ch_inner_msg[38], 32 as u8, "reconstructed inner CH carries 32B outer legacy_session_id");
        sub.assert_eq(core::ct_eq_bytes(ech_state.ch_inner_msg[39..71], client_random[..]), true, "inner CH session_id == client_random");

        let inner_exts_raw, ok_ie = scan480_ch_extensions_slice(ech_state.ch_inner_msg[..]);
        sub.assert_true(ok_ie, "slice reconstructed CHInner extensions");
        var inner_exts: tls::ExtensionEntry[..64] = [];
        sub.assert_true(tls::parse_extensions_block(inner_exts_raw, inner_exts), "parse reconstructed CHInner extensions");
        sub.assert_true(scan480_has_ext(inner_exts, rfc::TLS_EXT_SERVER_NAME), "reconstructed CHInner keeps SNI");
        sub.assert_true(scan480_has_ext(inner_exts, rfc::TLS_EXT_SUPPORTED_GROUPS), "reconstructed CHInner expands outer_exts");
        sub.assert_true(scan480_has_ext(inner_exts, rfc::TLS_EXT_KEY_SHARE), "reconstructed CHInner expands key_share");
        sub.assert_true(scan480_has_ext(inner_exts, rfc::EXT_ENCRYPTED_CLIENT_HELLO), "reconstructed CHInner keeps inner ECH");
    };
}

fn main() {
    var runner = lit::new_runner(
        "TLS Core Security Scan Alerts Batch 1, 2A & 2B",
        lit::Verbosity.Verbose,
    );

    lit::run_case(runner, "#392 Handshake error wipes PQ and ephemeral secrets", test_alert_392_hs_error_wipes_secrets);
    lit::run_case(runner, "#393 ML-KEM-768 checked keygen and zero ek rejection", test_alert_393_mlkem768_keygen_checked);
    lit::run_case(runner, "#395 Pure client rejects EE omitting ALPN when required", test_alert_395_client_rejects_omitted_ee_alpn);
    lit::run_case(runner, "#396 Server rejects CH omitting ALPN when required", test_alert_396_server_rejects_omitted_ch_alpn);
    lit::run_case(runner, "#401 wire_in zeroized on read/drain and up to cap on pool release", test_alert_401_wire_in_zeroized);
    lit::run_case(runner, "#406 Fatal close_notify rejected as Error, not Closed", test_alert_406_fatal_close_notify);
    lit::run_case(runner, "#411 PSK syntax and position validated when resumption disabled", test_alert_411_psk_checked_when_disabled);
    lit::run_case(runner, "#413 48-byte SHA-384 PSK preserved in full parser, rejected in 32-byte helpers", test_alert_413_sha384_48byte_psk);
    lit::run_case(runner, "#416 Duplicate empty-nonce session tickets rejected", test_alert_416_empty_nonce_ticket_conflict);
    lit::run_case(runner, "#412 QUIC NST validates 0xFFFFFFFF early_data, lifetime, and forbidden exts", test_alert_412_quic_nst_validation);
    lit::run_case(runner, "#414 ECH inner builder fails closed and wipes scratch buffers", test_alert_414_ech_inner_builder_fail_closed);
    lit::run_case(runner, "#415 ECH seal validates version, KEM, KDF, and cipher suite list", test_alert_415_ech_seal_validates_config);
    lit::run_case(runner, "#417 QUIC IP-literal server_name omits CH SNI and rejects EE SNI", test_alert_417_quic_ip_literal_sni_omitted);
    lit::run_case(runner, "#419 ML-KEM J(z || ct) matches SHAKE256 and implicit rejection", test_alert_419_ml_kem_j_and_scrub);
    lit::run_case(runner, "#420 Prepared AES-GCM record seal/decrypt rejects mismatched cipher suite key_len", test_alert_420_prepared_aes_key_len_match);
    lit::run_case(runner, "#421 Prepared AES-GCM seal rejects zero-length handshake and alert control records", test_alert_421_empty_control_record_rejected);
    lit::run_case(runner, "#422 TlsIoStream send/recv_slice cap at 0x7FFFFFFF without 31-bit truncation", test_alert_422_io_stream_no_31bit_wrap);
    lit::run_case(runner, "#423 backend_net_transport send/recv_slice cap at 0x7FFFFFFF without wraparound", test_alert_423_backend_transport_no_31bit_wrap);
    lit::run_case(runner, "#480 ECH ClientHelloOuter omits PHA and inner_tr hashes reconstructed CHInner", test_alert_480_ech_reconstructed_inner_and_no_outer_pha);

    let ok = lit::finish(runner);
    assert(ok);
}

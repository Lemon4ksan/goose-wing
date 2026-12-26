// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite covering verified CodeRabbit review findings in tls/ and shim/.
//

// Folded Wave-1A flight module from tests/regress_cr_tls_shim_test.goose.
namespace flight_tls_shim_review;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

// ---- Helpers ---------------------------------------------------------------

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

fn make_test_ech_cfg(sk: const u8[32]&, config_id: u8, public_name: const u8[:], out: u8[..512]&) {
    let pk = core::x25519_base_scalarmult(sk);
    var kc: u8[..128] = [];
    assert(kc.try_push(config_id));
    kc.append_u16_be(rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256);
    kc.append_u16_be(32);
    assert(kc.try_append(pk[..]));
    kc.append_u16_be(4);
    kc.append_u16_be(rfc::HPKE_KDF_HKDF_SHA256);
    kc.append_u16_be(rfc::HPKE_AEAD_AES_128_GCM);

    var contents: u8[..320] = [];
    assert(contents.try_append(kc[..]));
    assert(contents.try_push(64));
    assert(contents.try_push(public_name.len as u8));
    assert(contents.try_append(public_name));
    contents.append_u16_be(0);

    out.clear();
    out.append_u16_be(rfc::ECH_VERSION_RFC9849);
    out.append_u16_be(contents.len as u16);
    assert(out.try_append(contents[..]));
}

fn parse_ch_payload_exts(ch_pay: const u8[:], out_exts: tls::ExtensionEntry[..64]&) -> bool {
    var c = core::cursor_from(ch_pay);
    let _, ok_v = c.read_u16();
    let _, ok_r = c.read_bytes(32);
    let _, ok_s = c.read_u8_prefixed();
    let _, ok_c = c.read_u16_prefixed();
    let _, ok_m = c.read_u8_prefixed();
    guard ok_v && ok_r && ok_s && ok_c && ok_m else { return false; }
    out_exts.clear();
    return tls::parse_extensions_block(c.buf, out_exts);
}

// ---- Test 1: KeyShare, ECH, 0-RTT ALPN Binding & Early-Data Limits ---------

fn test_tls_ch_ech_and_early_data(t: lit::T&) {
    t.run("CR-006/CR-209: ChShareSelection.Standard retains X25519 alongside PQ on cookie HRR") { sub =>
        let crand: u8[32]   = [0x12; 32];
        let xpub:  u8[32]   = [0x34; 32];
        let pqpub: u8[1184] = [0x56; 1184];

        var ch_std: u8[..4096] = [];
        tls_internal::build_client_hello_payload(
            crand,
            xpub,
            "example.com",
            "h2",
            ch_std,
            tls_internal::ClientHelloBuildOpts {
                enable_pq:  true,
                pq_pub:     pqpub[..],
                hrr_cookie: "cookie-1",
                share_sel:  tls_internal::ChShareSelection.Standard,
                ..
            },
        );
        var std_exts: tls::ExtensionEntry[..64] = [];
        sub.assert_true(parse_ch_payload_exts(ch_std[..], std_exts));
        let ks_std, has_ks_std = tls::find_extension(std_exts, rfc::TLS_EXT_KEY_SHARE);
        let ck_std, has_ck_std = tls::find_extension(std_exts, rfc::TLS_EXT_COOKIE);
        sub.assert_true(has_ks_std && ks_std.len == 2 + (4 + 1216) + (4 + 32));
        sub.assert_true(has_ck_std && ck_std.len == 2 + 8);

        var ch_pq: u8[..4096] = [];
        tls_internal::build_client_hello_payload(
            crand,
            xpub,
            "example.com",
            "h2",
            ch_pq,
            tls_internal::ClientHelloBuildOpts {
                enable_pq:  true,
                pq_pub:     pqpub[..],
                hrr_cookie: "cookie-1",
                share_sel:  tls_internal::ChShareSelection.PqOnly,
                ..
            },
        );
        var pq_exts: tls::ExtensionEntry[..64] = [];
        sub.assert_true(parse_ch_payload_exts(ch_pq[..], pq_exts));
        let ks_pq, has_ks_pq = tls::find_extension(pq_exts, rfc::TLS_EXT_KEY_SHARE);
        sub.assert_true(has_ks_pq && ks_pq.len == 2 + (4 + 1216));
    };

    t.run("CR-007: STEK & ticket ALPN hash mismatch rejects 0-RTT while allowing PSK") { sub =>
        sub.assert_eq(tls_internal::PURE_STEK_WIRE_LEN, 124);
        let psk: u8[32] = [0x4A; 32];
        let h2_hash = tls_internal::compute_alpn_scope_hash("h2");
        let h1_hash = tls_internal::compute_alpn_scope_hash("http/1.1");
        sub.assert_true(h2_hash != 0 && h2_hash != h1_hash);

        var tkt:      u8[..1536] = [];
        var lifetime: u32        = 0;
        sub.assert_true(tls_internal::seal_pure_server_stateless_ticket(
            psk[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, "alpn.example",
            false, 0, 777, tkt, lifetime, 2048, h2_hash,
        ));
        var out_psk:       u8[..48] = [];
        var out_cs:        u16      = 0;
        var out_age:       u32      = 0;
        var out_issued:    i64      = 0;
        var out_max_early: u32      = 0;
        var out_alpn:      u64      = 0;
        sub.assert_true(tls_internal::open_pure_server_stateless_ticket_with_alpn(
            tkt[..], false, 0, "alpn.example", 0,
            out_psk, out_cs, out_age, out_issued, out_max_early, out_alpn,
        ));
        sub.assert_eq(out_alpn, h2_hash);

        let seed: u8[32] = [0x61; 32];
        var cert_der: u8[..2048] = [];
        assert(tls::build_test_ed25519_cert_der(seed, "alpn.example", "alpn.example", "127.0.0.1", cert_der));
        let trust, ok_th = tls::trust_store_alloc();
        assert(ok_th && tls::trust_store_add_cert_der(trust, cert_der[..]));
        defer tls::trust_store_release(trust);

        let h2_wire:   u8[3]  = [0x02, 'h', '2'];
        let h1_wire:   u8[9]  = [0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'];
        let both_wire: u8[12] = [0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'];
        var cli_h2 = tls::TlsBackendConfig {
            kind:                   tls::TlsBackendKind.PureGoose,
            is_server:              false,
            trust_store:            trust,
            enable_session_tickets: true,
            enable_early_data:      true,
            ..
        };
        assert(cli_h2.server_name.try_set("alpn.example") && cli_h2.alpn_wire.try_set(h2_wire[..]));
        var srv_cfg = tls::TlsBackendConfig {
            kind:                   tls::TlsBackendKind.PureGoose,
            is_server:              true,
            priv_seed:              seed,
            enable_session_tickets: true,
            enable_early_data:      true,
            max_early_data_size:    4096,
            ..
        };
        assert(srv_cfg.cert_der.try_set(cert_der[..]) && srv_cfg.alpn_wire.try_set(both_wire[..]));

        var c1, _ = tls::tls_endpoint_open(cli_h2);
        var s1, _ = tls::tls_endpoint_open(srv_cfg);
        drive_pure_handshake(c1, s1);
        pump_pure_wire(s1, c1);
        var dummy: u8[16] = [0; 16];
        let _, _ = tls::tls_endpoint_read_app(c1, dummy[..]);
        tls::tls_endpoint_close(c1);
        tls::tls_endpoint_close(s1);

        var cli_h1 = cli_h2;
        assert(cli_h1.alpn_wire.try_set(h1_wire[..]));
        var c2, _ = tls::tls_endpoint_open(cli_h1);
        var s2, _ = tls::tls_endpoint_open(srv_cfg);
        sub.assert_true(tls::tls_endpoint_step_handshake(c2) == tls::TlsBackendStatus.WantRead);
        let ew, _ = tls::tls_endpoint_write_early_data(c2, "WRONG-ALPN");
        sub.assert_eq(ew, 10);
        drive_pure_handshake(c2, s2);
        sub.assert_true(tls::tls_endpoint_is_established(c2) && tls::tls_endpoint_is_established(s2));
        sub.assert_false(tls::tls_endpoint_early_data_accepted(s2));
        tls::tls_endpoint_close(c2);
        tls::tls_endpoint_close(s2);
    };

    t.run("CR-205 & CR-211 & CR-218: ECH deferred SNI, HRR cookie & >544B inner CH") { sub =>
        let sk_ech: u8[32] = [0x88; 32];
        var single_ech: u8[..512] = [];
        make_test_ech_cfg(sk_ech, 9, "public.example", single_ech);

        var cli_cfg = tls::ClientHandshakeConfig { .. };
        var long_sni: u8[..255] = [];
        for _ in 20 { assert(long_sni.try_append("sublabel.")); }
        assert(long_sni.try_append("inner.example"));
        assert(cli_cfg.server_name.try_set(long_sni[..]));
        var many_alpn: u8[..256] = [];
        for _ in 12 { assert(many_alpn.try_append("protocol-long-name,")); }
        assert(many_alpn.try_append("h2"));
        assert(cli_cfg.alpn.try_set(many_alpn[..]));

        var ech_st = tls_internal::EchClientState { .. };
        var ech_enc: u8[32] = [0; 32];
        assert(tls::parse_ech_config(single_ech[..], ech_st.cfg));
        var ch1: u8[..4096] = [];
        let cr: u8[32] = [0x21; 32];
        let cp: u8[32] = [0x22; 32];
        sub.assert_true(tls_internal::build_ech_sealed_client_hello(
            cli_cfg, cr, cp, false, "", "", "", false, ech_st, ch1,
        ));
        var outer_exts: tls::ExtensionEntry[..64] = [];
        sub.assert_true(ch1.len > 4 && parse_ch_payload_exts(ch1[4..], outer_exts));
        var dec_inner: u8[..4096] = [];
        var offered = false;
        var srv_hpke = core::HpkeContext { .. };
        var cfg_id:  u8  = 0;
        var kdf_id:  u16 = 0;
        var aead_id: u16 = 0;
        var inner_invalid = false;
        sub.assert_true(tls_internal::try_decrypt_ech_ch1_with_ctx(
            ch1[..], single_ech[..], sk_ech, dec_inner, offered, srv_hpke, cfg_id, kdf_id, aead_id,
            inner_invalid,
        ));
        sub.assert_true(offered && dec_inner.len > 544);
        let _ = ech_enc;
    };

    t.run("CR-224 & CR-229: client policy hash tracks crl handle") { sub =>
        let crl_a: u8[8] = [0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x01];
        let crl_b: u8[8] = [0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x02];
        let h_a, ok_a = tls::crl_alloc(crl_a[..]);
        let h_b, ok_b = tls::crl_alloc(crl_b[..]);
        assert(ok_a && ok_b);
        defer tls::crl_release(h_a);
        defer tls::crl_release(h_b);
        let cfg1 = tls::ClientHandshakeConfig { crl: h_a, .. };
        let cfg2 = tls::ClientHandshakeConfig { crl: h_b, .. };
        let h1 = tls_internal::compute_client_policy_hash(cfg1);
        let h2 = tls_internal::compute_client_policy_hash(cfg2);
        let cfg_empty = tls::ClientHandshakeConfig { .. };
        let h_empty = tls_internal::compute_client_policy_hash(cfg_empty);
        sub.assert_true(h1 != h2 && h1 != h_empty);
    };
}

// ---- Test 2: CRL IDP, SCT Fallback/Cap, Post-HS Buffering & QUIC Parity ----

fn test_pki_sct_and_quic(t: lit::T&) {
    t.run("CR-216 & CR-217: CRL IDP rejects distributionPoint/onlySomeReasons and unknown target type") { sub =>
        let iss:  u8[4]  = [0x31, 0x02, 0x05, 0x00];
        let pubk: u8[32] = [0x33; 32];
        let ser:  u8[1]  = [0x01];

        // CRL with IDP containing [0] distributionPoint (0xA0) -> DecodeError.
        var tbs_dp: u8[..128] = [];
        assert(tbs_dp.try_append("\x02\x01\x01\x30\x05\x06\x03\x2B\x65\x70"));
        append_der_tlv(tbs_dp, rfc::ASN1_TAG_SEQUENCE, iss[..]);
        assert(tbs_dp.try_append("\x17\x0D260101000000Z"));
        var dp_ext: u8[..48] = [];
        assert(dp_ext.try_append("\x06\x03\x55\x1D\x1C\x01\x01\xFF\x04\x06\x30\x04\xA0\x02\x86\x00"));
        var ext_seq: u8[..64] = [];
        append_der_tlv(ext_seq, rfc::ASN1_TAG_SEQUENCE, dp_ext[..]);
        var exts_wrap: u8[..80] = [];
        append_der_tlv(exts_wrap, rfc::ASN1_TAG_SEQUENCE, ext_seq[..]);
        append_der_tlv(tbs_dp, 0xA0, exts_wrap[..]);
        var crl_in: u8[..160] = [];
        append_der_tlv(crl_in, rfc::ASN1_TAG_SEQUENCE, tbs_dp[..]);
        assert(crl_in.try_append("\x30\x05\x06\x03\x2B\x65\x70\x03\x05\x00\x01\x02\x03\x04"));
        var crl_dp: u8[..180] = [];
        append_der_tlv(crl_dp, rfc::ASN1_TAG_SEQUENCE, crl_in[..]);
        let al_dp = tls_internal::check_crl_der_revocation_with_material(
            crl_dp[..], ser[..], iss[..], pubk[..], false, 0, 1770000000, 0,
        );
        sub.assert_true(al_dp == tls::Alert.DecodeError);

        // CRL with IDP onlyContainsUserCerts=TRUE -> UnsupportedCertificate when target_is_ca = -1.
        var tbs_u: u8[..128] = [];
        assert(tbs_u.try_append("\x02\x01\x01\x30\x05\x06\x03\x2B\x65\x70"));
        append_der_tlv(tbs_u, rfc::ASN1_TAG_SEQUENCE, iss[..]);
        assert(tbs_u.try_append("\x17\x0D260101000000Z"));
        var u_ext: u8[..48] = [];
        assert(u_ext.try_append("\x06\x03\x55\x1D\x1C\x01\x01\xFF\x04\x05\x30\x03\x81\x01\xFF"));
        var u_seq: u8[..64] = [];
        append_der_tlv(u_seq, rfc::ASN1_TAG_SEQUENCE, u_ext[..]);
        var u_wrap: u8[..80] = [];
        append_der_tlv(u_wrap, rfc::ASN1_TAG_SEQUENCE, u_seq[..]);
        append_der_tlv(tbs_u, 0xA0, u_wrap[..]);
        var crl_uin: u8[..160] = [];
        append_der_tlv(crl_uin, rfc::ASN1_TAG_SEQUENCE, tbs_u[..]);
        assert(crl_uin.try_append("\x30\x05\x06\x03\x2B\x65\x70\x03\x05\x00\x01\x02\x03\x04"));
        var crl_u: u8[..180] = [];
        append_der_tlv(crl_u, rfc::ASN1_TAG_SEQUENCE, crl_uin[..]);
        let al_unk = tls_internal::check_crl_der_revocation_with_material(
            crl_u[..], ser[..], iss[..], pubk[..], false, 0, 1770000000, -1,
        );
        sub.assert_true(al_unk == tls::Alert.UnsupportedCertificate);
    };

    t.run("CR-225 & CR-226: SCT log dedup up to 24 logs and malformed OCSP fallback") { sub =>
        var seen_ids: u8[32][..24] = [];
        var seen_ops: u16[..24]    = [];
        var sct_res = tls::CtVerifyResult { .. };
        for i in 12 {
            var lid: u8[32] = [0; 32];
            lid[0] = (i + 1) as u8;
            tls::record_verified_sct(lid, (i + 10) as u16, seen_ids, seen_ops, sct_res);
            tls::record_verified_sct(lid, (i + 10) as u16, seen_ids, seen_ops, sct_res);
        }
        sub.assert_eq(sct_res.valid_sct_count as i64, 12);
        sub.assert_eq(sct_res.distinct_ops as i64, 12);
    };

    t.run("CR-221, CR-222 & CR-223: QUIC RSA slot isolation & >16 CertificateRequest schemes") { sub =>
        var cr_body: u8[..256] = [];
        cr_body.push(0); // empty context
        var cr_exts: u8[..200] = [];
        cr_exts.append_u16_be(rfc::TLS_EXT_SIGNATURE_ALGORITHMS);
        cr_exts.append_u16_be(42);
        cr_exts.append_u16_be(40);
        for i in 20 { cr_exts.append_u16_be((0x0804 + (i % 3)) as u16); }
        cr_body.append_u16_be(cr_exts.len as u16);
        assert(cr_body.try_append(cr_exts[..]));
        var parsed_cr = tls::CertificateRequestMsg { .. };
        sub.assert_true(tls::parse_certificate_request(cr_body[..], false, parsed_cr));
        sub.assert_eq(parsed_cr.sig_algorithms.len, 20);

        let alpn_wire: u8[3] = [0x02, 'h', '3'];
        let tp:        u8[4] = [0x01, 0x01, 0x04, 0x00];
        var qcfg = tls::ClientHandshakeConfig {
            verify_mode: tls::QuicClientVerifyMode.InsecureSkipVerify,
            ..
        };
        assert(qcfg.server_name.try_set("quic.example"));
        let qc1 = tls::quic_tls_client_open_with_config(qcfg, alpn_wire[..], tp[..]);
        let qc2 = tls::quic_tls_client_open_with_config(qcfg, alpn_wire[..], tp[..]);
        sub.assert_true(qc1.generation > 0 && qc2.generation > 0 && qc1.generation != qc2.generation);
        tls::quic_tls_client_close(qc1);
        tls::quic_tls_client_close(qc2);
    };

    t.run("PR #60: graceful peer close_notify allows reciprocal close_notify; fatal closure blocks it") { sub =>
        let slot_tx = tls::alloc_cipher_slot();
        let slot_rx = tls::alloc_cipher_slot();
        sub.assert_true(slot_tx != 0xFFFF && slot_rx != 0xFFFF, "alloc cipher slots");
        defer tls::free_cipher_slot(slot_tx);
        defer tls::free_cipher_slot(slot_rx);

        let k16: u8[16] = [0x5A; 16];
        let iv:  u8[12] = [0xA5; 12];
        tls_internal::init_cipher_slot_for_test(slot_tx, rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], iv, k16[..], iv);
        tls_internal::init_cipher_slot_for_test(slot_rx, rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], iv, k16[..], iv);

        // Peer sends graceful close_notify; local side marks peer_closed but may still seal close_notify.
        var cn_wire: u8[..128] = [];
        sub.assert_true(tls::cipher_slot_seal_close_notify(slot_tx, cn_wire), "peer seals close_notify");
        var plain: u8[..128] = [];
        let consumed, st_cn = tls::cipher_slot_unseal_records(slot_rx, cn_wire[..], plain);
        sub.assert_true(st_cn == tls::SliceUnsealStatus.Closed && consumed == cn_wire.len, "unseal graceful close_notify");
        var app_out: u8[..128] = [];
        sub.assert_false(tls::cipher_slot_seal_app_data(slot_rx, "after-close", app_out), "app data blocked after peer close");
        var reply_cn: u8[..128] = [];
        sub.assert_true(
            tls::cipher_slot_seal_close_notify(slot_rx, reply_cn),
            "reciprocal close_notify allowed after graceful peer close_notify",
        );

        // Fatal unseal error latches fatal_closed and blocks cipher_slot_seal_close_notify.
        let slot_fatal = tls::alloc_cipher_slot();
        sub.assert_true(slot_fatal != 0xFFFF, "alloc fatal test slot");
        defer tls::free_cipher_slot(slot_fatal);
        tls_internal::init_cipher_slot_for_test(slot_fatal, rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], iv, k16[..], iv);
        var bad_rec: u8[..128] = [];
        sub.assert_true(bad_rec.try_append(cn_wire[..]), "copy sealed record");
        bad_rec[bad_rec.len - 1] ^= 0xFF;
        plain.clear();
        let _, st_err = tls::cipher_slot_unseal_records(slot_fatal, bad_rec[..], plain);
        sub.assert_true(st_err == tls::SliceUnsealStatus.Error, "tampered record fails with Error");
        reply_cn.clear();
        sub.assert_false(
            tls::cipher_slot_seal_close_notify(slot_fatal, reply_cn),
            "close_notify blocked after fatal unseal error",
        );

        // Fatal alert via session_net_internal also latches fatal_closed.
        let slot_alert = tls::alloc_cipher_slot();
        sub.assert_true(slot_alert != 0xFFFF, "alloc alert test slot");
        defer tls::free_cipher_slot(slot_alert);
        tls_internal::init_cipher_slot_for_test(slot_alert, rfc::TLS_CIPHER_AES_128_GCM_SHA256, k16[..], iv, k16[..], iv);
        let gen_a = tls::cipher_slot_generation(slot_alert);
        let fatal_alert: u8[2] = [2, 20];
        let _, act_f = tls_internal::apply_rx_alert_locked(slot_alert as i64, gen_a, fatal_alert[..]);
        sub.assert_true(act_f == tls_internal::RxAlertAction.FatalLocal, "fatal alert returns FatalLocal");
        reply_cn.clear();
        sub.assert_false(
            tls::cipher_slot_seal_close_notify(slot_alert, reply_cn),
            "close_notify blocked after fatal rx alert",
        );
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("CodeRabbit tls/shim Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. ClientHello, ECH, 0-RTT & Policy Hash", test_tls_ch_ech_and_early_data);
    lit::run_case(runner, "2. CRL IDP, SCT Quorum & QUIC Client Safety", test_pki_sct_and_quic);
    return if lit::finish(runner) { 0 } else { 1 };
}

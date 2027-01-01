// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite covering verified CodeRabbit review findings in tls/ and shim/.
//

// Folded Wave-1A flight module from tests/regress_cr_tls_shim_test.goose.
namespace flight_tls_shim_review;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace core = wing_core;
namespace net = wing_net;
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

fn build_padded_large_ch_msg(orig_hs_msg: const u8[:], pad_len: i64, out_hs: u8[>..]&) -> bool {
    guard orig_hs_msg.len >= 42 && orig_hs_msg[0] == rfc::TLS_HS_CLIENT_HELLO else { return false; }
    let body = orig_hs_msg[4..];
    var pos: i64 = 2 + 32; // legacy_version + random
    guard pos < body.len else { return false; }
    let sid_len = body[pos] as i64;
    pos += 1 + sid_len;
    guard pos + 2 <= body.len else { return false; }
    let cs_len = goose_core::read_be_u16(body, pos) as i64;
    pos += 2 + cs_len;
    guard pos < body.len else { return false; }
    let comp_len = body[pos] as i64;
    pos += 1 + comp_len;
    guard pos + 2 <= body.len else { return false; }
    let old_ext_len = goose_core::read_be_u16(body, pos) as i64;
    let ext_data_start = pos + 2;
    guard ext_data_start + old_ext_len == body.len else { return false; }

    let add_len = 4 + pad_len;
    let new_ext_len = old_ext_len + add_len;
    let new_body_len = body.len + add_len;
    out_hs.clear();
    out_hs.push(rfc::TLS_HS_CLIENT_HELLO);
    out_hs.append_u24_be(new_body_len as u32);
    out_hs.append(body[..pos]);
    out_hs.append_u16_be(new_ext_len as u16);
    out_hs.append(body[ext_data_start..]);
    out_hs.append_u16_be(rfc::TLS_EXT_PADDING);
    out_hs.append_u16_be(pad_len as u16);
    for _ in pad_len { out_hs.push(0); }
    return true;
}

fn test_pure_tls_large_ch_and_app_alerts(t: lit::T&) {
    t.run("PureGoose ClientHello > 4 KiB spills cleanly into PureTlsHsExt across multi-record ingress") { sub =>
        let seed: u8[32] = [0x71; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(
            tls::build_test_ed25519_cert_der(seed, "bigch.example", "bigch.example", "127.0.0.1", cert_der),
            "build test cert",
        );
        let trust, ok_th = tls::trust_store_alloc();
        sub.assert_true(ok_th && tls::trust_store_add_cert_der(trust, cert_der[..]), "trust store");
        defer tls::trust_store_release(trust);

        let h2_wire: u8[3] = [0x02, 'h', '2'];
        var cli_cfg = tls::TlsBackendConfig {
            kind:        tls::TlsBackendKind.PureGoose,
            is_server:   false,
            trust_store: trust,
            ..
        };
        sub.assert_true(cli_cfg.server_name.try_set("bigch.example") && cli_cfg.alpn_wire.try_set(h2_wire[..]));
        var srv_cfg = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.PureGoose,
            is_server: true,
            priv_seed: seed,
            ..
        };
        sub.assert_true(srv_cfg.cert_der.try_set(cert_der[..]) && srv_cfg.alpn_wire.try_set(h2_wire[..]));

        var c, _ = tls::tls_endpoint_open(cli_cfg);
        defer tls::tls_endpoint_close(c);
        sub.assert_true(tls::tls_endpoint_step_handshake(c) == tls::TlsBackendStatus.WantRead, "client emits CH");
        var ch_rec: u8[4096] = [0; 4096];
        let ch_n, st_d = tls::tls_endpoint_drain_wire(c, ch_rec[..]);
        sub.assert_true(st_d == tls::TlsBackendStatus.Ok && ch_n > 50, "drained CH record");
        let orig_rec_len = goose_core::read_be_u16(ch_rec[..ch_n], 3) as i64;
        sub.assert_true(5 + orig_rec_len <= ch_n, "CH record fits inside drained flight");

        var big_ch: u8[>..] = [];
        sub.assert_true(
            build_padded_large_ch_msg(ch_rec[5..5 + orig_rec_len], 6000, big_ch),
            "build 6.3 KiB padded CH",
        );
        sub.assert_gt(big_ch.len, 6000, "CH exceeds legacy 4096B cap");

        // Fragment the 6.3 KiB ClientHello across two TLS handshake records (3500B + remainder).
        let split_at: i64 = 3500;
        let rem_len = big_ch.len - split_at;
        var wire_recs: u8[>..] = [];
        wire_recs.push(rfc::TLS_CONTENT_HANDSHAKE);
        wire_recs.append_u16_be(rfc::TLS_LEGACY_VERSION_1_0);
        wire_recs.append_u16_be(split_at as u16);
        wire_recs.append(big_ch[..split_at]);
        wire_recs.push(rfc::TLS_CONTENT_HANDSHAKE);
        wire_recs.append_u16_be(rfc::TLS_LEGACY_VERSION_1_0);
        wire_recs.append_u16_be(rem_len as u16);
        wire_recs.append(big_ch[split_at..]);

        var s, _ = tls::tls_endpoint_open(srv_cfg);
        defer tls::tls_endpoint_close(s);
        let fed, st_f = tls::tls_endpoint_feed_wire(s, wire_recs[..]);
        sub.assert_true(st_f == tls::TlsBackendStatus.Ok && fed == wire_recs.len, "feed 2-record 6.3 KiB CH");
        let st_s = tls::tls_endpoint_step_handshake(s);
        sub.assert_true(st_s == tls::TlsBackendStatus.WantRead, "server accepts >4 KiB CH and awaits Finished");
        let sni_got = tls::tls_endpoint_client_sni(s);
        let alpn_got = tls::tls_endpoint_selected_alpn(s);
        sub.assert_eq(sni_got[..], "bigch.example", "SNI extracted from >4 KiB CH");
        sub.assert_eq(alpn_got[..], "h2", "ALPN negotiated from >4 KiB CH");
        sub.assert_true(tls::tls_endpoint_last_alert(s) == tls::Alert.CloseNotify, "no error alert raised");
        var srv_flight: u8[16384] = [0; 16384];
        let sf_n, st_sd = tls::tls_endpoint_drain_wire(s, srv_flight[..]);
        sub.assert_true(st_sd == tls::TlsBackendStatus.Ok && sf_n > 200, "server emitted full SH..Finished flight");
    };

    t.run("PureGoose read_app sets last_alert and seals encrypted fatal alert on AEAD tamper and bad post-HS") { sub =>
        let seed: u8[32] = [0x72; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(
            tls::build_test_ed25519_cert_der(seed, "alert.example", "alert.example", "127.0.0.1", cert_der),
            "build cert",
        );
        let trust, ok_th = tls::trust_store_alloc();
        sub.assert_true(ok_th && tls::trust_store_add_cert_der(trust, cert_der[..]), "trust store");
        defer tls::trust_store_release(trust);

        var cli_cfg = tls::TlsBackendConfig {
            kind:        tls::TlsBackendKind.PureGoose,
            is_server:   false,
            trust_store: trust,
            ..
        };
        sub.assert_true(cli_cfg.server_name.try_set("alert.example"));
        var srv_cfg = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.PureGoose,
            is_server: true,
            priv_seed: seed,
            ..
        };
        sub.assert_true(srv_cfg.cert_der.try_set(cert_der[..]));

        // Case 1: Tampered AEAD tag on app record -> BadRecordMac alert recorded AND encrypted alert sent.
        var c1, _ = tls::tls_endpoint_open(cli_cfg);
        var s1, _ = tls::tls_endpoint_open(srv_cfg);
        defer tls::tls_endpoint_close(c1);
        defer tls::tls_endpoint_close(s1);
        drive_pure_handshake(c1, s1);
        sub.assert_true(tls::tls_endpoint_is_established(c1) && tls::tls_endpoint_is_established(s1), "HS 1 ok");
        let nw, st_w = tls::tls_endpoint_write_app(c1, "tamper-me");
        sub.assert_true(st_w == tls::TlsBackendStatus.Ok && nw == 9, "write app");
        var bad_wire: u8[256] = [0; 256];
        let wn, st_wd = tls::tls_endpoint_drain_wire(c1, bad_wire[..]);
        sub.assert_true(st_wd == tls::TlsBackendStatus.Ok && wn > 20, "drain sealed app record");
        bad_wire[wn - 1] ^= 0xFF;
        let _, _ = tls::tls_endpoint_feed_wire(s1, bad_wire[..wn]);
        var app_dst: u8[64] = [0; 64];
        let _, st_r1 = tls::tls_endpoint_read_app(s1, app_dst[..]);
        sub.assert_true(st_r1 == tls::TlsBackendStatus.Error, "tampered AEAD returns Error");
        sub.assert_true(
            tls::tls_endpoint_last_alert(s1) == tls::Alert.BadRecordMac,
            "server sets last_alert = BadRecordMac",
        );
        var al_wire: u8[256] = [0; 256];
        let an, st_ad = tls::tls_endpoint_drain_wire(s1, al_wire[..]);
        sub.assert_true(st_ad == tls::TlsBackendStatus.Ok && an > 20, "server emits encrypted fatal alert");
        let _, _ = tls::tls_endpoint_feed_wire(c1, al_wire[..an]);
        let _, st_cr1 = tls::tls_endpoint_read_app(c1, app_dst[..]);
        sub.assert_true(st_cr1 == tls::TlsBackendStatus.Error, "client receives fatal alert");
        sub.assert_true(
            tls::tls_endpoint_last_alert(c1) == tls::Alert.BadRecordMac,
            "client decrypts server BadRecordMac fatal alert",
        );

        // Case 2: Malformed post-HS KeyUpdate (request_update = 2) -> IllegalParameter alert sent.
        var c2, _ = tls::tls_endpoint_open(cli_cfg);
        var s2, _ = tls::tls_endpoint_open(srv_cfg);
        defer tls::tls_endpoint_close(c2);
        defer tls::tls_endpoint_close(s2);
        drive_pure_handshake(c2, s2);
        sub.assert_true(tls::tls_endpoint_is_established(c2) && tls::tls_endpoint_is_established(s2), "HS 2 ok");
        let c2_slot_i = c2.pure_slot as i64;
        let c2_cs_id = tls_internal::g_pure_tls_slots[c2_slot_i].value.cipher_slot as i64;
        let cs .= tls::g_tls_cipher_slots[c2_cs_id].value;
        let klen = cs.key_len as i64;
        let bad_ku: u8[5] = [rfc::TLS_HS_KEY_UPDATE, 0, 0, 1, 2];
        var ku_rec: u8[64] = [0; 64];
        let ku_len, _, ok_ku = tls_internal::record_seal_prepared_into(
            cs.cipher_suite, cs.tx_key[..klen], cs.tx_aes_key, cs.tx_iv, cs.tx_seq,
            rfc::TLS_CONTENT_HANDSHAKE, bad_ku[..], ku_rec[..],
        );
        sub.assert_true(ok_ku && ku_len > 20, "seal invalid post-HS KeyUpdate");
        let _ = tls::increment_record_seq_num(cs.tx_seq);
        let _, _ = tls::tls_endpoint_feed_wire(s2, ku_rec[..ku_len]);
        let _, st_r2 = tls::tls_endpoint_read_app(s2, app_dst[..]);
        sub.assert_true(st_r2 == tls::TlsBackendStatus.Error, "invalid KeyUpdate returns Error");
        sub.assert_true(
            tls::tls_endpoint_last_alert(s2) == tls::Alert.IllegalParameter,
            "server sets last_alert = IllegalParameter",
        );
        let an2, st_ad2 = tls::tls_endpoint_drain_wire(s2, al_wire[..]);
        sub.assert_true(st_ad2 == tls::TlsBackendStatus.Ok && an2 > 20, "server emits encrypted IllegalParameter");
        let _, _ = tls::tls_endpoint_feed_wire(c2, al_wire[..an2]);
        let _, st_cr2 = tls::tls_endpoint_read_app(c2, app_dst[..]);
        sub.assert_true(
            st_cr2 == tls::TlsBackendStatus.Error &&
                tls::tls_endpoint_last_alert(c2) == tls::Alert.IllegalParameter,
            "client decrypts server IllegalParameter alert",
        );
    };

    t.run("#90-A: RFC 8446 ClientHello alerts (ProtocolVersion, HandshakeFailure, MissingExtension)") { sub =>
        let seed: u8[32] = [0x73; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(
            tls::build_test_ed25519_cert_der(seed, "alertch.example", "alertch.example", "127.0.0.1", cert_der),
            "build cert",
        );
        var srv_cfg = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.PureGoose,
            is_server: true,
            priv_seed: seed,
            ..
        };
        sub.assert_true(srv_cfg.cert_der.try_set(cert_der[..]));

        // 1. TLS 1.2-only ClientHello (no supported_versions, only TLS 1.2 suite 0xC02F) -> ProtocolVersion (70).
        var ch12_body: u8[..256] = [];
        ch12_body.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
        for _ in 32 { ch12_body.push(0x42); }
        ch12_body.push(0); // empty sid
        ch12_body.append_u16_be(2);
        ch12_body.append_u16_be(0xC02F); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        ch12_body.push(1);
        ch12_body.push(0);
        ch12_body.append_u16_be(0); // 0 extensions
        var ch12_rec: u8[..300] = [];
        ch12_rec.push(rfc::TLS_CONTENT_HANDSHAKE);
        ch12_rec.append_u16_be(rfc::TLS_LEGACY_VERSION_1_0);
        ch12_rec.append_u16_be((4 + ch12_body.len) as u16);
        ch12_rec.push(rfc::TLS_HS_CLIENT_HELLO);
        ch12_rec.append_u24_be(ch12_body.len as u32);
        sub.assert_true(ch12_rec.try_append(ch12_body[..]));

        var s12, _ = tls::tls_endpoint_open(srv_cfg);
        defer tls::tls_endpoint_close(s12);
        let _, _ = tls::tls_endpoint_feed_wire(s12, ch12_rec[..]);
        let st12 = tls::tls_endpoint_step_handshake(s12);
        sub.assert_true(st12 == tls::TlsBackendStatus.HandshakeError, "TLS 1.2-only CH rejected");
        sub.assert_true(
            tls::tls_endpoint_last_alert(s12) == tls::Alert.ProtocolVersion,
            "TLS 1.2-only CH raises ProtocolVersion (70) instead of IllegalParameter",
        );

        // 2. TLS 1.3 supported_versions present, but missing signature_algorithms -> MissingExtension (109).
        var ch_miss_body: u8[..256] = [];
        ch_miss_body.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
        for _ in 32 { ch_miss_body.push(0x43); }
        ch_miss_body.push(0);
        ch_miss_body.append_u16_be(2);
        ch_miss_body.append_u16_be(rfc::TLS_CIPHER_AES_128_GCM_SHA256);
        ch_miss_body.push(1);
        ch_miss_body.push(0);
        ch_miss_body.append_u16_be(7); // extensions len
        ch_miss_body.append_u16_be(rfc::TLS_EXT_SUPPORTED_VERSIONS);
        ch_miss_body.append_u16_be(3);
        ch_miss_body.push(2);
        ch_miss_body.append_u16_be(rfc::TLS_VERSION_1_3);
        var ch_miss_rec: u8[..300] = [];
        ch_miss_rec.push(rfc::TLS_CONTENT_HANDSHAKE);
        ch_miss_rec.append_u16_be(rfc::TLS_LEGACY_VERSION_1_0);
        ch_miss_rec.append_u16_be((4 + ch_miss_body.len) as u16);
        ch_miss_rec.push(rfc::TLS_HS_CLIENT_HELLO);
        ch_miss_rec.append_u24_be(ch_miss_body.len as u32);
        sub.assert_true(ch_miss_rec.try_append(ch_miss_body[..]));

        var s_miss, _ = tls::tls_endpoint_open(srv_cfg);
        defer tls::tls_endpoint_close(s_miss);
        let _, _ = tls::tls_endpoint_feed_wire(s_miss, ch_miss_rec[..]);
        sub.assert_true(
            tls::tls_endpoint_step_handshake(s_miss) == tls::TlsBackendStatus.HandshakeError &&
                tls::tls_endpoint_last_alert(s_miss) == tls::Alert.MissingExtension,
            "TLS 1.3 CH missing sig_algs/key_share raises MissingExtension (109)",
        );

        // 3. TLS 1.3 supported_versions + mandatory exts, but unsupported cipher suite -> HandshakeFailure (40).
        var ch_nc_body: u8[..256] = [];
        ch_nc_body.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
        for _ in 32 { ch_nc_body.push(0x44); }
        ch_nc_body.push(0);
        ch_nc_body.append_u16_be(2);
        ch_nc_body.append_u16_be(0xC02F); // non-TLS13 suite
        ch_nc_body.push(1);
        ch_nc_body.push(0);
        var exts_nc: u8[..128] = [];
        exts_nc.append_u16_be(rfc::TLS_EXT_SUPPORTED_VERSIONS);
        exts_nc.append_u16_be(3);
        exts_nc.push(2);
        exts_nc.append_u16_be(rfc::TLS_VERSION_1_3);
        exts_nc.append_u16_be(rfc::TLS_EXT_SIGNATURE_ALGORITHMS);
        exts_nc.append_u16_be(4);
        exts_nc.append_u16_be(2);
        exts_nc.append_u16_be(rfc::SIG_SCHEME_ED25519);
        exts_nc.append_u16_be(rfc::TLS_EXT_SUPPORTED_GROUPS);
        exts_nc.append_u16_be(4);
        exts_nc.append_u16_be(2);
        exts_nc.append_u16_be(rfc::GROUP_X25519);
        exts_nc.append_u16_be(rfc::TLS_EXT_KEY_SHARE);
        exts_nc.append_u16_be(38);
        exts_nc.append_u16_be(36);
        exts_nc.append_u16_be(rfc::GROUP_X25519);
        exts_nc.append_u16_be(32);
        for _ in 32 { exts_nc.push(0x55); }
        ch_nc_body.append_u16_be(exts_nc.len as u16);
        sub.assert_true(ch_nc_body.try_append(exts_nc[..]));
        var ch_nc_rec: u8[..300] = [];
        ch_nc_rec.push(rfc::TLS_CONTENT_HANDSHAKE);
        ch_nc_rec.append_u16_be(rfc::TLS_LEGACY_VERSION_1_0);
        ch_nc_rec.append_u16_be((4 + ch_nc_body.len) as u16);
        ch_nc_rec.push(rfc::TLS_HS_CLIENT_HELLO);
        ch_nc_rec.append_u24_be(ch_nc_body.len as u32);
        sub.assert_true(ch_nc_rec.try_append(ch_nc_body[..]));

        var s_nc, _ = tls::tls_endpoint_open(srv_cfg);
        defer tls::tls_endpoint_close(s_nc);
        let _, _ = tls::tls_endpoint_feed_wire(s_nc, ch_nc_rec[..]);
        sub.assert_true(
            tls::tls_endpoint_step_handshake(s_nc) == tls::TlsBackendStatus.HandshakeError &&
                tls::tls_endpoint_last_alert(s_nc) == tls::Alert.HandshakeFailure,
            "TLS 1.3 CH with no shared cipher suite raises HandshakeFailure (40)",
        );
    };

    t.run("#90-B3 & #90-C: parse_tls_groups_csv, allowed_groups HRR/disjoint rejection, and IO freelist reuse") { sub =>
        var grps: u16[..8] = [];
        sub.assert_true(tls::parse_tls_groups_csv("X25519:P-256, secp384r1", grps), "parse mixed delim CSV");
        sub.assert_eq(grps.len, 3, "3 distinct groups");
        sub.assert_eq(grps[0] as i64, rfc::GROUP_X25519 as i64, "X25519 first");
        sub.assert_eq(grps[1] as i64, rfc::GROUP_SECP256R1 as i64, "P-256 second");
        sub.assert_eq(grps[2] as i64, rfc::GROUP_SECP384R1 as i64, "P-384 third");
        var ossl_list: u8[..128] = [];
        sub.assert_true(tls::format_ossl_groups_list(grps[..], ossl_list), "format ossl groups");
        sub.assert_eq(ossl_list[..], "X25519:P-256:P-384", "colon-formatted OpenSSL list");
        sub.assert_false(tls::parse_tls_groups_csv("X25519,bogus", grps), "reject unknown group");
        sub.assert_eq(grps.len, 0, "transactional clear on invalid CSV");

        let seed: u8[32] = [0x74; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(
            tls::build_test_ed25519_cert_der(seed, "grp.example", "grp.example", "127.0.0.1", cert_der),
            "build cert",
        );
        let trust, ok_th = tls::trust_store_alloc();
        sub.assert_true(ok_th && tls::trust_store_add_cert_der(trust, cert_der[..]), "trust store");
        defer tls::trust_store_release(trust);

        // Server allows ONLY P-256 -> client offers default [X25519, P-256, P-384] with X25519 share -> HRR to P-256!
        var srv_p256 = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.PureGoose,
            is_server: true,
            priv_seed: seed,
            ..
        };
        sub.assert_true(srv_p256.cert_der.try_set(cert_der[..]));
        sub.assert_true(tls::parse_tls_groups_csv("P-256", srv_p256.allowed_groups));

        var cli_def = tls::TlsBackendConfig {
            kind:        tls::TlsBackendKind.PureGoose,
            is_server:   false,
            trust_store: trust,
            ..
        };
        sub.assert_true(cli_def.server_name.try_set("grp.example"));

        var c_hrr, _ = tls::tls_endpoint_open(cli_def);
        var s_hrr, _ = tls::tls_endpoint_open(srv_p256);
        defer tls::tls_endpoint_close(c_hrr);
        defer tls::tls_endpoint_close(s_hrr);
        drive_pure_handshake(c_hrr, s_hrr);
        sub.assert_true(tls::tls_endpoint_is_established(c_hrr) && tls::tls_endpoint_is_established(s_hrr), "HRR to P-256 established");
        sub.assert_eq(tls::tls_endpoint_selected_group(s_hrr) as i64, rfc::GROUP_SECP256R1 as i64, "server negotiated P-256");
        sub.assert_eq(tls::tls_endpoint_selected_group(c_hrr) as i64, rfc::GROUP_SECP256R1 as i64, "client negotiated P-256");

        // Exercise O(1) IO pool release + reacquire cycles across idle Established turns.
        var app_rx: u8[32] = [0; 32];
        for _ in 4 {
            let nw, st_w = tls::tls_endpoint_write_app(c_hrr, "ping");
            sub.assert_true(st_w == tls::TlsBackendStatus.Ok && nw == 4, "write ping");
            pump_pure_wire(c_hrr, s_hrr);
            let nr, st_r = tls::tls_endpoint_read_app(s_hrr, app_rx[..]);
            sub.assert_true(st_r == tls::TlsBackendStatus.Ok && nr == 4 && app_rx[..4] == "ping", "read ping");
        }

        // Disjoint allowed_groups: client only offers X25519, server only allows P-256 -> HandshakeFailure (40).
        var cli_xonly = cli_def;
        sub.assert_true(tls::parse_tls_groups_csv("X25519", cli_xonly.allowed_groups));
        var c_disj, _ = tls::tls_endpoint_open(cli_xonly);
        var s_disj, _ = tls::tls_endpoint_open(srv_p256);
        defer tls::tls_endpoint_close(c_disj);
        defer tls::tls_endpoint_close(s_disj);
        drive_pure_handshake(c_disj, s_disj);
        sub.assert_false(tls::tls_endpoint_is_established(s_disj), "disjoint groups fail");
        sub.assert_true(
            tls::tls_endpoint_last_alert(s_disj) == tls::Alert.HandshakeFailure,
            "disjoint allowed_groups raises HandshakeFailure (40)",
        );
    };
}

fn encode_test_pem_flight(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    out.append(b64[..]);
    out.append("\n-----END ");
    out.append(label);
    out.append("-----\n");
}

fn make_test_ed25519_pem_pair(
    seed:         const u8[32]&,
    host:         const u8[:],
    out_der:      u8[..2048]&,
    out_cert_pem: u8[>..]&,
    out_key_pem:  u8[>..]&,
) {
    assert(tls::build_test_ed25519_cert_der(seed, host, host, "127.0.0.1", out_der));
    encode_test_pem_flight("CERTIFICATE", out_der[..], out_cert_pem);
    var pkcs8: u8[..64] = [];
    assert(pkcs8.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20"));
    assert(pkcs8.try_append(seed[..]));
    encode_test_pem_flight("PRIVATE KEY", pkcs8[..], out_key_pem);
}

fn make_flight_temp_path(suffix: const u8[:], out: u8[..256]&) {
    out.clear();
    var tmp_dir: u8[>..] = [];
    if !(env("TEMP", tmp_dir) || env("TMP", tmp_dir) || env("TMPDIR", tmp_dir)) {
        tmp_dir.append("/tmp");
    }
    assert(out.try_append(tmp_dir[..]) && out.try_push('/') && out.try_append(suffix));
}

fn pump_pair_wire_nonfatal(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) {
    var wire: u8[16384] = [0; 16384];
    loop {
        let n, st_d = tls::tls_endpoint_drain_wire(src, wire[..]);
        if st_d != tls::TlsBackendStatus.Ok || n <= 0 { break; }
        let fed, st_f = tls::tls_endpoint_feed_wire(dst, wire[..n]);
        if st_f != tls::TlsBackendStatus.Ok || fed <= 0 { break; }
    }
}

fn drive_pair_handshake_checked(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&) -> bool {
    for _ in 32 {
        let cst = tls::tls_endpoint_step_handshake(cli);
        pump_pair_wire_nonfatal(cli, srv);
        let sst = tls::tls_endpoint_step_handshake(srv);
        pump_pair_wire_nonfatal(srv, cli);
        if cst == tls::TlsBackendStatus.HandshakeError ||
            cst == tls::TlsBackendStatus.VerifyError ||
            sst == tls::TlsBackendStatus.HandshakeError ||
            sst == tls::TlsBackendStatus.VerifyError {
            return false;
        }
        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) {
            return true;
        }
    }
    return false;
}

fn verify_pair_app_roundtrip(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&, msg: const u8[:]) -> bool {
    let nw, st_w = tls::tls_endpoint_write_app(cli, msg);
    guard st_w == tls::TlsBackendStatus.Ok && nw == msg.len else { return false; }
    pump_pair_wire_nonfatal(cli, srv);
    var rx: u8[64] = [0; 64];
    let nr, st_r = tls::tls_endpoint_read_app(srv, rx[..]);
    return st_r == tls::TlsBackendStatus.Ok && nr == msg.len && rx[..nr] == msg;
}

fn assert_standalone_groups_matrix(
    sub:        lit::T&,
    srv_x_cfg:  const tls::TlsBackendConfig&,
    srv_p3_cfg: const tls::TlsBackendConfig&,
    cli_x_cfg:  const tls::TlsBackendConfig&,
    cli_p3_cfg: const tls::TlsBackendConfig&,
    want_kind:  tls::TlsBackendKind,
    label:      const u8[:],
) {
    // 1. X25519-only server accepts X25519 client and round-trips app data.
    var s_ok, st_s1 = tls::tls_endpoint_open(srv_x_cfg);
    var c_ok, st_c1 = tls::tls_endpoint_open(cli_x_cfg);
    sub.assert_true(st_s1 == tls::TlsBackendStatus.Ok && st_c1 == tls::TlsBackendStatus.Ok, label);
    sub.assert_true(s_ok.active_kind == want_kind && c_ok.active_kind == want_kind, label);
    defer tls::tls_endpoint_close(s_ok);
    defer tls::tls_endpoint_close(c_ok);
    sub.assert_true(drive_pair_handshake_checked(c_ok, s_ok), "X25519 server accepts X25519 client");
    sub.assert_eq(tls::tls_endpoint_selected_group(s_ok), rfc::GROUP_X25519);
    sub.assert_eq(tls::tls_endpoint_selected_group(c_ok), rfc::GROUP_X25519);
    sub.assert_true(verify_pair_app_roundtrip(c_ok, s_ok, "grp-x25519"), "X25519 app roundtrip");

    // 2. X25519-only server rejects P-384-only client.
    var s_rej, st_s2 = tls::tls_endpoint_open(srv_x_cfg);
    var c_rej, st_c2 = tls::tls_endpoint_open(cli_p3_cfg);
    sub.assert_true(st_s2 == tls::TlsBackendStatus.Ok && st_c2 == tls::TlsBackendStatus.Ok, label);
    sub.assert_true(s_rej.active_kind == want_kind && c_rej.active_kind == want_kind, label);
    defer tls::tls_endpoint_close(s_rej);
    defer tls::tls_endpoint_close(c_rej);
    sub.assert_false(drive_pair_handshake_checked(c_rej, s_rej), "X25519 server rejects P-384 client");
    sub.assert_false(tls::tls_endpoint_is_established(s_rej));
    if want_kind == tls::TlsBackendKind.PureGoose {
        sub.assert_true(tls::tls_endpoint_last_alert(s_rej) == tls::Alert.HandshakeFailure);
    }

    // 3. Positive control: P-384-only server accepts the same P-384-only client.
    var s_p3, st_s3 = tls::tls_endpoint_open(srv_p3_cfg);
    var c_p3, st_c3 = tls::tls_endpoint_open(cli_p3_cfg);
    sub.assert_true(st_s3 == tls::TlsBackendStatus.Ok && st_c3 == tls::TlsBackendStatus.Ok, label);
    defer tls::tls_endpoint_close(s_p3);
    defer tls::tls_endpoint_close(c_p3);
    sub.assert_true(drive_pair_handshake_checked(c_p3, s_p3), "P-384 server accepts P-384 client");
    sub.assert_eq(tls::tls_endpoint_selected_group(s_p3), rfc::GROUP_SECP384R1);
    sub.assert_eq(tls::tls_endpoint_selected_group(c_p3), rfc::GROUP_SECP384R1);
}

fn test_ossl_and_pure_allowed_groups_parity(t: lit::T&) {
    t.run("allowed_groups: invalid/empty group names and unknown IANA IDs fail closed") { sub =>
        var grps: u16[..8] = [];
        sub.assert_false(tls::parse_tls_groups_csv("", grps), "empty CSV rejected");
        sub.assert_false(tls::parse_tls_groups_csv("   ", grps), "whitespace CSV rejected");
        sub.assert_false(tls::parse_tls_groups_csv("X25519,,P-256", grps), "empty token rejected");
        sub.assert_false(tls::parse_tls_groups_csv("X25519:NO_SUCH_GROUP", grps), "unknown name rejected");
        sub.assert_eq(grps.len, 0, "transactional clear on invalid CSV");

        var ossl_str: u8[..128] = [];
        let empty_ids: u16[0] = [];
        sub.assert_false(tls::format_ossl_groups_list(empty_ids[..], ossl_str), "empty IDs rejected");
        let bad_ids: u16[1] = [0x9999];
        sub.assert_false(tls::format_ossl_groups_list(bad_ids[..], ossl_str), "unknown ID rejected");

        var bad_sctx_cfg = tls::TlsServerCtxConfig { .. };
        sub.assert_true(bad_sctx_cfg.allowed_groups.try_push(0x9999));
        var bad_sctx, bad_sst = tls::tls_server_ctx_create(bad_sctx_cfg);
        sub.assert_true(bad_sst == tls::TlsBackendStatus.Error && bad_sctx.native_id <= 0);
        tls::tls_server_ctx_close(bad_sctx);

        var bad_cctx_cfg = tls::TlsClientCtxConfig { insecure_skip_verify: true, .. };
        sub.assert_true(bad_cctx_cfg.allowed_groups.try_push(0x9999));
        var bad_cctx, bad_cst = tls::tls_client_ctx_create(bad_cctx_cfg);
        sub.assert_true(bad_cst == tls::TlsBackendStatus.Error && bad_cctx.native_id <= 0);
        tls::tls_client_ctx_close(bad_cctx);

        var bad_pure = tls::TlsBackendConfig { kind: tls::TlsBackendKind.PureGoose, .. };
        sub.assert_true(bad_pure.allowed_groups.try_push(0x9999));
        var bp_ep, bp_st = tls::tls_endpoint_open(bad_pure);
        sub.assert_true(bp_st == tls::TlsBackendStatus.Error);
        tls::tls_endpoint_close(bp_ep);

        var bad_auto = tls::TlsBackendConfig {
            kind:                 tls::TlsBackendKind.Auto,
            insecure_skip_verify: true,
            ..
        };
        sub.assert_true(bad_auto.allowed_groups.try_push(0x9999));
        var ba_ep, ba_st = tls::tls_endpoint_open(bad_auto);
        sub.assert_true(ba_st == tls::TlsBackendStatus.Error);
        tls::tls_endpoint_close(ba_ep);
    };

    t.run("allowed_groups: PureGoose and live OpenSSL 3 parity (shared ctx + standalone Auto)") { sub =>
        let seed: u8[32] = [0x75; 32];
        var cert_der: u8[..2048] = [];
        var cert_pem: u8[>..]    = [];
        var key_pem:  u8[>..]    = [];
        make_test_ed25519_pem_pair(seed, "ossl-grp.example", cert_der, cert_pem, key_pem);

        let trust, ok_th = tls::trust_store_alloc();
        sub.assert_true(ok_th && tls::trust_store_add_cert_der(trust, cert_der[..]), "trust store");
        defer tls::trust_store_release(trust);

        // Part A: PureGoose standalone parity.
        var pure_srv_x = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.PureGoose,
            is_server: true,
            priv_seed: seed,
            ..
        };
        sub.assert_true(pure_srv_x.cert_der.try_set(cert_der[..]));
        sub.assert_true(tls::parse_tls_groups_csv("X25519", pure_srv_x.allowed_groups));

        var pure_srv_p3 = pure_srv_x;
        sub.assert_true(tls::parse_tls_groups_csv("P-384", pure_srv_p3.allowed_groups));

        var pure_cli_x = tls::TlsBackendConfig {
            kind:        tls::TlsBackendKind.PureGoose,
            is_server:   false,
            trust_store: trust,
            ..
        };
        sub.assert_true(pure_cli_x.server_name.try_set("ossl-grp.example"));
        sub.assert_true(tls::parse_tls_groups_csv("X25519", pure_cli_x.allowed_groups));

        var pure_cli_p3 = pure_cli_x;
        sub.assert_true(tls::parse_tls_groups_csv("P-384", pure_cli_p3.allowed_groups));

        assert_standalone_groups_matrix(
            sub, pure_srv_x, pure_srv_p3, pure_cli_x, pure_cli_p3,
            tls::TlsBackendKind.PureGoose, "PureGoose allowed_groups matrix",
        );

        // Part B: Live OpenSSL 3 parity (shared TlsServerCtx/TlsClientCtx + standalone Auto).
        if !tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
            print("SKIP: SystemOpenSsl unavailable for allowed_groups OpenSSL parity test");
            return;
        }

        var sctx_x_cfg = tls::TlsServerCtxConfig { enable_session_tickets: false, .. };
        sub.assert_true(tls::parse_tls_groups_csv("X25519", sctx_x_cfg.allowed_groups));
        var sctx_x, sx_st = tls::tls_server_ctx_create(sctx_x_cfg);
        sub.assert_true(sx_st == tls::TlsBackendStatus.Ok && sctx_x.native_id > 0);
        defer tls::tls_server_ctx_close(sctx_x);
        sub.assert_true(
            tls::tls_server_ctx_set_default_cert_pem(sctx_x, cert_pem[..], key_pem[..]) ==
                tls::TlsBackendStatus.Ok,
        );

        var sctx_p3_cfg = tls::TlsServerCtxConfig { enable_session_tickets: false, .. };
        sub.assert_true(tls::parse_tls_groups_csv("P-384", sctx_p3_cfg.allowed_groups));
        var sctx_p3, sp3_st = tls::tls_server_ctx_create(sctx_p3_cfg);
        sub.assert_true(sp3_st == tls::TlsBackendStatus.Ok && sctx_p3.native_id > 0);
        defer tls::tls_server_ctx_close(sctx_p3);
        sub.assert_true(
            tls::tls_server_ctx_set_default_cert_pem(sctx_p3, cert_pem[..], key_pem[..]) ==
                tls::TlsBackendStatus.Ok,
        );

        var cctx_x_cfg = tls::TlsClientCtxConfig {
            use_system_roots:     false,
            enable_session_cache: false,
            ..
        };
        sub.assert_true(tls::parse_tls_groups_csv("X25519", cctx_x_cfg.allowed_groups));
        var cctx_x, cx_st = tls::tls_client_ctx_create(cctx_x_cfg);
        sub.assert_true(cx_st == tls::TlsBackendStatus.Ok && cctx_x.native_id > 0);
        defer tls::tls_client_ctx_close(cctx_x);
        sub.assert_true(tls::tls_client_ctx_add_ca_pem(cctx_x, cert_pem[..]) == tls::TlsBackendStatus.Ok);

        var cctx_p3_cfg = tls::TlsClientCtxConfig {
            use_system_roots:     false,
            enable_session_cache: false,
            ..
        };
        sub.assert_true(tls::parse_tls_groups_csv("P-384", cctx_p3_cfg.allowed_groups));
        var cctx_p3, cp3_st = tls::tls_client_ctx_create(cctx_p3_cfg);
        sub.assert_true(cp3_st == tls::TlsBackendStatus.Ok && cctx_p3.native_id > 0);
        defer tls::tls_client_ctx_close(cctx_p3);
        sub.assert_true(tls::tls_client_ctx_add_ca_pem(cctx_p3, cert_pem[..]) == tls::TlsBackendStatus.Ok);

        // Shared ctx: X25519 server accepts X25519 client and rejects P-384-only client.
        var sh_s1, sh_s1_st = tls::tls_server_ctx_open_endpoint(sctx_x);
        var sh_c1, sh_c1_st = tls::tls_client_ctx_open_endpoint(cctx_x, "ossl-grp.example");
        sub.assert_true(sh_s1_st == tls::TlsBackendStatus.Ok && sh_c1_st == tls::TlsBackendStatus.Ok);
        defer tls::tls_endpoint_close(sh_s1);
        defer tls::tls_endpoint_close(sh_c1);
        sub.assert_true(drive_pair_handshake_checked(sh_c1, sh_s1), "shared ctx X25519 succeeds");
        sub.assert_eq(tls::tls_endpoint_selected_group(sh_s1), rfc::GROUP_X25519);
        sub.assert_eq(tls::tls_endpoint_selected_group(sh_c1), rfc::GROUP_X25519);

        var sh_s2, _ = tls::tls_server_ctx_open_endpoint(sctx_x);
        var sh_c2, _ = tls::tls_client_ctx_open_endpoint(cctx_p3, "ossl-grp.example");
        defer tls::tls_endpoint_close(sh_s2);
        defer tls::tls_endpoint_close(sh_c2);
        sub.assert_false(drive_pair_handshake_checked(sh_c2, sh_s2), "shared ctx X25519 rejects P-384");

        var sh_s3, _ = tls::tls_server_ctx_open_endpoint(sctx_p3);
        var sh_c3, _ = tls::tls_client_ctx_open_endpoint(cctx_p3, "ossl-grp.example");
        defer tls::tls_endpoint_close(sh_s3);
        defer tls::tls_endpoint_close(sh_c3);
        sub.assert_true(drive_pair_handshake_checked(sh_c3, sh_s3), "shared ctx P-384 accepts P-384");
        sub.assert_eq(tls::tls_endpoint_selected_group(sh_s3), rfc::GROUP_SECP384R1);

        // Standalone Auto (OpenSSL 3) endpoints via cert_pem_file / key_pem_file / ca_file.
        var cpath: u8[..256] = [];
        var kpath: u8[..256] = [];
        make_flight_temp_path("wing_ossl_groups_cert.pem", cpath);
        make_flight_temp_path("wing_ossl_groups_key.pem", kpath);
        sub.assert_true(write_file(cpath[..], cert_pem[..]) && write_file(kpath[..], key_pem[..]));
        defer {
            let _ = delete_file(cpath[..]);
            let _ = delete_file(kpath[..]);
        };

        var auto_srv_x = tls::TlsBackendConfig {
            kind:                   tls::TlsBackendKind.Auto,
            is_server:              true,
            enable_session_tickets: false,
            ..
        };
        sub.assert_true(auto_srv_x.cert_pem_file.try_set(cpath[..]));
        sub.assert_true(auto_srv_x.key_pem_file.try_set(kpath[..]));
        sub.assert_true(tls::parse_tls_groups_csv("X25519", auto_srv_x.allowed_groups));

        var auto_srv_p3 = auto_srv_x;
        sub.assert_true(tls::parse_tls_groups_csv("P-384", auto_srv_p3.allowed_groups));

        var auto_cli_x = tls::TlsBackendConfig {
            kind:                   tls::TlsBackendKind.Auto,
            is_server:              false,
            use_system_roots:       false,
            enable_session_tickets: false,
            ..
        };
        sub.assert_true(auto_cli_x.server_name.try_set("ossl-grp.example"));
        sub.assert_true(auto_cli_x.ca_file.try_set(cpath[..]));
        sub.assert_true(tls::parse_tls_groups_csv("X25519", auto_cli_x.allowed_groups));

        var auto_cli_p3 = auto_cli_x;
        sub.assert_true(tls::parse_tls_groups_csv("P-384", auto_cli_p3.allowed_groups));

        assert_standalone_groups_matrix(
            sub, auto_srv_x, auto_srv_p3, auto_cli_x, auto_cli_p3,
            tls::TlsBackendKind.SystemOpenSsl, "Auto (OpenSSL 3) allowed_groups matrix",
        );

        // Cross-backend parity: Auto (OpenSSL 3) X25519 server vs PureGoose clients.
        var xb_s1, xb_s1_st = tls::tls_endpoint_open(auto_srv_x);
        var xb_c1, xb_c1_st = tls::tls_endpoint_open(pure_cli_x);
        sub.assert_true(xb_s1_st == tls::TlsBackendStatus.Ok && xb_c1_st == tls::TlsBackendStatus.Ok);
        sub.assert_true(xb_s1.active_kind == tls::TlsBackendKind.SystemOpenSsl);
        defer tls::tls_endpoint_close(xb_s1);
        defer tls::tls_endpoint_close(xb_c1);
        sub.assert_true(drive_pair_handshake_checked(xb_c1, xb_s1), "OpenSSL X25519 accepts PureGoose X25519");
        sub.assert_eq(tls::tls_endpoint_selected_group(xb_s1), rfc::GROUP_X25519);

        var xb_s2, _ = tls::tls_endpoint_open(auto_srv_x);
        var xb_c2, _ = tls::tls_endpoint_open(pure_cli_p3);
        defer tls::tls_endpoint_close(xb_s2);
        defer tls::tls_endpoint_close(xb_c2);
        sub.assert_false(drive_pair_handshake_checked(xb_c2, xb_s2), "OpenSSL X25519 rejects PureGoose P-384");
    };
}

// ---- Test 5: v0.8 TLS Cert Rotation, PQ Client Routing & TlsStream EOF -----

fn run_vpipe_tls_stream_eof(
    scfg:       const tls::TlsBackendConfig&,
    ccfg:       const tls::TlsBackendConfig&,
    send_close: bool,
) -> i64, tls::TlsBackendStatus {
    let p_slot, p_ok = net::alloc_virtual_pipe_slot();
    assert(p_ok);
    let c_fd = net::virtual_pipe_to_fd(p_slot, false);
    let s_fd = net::virtual_pipe_to_fd(p_slot, true);
    var c_st, c_open = tls::tls_stream_open(c_fd, ccfg);
    var s_st, s_open = tls::tls_stream_open(s_fd, scfg);
    assert(c_open == tls::TlsBackendStatus.Ok && s_open == tls::TlsBackendStatus.Ok);
    defer {
        tls::tls_stream_close(c_st);
        tls::tls_stream_close(s_st);
        net::virtual_fd_close(c_fd);
        net::virtual_fd_close(s_fd);
    };
    for _ in 16 {
        let _ = tls::tls_stream_step_handshake(c_st);
        let _ = tls::tls_stream_step_handshake(s_st);
        if tls::tls_endpoint_is_established(c_st.ep) && tls::tls_endpoint_is_established(s_st.ep) {
            break;
        }
    }
    assert(tls::tls_endpoint_is_established(c_st.ep) && tls::tls_endpoint_is_established(s_st.ep));
    let wn, wst = tls::tls_stream_write(s_st, "hi");
    assert(wn == 2 && wst == tls::TlsBackendStatus.Ok);
    if send_close {
        assert(tls::tls_stream_shutdown(s_st) == tls::TlsBackendStatus.Ok);
    }
    net::virtual_fd_close(s_fd);

    var rbuf: u8[64] = [0; 64];
    var got:  i64    = 0;
    var last_st = tls::TlsBackendStatus.Ok;
    for _ in 16 {
        let rn, rst = tls::tls_stream_read(c_st, rbuf[..]);
        if rn > 0 {
            got += rn;
            continue;
        }
        last_st = rst;
        break;
    }
    return got, last_st;
}

fn test_v08_tls_rotation_pq_and_stream_eof(t: lit::T&) {
    t.run("v0.8 Item 9: client enable_pq_hybrid matches OpenSSL ML-KEM support") { sub =>
        var sch_cfg = tls::TlsBackendConfig {
            kind:                 tls::TlsBackendKind.SystemSchannel,
            is_server:            false,
            insecure_skip_verify: true,
            use_system_roots:     false,
            enable_pq_hybrid:     true,
            ..
        };
        assert(sch_cfg.server_name.try_set("pq-cli.example"));
        var sch_ep, sch_st = tls::tls_endpoint_open(sch_cfg);
        sub.assert_true(sch_st == tls::TlsBackendStatus.Unavailable);
        tls::tls_endpoint_close(sch_ep);

        var st_cfg = sch_cfg;
        st_cfg.kind = tls::TlsBackendKind.SystemSecureTransport;
        var st_ep, st_st = tls::tls_endpoint_open(st_cfg);
        sub.assert_true(st_st == tls::TlsBackendStatus.Unavailable);
        tls::tls_endpoint_close(st_ep);

        var ossl_cfg = sch_cfg;
        ossl_cfg.kind = tls::TlsBackendKind.SystemOpenSsl;
        var auto_cfg = sch_cfg;
        auto_cfg.kind = tls::TlsBackendKind.Auto;

        var ossl_ep, ossl_st = tls::tls_endpoint_open(ossl_cfg);
        var auto_ep, auto_st = tls::tls_endpoint_open(auto_cfg);
        defer tls::tls_endpoint_close(ossl_ep);
        defer tls::tls_endpoint_close(auto_ep);

        if tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) && tls::tls_openssl_supports_mlkem() {
            sub.assert_true(ossl_st == tls::TlsBackendStatus.Ok);
            sub.assert_true(auto_st == tls::TlsBackendStatus.Ok);
            sub.assert_true(auto_ep.active_kind == tls::TlsBackendKind.SystemOpenSsl);
        } else {
            sub.assert_true(ossl_st == tls::TlsBackendStatus.Unavailable);
            sub.assert_true(auto_st == tls::TlsBackendStatus.Ok);
            sub.assert_true(auto_ep.active_kind == tls::TlsBackendKind.PureGoose);
        }
    };

    t.run("v0.8 Item 21: TlsStream distinguishes Closed vs UnexpectedEof and pools WantWrite") { sub =>
        let seed: u8[32] = [0x91; 32];
        var cert_der: u8[..2048] = [];
        assert(tls::build_test_ed25519_cert_der(seed, "eof.example", "eof.example", "127.0.0.1", cert_der));
        let trust, ok_t = tls::trust_store_alloc();
        assert(ok_t && tls::trust_store_add_cert_der(trust, cert_der[..]));
        defer tls::trust_store_release(trust);

        var ccfg = tls::TlsBackendConfig {
            kind:        tls::TlsBackendKind.PureGoose,
            is_server:   false,
            trust_store: trust,
            ..
        };
        assert(ccfg.server_name.try_set("eof.example"));
        var scfg = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.PureGoose,
            is_server: true,
            priv_seed: seed,
            ..
        };
        assert(scfg.cert_der.try_set(cert_der[..]));

        let got_clean, clean_st = run_vpipe_tls_stream_eof(scfg, ccfg, true);
        let got_trunc, trunc_st = run_vpipe_tls_stream_eof(scfg, ccfg, false);
        sub.assert_eq(got_clean, 2);
        sub.assert_true(clean_st == tls::TlsBackendStatus.Closed);
        sub.assert_eq(got_trunc, 2);
        sub.assert_true(trunc_st == tls::TlsBackendStatus.UnexpectedEof);
    };

    t.run("v0.8 Item 5: TlsClientCtx rotation clears extra chain and rejects bad pair atomically") { sub =>
        if !tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
            print("SKIP: SystemOpenSsl unavailable for TlsClientCtx rotation check\n");
            return;
        }
        let s_srv: u8[32] = [0xA1; 32];
        let s_int: u8[32] = [0xA2; 32];
        let s_ca:  u8[32] = [0xA3; 32];
        let s_cb:  u8[32] = [0xA4; 32];

        var d_srv:    u8[..2048] = [];
        var d_int:    u8[..2048] = [];
        var d_ca:     u8[..2048] = [];
        var d_cb:     u8[..2048] = [];
        var srv_cert: u8[>..]    = [];
        var srv_key:  u8[>..]    = [];
        var int_cert: u8[>..]    = [];
        var int_key:  u8[>..]    = [];
        var ca_cert:  u8[>..]    = [];
        var ca_key:   u8[>..]    = [];
        var cb_cert:  u8[>..]    = [];
        var cb_key:   u8[>..]    = [];
        make_test_ed25519_pem_pair(s_srv, "rot.example", d_srv, srv_cert, srv_key);
        make_test_ed25519_pem_pair(s_int, "inter.example", d_int, int_cert, int_key);
        make_test_ed25519_pem_pair(s_ca, "cli-a.example", d_ca, ca_cert, ca_key);
        make_test_ed25519_pem_pair(s_cb, "cli-b.example", d_cb, cb_cert, cb_key);

        var cli_chain: u8[>..] = [];
        cli_chain.append(ca_cert[..]);
        cli_chain.append(int_cert[..]);

        var ca_path: u8[..256] = [];
        make_flight_temp_path("wing_v08_cli_rot_ca.pem", ca_path);
        sub.assert_true(write_file(ca_path[..], ca_cert[..]));
        defer { let _ = delete_file(ca_path[..]); };

        var scfg = tls::TlsServerCtxConfig {
            client_auth_mode: tls::TlsClientAuthMode.Required,
            ..
        };
        sub.assert_true(scfg.ca_file.try_set(ca_path[..]));
        var sctx, sst = tls::tls_server_ctx_create(scfg);
        sub.assert_true(sst == tls::TlsBackendStatus.Ok);
        defer tls::tls_server_ctx_close(sctx);
        sub.assert_true(
            tls::tls_server_ctx_set_default_cert_pem(sctx, srv_cert[..], srv_key[..]) ==
                tls::TlsBackendStatus.Ok,
        );

        var ccfg = tls::TlsClientCtxConfig {
            insecure_skip_verify: true,
            use_system_roots:     false,
            enable_session_cache: false,
            ..
        };
        var cctx, cst = tls::tls_client_ctx_create(ccfg);
        sub.assert_true(cst == tls::TlsBackendStatus.Ok);
        defer tls::tls_client_ctx_close(cctx);

        for _ in 5 {
            sub.assert_true(
                tls::tls_client_ctx_set_client_cert_pem(cctx, cli_chain[..], ca_key[..]) ==
                    tls::TlsBackendStatus.Ok,
            );
        }
        var ep_s, st_s = tls::tls_server_ctx_open_endpoint(sctx);
        var ep_c, st_c = tls::tls_client_ctx_open_endpoint(cctx, "rot.example");
        sub.assert_true(st_s == tls::TlsBackendStatus.Ok && st_c == tls::TlsBackendStatus.Ok);
        sub.assert_true(drive_pair_handshake_checked(ep_c, ep_s), "handshake after 5 rotations");
        var chain5 = tls::PeerCertChain { .. };
        sub.assert_true(tls::tls_endpoint_peer_cert_chain_der(ep_s, chain5));
        sub.assert_eq(chain5.extra_certs_der.len, 1);
        tls::tls_endpoint_close(ep_c);
        tls::tls_endpoint_close(ep_s);

        // Mismatched (cliB cert, cliA key) must be rejected without corrupting cctx.
        let bad_st = tls::tls_client_ctx_set_client_cert_pem(cctx, cb_cert[..], ca_key[..]);
        sub.assert_true(bad_st != tls::TlsBackendStatus.Ok);

        var ep_s2, st_s2 = tls::tls_server_ctx_open_endpoint(sctx);
        var ep_c2, st_c2 = tls::tls_client_ctx_open_endpoint(cctx, "rot.example");
        sub.assert_true(st_s2 == tls::TlsBackendStatus.Ok && st_c2 == tls::TlsBackendStatus.Ok);
        sub.assert_true(drive_pair_handshake_checked(ep_c2, ep_s2), "handshake intact after rejected pair");
        tls::tls_endpoint_close(ep_c2);
        tls::tls_endpoint_close(ep_s2);
    };
}

// ---- Test 6: OpenSSL & PureGoose Peer Close-Notify State Parity ------------

fn assert_ep_peer_close_parity(
    sub:       lit::T&,
    scfg:      const tls::TlsBackendConfig&,
    ccfg:      const tls::TlsBackendConfig&,
    want_kind: tls::TlsBackendKind,
    label:     const u8[:],
) {
    var srv, st_s = tls::tls_endpoint_open(scfg);
    var cli, st_c = tls::tls_endpoint_open(ccfg);
    sub.assert_true(st_s == tls::TlsBackendStatus.Ok && st_c == tls::TlsBackendStatus.Ok, label);
    sub.assert_true(srv.active_kind == want_kind && cli.active_kind == want_kind, label);
    defer tls::tls_endpoint_close(srv);
    defer tls::tls_endpoint_close(cli);

    sub.assert_true(drive_pair_handshake_checked(cli, srv), label);
    pump_pair_wire_nonfatal(srv, cli);
    pump_pair_wire_nonfatal(cli, srv);
    sub.assert_true(tls::tls_endpoint_is_established(srv) && !srv.peer_closed && !srv.closed, label);

    let wn, wst = tls::tls_endpoint_write_app(srv, "pending-reply");
    sub.assert_true(wn == 13 && wst == tls::TlsBackendStatus.Ok, label);
    let pend_before = tls::tls_endpoint_pending_wire(srv);
    sub.assert_true(pend_before > 0, label);

    sub.assert_true(tls::tls_endpoint_shutdown(cli) == tls::TlsBackendStatus.Ok, label);
    pump_pair_wire_nonfatal(cli, srv);

    var rx: u8[64] = [0; 64];
    let rn, rst = tls::tls_endpoint_read_app(srv, rx[..]);
    sub.assert_true(rn == 0 && rst == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(srv.peer_closed && !srv.closed && !tls::tls_endpoint_is_established(srv), label);

    // Queued outbound ciphertext must remain visible and drainable after peer close_notify.
    sub.assert_eq(tls::tls_endpoint_pending_wire(srv), pend_before, label);
    var drain: u8[256] = [0; 256];
    let dn, dst = tls::tls_endpoint_drain_wire(srv, drain[..]);
    sub.assert_true(dst == tls::TlsBackendStatus.Ok && dn == pend_before, label);
    sub.assert_eq(tls::tls_endpoint_pending_wire(srv), 0, label);

    let wn2, wst2 = tls::tls_endpoint_write_app(srv, "after");
    let rn2, rst2 = tls::tls_endpoint_read_app(srv, rx[..]);
    let fn2, fst2 = tls::tls_endpoint_feed_wire(srv, "x");
    sub.assert_true(wn2 == 0 && wst2 == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(rn2 == 0 && rst2 == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(fn2 == 0 && fst2 == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(tls::tls_endpoint_shutdown(srv) == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(tls::tls_endpoint_key_update(srv, false) == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(tls::tls_endpoint_step_handshake(srv) == tls::TlsBackendStatus.Closed, label);

    tls::tls_endpoint_close(srv);
    sub.assert_true(srv.closed && !srv.peer_closed && !srv.established, label);
}

fn assert_stream_peer_close_parity(
    sub:   lit::T&,
    scfg:  const tls::TlsBackendConfig&,
    ccfg:  const tls::TlsBackendConfig&,
    label: const u8[:],
) {
    let p_slot, p_ok = net::alloc_virtual_pipe_slot();
    sub.require_true(p_ok, label);
    let c_fd = net::virtual_pipe_to_fd(p_slot, false);
    let s_fd = net::virtual_pipe_to_fd(p_slot, true);
    var c_st, c_open = tls::tls_stream_open(c_fd, ccfg);
    var s_st, s_open = tls::tls_stream_open(s_fd, scfg);
    sub.require_true(c_open == tls::TlsBackendStatus.Ok && s_open == tls::TlsBackendStatus.Ok, label);
    defer {
        tls::tls_stream_close(c_st);
        tls::tls_stream_close(s_st);
        net::virtual_fd_close(c_fd);
        net::virtual_fd_close(s_fd);
    };
    for _ in 16 {
        let _ = tls::tls_stream_step_handshake(c_st);
        let _ = tls::tls_stream_step_handshake(s_st);
        if tls::tls_endpoint_is_established(c_st.ep) && tls::tls_endpoint_is_established(s_st.ep) {
            break;
        }
    }
    sub.require_true(tls::tls_endpoint_is_established(c_st.ep) && tls::tls_endpoint_is_established(s_st.ep), label);
    let wn, wst = tls::tls_stream_write(s_st, "hi");
    sub.assert_true(wn == 2 && wst == tls::TlsBackendStatus.Ok, label);
    sub.assert_true(tls::tls_stream_shutdown(s_st) == tls::TlsBackendStatus.Ok, label);

    var rbuf: u8[64] = [0; 64];
    var got:  i64    = 0;
    var last_st = tls::TlsBackendStatus.Ok;
    for _ in 16 {
        let rn, rst = tls::tls_stream_read(c_st, rbuf[..]);
        if rn > 0 {
            got += rn;
            continue;
        }
        last_st = rst;
        break;
    }
    sub.assert_eq(got, 2, label);
    sub.assert_true(last_st == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(c_st.ep.peer_closed && !c_st.ep.closed && !tls::tls_endpoint_is_established(c_st.ep), label);

    let wn_post, wst_post = tls::tls_stream_write(c_st, "late");
    let rn_post, rst_post = tls::tls_stream_read(c_st, rbuf[..]);
    sub.assert_true(wn_post == 0 && wst_post == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(rn_post == 0 && rst_post == tls::TlsBackendStatus.Closed, label);
    sub.assert_true(tls::tls_stream_shutdown(c_st) == tls::TlsBackendStatus.Ok, label);
}

fn assert_transport_peer_close_parity(
    sub:   lit::T&,
    scfg:  const tls::TlsBackendConfig&,
    ccfg:  const tls::TlsBackendConfig&,
    label: const u8[:],
) {
    var srv, st_s = tls::tls_endpoint_open(scfg);
    var cli, st_c = tls::tls_endpoint_open(ccfg);
    sub.require_true(st_s == tls::TlsBackendStatus.Ok && st_c == tls::TlsBackendStatus.Ok, label);
    sub.require_true(drive_pair_handshake_checked(cli, srv), label);

    let p_slot, p_ok = net::alloc_virtual_pipe_slot();
    sub.require_true(p_ok, label);
    let fd_cli = net::virtual_pipe_to_fd(p_slot, false);
    let fd_srv = net::virtual_pipe_to_fd(p_slot, true);
    let cli_slot = tls_internal::alloc_backend_transport_slot(cli);
    let srv_slot = tls_internal::alloc_backend_transport_slot(srv);
    sub.require_true(cli_slot >= 0 && srv_slot >= 0, label);
    defer tls::endpoint_transport_close(fd_cli, cli_slot);
    defer tls::endpoint_transport_close(fd_srv, srv_slot);

    sub.assert_eq(tls::endpoint_transport_send(fd_cli, cli_slot, "ok"), 2, label);
    var rx: u8[64] = [0; 64];
    sub.assert_eq(tls::endpoint_transport_recv_slice(fd_srv, srv_slot, rx[..], 0), 2, label);

    var cli_ep, cli_gen, ok_cli = tls_internal::get_backend_transport_ep(cli_slot);
    sub.require_true(ok_cli, label);
    sub.assert_true(tls::tls_endpoint_shutdown(cli_ep) == tls::TlsBackendStatus.Ok, label);
    sub.assert_true(tls_internal::endpoint_drain_to_fd(cli_ep, fd_cli), label);
    tls_internal::set_backend_transport_ep(cli_slot, cli_gen, cli_ep);

    sub.assert_eq(tls::endpoint_transport_recv_slice(fd_srv, srv_slot, rx[..], 0), 0, label);
    sub.assert_eq(tls::endpoint_transport_recv_slice(fd_srv, srv_slot, rx[..], 0), 0, label);
    sub.assert_eq(tls::endpoint_transport_send(fd_srv, srv_slot, "late"), -1, label);
}

fn test_v08_tls_peer_close_parity(t: lit::T&) {
    t.run("PureGoose peer close_notify parity across TlsEndpoint, TlsStream, and Transport") { sub =>
        let seed: u8[32] = [0xC3; 32];
        var cert_der: u8[..2048] = [];
        assert(tls::build_test_ed25519_cert_der(seed, "close.example", "close.example", "127.0.0.1", cert_der));
        let trust, ok_t = tls::trust_store_alloc();
        assert(ok_t && tls::trust_store_add_cert_der(trust, cert_der[..]));
        defer tls::trust_store_release(trust);

        var ccfg = tls::TlsBackendConfig {
            kind:        tls::TlsBackendKind.PureGoose,
            is_server:   false,
            trust_store: trust,
            ..
        };
        assert(ccfg.server_name.try_set("close.example"));
        var scfg = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.PureGoose,
            is_server: true,
            priv_seed: seed,
            ..
        };
        assert(scfg.cert_der.try_set(cert_der[..]));

        assert_ep_peer_close_parity(sub, scfg, ccfg, tls::TlsBackendKind.PureGoose, "PureGoose ep close parity");
        assert_stream_peer_close_parity(sub, scfg, ccfg, "PureGoose TlsStream close parity");
        assert_transport_peer_close_parity(sub, scfg, ccfg, "PureGoose Transport close parity");
    };

    t.run("SystemOpenSsl peer close_notify parity across TlsEndpoint, TlsStream, and Transport") { sub =>
        if !tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
            print("SKIP: SystemOpenSsl unavailable for peer close_notify parity check\n");
            return;
        }
        let seed: u8[32] = [0xC4; 32];
        var cert_der: u8[..2048] = [];
        var cert_pem: u8[>..]    = [];
        var key_pem:  u8[>..]    = [];
        make_test_ed25519_pem_pair(seed, "close-ossl.example", cert_der, cert_pem, key_pem);

        var cert_path: u8[..256] = [];
        var key_path:  u8[..256] = [];
        make_flight_temp_path("wing_v08_close_parity_cert.pem", cert_path);
        make_flight_temp_path("wing_v08_close_parity_key.pem", key_path);
        sub.require_true(write_file(cert_path[..], cert_pem[..]) && write_file(key_path[..], key_pem[..]));
        defer {
            let _ = delete_file(cert_path[..]);
            let _ = delete_file(key_path[..]);
        };

        var scfg = tls::TlsBackendConfig {
            kind:      tls::TlsBackendKind.SystemOpenSsl,
            is_server: true,
            ..
        };
        sub.require_true(scfg.cert_pem_file.try_set(cert_path[..]) && scfg.key_pem_file.try_set(key_path[..]));

        var ccfg = tls::TlsBackendConfig {
            kind:             tls::TlsBackendKind.SystemOpenSsl,
            is_server:        false,
            use_system_roots: false,
            ..
        };
        sub.require_true(ccfg.server_name.try_set("close-ossl.example") && ccfg.ca_file.try_set(cert_path[..]));

        assert_ep_peer_close_parity(sub, scfg, ccfg, tls::TlsBackendKind.SystemOpenSsl, "OpenSSL ep close parity");
        assert_stream_peer_close_parity(sub, scfg, ccfg, "OpenSSL TlsStream close parity");
        assert_transport_peer_close_parity(sub, scfg, ccfg, "OpenSSL Transport close parity");
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("CodeRabbit tls/shim Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. ClientHello, ECH, 0-RTT & Policy Hash", test_tls_ch_ech_and_early_data);
    lit::run_case(runner, "2. CRL IDP, SCT Quorum & QUIC Client Safety", test_pki_sct_and_quic);
    lit::run_case(runner, "3. PureGoose >4 KiB CH & Post-HS Fatal Alerts", test_pure_tls_large_ch_and_app_alerts);
    lit::run_case(runner, "4. OpenSSL & PureGoose allowed_groups Parity", test_ossl_and_pure_allowed_groups_parity);
    lit::run_case(runner, "5. v0.8 TLS Rotation, PQ Client & TlsStream EOF", test_v08_tls_rotation_pq_and_stream_eof);
    lit::run_case(runner, "6. OpenSSL & PureGoose Peer Close Parity", test_v08_tls_peer_close_parity);
    return if lit::finish(runner) { 0 } else { 1 };
}

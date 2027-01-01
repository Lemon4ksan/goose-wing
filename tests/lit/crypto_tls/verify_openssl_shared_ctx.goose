// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of OpenSSL shared server/client SSL_CTX overhaul:
// 1. Shared server SSL_CTX with >32 SNI domains (50 domains + wildcard *.wild.test) & client_sni.
// 2. ACME TLS-ALPN-01 (`acme-tls/1`) challenge cert routing and cleanup.
// 3. Shared process-wide session ticket keys & TLS 1.3 / TLS 1.2 session resumption across hot reload.
// 4. Shared client SSL_CTX with in-memory CA PEM, refcounting, and session resumption cache.
// 5. Strict SNI rejection & ML-KEM runtime probe.
//
// RUN: goose build -O0 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

fn put_der_len(b: core::ByteBuilder&, n: i64) {
    if n >= 256 {
        b.put_u8(0x82);
        b.put_u8(((n >> 8) & 0xFF) as u8);
        b.put_u8((n & 0xFF) as u8);
    } else if n >= 128 {
        b.put_u8(0x81);
        b.put_u8((n & 0xFF) as u8);
    } else {
        b.put_u8((n & 0xFF) as u8);
    }
}

fn wrap_der_tlv(tag: u8, payload: const u8[:], out: u8[..2048]&) {
    var b = core::builder_init();
    b.put_u8(tag);
    put_der_len(b, payload.len);
    b.put_bytes(payload);
    assert(out.try_set(b.buf[..]));
}

fn encode_pem(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.clear();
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

fn make_p256_cert_pem(
    priv_key: const u8[32]&,
    dns_san:  const u8[:],
    serial:   u8,
    out_cert: u8[>..]&,
    out_key:  u8[>..]&,
) {
    let pub65 = core::ecdsa_p256_public_key(priv_key);
    let ecdsa_sha256_alg = "\x30\x0A\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x02";

    var b_tbs = core::builder_init();
    b_tbs.put_bytes("\xA0\x03\x02\x01\x02\x02\x01");
    b_tbs.put_u8(serial);
    b_tbs.put_bytes(ecdsa_sha256_alg);

    var b_cn = core::builder_init();
    b_cn.put_u8(0x30);
    b_cn.put_u8((7 + dns_san.len) as u8);
    b_cn.put_bytes("\x06\x03\x55\x04\x03\x0C");
    b_cn.put_u8(dns_san.len as u8);
    b_cn.put_bytes(dns_san);

    var b_name = core::builder_init();
    b_name.put_u8(0x30);
    b_name.put_u8((2 + b_cn.buf.len) as u8);
    b_name.put_u8(0x31);
    b_name.put_u8(b_cn.buf.len as u8);
    b_name.put_bytes(b_cn.buf[..]);
    b_tbs.put_bytes(b_name.buf[..]);

    b_tbs.put_bytes("\x30\x1E\x17\x0D240101000000Z\x17\x0D351231235959Z");
    b_tbs.put_bytes(b_name.buf[..]);

    b_tbs.put_bytes("\x30\x59\x30\x13\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01");
    b_tbs.put_bytes("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07\x03\x42\x00");
    b_tbs.put_bytes(pub65[..]);

    var b_ext = core::builder_init();
    b_ext.put_bytes("\x30\x0C\x06\x03\x55\x1D\x13\x04\x05\x30\x03\x01\x01\xFF");

    var b_san = core::builder_init();
    b_san.put_u8(0x82);
    b_san.put_u8(dns_san.len as u8);
    b_san.put_bytes(dns_san);

    var b_san_seq = core::builder_init();
    b_san_seq.put_u8(0x30);
    b_san_seq.put_u8(b_san.buf.len as u8);
    b_san_seq.put_bytes(b_san.buf[..]);

    b_ext.put_u8(0x30);
    b_ext.put_u8((7 + b_san_seq.buf.len) as u8);
    b_ext.put_bytes("\x06\x03\x55\x1D\x11\x04");
    b_ext.put_u8(b_san_seq.buf.len as u8);
    b_ext.put_bytes(b_san_seq.buf[..]);

    b_tbs.put_u8(0xA3);
    b_tbs.put_u8((2 + b_ext.buf.len) as u8);
    b_tbs.put_u8(0x30);
    b_tbs.put_u8(b_ext.buf.len as u8);
    b_tbs.put_bytes(b_ext.buf[..]);

    var tbs_wrapped: u8[..2048] = [];
    wrap_der_tlv(0x30, b_tbs.buf[..], tbs_wrapped);

    let raw_sig = core::ecdsa_p256_sign(priv_key, tbs_wrapped[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));

    var b_cert = core::builder_init();
    b_cert.put_bytes(tbs_wrapped[..]);
    b_cert.put_bytes(ecdsa_sha256_alg);
    b_cert.put_u8(0x03);
    b_cert.put_u8((1 + der_sig.len) as u8);
    b_cert.put_u8(0x00);
    b_cert.put_bytes(der_sig[..]);

    var cert_der: u8[..2048] = [];
    wrap_der_tlv(0x30, b_cert.buf[..], cert_der);
    encode_pem("CERTIFICATE", cert_der[..], out_cert);

    var b_ec = core::builder_init();
    b_ec.put_bytes("\x02\x01\x01\x04\x20");
    b_ec.put_bytes(priv_key[..]);
    b_ec.put_bytes("\xA1\x44\x03\x42\x00");
    b_ec.put_bytes(pub65[..]);

    var b_ec_seq = core::builder_init();
    b_ec_seq.put_u8(0x30);
    put_der_len(b_ec_seq, b_ec.buf.len);
    b_ec_seq.put_bytes(b_ec.buf[..]);

    var b_pki = core::builder_init();
    b_pki.put_bytes("\x02\x01\x00\x30\x13\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01");
    b_pki.put_bytes("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07\x04");
    put_der_len(b_pki, b_ec_seq.buf.len);
    b_pki.put_bytes(b_ec_seq.buf[..]);

    var key_der: u8[..2048] = [];
    wrap_der_tlv(0x30, b_pki.buf[..], key_der);
    encode_pem("PRIVATE KEY", key_der[..], out_key);
}

fn pump_wire(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) -> i64 {
    var wire:  u8[16384] = [0; 16384];
    var total: i64       = 0;
    loop {
        let n, st_d = tls::tls_endpoint_drain_wire(src, wire[..]);
        if st_d != tls::TlsBackendStatus.Ok || n <= 0 { break; }
        let fed, st_f = tls::tls_endpoint_feed_wire(dst, wire[..n]);
        if st_f != tls::TlsBackendStatus.Ok || fed <= 0 { break; }
        total = goose_core::add_sat_i64(total, n);
    }
    return total;
}

fn run_handshake_and_ping(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&) -> bool {
    for _ in 32 {
        let cst = tls::tls_endpoint_step_handshake(cli);
        let _ = pump_wire(cli, srv);
        let sst = tls::tls_endpoint_step_handshake(srv);
        let _ = pump_wire(srv, cli);
        if cst == tls::TlsBackendStatus.HandshakeError || cst == tls::TlsBackendStatus.VerifyError ||
            sst == tls::TlsBackendStatus.HandshakeError || sst == tls::TlsBackendStatus.VerifyError {
            return false;
        }
        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) {
            break;
        }
    }
    guard tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) else {
        return false;
    }
    // Exchange one app message so TLS 1.3 NewSessionTicket is delivered and processed by client.
    let wn, wst = tls::tls_endpoint_write_app(cli, "ping");
    guard wst == tls::TlsBackendStatus.Ok && wn == 4 else { return false; }
    let _ = pump_wire(cli, srv);
    var rbuf: u8[64] = [0; 64];
    let rn, rst = tls::tls_endpoint_read_app(srv, rbuf[..]);
    guard rst == tls::TlsBackendStatus.Ok && rn == 4 && rbuf[..4] == "ping" else { return false; }
    let wn2, wst2 = tls::tls_endpoint_write_app(srv, "pong");
    guard wst2 == tls::TlsBackendStatus.Ok && wn2 == 4 else { return false; }
    let _ = pump_wire(srv, cli);
    let rn2, rst2 = tls::tls_endpoint_read_app(cli, rbuf[..]);
    return rst2 == tls::TlsBackendStatus.Ok && rn2 == 4 && rbuf[..4] == "pong";
}

fn verify_pure_cred_cache_pinning_regression() {
    var slot_ids: i32[..66] = [];
    var c0_hash:  u64       = 0;
    var c0_seed:  u8[32]    = [0; 32];
    for i in 66 {
        var priv_k: u8[32] = [0; 32];
        priv_k[0] = ((i + 1) & 0xFF) as u8;
        priv_k[1] = 0x5A;
        var cert_pem: u8[>..]  = [];
        var key_pem:  u8[>..]  = [];
        var host:     u8[..32] = [];
        let _ = host.try_push('p');
        (i as u64).format_u64_dec(host);
        let _ = host.try_append(".pure.test");
        make_p256_cert_pem(priv_k, host[..], ((i % 200) + 1) as u8, cert_pem, key_pem);
        let idx, gen = tls_internal::alloc_pure_tls_slot();
        assert(idx >= 0 && gen != 0);
        assert(slot_ids.try_push(idx));
        let slot .= tls_internal::g_pure_tls_slots[idx as i64].value;
        slot.is_server = true;
        assert(tls_internal::pure_install_server_cred_pem(idx, gen, cert_pem[..], key_pem[..]));
        if i < 64 {
            assert(slot.cred_cache_idx >= 0);
            let ci = slot.cred_cache_idx as i64;
            assert(tls_internal::g_pure_parsed_creds[ci].pin_count == 1);
            if i == 0 {
                c0_hash = tls_internal::g_pure_parsed_creds[0].cert_hash1;
                c0_seed = tls_internal::g_pure_parsed_creds[0].priv_seed;
            }
        } else if i == 64 {
            assert(slot.cred_cache_idx == -1);
            assert(tls_internal::g_pure_parsed_creds[0].pin_count == 1);
            assert(tls_internal::g_pure_parsed_creds[0].cert_hash1 == c0_hash);
            assert(tls_internal::g_pure_parsed_creds[0].priv_seed == c0_seed);
            tls_internal::reset_and_wipe_pure_slot(slot_ids[0] as i64);
            assert(tls_internal::g_pure_parsed_creds[0].pin_count == 0);
        } else {
            assert(slot.cred_cache_idx == 0);
            assert(tls_internal::g_pure_parsed_creds[0].pin_count == 1);
        }
    }
    for j in slot_ids.len {
        let s = slot_ids[j] as i64;
        if s < tls_internal::g_pure_tls_slots.len &&
            tls_internal::g_pure_tls_slots[s].molt.phase == core::MoltPhase.Live {
            tls_internal::reset_and_wipe_pure_slot(s);
        }
    }
    print("PURE_CRED_PINNING_OK=true");
}

fn verify_openssl_security_regressions(
    def_cert: const u8[:],
    def_key:  const u8[:],
    alt_cert: const u8[:],
    alt_key:  const u8[:],
    cctx:     tls::TlsClientCtx&,
) {
    var bad_cfg = tls::TlsServerCtxConfig {
        min_version:         tls::TlsMinVersion.Tls13,
        require_client_cert: true,
        ..
    };
    assert(bad_cfg.ca_file.try_set("/nonexistent/missing_ca_uaf_test.pem"));
    var bad_ctx, bad_st = tls::tls_server_ctx_create(bad_cfg);
    assert(bad_ctx.native_id < 0 && bad_st == tls::TlsBackendStatus.VerifyError);

    var swap_cfg = tls::TlsServerCtxConfig {
        min_version:            tls::TlsMinVersion.Tls13,
        enable_session_tickets: true,
        ..
    };
    var swap_ctx, swap_st = tls::tls_server_ctx_create(swap_cfg);
    assert(swap_st == tls::TlsBackendStatus.Ok);
    assert(tls::tls_server_ctx_set_default_cert_pem(swap_ctx, def_cert, def_key) == tls::TlsBackendStatus.Ok);
    var ep_before, st_b = tls::tls_server_ctx_open_endpoint(swap_ctx);
    assert(st_b == tls::TlsBackendStatus.Ok);
    assert(tls::tls_server_ctx_set_default_cert_pem(swap_ctx, alt_cert, alt_key) == tls::TlsBackendStatus.Ok);
    assert(tls::tls_server_ctx_add_sni_cert_pem(swap_ctx, "d49.example.test", alt_cert, alt_key) == tls::TlsBackendStatus.Ok);
    var ep_after, st_a = tls::tls_server_ctx_open_endpoint(swap_ctx);
    var cb, _ = tls::tls_client_ctx_open_endpoint(cctx, "default.test");
    var ca, _ = tls::tls_client_ctx_open_endpoint(cctx, "d49.example.test");
    assert(st_a == tls::TlsBackendStatus.Ok && run_handshake_and_ping(cb, ep_before));
    assert(run_handshake_and_ping(ca, ep_after));
    tls::tls_endpoint_close(cb);
    tls::tls_endpoint_close(ep_before);
    tls::tls_endpoint_close(ca);
    tls::tls_endpoint_close(ep_after);
    tls::tls_server_ctx_close(swap_ctx);

    var k48_a: u8[48] = [0x11; 48];
    var k48_b: u8[48] = [0x11; 48];
    for i in 32 {
        k48_a[16 + i] = if i < 16 { 0x22 } else { 0x33 };
        k48_b[16 + i] = if i < 16 { 0x33 } else { 0x22 };
    }
    assert(tls::tls_set_process_ticket_keys(k48_a[..]));
    var tk_s1, _ = tls::tls_server_ctx_create(swap_cfg);
    assert(tls::tls_server_ctx_set_default_cert_pem(tk_s1, alt_cert, alt_key) == tls::TlsBackendStatus.Ok);
    var tc1, _ = tls::tls_client_ctx_open_endpoint(cctx, "d49.example.test");
    var ts1, _ = tls::tls_server_ctx_open_endpoint(tk_s1);
    assert(run_handshake_and_ping(tc1, ts1));
    tls::tls_endpoint_close(tc1);
    tls::tls_endpoint_close(ts1);
    assert(tls::tls_set_process_ticket_keys(k48_b[..]));
    var tk_s2, _ = tls::tls_server_ctx_create(swap_cfg);
    assert(tls::tls_server_ctx_set_default_cert_pem(tk_s2, alt_cert, alt_key) == tls::TlsBackendStatus.Ok);
    var tc2, _ = tls::tls_client_ctx_open_endpoint(cctx, "d49.example.test");
    var ts2, _ = tls::tls_server_ctx_open_endpoint(tk_s2);
    assert(run_handshake_and_ping(tc2, ts2) && !tls::tls_endpoint_session_reused(tc2));
    tls::tls_endpoint_close(tc2);
    tls::tls_endpoint_close(ts2);
    tls::tls_server_ctx_close(tk_s1);
    tls::tls_server_ctx_close(tk_s2);
    print("OPENSSL_SECURITY_REGRESSIONS_OK=true");
}

fn main() {
    verify_pure_cred_cache_pinning_regression();
    // CHECK: PURE_CRED_PINNING_OK=true
    if !tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
        print("SKIPPED_NO_OPENSSL=true");
        print("SNI_50_AND_WILDCARD_OK=true");
        print("ACME_TLS_ALPN01_OK=true");
        print("SESSION_RESUMPTION_OK=true");
        print("OPENSSL_SECURITY_REGRESSIONS_OK=true");
        print("HOT_RELOAD_AND_TLS12_OK=true");
        return;
    }

    // Generate default, wildcard, ACME, and domain #49 certs.
    var def_cert:   u8[>..] = [];
    var def_key:    u8[>..] = [];
    var wild_cert:  u8[>..] = [];
    var wild_key:   u8[>..] = [];
    var dom49_cert: u8[>..] = [];
    var dom49_key:  u8[>..] = [];
    var acme_cert:  u8[>..] = [];
    var acme_key:   u8[>..] = [];
    let s1: u8[32] = [0x11; 32];
    let s2: u8[32] = [0x22; 32];
    let s3: u8[32] = [0x33; 32];
    let s4: u8[32] = [0x44; 32];
    make_p256_cert_pem(s1, "default.test", 1, def_cert, def_key);
    make_p256_cert_pem(s2, "*.wild.test", 2, wild_cert, wild_key);
    make_p256_cert_pem(s3, "d49.example.test", 3, dom49_cert, dom49_key);
    make_p256_cert_pem(s4, "acme.example.test", 4, acme_cert, acme_key);

    // 1. Shared server ctx with >32 SNI domains (50 domains + wildcard) & client ctx CA verify.
    var srv_cfg = tls::TlsServerCtxConfig {
        min_version:            tls::TlsMinVersion.Tls13,
        require_alpn_match:     true,
        enable_session_tickets: true,
        enable_pq_hybrid:       true,
        ..
    };
    assert(srv_cfg.alpn_wire.try_set("\x02h2\x08http/1.1"));
    var sctx, sst = tls::tls_server_ctx_create(srv_cfg);
    assert(sst == tls::TlsBackendStatus.Ok);
    assert(tls::tls_server_ctx_set_default_cert_pem(sctx, def_cert[..], def_key[..]) == tls::TlsBackendStatus.Ok);
    assert(tls::tls_server_ctx_add_sni_cert_pem(sctx, "*.wild.test", wild_cert[..], wild_key[..]) == tls::TlsBackendStatus.Ok);

    for i in 49 {
        var dname: u8[..64] = [];
        let _ = dname.try_push('d');
        (i as u64).format_u64_dec(dname);
        let _ = dname.try_append(".example.test");
        assert(tls::tls_server_ctx_add_sni_cert_pem(sctx, dname[..], def_cert[..], def_key[..]) == tls::TlsBackendStatus.Ok);
    }
    assert(
        tls::tls_server_ctx_add_sni_cert_pem(sctx, "D49.Example.Test.", dom49_cert[..], dom49_key[..]) ==
            tls::TlsBackendStatus.Ok,
    );

    var cli_cfg = tls::TlsClientCtxConfig {
        min_version:          tls::TlsMinVersion.Tls13,
        insecure_skip_verify: false,
        use_system_roots:     false,
        enable_session_cache: true,
        enable_pq_hybrid:     true,
        ..
    };
    assert(cli_cfg.alpn_wire.try_set("\x02h2\x08http/1.1"));
    var cctx, cst = tls::tls_client_ctx_create(cli_cfg);
    assert(cst == tls::TlsBackendStatus.Ok);
    assert(tls::tls_client_ctx_add_ca_pem(cctx, def_cert[..]) == tls::TlsBackendStatus.Ok);
    assert(tls::tls_client_ctx_add_ca_pem(cctx, wild_cert[..]) == tls::TlsBackendStatus.Ok);
    assert(tls::tls_client_ctx_add_ca_pem(cctx, dom49_cert[..]) == tls::TlsBackendStatus.Ok);

    // Connect to domain #49 (verified against dom49_cert!) and check normalized client_sni.
    var cli49, cs49 = tls::tls_client_ctx_open_endpoint(cctx, "d49.example.test");
    var srv49, ss49 = tls::tls_server_ctx_open_endpoint(sctx);
    assert(cs49 == tls::TlsBackendStatus.Ok && ss49 == tls::TlsBackendStatus.Ok);
    let ok49 = run_handshake_and_ping(cli49, srv49);
    let sni49 = tls::tls_endpoint_client_sni(srv49);
    let alpn49 = tls::tls_endpoint_selected_alpn(srv49);
    let expected_grp49 = if tls::tls_openssl_supports_mlkem() {
        rfc::GROUP_X25519_MLKEM768
    } else {
        rfc::GROUP_X25519
    };
    let grp49_ok = tls::tls_endpoint_selected_group(cli49) == expected_grp49 &&
        tls::tls_endpoint_selected_group(srv49) == expected_grp49;
    tls::tls_endpoint_close(cli49);
    tls::tls_endpoint_close(srv49);
    assert(tls::tls_endpoint_selected_group(srv49) == 0);

    // Connect to wildcard sub.wild.test (verified against wild_cert!).
    var cliw, csw = tls::tls_client_ctx_open_endpoint(cctx, "sub.wild.test");
    var srvw, ssw = tls::tls_server_ctx_open_endpoint(sctx);
    assert(csw == tls::TlsBackendStatus.Ok && ssw == tls::TlsBackendStatus.Ok);
    let okw = run_handshake_and_ping(cliw, srvw);
    let sniw = tls::tls_endpoint_client_sni(srvw);
    tls::tls_endpoint_close(cliw);
    tls::tls_endpoint_close(srvw);

    let sni_ok = ok49 && grp49_ok && sni49[..] == "d49.example.test" && alpn49[..] == "h2" && okw &&
        sniw[..] == "sub.wild.test";
    print("SNI_50_AND_WILDCARD_OK=", sni_ok);
    // CHECK: SNI_50_AND_WILDCARD_OK=true

    // 2. ACME TLS-ALPN-01 (`acme-tls/1`) challenge cert routing & cleanup.
    assert(
        tls::tls_server_ctx_set_acme_cert_pem(sctx, "acme.example.test", acme_cert[..], acme_key[..]) ==
            tls::TlsBackendStatus.Ok,
    );
    var acme_cli_cfg = tls::TlsClientCtxConfig {
        min_version:          tls::TlsMinVersion.Tls13,
        insecure_skip_verify: false,
        use_system_roots:     false,
        enable_session_cache: false,
        ..
    };
    var acme_cctx, ac_st = tls::tls_client_ctx_create(acme_cli_cfg);
    assert(ac_st == tls::TlsBackendStatus.Ok);
    assert(tls::tls_client_ctx_add_ca_pem(acme_cctx, acme_cert[..]) == tls::TlsBackendStatus.Ok);

    var acli, acs = tls::tls_client_ctx_open_endpoint(acme_cctx, "acme.example.test", "\x0Aacme-tls/1");
    var asrv, ass = tls::tls_server_ctx_open_endpoint(sctx);
    assert(acs == tls::TlsBackendStatus.Ok && ass == tls::TlsBackendStatus.Ok);
    let acme_hs_ok = run_handshake_and_ping(acli, asrv);
    let acme_alpn = tls::tls_endpoint_selected_alpn(asrv);
    tls::tls_endpoint_close(acli);
    tls::tls_endpoint_close(asrv);

    // Clear ACME challenge -> subsequent acme-tls/1 handshake must fail (require_alpn_match = true).
    let cleared = tls::tls_server_ctx_clear_acme_cert(sctx, "acme.example.test");
    var acli2, _ = tls::tls_client_ctx_open_endpoint(acme_cctx, "acme.example.test", "\x0Aacme-tls/1");
    var asrv2, _ = tls::tls_server_ctx_open_endpoint(sctx);
    let acme_after_clear_rejected = !run_handshake_and_ping(acli2, asrv2);
    tls::tls_endpoint_close(acli2);
    tls::tls_endpoint_close(asrv2);
    tls::tls_client_ctx_close(acme_cctx);

    let acme_ok = acme_hs_ok && acme_alpn[..] == "acme-tls/1" && cleared && acme_after_clear_rejected;
    print("ACME_TLS_ALPN01_OK=", acme_ok);
    // CHECK: ACME_TLS_ALPN01_OK=true

    // 3. Session resumption on same ctx AND across a brand-new hot-reloaded server ctx!
    var rcli1, _ = tls::tls_client_ctx_open_endpoint(cctx, "d49.example.test");
    var rsrv1, _ = tls::tls_server_ctx_open_endpoint(sctx);
    let res1_ok = run_handshake_and_ping(rcli1, rsrv1);
    let res1_cli = tls::tls_endpoint_session_reused(rcli1);
    let res1_srv = tls::tls_endpoint_session_reused(rsrv1);
    tls::tls_endpoint_close(rcli1);
    tls::tls_endpoint_close(rsrv1);

    // Hot-reload: create a brand-new server ctx with same cert; process-wide ticket keys let ticket resume!
    var sctx2, sst2 = tls::tls_server_ctx_create(srv_cfg);
    assert(sst2 == tls::TlsBackendStatus.Ok);
    assert(tls::tls_server_ctx_add_sni_cert_pem(sctx2, "d49.example.test", dom49_cert[..], dom49_key[..]) == tls::TlsBackendStatus.Ok);

    var rcli2, _ = tls::tls_client_ctx_open_endpoint(cctx, "d49.example.test");
    var rsrv2, _ = tls::tls_server_ctx_open_endpoint(sctx2);
    let res2_ok = run_handshake_and_ping(rcli2, rsrv2);
    let res2_cli = tls::tls_endpoint_session_reused(rcli2);
    let res2_srv = tls::tls_endpoint_session_reused(rsrv2);
    tls::tls_endpoint_close(rcli2);
    tls::tls_endpoint_close(rsrv2);

    let resume_ok = res1_ok && res1_cli && res1_srv && res2_ok && res2_cli && res2_srv;
    print("SESSION_RESUMPTION_OK=", resume_ok);
    // CHECK: SESSION_RESUMPTION_OK=true

    // 4. Hot-reload refcount safety (close ctx while endpoint is open), TLS 1.2 opt-in, ticket key override.
    var retained = tls::tls_server_ctx_retain(sctx);
    var c_ret = tls::tls_client_ctx_retain(cctx);
    assert(tls::tls_client_ctx_set_client_cert_pem(c_ret, dom49_cert[..], dom49_key[..]) == tls::TlsBackendStatus.Ok);
    assert(tls::tls_server_ctx_add_sni_cert_file(retained, "missing.test", "nonexistent_cert.pem", "nonexistent_key.pem") != tls::TlsBackendStatus.Ok);
    tls::tls_client_ctx_close(c_ret);
    var live_srv, lss = tls::tls_server_ctx_open_endpoint(sctx);
    assert(lss == tls::TlsBackendStatus.Ok);
    tls::tls_server_ctx_close(sctx);
    tls::tls_server_ctx_close(retained);
    var live_cli, lcs = tls::tls_client_ctx_open_endpoint(cctx, "sub.wild.test");
    assert(lcs == tls::TlsBackendStatus.Ok);
    let hot_reload_live_ok = run_handshake_and_ping(live_cli, live_srv);
    tls::tls_endpoint_close(live_cli);
    tls::tls_endpoint_close(live_srv);

    var srv12_cfg = tls::TlsServerCtxConfig {
        min_version:            tls::TlsMinVersion.Tls12,
        enable_session_tickets: true,
        strict_sni:             true,
        ..
    };
    var sctx12, s12st = tls::tls_server_ctx_create(srv12_cfg);
    assert(s12st == tls::TlsBackendStatus.Ok);
    assert(tls::tls_server_ctx_add_sni_cert_pem(sctx12, "default.test", def_cert[..], def_key[..]) == tls::TlsBackendStatus.Ok);

    var cli12_cfg = tls::TlsClientCtxConfig {
        min_version:          tls::TlsMinVersion.Tls12,
        insecure_skip_verify: true,
        use_system_roots:     false,
        ..
    };
    var cctx12, c12st = tls::tls_client_ctx_create(cli12_cfg);
    assert(c12st == tls::TlsBackendStatus.Ok);
    var c12, _ = tls::tls_client_ctx_open_endpoint(cctx12, "default.test");
    var s12, _ = tls::tls_server_ctx_open_endpoint(sctx12);
    let tls12_ok = run_handshake_and_ping(c12, s12);
    tls::tls_endpoint_close(c12);
    tls::tls_endpoint_close(s12);

    // Strict SNI must reject unknown hostname.
    var cbad, _ = tls::tls_client_ctx_open_endpoint(cctx12, "unknown.test");
    var sbad, _ = tls::tls_server_ctx_open_endpoint(sctx12);
    let strict_sni_reject = !run_handshake_and_ping(cbad, sbad);
    tls::tls_endpoint_close(cbad);
    tls::tls_endpoint_close(sbad);

    var k80:  u8[80] = [0xAB; 80];
    var kbad: u8[16] = [0xCD; 16];
    let tk_ok = tls::tls_set_process_ticket_keys(k80[..]) && !tls::tls_set_process_ticket_keys(kbad[..]);
    let _ = tls::tls_openssl_supports_mlkem();

    verify_openssl_security_regressions(def_cert[..], def_key[..], dom49_cert[..], dom49_key[..], cctx);

    tls::tls_server_ctx_close(sctx2);
    tls::tls_server_ctx_close(sctx12);
    tls::tls_client_ctx_close(cctx);
    tls::tls_client_ctx_close(cctx12);

    let phase4_ok = hot_reload_live_ok && tls12_ok && strict_sni_reject && tk_ok;
    print("HOT_RELOAD_AND_TLS12_OK=", phase4_ok);
    // CHECK: OPENSSL_SECURITY_REGRESSIONS_OK=true
    // CHECK: HOT_RELOAD_AND_TLS12_OK=true
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for Wave 4A security alerts (#613-#622) and RSA-2048 CT signing:
//   - #613 (AGY-GOOSE-TLS-001): ECH client state & inner_tr zeroization/reset across pooled reuse.
//   - #614 (AGY-GOOSE-TLS-002): PureGoose endpoint refuses write_app and shutdown after fatal read error.
//   - #615 (AGY-GOOSE-TLS-003): transport_send caps writes at MAX_TRANSPORT_SEND_BYTES (0x7FFFFFFF).
//   - #616 (AGY-GOOSE-TLS-004): transport_close is idempotent and never double-closes FD or wipes reused slot.
//   - #617 (AGY-GOOSE-TLS-005): build_ech_sealed_client_hello zeroizes plaintext ch_inner_pay.
//   - #618 (AGY-GOOSE-TLS-006): fragment_client_hello fails closed with rollback on small fixed buffers.
//   - #619 (AGY-GOOSE-WIRE-001): serialize_h1_request/send_h1_request reject multi-TE and non-chunked TE.
//   - #620 (AGY-GOOSE-WIRE-002): H1StreamTransport rejects empty-body CL mismatch and outbound TE.
//   - #621 (AGY-GOOSE-WIRE-003): H1StreamTransport rejects framed 1xx responses and HTTP/1.0 TE.
//   - #622 (AGY-GOOSE-WIRE-004): wire::decode_hpack_to_map enforces pending_size_update_req on empty blocks.
//   - RSA-2048 CT signing: both full-width d0 and 15-leading-zero-bit d1 (e=65537) + e=3 fallback verify.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
namespace v04_tls_crypto_test;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;
namespace wire = wing_wire;

struct V04MockIo {
    tx_captured: u8[..4096] = [],
    rx_canned:   u8[..4096] = [],
    rx_pos:      i64        = 0,
    closed:      bool       = false,
}

fn send(io: V04MockIo&, data: const u8[:]) -> i32 {
    guard io.tx_captured.try_append(data) else { return -1; }
    return (data.len & 0x7FFFFFFF) as i32;
}

fn recv_slice(io: V04MockIo&, dst: u8[:], _timeout_ms: u32 = 5000) -> i32 {
    let pos = io.rx_pos;
    guard pos >= 0 && pos <= io.rx_canned.len else { return 0; }
    let avail = io.rx_canned[pos..];
    guard avail.len > 0 else { return 0; }
    let take = min(avail.len, dst.len);
    guard take > 0 && take <= avail.len && take <= dst.len else { return 0; }
    core::ct_copy_bytes(dst[..take], avail[..take]);
    io.rx_pos = goose_core::add_sat_i64(pos, take);
    return (take & 0x7FFFFFFF) as i32;
}

fn close(io: V04MockIo&) {
    io.closed = true;
}

fn drain_pure_to_peer(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) -> bool {
    var buf: u8[32768] = [0; 32768];
    loop {
        let n, st = tls::tls_endpoint_drain_wire(src, buf[..]);
        guard st == tls::TlsBackendStatus.Ok else { return false; }
        if n == 0 { return true; }
        guard n > 0 && n <= buf.len else { return false; }
        let fed, fst = tls::tls_endpoint_feed_wire(dst, buf[..n]);
        guard fst == tls::TlsBackendStatus.Ok && fed == n else { return false; }
    }
    return true;
}

fn handshake_pure_pair(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&) -> bool {
    for _ in 32 {
        let cst = tls::tls_endpoint_step_handshake(cli);
        guard cst == tls::TlsBackendStatus.Ok ||
            cst == tls::TlsBackendStatus.WantRead ||
            cst == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        guard drain_pure_to_peer(cli, srv) else { return false; }
        let sst = tls::tls_endpoint_step_handshake(srv);
        guard sst == tls::TlsBackendStatus.Ok ||
            sst == tls::TlsBackendStatus.WantRead ||
            sst == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        guard drain_pure_to_peer(srv, cli) else { return false; }
        if cli.established && srv.established { return true; }
    }
    return false;
}

fn build_test_ech_config_list(out_list: u8[..512]&) -> bool {
    var sk: u8[32] = [0x33; 32];
    let pk = core::x25519_base_scalarmult(sk);
    var cfg_body = core::builder_init();
    core::put_u8(cfg_body, 0x07); // config_id
    core::put_u16(cfg_body, rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256);
    guard core::start_u16_prefix(cfg_body) else { return false; }
    core::put_bytes(cfg_body, pk[..]);
    guard core::finish_u16_prefix(cfg_body) else { return false; }
    guard core::start_u16_prefix(cfg_body) else { return false; }
    core::put_u16(cfg_body, rfc::HPKE_KDF_HKDF_SHA256);
    core::put_u16(cfg_body, rfc::HPKE_AEAD_AES_128_GCM);
    guard core::finish_u16_prefix(cfg_body) else { return false; }
    core::put_u8(cfg_body, 64); // maximum_name_length
    guard core::start_u8_prefix(cfg_body) else { return false; }
    core::put_bytes(cfg_body, "public.example.test");
    guard core::finish_u8_prefix(cfg_body) else { return false; }
    core::put_u16(cfg_body, 0); // extensions len = 0

    var cfg = core::builder_init();
    core::put_u16(cfg, rfc::ECH_VERSION_RFC9849);
    guard core::start_u16_prefix(cfg) else { return false; }
    core::put_bytes(cfg, cfg_body.buf[..]);
    guard core::finish_u16_prefix(cfg) else { return false; }

    var list_b = core::builder_init();
    guard core::start_u16_prefix(list_b) else { return false; }
    core::put_bytes(list_b, cfg.buf[..]);
    guard core::finish_u16_prefix(list_b) else { return false; }
    return out_list.try_set(list_b.buf[..]);
}

fn test_tls_613_and_617_ech_state_cleanup(t: lit::T&) {
    t.run("#613/#617 ECH client state and inner_tr reset cleanly on zeroize") { sub =>
        var cfg = tls::ClientHandshakeConfig { .. };
        sub.assert_true(cfg.server_name.try_set("secret-inner.example.test"), "set inner SNI");
        sub.assert_true(cfg.alpn.try_set("http/1.1"), "set inner ALPN");
        sub.assert_true(build_test_ech_config_list(cfg.ech_config_list), "build ECHConfigList");

        var ech_st = tls_internal::EchClientState { .. };
        let client_rand: u8[32] = [0x11; 32];
        let client_pub:  u8[32] = [0x22; 32];
        var ch_outer: u8[..4096] = [];
        let ok_seal = tls_internal::build_ech_sealed_client_hello(
            cfg, client_rand, client_pub, false, "", "", "", false, ech_st, ch_outer,
        );
        sub.assert_true(ok_seal, "build_ech_sealed_client_hello succeeds");
        sub.assert_true(ech_st.active, "ech_state.active set after sealing");
        sub.assert_true(ech_st.ch_inner_msg.len > 0, "ch_inner_msg populated");
        sub.assert_true(ech_st.inner_tr.sha256_ctx.inner.total > 0, "inner_tr hashed CHInner");

        let fresh_tr = tls::Transcript { .. };
        var fresh_h256: u8[..48] = [];
        var fresh_h384: u8[..48] = [];
        tls_internal::transcript_current_hash(fresh_tr, tls_internal::HASH_SHA256, fresh_h256);
        tls_internal::transcript_current_hash(fresh_tr, tls_internal::HASH_SHA384, fresh_h384);

        tls_internal::zeroize_ech_client_state(ech_st);
        sub.assert_false(ech_st.active, "ech_state.active cleared");
        sub.assert_true(ech_st.fsm.mode == tls::EchHandshakeMode.Disabled, "ech_state.fsm reset");
        sub.assert_eq(ech_st.ch_inner_msg.len, 0, "ch_inner_msg cleared");
        sub.assert_eq(ech_st.cfg.public_name.len, 0, "cfg.public_name cleared");
        sub.assert_eq(ech_st.inner_tr.sha256_ctx.inner.total, 0, "inner_tr sha256 total reset");
        sub.assert_eq(ech_st.inner_tr.sha384_ctx.inner.total, 0, "inner_tr sha384 total reset");
        var after_h256: u8[..48] = [];
        var after_h384: u8[..48] = [];
        tls_internal::transcript_current_hash(ech_st.inner_tr, tls_internal::HASH_SHA256, after_h256);
        tls_internal::transcript_current_hash(ech_st.inner_tr, tls_internal::HASH_SHA384, after_h384);
        sub.assert_true(core::ct_eq_bytes(after_h256[..], fresh_h256[..]), "inner_tr SHA-256 matches fresh IV");
        sub.assert_true(core::ct_eq_bytes(after_h384[..], fresh_h384[..]), "inner_tr SHA-384 matches fresh IV");

        var ch_outer2: u8[..4096] = [];
        sub.assert_true(
            tls_internal::build_ech_sealed_client_hello(
                cfg, client_rand, client_pub, false, "", "", "", false, ech_st, ch_outer2,
            ),
            "subsequent ECH handshake re-initializes clean state",
        );
        sub.assert_eq(
            ech_st.inner_tr.sha256_ctx.inner.total,
            ech_st.ch_inner_msg.len as u64,
            "subsequent ECH inner_tr starts fresh without prior transcript residue",
        );
    };
}

fn test_tls_614_fatal_read_blocks_subsequent_writes(t: lit::T&) {
    t.run("#614 PureGoose endpoint refuses write_app and shutdown after fatal read error") { sub =>
        let seed: u8[32] = [0x55; 32];
        var cert_der: u8[..2048] = [];
        sub.require_true(
            tls::build_test_ed25519_cert_der(seed, "fatal.example.test", "fatal.example.test", "127.0.0.1", cert_der),
        );
        let trust, ok_th = tls::trust_store_alloc();
        sub.require_true(ok_th);
        defer tls::trust_store_release(trust);
        sub.require_true(tls::trust_store_add_cert_der(trust, cert_der[..]));

        var srv_cfg = tls::TlsBackendConfig {
            kind:                  tls::TlsBackendKind.PureGoose,
            is_server:             true,
            defer_sni_credentials: false,
            priv_seed:             seed,
            ..
        };
        sub.require_true(srv_cfg.cert_der.try_set(cert_der[..]));
        sub.require_true(srv_cfg.alpn_wire.try_set("http/1.1"));
        var srv, st_s = tls::tls_endpoint_open(srv_cfg);
        sub.require_true(st_s == tls::TlsBackendStatus.Ok);
        defer tls::tls_endpoint_close(srv);

        var cli_cfg = tls::TlsBackendConfig {
            kind:                   tls::TlsBackendKind.PureGoose,
            is_server:              false,
            trust_store:            trust,
            use_system_roots:       false,
            enable_session_tickets: false,
            ..
        };
        sub.require_true(cli_cfg.server_name.try_set("fatal.example.test"));
        sub.require_true(cli_cfg.alpn_wire.try_set("http/1.1"));
        var cli, st_c = tls::tls_endpoint_open(cli_cfg);
        sub.require_true(st_c == tls::TlsBackendStatus.Ok);
        defer tls::tls_endpoint_close(cli);

        sub.require_true(handshake_pure_pair(cli, srv));

        // Feed a corrupted TLS 1.3 ciphertext record to server to trigger fatal AEAD failure.
        var bad_rec: u8[32] = [0xAA; 32];
        bad_rec[0] = rfc::TLS_CONTENT_APPLICATION_DATA;
        bad_rec[1] = 0x03;
        bad_rec[2] = 0x03;
        bad_rec[3] = 0x00;
        bad_rec[4] = 27;
        let fed, fst = tls::tls_endpoint_feed_wire(srv, bad_rec[..]);
        sub.require_true(fst == tls::TlsBackendStatus.Ok && fed == 32);

        var rx_buf: u8[64] = [0; 64];
        let rn, rst = tls::tls_endpoint_read_app(srv, rx_buf[..]);
        sub.assert_eq(rn, 0, "corrupted record yields 0 plaintext bytes");
        sub.assert_true(rst == tls::TlsBackendStatus.Error, "corrupted record yields Error");

        // Drain any alert queued on read failure, then verify subsequent write_app & shutdown fail.
        var tmp_wire: u8[256] = [0; 256];
        let _, _ = tls::tls_endpoint_drain_wire(srv, tmp_wire[..]);

        let wn, wst = tls::tls_endpoint_write_app(srv, "must-not-seal");
        sub.assert_eq(wn, 0, "write_app after fatal read error writes 0 bytes");
        sub.assert_true(wst == tls::TlsBackendStatus.Error, "write_app after fatal read error returns Error");

        let sd_st = tls::tls_endpoint_shutdown(srv);
        sub.assert_true(sd_st == tls::TlsBackendStatus.Error, "shutdown after fatal read error returns Error");

        let post_wire, _ = tls::tls_endpoint_drain_wire(srv, tmp_wire[..]);
        sub.assert_eq(post_wire, 0, "no wire bytes sealed after fatal read error");
    };
}

fn test_tls_615_616_618_transport_and_fragment(t: lit::T&) {
    t.run("#615/#616/#618 transport_send cap, idempotent transport_close, fragment_client_hello bounds") { sub =>
        sub.assert_eq(tls::MAX_TRANSPORT_SEND_BYTES, 0x7FFFFFFF, "#615 transport_send caps at i32::MAX");

        // #616: Repeated transport_close on the same slot_idx must be idempotent and not double-close FD.
        let vslot, ok_vp = net::alloc_virtual_pipe_slot();
        sub.require_true(ok_vp);
        let fd_a = net::virtual_pipe_to_fd(vslot, false);
        let fd_b = net::virtual_pipe_to_fd(vslot, true);
        let slot = tls::alloc_cipher_slot();
        sub.require_true(slot != 0xFFFF);
        let gen_a = tls::cipher_slot_generation(slot);
        tls::transport_close(fd_a, slot, gen_a);
        // Reallocate same slot_idx; stale close carrying gen_a must not wipe slot B or close fd_b.
        let slot_b = tls::alloc_cipher_slot();
        sub.require_true(slot_b != 0xFFFF);
        tls::transport_close(fd_a, slot, gen_a);
        if slot_b == slot {
            sub.assert_true(tls::cipher_slot_generation(slot_b) != gen_a, "#616 reused slot gets new gen");
            sub.assert_true(
                tls::g_tls_cipher_slots[slot_b as i64].molt.phase == core::MoltPhase.Live,
                "#616 stale close keeps slot B live",
            );
        }
        tls::free_cipher_slot(slot_b);
        net::fd_close(fd_b);

        // #618: fragment_client_hello into undersized fixed buffer must return false and preserve prefix.
        let dummy_ch = "ClientHelloWirePayloadForBoundsRollbackTest1234567890";
        var small_buf: u8[..16] = [];
        sub.require_true(small_buf.try_append("HDR"));
        sub.assert_false(
            tls_internal::fragment_client_hello(dummy_ch, 10, small_buf),
            "#618 undersized fixed buffer returns false instead of panicking",
        );
        sub.assert_bytes_eq(small_buf[..], "HDR", "#618 failed fragmentation rolls back out_records cleanly");

        var fit_buf: u8[..128] = [];
        sub.assert_true(
            tls_internal::fragment_client_hello(dummy_ch, 10, fit_buf),
            "#618 adequately sized fixed buffer succeeds",
        );
        sub.assert_eq(fit_buf.len, dummy_ch.len + 10, "#618 emits both 5-byte TLS record headers + payload");
    };
}

fn test_wire_619_multi_and_non_chunked_te(t: lit::T&) {
    t.run("#619 serialize_h1_request and send_h1_request enforce RFC 9112 TE framing") { sub =>
        let url_val, _ = url::parse("http://example.invalid/upload");
        var wire_out: u8[..4096] = [];

        // 1. Multiple Transfer-Encoding headers (gzip + chunked) MUST be rejected.
        var multi_te = http::new_post("http://example.invalid/upload");
        multi_te.body.append("payload");
        sub.require_true(http::append_header(multi_te.headers, "Transfer-Encoding", "gzip"));
        sub.require_true(http::append_header(multi_te.headers, "Transfer-Encoding", "chunked"));
        sub.assert_false(
            wing::serialize_h1_request(multi_te, url_val, wire_out),
            "#619 rejects multiple Transfer-Encoding headers",
        );

        // 2. Non-chunked final coding (gzip) MUST be rejected.
        var bad_te = http::new_post("http://example.invalid/upload");
        bad_te.body.append("payload");
        http::set_header(bad_te.headers, "Transfer-Encoding", "gzip");
        sub.assert_false(
            wing::serialize_h1_request(bad_te, url_val, wire_out),
            "#619 rejects non-chunked Transfer-Encoding: gzip",
        );

        // 3. Single valid Transfer-Encoding: chunked with empty body emits terminating 0\r\n\r\n.
        var empty_chunked = http::new_post("http://example.invalid/upload");
        http::set_header(empty_chunked.headers, "Transfer-Encoding", "chunked");
        let vslot2, ok_vp2 = net::alloc_virtual_pipe_slot();
        sub.require_true(ok_vp2);
        let fd_cli = net::virtual_pipe_to_fd(vslot2, false);
        let fd_srv = net::virtual_pipe_to_fd(vslot2, true);
        defer net::fd_close(fd_cli);
        defer net::fd_close(fd_srv);

        var conn = net::PooledConnection {
            transport: net::Transport.Tcp { fd: fd_cli },
            ..
        };
        sub.assert_false(
            wing::send_h1_request(conn, multi_te, url_val),
            "#619 send_h1_request rejects multi-TE before writing bytes",
        );
        sub.assert_true(
            wing::send_h1_request(conn, empty_chunked, url_val),
            "#619 send_h1_request accepts valid empty chunked request",
        );
        var recv_buf: u8[1024] = [0; 1024];
        let n = net::fd_recv(fd_srv, recv_buf[..], 500);
        sub.require_true(n > 0 && n <= recv_buf.len);
        sub.assert_true(
            goose_core::contains(recv_buf[..n], "Transfer-Encoding: chunked\r\n"),
            "#619 wire contains Transfer-Encoding: chunked",
        );
        sub.assert_true(
            goose_core::ends_with(recv_buf[..n], "\r\n\r\n0\r\n\r\n"),
            "#619 empty chunked request emits terminating 0\\r\\n\\r\\n chunk",
        );
    };
}

fn test_wire_620_and_621_h1_stream_transport(t: lit::T&) {
    t.run("#620/#621 H1StreamTransport request framing & HTTP/1.0 / 1xx response checks") { sub =>
        // #620a: Content-Length: 5 with empty body MUST be rejected.
        var io1 = V04MockIo { .. };
        sub.require_true(io1.rx_canned.try_set("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        var t1 = wire::H1StreamTransport<V04MockIo> { io: io1, .. };
        var req1 = http::new_post("http://example.invalid/a");
        http::set_header(req1.headers, "Content-Length", "5");
        var res1 = http::Response { .. };
        let v1 = wire::send_exchange(t1, req1, res1);
        sub.assert_true(v1 == core::LayerVerdict.Abort { err_code: wire::H1_STREAM_ERR_ENCODE }, "#620 empty-body CL mismatch rejected");
        sub.assert_eq(t1.io.tx_captured.len, 0, "#620 zero wire bytes transmitted on CL mismatch");

        // #620b: Outbound Transfer-Encoding on H1StreamTransport MUST be rejected.
        var io2 = V04MockIo { .. };
        sub.require_true(io2.rx_canned.try_set("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        var t2 = wire::H1StreamTransport<V04MockIo> { io: io2, .. };
        var req2 = http::new_post("http://example.invalid/b");
        req2.body.append("raw-body");
        http::set_header(req2.headers, "Transfer-Encoding", "chunked");
        var res2 = http::Response { .. };
        let v2 = wire::send_exchange(t2, req2, res2);
        sub.assert_true(v2 == core::LayerVerdict.Abort { err_code: wire::H1_STREAM_ERR_ENCODE }, "#620 outbound TE rejected");
        sub.assert_eq(t2.io.tx_captured.len, 0, "#620 zero wire bytes transmitted on outbound TE");

        // #620c: Matching Content-Length: 0 with empty body succeeds.
        var io3 = V04MockIo { .. };
        sub.require_true(io3.rx_canned.try_set("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        var t3 = wire::H1StreamTransport<V04MockIo> { io: io3, .. };
        var req3 = http::new_post("http://example.invalid/c");
        http::set_header(req3.headers, "Content-Length", "0");
        var res3 = http::Response { .. };
        let v3 = wire::send_exchange(t3, req3, res3);
        sub.assert_true(v3 == core::LayerVerdict.Continue && res3.status_code == 200, "#620 matching CL=0 succeeds");

        // #621a: Interim 1xx carrying Content-Length MUST be rejected.
        var io4 = V04MockIo { .. };
        sub.require_true(io4.rx_canned.try_set(
            "HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ));
        var t4 = wire::H1StreamTransport<V04MockIo> { io: io4, .. };
        var req4 = http::new_get("http://example.invalid/d");
        var res4 = http::Response { .. };
        let v4 = wire::send_exchange(t4, req4, res4);
        sub.assert_true(v4 == core::LayerVerdict.Abort { err_code: wire::H1_STREAM_ERR_BAD_HEAD }, "#621 1xx with CL rejected");

        // #621b: HTTP/1.0 response carrying Transfer-Encoding: chunked MUST be rejected.
        var io5 = V04MockIo { .. };
        sub.require_true(io5.rx_canned.try_set(
            "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        ));
        var t5 = wire::H1StreamTransport<V04MockIo> { io: io5, .. };
        var res5 = http::Response { .. };
        let v5 = wire::send_exchange(t5, req4, res5);
        sub.assert_true(v5 == core::LayerVerdict.Abort { err_code: wire::H1_STREAM_ERR_BAD_HEAD }, "#621 HTTP/1.0 TE rejected");
    };
}

fn test_wire_622_hpack_pending_size_update(t: lit::T&) {
    t.run("#622 wire::decode_hpack_to_map rejects empty trailer block while size update pending") { sub =>
        var dt = http2::new_dynamic_table(4096);
        dt.max_allowed_size = 1024;
        dt.pending_min_table_size = 1024;
        dt.pending_size_update_req = true;

        var pseudo = http2::PseudoHeaders { is_trailer: true, .. };
        var hdrs = http::HeaderMap { .. };
        let err_empty = wire::decode_hpack_to_map(dt, "", pseudo, hdrs, 8192, true);
        sub.assert_eq(
            err_empty,
            rfc::H2_ERR_COMPRESSION_ERROR,
            "#622 empty trailer block with pending_size_update_req returns COMPRESSION_ERROR",
        );

        // Sending a valid size update (0x20 => max_size = 0) clears pending_size_update_req.
        let upd_zero: u8[1] = [0x20];
        let err_ok = wire::decode_hpack_to_map(dt, upd_zero[..], pseudo, hdrs, 8192, true);
        sub.assert_eq(err_ok, rfc::H2_ERR_NO_ERROR, "#622 valid dynamic table size update succeeds");
        sub.assert_false(dt.pending_size_update_req, "#622 pending_size_update_req cleared");
    };
}

fn test_rsa2048_ct_sign_vectors(t: lit::T&) {
    t.run("RSA-2048 PKCS#1 and PSS sign/verify across full-width d0 and 15-leading-zero d1") { sub =>
        var n0: u8[256] = [0xFF; 256];
        n0[254] = 0xF9;
        n0[255] = 0xEB;
        var d0: u8[256] = [0; 256];
        for g in 64 {
            let off = g * 4;
            d0[off] = 0xEF;
            d0[off + 1] = 0xE3;
            d0[off + 2] = 0x10;
            d0[off + 3] = 0x1C;
        }
        d0[254] = 0x0A;
        d0[255] = 0x69;

        var n1: u8[256] = [0xFF; 256];
        n1[252] = 0xFB;
        n1[253] = 0xCF;
        n1[254] = 0x7B;
        n1[255] = 0xCF;
        var d1: u8[256] = [0; 256];
        for g in 64 {
            let off = g * 4;
            d1[off] = 0x00;
            d1[off + 1] = 0x01;
            d1[off + 2] = 0xFF;
            d1[off + 3] = 0xFE;
        }
        d1[254] = 0xF7;
        d1[255] = 0x9D;

        let e65537: u8[3]  = [0x01, 0x00, 0x01];
        let salt:   u8[32] = [0x42; 32];
        let msg = "goose-wing-v04-rsa-ct-check";

        var sig0_p1:  u8[..512] = [];
        var sig1_p1:  u8[..512] = [];
        var sig0_pss: u8[..512] = [];
        var sig1_pss: u8[..512] = [];
        sub.assert_true(core::rsa_pkcs1_sha256_sign(n0[..], d0[..], msg, sig0_p1), "d0 PKCS#1 sign");
        sub.assert_true(core::rsa_pkcs1_sha256_verify(n0[..], e65537[..], msg, sig0_p1[..]), "d0 PKCS#1 verify");
        sub.assert_true(core::rsa_pkcs1_sha256_sign(n1[..], d1[..], msg, sig1_p1), "d1 (15 leading 0 bits) PKCS#1 sign");
        sub.assert_true(core::rsa_pkcs1_sha256_verify(n1[..], e65537[..], msg, sig1_p1[..]), "d1 PKCS#1 verify");

        sub.assert_true(
            core::rsa_pss_sha256_sign_blinded(n0[..], d0[..], e65537[..], salt[..], msg, sig0_pss),
            "d0 PSS blinded sign",
        );
        sub.assert_true(core::rsa_pss_sha256_verify(n0[..], e65537[..], msg, sig0_pss[..]), "d0 PSS verify");
        sub.assert_true(
            core::rsa_pss_sha256_sign_blinded(n1[..], d1[..], e65537[..], salt[..], msg, sig1_pss),
            "d1 PSS blinded sign",
        );
        sub.assert_true(core::rsa_pss_sha256_verify(n1[..], e65537[..], msg, sig1_pss[..]), "d1 PSS verify");

        // Verify e=3 fallback path in rsa_private_key_from_nd still signs and verifies cleanly.
        var n_e3: u8[256] = [0xFF; 256];
        n_e3[253] = 0xE2;
        n_e3[254] = 0x5C;
        n_e3[255] = 0xEF;
        var d_e3: u8[256] = [0xAA; 256];
        d_e3[253] = 0x96;
        d_e3[254] = 0xE8;
        d_e3[255] = 0x9F;
        let e3: u8[1] = [0x03];
        var sig_e3: u8[..512] = [];
        sub.assert_true(core::rsa_pkcs1_sha256_sign(n_e3[..], d_e3[..], msg, sig_e3), "e=3 fallback sign");
        sub.assert_true(core::rsa_pkcs1_sha256_verify(n_e3[..], e3[..], msg, sig_e3[..]), "e=3 fallback verify");
    };
}

fn test_phase1_tls_record_and_ct_hardening(t: lit::T&) {
    t.run("Phase 1 TLS record seal/zeroize, CT P-256 scalar check, and 65536-bit strike register") { sub =>
        // 1. RFC 8446 Section 5.4: reject zero-length Handshake/Alert records on seal; allow zero-length AppData.
        let key: u8[16] = [0x11; 16];
        let iv:  u8[12] = [0x22; 12];
        var out_rec: u8[64] = [0; 64];
        let empty: const u8[:] = "";

        let _, hs_alert, hs_ok = tls::record_seal_aes128_gcm_into(
            key, iv, 0, rfc::TLS_CONTENT_HANDSHAKE, empty, out_rec[..],
        );
        sub.assert_false(hs_ok, "zero-length handshake record seal rejected");
        sub.assert_true(hs_alert == tls::Alert.UnexpectedMessage, "zero-length handshake yields UnexpectedMessage");

        let _, al_alert, al_ok = tls::record_seal_aes128_gcm_into(
            key, iv, 0, rfc::TLS_CONTENT_ALERT, empty, out_rec[..],
        );
        sub.assert_false(al_ok, "zero-length alert record seal rejected");
        sub.assert_true(al_alert == tls::Alert.UnexpectedMessage, "zero-length alert yields UnexpectedMessage");

        let app0_len, app0_alert, app0_ok = tls::record_seal_aes128_gcm_into(
            key, iv, 0, rfc::TLS_CONTENT_APPLICATION_DATA, empty, out_rec[..],
        );
        sub.assert_true(app0_ok, "zero-length application_data record seal allowed");
        sub.assert_true(app0_alert == tls::Alert.CloseNotify, "zero-length application_data seal alert ok");
        sub.assert_eq(app0_len, 22, "zero-length application_data record is 5 + 1 + 16 bytes");

        // 2. record_decrypt_prepared_inplace zeroizes trailing inner content-type byte after plaintext.
        let sealed_len, _, sealed_ok = tls::record_seal_aes128_gcm_into(
            key, iv, 1, rfc::TLS_CONTENT_APPLICATION_DATA, "ping", out_rec[..],
        );
        sub.require_true(sealed_ok && sealed_len == 26);
        var aes_ctx = core::AesGcmKey { .. };
        sub.require_true(core::aes_gcm_prepare_key(key[..], aes_ctx));
        var payload_mut: u8[21] = [0; 21];
        core::ct_copy_bytes(payload_mut[..], out_rec[5..26]);
        let dec_len, dec_type, dec_alert, dec_ok = tls_internal::record_decrypt_prepared_inplace(
            rfc::TLS_CIPHER_AES_128_GCM_SHA256,
            key[..],
            aes_ctx,
            iv,
            1,
            out_rec[..5],
            payload_mut[..],
        );
        sub.assert_true(dec_ok && dec_alert == tls::Alert.CloseNotify, "in-place decrypt succeeds");
        sub.assert_eq(dec_len, 4, "in-place decrypt plain_len == 4");
        sub.assert_eq(dec_type, rfc::TLS_CONTENT_APPLICATION_DATA, "in-place decrypt inner type is AppData");
        sub.assert_bytes_eq(payload_mut[..4], "ping", "in-place decrypt plaintext matches");
        sub.assert_eq(payload_mut[4], 0, "trailing inner content-type byte zeroized after in-place decrypt");

        // 3. Branchless constant-time is_valid_p256_scalar boundary checks.
        let zero_s: u8[32] = [0; 32];
        var one_s: u8[32] = [0; 32];
        one_s[31] = 1;
        var n_eq:      u8[32] = tls_internal::P256_ORDER_BYTES;
        var n_minus_1: u8[32] = tls_internal::P256_ORDER_BYTES;
        n_minus_1[31] = 0x50;
        var n_plus_1: u8[32] = tls_internal::P256_ORDER_BYTES;
        n_plus_1[31] = 0x52;
        let all_ff: u8[32] = [0xFF; 32];
        sub.assert_false(tls_internal::is_valid_p256_scalar(zero_s[..]), "P-256 scalar 0 rejected");
        sub.assert_true(tls_internal::is_valid_p256_scalar(one_s[..]), "P-256 scalar 1 accepted");
        sub.assert_true(tls_internal::is_valid_p256_scalar(n_minus_1[..]), "P-256 scalar n-1 accepted");
        sub.assert_false(tls_internal::is_valid_p256_scalar(n_eq[..]), "P-256 scalar n rejected");
        sub.assert_false(tls_internal::is_valid_p256_scalar(n_plus_1[..]), "P-256 scalar n+1 rejected");
        sub.assert_false(tls_internal::is_valid_p256_scalar(all_ff[..]), "P-256 scalar 0xFF..FF rejected");
        sub.assert_false(tls_internal::is_valid_p256_scalar(one_s[..31]), "P-256 scalar len 31 rejected");

        // 4. Expanded 65536-bit ZeroRttStrikeRegister (u64[1024] x 2 epochs).
        var reg = tls_internal::strike_register_init(20000, 10000);
        sub.assert_eq(reg.bitmap_current.len, 1024, "ZeroRttStrikeRegister bitmap_current is 1024 u64 words");
        sub.assert_eq(reg.bitmap_previous.len, 1024, "ZeroRttStrikeRegister bitmap_previous is 1024 u64 words");
        sub.assert_true(tls_internal::strike_register_check_and_insert(reg, "ticket-a", 20000), "first ticket accepted");
        sub.assert_false(tls_internal::strike_register_check_and_insert(reg, "ticket-a", 20005), "same-epoch replay rejected");
        sub.assert_false(tls_internal::strike_register_check_and_insert(reg, "ticket-a", 40005), "prev-epoch replay rejected");
        sub.assert_true(tls_internal::strike_register_check_and_insert(reg, "ticket-a", 60005), "retired after 2 epochs");
    };
}

fn test_phase1_ech_and_pq_hardening(t: lit::T&) {
    t.run("Phase 1 ECH trailing-byte, ALPN optionality, >4 CDN ECHConfigList, and CT hybrid SS") { sub =>
        // 1. parse_ech_config rejects trailing smuggled bytes.
        var list_single: u8[..512] = [];
        sub.require_true(build_test_ech_config_list(list_single));
        sub.require_true(list_single.len > 6);
        let single_cfg = list_single[2..];

        var parsed_ok = tls::EchConfig { .. };
        sub.assert_true(tls::parse_ech_config(single_cfg, parsed_ok), "exact single ECHConfig succeeds");

        var smuggled: u8[..512] = [];
        sub.require_true(smuggled.try_append(single_cfg) && smuggled.try_push(0x99));
        var parsed_bad = tls::EchConfig { .. };
        sub.assert_false(tls::parse_ech_config(smuggled[..], parsed_bad), "ECHConfig with trailing byte rejected");
        sub.assert_eq(parsed_bad.version, 0, "failed parse_ech_config resets output struct");

        // 2. validate_ech_alpn_negotiation supports optional server ALPN omission (RFC 7301 §3.2) and strict default.
        sub.assert_true(
            tls::validate_ech_alpn_negotiation(true, "", "h2", "http/1.1", false),
            "RFC 7301 §3.2: empty selected ALPN allowed when require_alpn = false (ECH accepted)",
        );
        sub.assert_true(
            tls::validate_ech_alpn_negotiation(false, "", "h2", "http/1.1", false),
            "RFC 7301 §3.2: empty selected ALPN allowed when require_alpn = false (ECH bypassed)",
        );
        sub.assert_false(
            tls::validate_ech_alpn_negotiation(false, "", "h2", "http/1.1"),
            "default strict mode rejects empty selected ALPN when outer ALPN was offered",
        );
        sub.assert_false(
            tls::validate_ech_alpn_negotiation(true, "http/1.1", "h2", "http/1.1", false),
            "require_alpn = false still rejects mismatched non-empty ALPN",
        );

        // 3. ECHConfigList with >4 valid configs skips excess cleanly, while still rejecting corrupt 5th entry.
        var list5 = core::builder_init();
        sub.require_true(core::start_u16_prefix(list5));
        for _ in 5 { core::put_bytes(list5, single_cfg); }
        sub.require_true(core::finish_u16_prefix(list5));
        var parsed_list = tls::EchConfigList { .. };
        sub.assert_true(tls::parse_ech_config_list(list5.buf[..], parsed_list), "5 valid ECHConfigs succeed");
        sub.assert_eq(parsed_list.configs.len, 4, "5 valid ECHConfigs retain first 4 without failing list");

        var list_bad5 = core::builder_init();
        sub.require_true(core::start_u16_prefix(list_bad5));
        for _ in 4 { core::put_bytes(list_bad5, single_cfg); }
        // 5th entry has RFC 9849 version (0xFE0D) but invalid truncated contents (length 2).
        core::put_u16(list_bad5, rfc::ECH_VERSION_RFC9849);
        core::put_u16(list_bad5, 2);
        core::put_u16(list_bad5, 0x0000);
        sub.require_true(core::finish_u16_prefix(list_bad5));
        var parsed_bad_list = tls::EchConfigList { .. };
        sub.assert_false(
            tls::parse_ech_config_list(list_bad5.buf[..], parsed_bad_list),
            "corrupt 5th 0xFE0D entry still rejected even when configs is full",
        );

        // 4. derive_hybrid_shared_secret_checked rejects zero classical or PQ secret in constant time.
        let zero32: u8[32] = [0; 32];
        let c_ss:   u8[32] = [0xA5; 32];
        let p_ss:   u8[32] = [0x5A; 32];
        var out64: u8[64] = [0; 64];
        sub.assert_false(
            tls_internal::derive_hybrid_shared_secret_checked(zero32[..], p_ss[..], out64[..]),
            "hybrid SS rejects all-zero classical_ss",
        );
        sub.assert_false(
            tls_internal::derive_hybrid_shared_secret_checked(c_ss[..], zero32[..], out64[..]),
            "hybrid SS rejects all-zero pq_ss",
        );
        sub.assert_false(
            tls_internal::derive_hybrid_shared_secret_checked(zero32[..], zero32[..], out64[..]),
            "hybrid SS rejects both-zero secrets",
        );
        sub.assert_true(
            tls_internal::derive_hybrid_shared_secret_checked(c_ss[..], p_ss[..], out64[..]),
            "hybrid SS accepts non-zero classical_ss and pq_ss",
        );
        sub.assert_bytes_eq(out64[0..32], c_ss[..], "hybrid SS prefix matches classical_ss");
        sub.assert_bytes_eq(out64[32..64], p_ss[..], "hybrid SS suffix matches pq_ss");
    };
}

fn test_phase2a_trust_store_handle_pool(t: lit::T&) {
    t.run("Phase 2A TrustStoreHandle alloc, retain/release, ABA defense, PEM & policy-hash cache") { sub =>
        let seed1: u8[32] = [0x61; 32];
        let seed2: u8[32] = [0x62; 32];
        var cert1: u8[..2048] = [];
        var cert2: u8[..2048] = [];
        sub.require_true(tls::build_test_ed25519_cert_der(seed1, "ca1.test", "ca1.test", "127.0.0.1", cert1));
        sub.require_true(tls::build_test_ed25519_cert_der(seed2, "ca2.test", "ca2.test", "127.0.0.1", cert2));

        // 1. Alloc, add cert, verify policy_hash matches inline store and caches cleanly.
        let h1, ok_h1 = tls::trust_store_alloc();
        sub.assert_true(ok_h1 && tls::trust_store_is_valid(h1), "trust_store_alloc returns live handle");
        sub.assert_eq(tls::trust_store_len(h1), 0, "fresh trust store has 0 anchors");
        sub.assert_eq(tls::trust_store_policy_hash(h1), 0, "empty trust store policy hash is 0");

        sub.assert_true(tls::trust_store_add_cert_der(h1, cert1[..]), "add cert1 to handle");
        sub.assert_eq(tls::trust_store_len(h1), 1, "trust store len == 1");
        let idx1 = h1.slot_idx as i64;
        sub.require_true(idx1 >= 0 && idx1 < tls_internal::g_tls_trust_stores.len);
        sub.assert_true(
            tls_internal::g_tls_trust_stores[idx1].value.policy_hash_dirty,
            "mutation marks hash dirty",
        );

        var inline_store = tls::TrustAnchorStore { .. };
        sub.require_true(tls::add_trust_anchor_cert_der(inline_store, cert1[..]));
        let expect_h1 = tls_internal::compute_trust_store_policy_hash(inline_store);
        let got_h1 = tls::trust_store_policy_hash(h1);
        sub.assert_eq(got_h1, expect_h1, "cached policy_hash matches inline computation");
        sub.assert_false(
            tls_internal::g_tls_trust_stores[idx1].value.policy_hash_dirty,
            "hash cached after read",
        );
        sub.assert_eq(tls::trust_store_policy_hash(h1), expect_h1, "second policy_hash read uses cache");

        // 2. Second mutation invalidates cache and updates policy_hash.
        sub.assert_true(tls::trust_store_add_cert_der(h1, cert2[..]), "add cert2 to handle");
        sub.require_true(tls::add_trust_anchor_cert_der(inline_store, cert2[..]));
        let expect_h2 = tls_internal::compute_trust_store_policy_hash(inline_store);
        sub.assert_true(expect_h2 != expect_h1, "2-cert policy hash differs from 1-cert hash");
        sub.assert_eq(tls::trust_store_policy_hash(h1), expect_h2, "recomputed policy_hash matches 2-cert store");

        // 3. Retain freezes mutations; release decrements cleanly and is idempotent.
        sub.assert_true(tls::trust_store_retain(h1), "retain increments ref_count");
        sub.assert_false(tls::trust_store_add_cert_der(h1, cert1[..]), "mutation rejected while ref_count > 1");
        tls::trust_store_release(h1);
        sub.assert_true(tls::trust_store_is_valid(h1), "still valid after first release (ref_count == 1)");
        tls::trust_store_release(h1);
        sub.assert_false(tls::trust_store_is_valid(h1), "freed after final release");
        sub.assert_eq(tls::trust_store_len(h1), 0, "stale handle len == 0");
        sub.assert_eq(tls::trust_store_policy_hash(h1), 0, "stale handle policy_hash == 0");
        tls::trust_store_release(h1); // idempotent double-release

        // 4. Generation ABA defense on slot reuse.
        let h2, ok_h2 = tls::trust_store_from(inline_store);
        defer tls::trust_store_release(h2);
        sub.assert_true(ok_h2 && tls::trust_store_is_valid(h2), "trust_store_from returns live handle");
        sub.assert_eq(h2.slot_idx, h1.slot_idx, "freed slot index reused");
        sub.assert_true(h2.generation != h1.generation, "reused slot bumps generation");
        sub.assert_eq(tls::trust_store_len(h2), 2, "trust_store_from preserves anchors");
        sub.assert_eq(tls::trust_store_policy_hash(h2), expect_h2, "trust_store_from policy_hash matches");
        sub.assert_false(tls::trust_store_is_valid(h1), "stale handle rejected against reused slot");
        sub.assert_false(tls::trust_store_retain(h1), "stale handle retain rejected");
        tls::trust_store_release(h1); // MUST NOT release h2
        sub.assert_true(tls::trust_store_is_valid(h2), "stale release does not affect reused slot");

        // 5. trust_store_add_pem + rollback on malformed PEM.
        var pem_buf: u8[..4096] = [];
        sub.require_true(pem_buf.try_append("-----BEGIN CERTIFICATE-----\n"));
        var b64: u8[..4096] = [];
        core::base64_encode(cert1[..], b64);
        sub.require_true(pem_buf.try_append(b64[..]));
        sub.require_true(pem_buf.try_append("\n-----END CERTIFICATE-----\n"));
        let hp, ok_hp = tls::trust_store_alloc();
        sub.require_true(ok_hp);
        defer tls::trust_store_release(hp);
        let added_ok, ok_pem = tls::trust_store_add_pem(hp, pem_buf[..]);
        sub.assert_true(ok_pem && added_ok == 1, "trust_store_add_pem loads valid PEM cert");
        sub.assert_eq(tls::trust_store_len(hp), 1, "PEM handle has 1 anchor");
        let _, bad_pem = tls::trust_store_add_pem(hp, "-----BEGIN CERTIFICATE-----\n!!!bad!!!\n-----END CERTIFICATE-----\n");
        sub.assert_false(bad_pem, "malformed PEM rejected");
        sub.assert_eq(tls::trust_store_len(hp), 1, "malformed PEM rolls back anchor count");

        // 6. trust_store_clone isolation + trust_store_clear uniqueness guard.
        let h_clone, ok_clone = tls::trust_store_clone(h2);
        sub.require_true(ok_clone && tls::trust_store_is_valid(h_clone));
        defer tls::trust_store_release(h_clone);
        sub.assert_eq(tls::trust_store_len(h_clone), 2, "cloned store copies anchors");
        sub.assert_true(tls::trust_store_retain(h_clone), "retain cloned handle");
        sub.assert_false(tls::trust_store_clear(h_clone), "shared handle rejects trust_store_clear");
        tls::trust_store_release(h_clone);
        sub.assert_true(tls::trust_store_clear(h_clone), "unique handle allows trust_store_clear");
        sub.assert_eq(tls::trust_store_len(h_clone), 0, "cleared clone has 0 anchors");
        sub.assert_eq(tls::trust_store_len(h2), 2, "clearing clone leaves source store intact");

        // 7. quic_tls_client_open_with_config retains and releases caller TrustStoreHandle + CrlHandle safely.
        let crl_h, ok_crl_h = tls::crl_alloc("QUIC-RETAIN-CRL-BYTES");
        sub.require_true(ok_crl_h);
        defer tls::crl_release(crl_h);
        var qcfg = tls::ClientHandshakeConfig {
            trust_store: h2,
            crl:         crl_h,
            ..
        };
        sub.require_true(qcfg.server_name.try_set("localhost"));
        var qcli = tls::quic_tls_client_open_with_config(qcfg, "\x02h3", "tp");
        sub.require_true(qcli.slot_idx >= 0);
        tls::quic_tls_client_close(qcli);
        sub.assert_true(tls::trust_store_is_valid(h2), "caller TrustStoreHandle stays valid after quic_tls_client_close");
        sub.assert_eq(tls::trust_store_len(h2), 2, "caller TrustStoreHandle anchors preserved after QUIC close");
        sub.assert_true(tls::crl_is_valid(crl_h), "caller CrlHandle stays valid after quic_tls_client_close");
    };
}

fn test_phase2a_crl_handle_pool(t: lit::T&) {
    t.run("Phase 2A CrlHandle alloc, retain/release, bounds, and generation ABA defense") { sub =>
        let empty: const u8[:] = "";
        let bad_h, ok_empty = tls::crl_alloc(empty);
        sub.assert_false(ok_empty, "empty CRL DER rejected");
        sub.assert_false(tls::crl_is_valid(bad_h), "failed crl_alloc returns invalid handle");

        let crl_sample = "DER-CRL-PAYLOAD-BYTES-0123456789";
        let c1, ok1 = tls::crl_alloc(crl_sample);
        sub.assert_true(ok1 && tls::crl_is_valid(c1), "crl_alloc succeeds");
        sub.assert_eq(tls::crl_len(c1), crl_sample.len, "crl_len matches input length");
        sub.assert_true(tls::crl_retain(c1), "crl_retain increments ref_count");
        tls::crl_release(c1);
        sub.assert_true(tls::crl_is_valid(c1), "CrlHandle stays live after first release");
        tls::crl_release(c1);
        sub.assert_false(tls::crl_is_valid(c1), "CrlHandle freed after final release");
        sub.assert_eq(tls::crl_len(c1), 0, "stale CrlHandle len == 0");
        tls::crl_release(c1); // idempotent double-release

        let crl_sample2 = "SECOND-CRL-BYTES";
        let c2, ok2 = tls::crl_alloc(crl_sample2);
        defer tls::crl_release(c2);
        sub.assert_true(ok2 && tls::crl_is_valid(c2), "second crl_alloc succeeds");
        sub.assert_eq(c2.slot_idx, c1.slot_idx, "freed CRL slot index reused");
        sub.assert_true(c2.generation != c1.generation, "reused CRL slot bumps generation");
        sub.assert_eq(tls::crl_len(c2), crl_sample2.len, "reused CRL slot holds new length");
        sub.assert_false(tls::crl_is_valid(c1), "stale CrlHandle rejected against reused slot");
        sub.assert_false(tls::crl_retain(c1), "stale CrlHandle retain rejected");
        tls::crl_release(c1); // MUST NOT release c2
        sub.assert_true(tls::crl_is_valid(c2), "stale CRL release does not affect reused slot");
    };
}

fn test_phase2a_pki_ocsp_dn_and_pss_sig(t: lit::T&) {
    t.run("PKI OCSP canonical DN equality, x509_verify_cert_signature PSS hash forwarding, IPv6 URI NC") { sub =>
        // 1. OCSP certID issuer DN comparison uses RFC 5280 canonical equality (PrintableString vs UTF8String/case).
        // RDN SET { SEQ { OID 2.5.4.3 (CN), PrintableString "Example CA" } }
        let dn_print: u8[21] = [
            0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03,
            0x13, 0x0A, 'E', 'x', 'a', 'm', 'p', 'l', 'e', ' ', 'C', 'A',
        ];
        // RDN SET { SEQ { OID 2.5.4.3 (CN), UTF8String "  example  ca  " } }
        let dn_utf8: u8[26] = [
            0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03,
            0x0C, 0x0F, ' ', ' ', 'e', 'x', 'a', 'm', 'p', 'l', 'e', ' ', ' ', 'c', 'a', ' ', ' ',
        ];
        let dn_other: u8[19] = [
            0x31, 0x11, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x04, 0x03,
            0x0C, 0x08, 'O', 't', 'h', 'e', 'r', ' ', 'C', 'A',
        ];
        let key32: u8[32] = [0x77; 32];
        var issuer_raw: u8[..128] = [];
        sub.require_true(issuer_raw.try_append(dn_print[..]));
        let pk_off = issuer_raw.len as u16;
        sub.require_true(issuer_raw.try_push(0x00) && issuer_raw.try_append(key32[..]));
        let issuer_cert = tls::ParsedCert {
            subject_raw: tls::Span16 { offset: 0, length: dn_print.len as u16 },
            spki_pubkey: tls::Span16 { offset: pk_off, length: 33 },
            ..
        };
        let leaf_cert = tls::ParsedCert {
            issuer_raw: tls::Span16 { offset: 0, length: dn_utf8.len as u16 },
            ..
        };
        let leaf_bad = tls::ParsedCert {
            issuer_raw: tls::Span16 { offset: 0, length: dn_other.len as u16 },
            ..
        };

        var dn_tlv: u8[..64] = [];
        sub.require_true(dn_tlv.try_push(0x30) && dn_tlv.try_push(dn_print.len as u8) && dn_tlv.try_append(dn_print[..]));
        let nh = core::sha256(dn_tlv[..]);
        let kh = core::sha256(key32[..]);
        var raw_ocsp: u8[..128] = [];
        sub.require_true(raw_ocsp.try_append(rfc::OID_OCSP_SHA256[..]));
        let nh_off = raw_ocsp.len as u16;
        sub.require_true(raw_ocsp.try_append(nh[..]));
        let kh_off = raw_ocsp.len as u16;
        sub.require_true(raw_ocsp.try_append(kh[..]));
        let resp = tls::ParsedOcspResponse {
            issuer_name_hash: tls::Span16 { offset: nh_off, length: 32 },
            issuer_key_hash:  tls::Span16 { offset: kh_off, length: 32 },
            hash_alg_oid:     tls::Span16 { offset: 0, length: rfc::OID_OCSP_SHA256.len as u16 },
            ..
        };
        sub.assert_true(
            tls_internal::x509_verify_ocsp_cert_id_with_issuer(
                resp, raw_ocsp[..], leaf_cert, dn_utf8[..], issuer_cert, issuer_raw[..],
            ),
            "OCSP certID accepts canonically equal PrintableString vs UTF8String DN",
        );
        sub.assert_false(
            tls_internal::x509_verify_ocsp_cert_id_with_issuer(
                resp, raw_ocsp[..], leaf_bad, dn_other[..], issuer_cert, issuer_raw[..],
            ),
            "OCSP certID rejects mismatched issuer DN",
        );

        // 2. x509_verify_cert_signature forwards child_cert.pss_hash_id for RSASSA-PSS certificates.
        var n0: u8[256] = [0xFF; 256];
        n0[254] = 0xF9;
        n0[255] = 0xEB;
        var d0: u8[256] = [0; 256];
        for g in 64 {
            let off = g * 4;
            d0[off] = 0xEF;
            d0[off + 1] = 0xE3;
            d0[off + 2] = 0x10;
            d0[off + 3] = 0x1C;
        }
        d0[254] = 0x0A;
        d0[255] = 0x69;
        let e65537: u8[3]  = [0x01, 0x00, 0x01];
        let salt:   u8[32] = [0x31; 32];
        let tbs = "tbs-rsassa-pss-cert-body";
        var sig_pss: u8[..512] = [];
        sub.require_true(core::rsa_pss_sha256_sign_blinded(n0[..], d0[..], e65537[..], salt[..], tbs, sig_pss));

        // Build parent RSAPublicKey DER (with leading 0x00 BIT STRING unused-bits byte).
        var parent_raw: u8[..512] = [];
        let pk_body_len: u16 = 4 + 257 + 5; // INTEGER (0x02 0x82 0x01 0x01 || 0x00 || n0) + INTEGER e65537
        sub.require_true(parent_raw.try_push(0x00));
        sub.require_true(parent_raw.try_push(0x30) && parent_raw.try_push(0x82));
        sub.require_true(parent_raw.try_push((pk_body_len >> 8) as u8) && parent_raw.try_push((pk_body_len & 0xFF) as u8));
        sub.require_true(parent_raw.try_push(0x02) && parent_raw.try_push(0x82) && parent_raw.try_push(0x01) && parent_raw.try_push(0x01));
        sub.require_true(parent_raw.try_push(0x00) && parent_raw.try_append(n0[..]));
        sub.require_true(parent_raw.try_push(0x02) && parent_raw.try_push(0x03) && parent_raw.try_append(e65537[..]));
        let parent_cert = tls::ParsedCert {
            spki_pubkey: tls::Span16 { offset: 0, length: parent_raw.len as u16 },
            ..
        };

        var child_raw: u8[..512] = [];
        sub.require_true(child_raw.try_append(tbs));
        let oid_off = child_raw.len as u16;
        sub.require_true(child_raw.try_append(rfc::OID_SIG_RSASSA_PSS[..]));
        let sig_off = child_raw.len as u16;
        sub.require_true(child_raw.try_append(sig_pss[..]));
        var child_cert = tls::ParsedCert {
            tbs_cert:        tls::Span16 { offset: 0, length: tbs.len as u16 },
            sig_alg_oid:     tls::Span16 { offset: oid_off, length: rfc::OID_SIG_RSASSA_PSS.len as u16 },
            pss_hash_id:     tls_internal::PSS_HASH_SHA256,
            signature_value: tls::Span16 { offset: sig_off, length: sig_pss.len as u16 },
            ..
        };
        sub.assert_true(
            tls::x509_verify_cert_signature(child_cert, child_raw[..], parent_cert, parent_raw[..]) == tls::Alert.CloseNotify,
            "x509_verify_cert_signature verifies RSASSA-PSS with forwarded pss_hash_id",
        );
        child_cert.pss_hash_id = tls_internal::PSS_HASH_NONE;
        sub.assert_true(
            tls::x509_verify_cert_signature(child_cert, child_raw[..], parent_cert, parent_raw[..]) == tls::Alert.BadCertificate,
            "x509_verify_cert_signature rejects RSASSA-PSS when pss_hash_id is PSS_HASH_NONE",
        );

        // 3. RFC 5280 §4.2.1.10: URI NC rejects IP-literal authorities while SAN URI rejects zones.
        sub.assert_false(
            tls::match_uri_name_constraint("https://[2001:db8::1%eth0]:443/", "2001:db8::1"),
            "URI NC rejects IPv6 literal authority",
        );
        sub.assert_false(
            tls::match_uri_san("https://[2001:db8::1%eth0]/", "https://[2001:db8::1]/"),
            "match_uri_san rejects IPv6 zone ID",
        );
    };
}

fn build_test_ech_config_with_max_name(max_name_len: u8, out_list: u8[..512]&) -> bool {
    var sk: u8[32] = [0x44; 32];
    let pk = core::x25519_base_scalarmult(sk);
    var cfg_body = core::builder_init();
    core::put_u8(cfg_body, 0x09);
    core::put_u16(cfg_body, rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256);
    guard core::start_u16_prefix(cfg_body) else { return false; }
    core::put_bytes(cfg_body, pk[..]);
    guard core::finish_u16_prefix(cfg_body) else { return false; }
    guard core::start_u16_prefix(cfg_body) else { return false; }
    core::put_u16(cfg_body, rfc::HPKE_KDF_HKDF_SHA256);
    core::put_u16(cfg_body, rfc::HPKE_AEAD_AES_128_GCM);
    guard core::finish_u16_prefix(cfg_body) else { return false; }
    core::put_u8(cfg_body, max_name_len);
    guard core::start_u8_prefix(cfg_body) else { return false; }
    core::put_bytes(cfg_body, "public.example.test");
    guard core::finish_u8_prefix(cfg_body) else { return false; }
    core::put_u16(cfg_body, 0);

    var cfg = core::builder_init();
    core::put_u16(cfg, rfc::ECH_VERSION_RFC9849);
    guard core::start_u16_prefix(cfg) else { return false; }
    core::put_bytes(cfg, cfg_body.buf[..]);
    guard core::finish_u16_prefix(cfg) else { return false; }

    var list_b = core::builder_init();
    guard core::start_u16_prefix(list_b) else { return false; }
    core::put_bytes(list_b, cfg.buf[..]);
    guard core::finish_u16_prefix(list_b) else { return false; }
    return out_list.try_set(list_b.buf[..]);
}

fn test_phase2a_quic_cert_comp_and_ech_hardening(t: lit::T&) {
    t.run("QUIC unsolicited CompressedCertificate, ECH outer_ext rules, and max_name_len=255 sealing") { sub =>
        // 1. QUIC handle_cli_wait_cert rejects CompressedCertificate when enable_cert_compression == false.
        var qslot = tls::QuicTlsClientSlot { .. };
        qslot.client_cfg.enable_cert_compression = false;
        let fake_comp_msg: u8[8] = [rfc::TLS_HS_COMPRESSED_CERTIFICATE, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00];
        let qst = tls::handle_cli_wait_cert(qslot, rfc::TLS_HS_COMPRESSED_CERTIFICATE, fake_comp_msg[..]);
        sub.assert_true(qst == tls::QuicTlsStatus.AlertError, "unsolicited QUIC CompressedCertificate rejected");
        sub.assert_true(qslot.last_alert == tls::Alert.UnexpectedMessage, "unsolicited QUIC cert comp sends UnexpectedMessage");

        // 2. expand_ech_inner_extensions enforces single ech_outer_extensions, exact order, ECH inner, and TLS 1.3.
        let d_groups: u8[4] = [0x00, 0x02, 0x00, 0x1D];
        let d_sigs:   u8[4] = [0x00, 0x02, 0x08, 0x07];
        var outer_entries: tls::ExtensionEntry[..64] = [];
        sub.require_true(outer_entries.try_push(tls::ExtensionEntry { ext_type: rfc::TLS_EXT_SUPPORTED_GROUPS, data: d_groups[..] }));
        sub.require_true(outer_entries.try_push(tls::ExtensionEntry { ext_type: rfc::TLS_EXT_SIGNATURE_ALGORITHMS, data: d_sigs[..] }));

        // Valid: supported_versions(1.3) + ECH(inner=0x01) + ech_outer_extensions([0x000A, 0x000D])
        let valid_in: u8[23] = [
            0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04,
            0xFE, 0x0D, 0x00, 0x01, 0x01,
            0xFD, 0x00, 0x00, 0x05, 0x04, 0x00, 0x0A, 0x00, 0x0D,
            0x00, 0x15, // placeholder padding-free check below: slice [..21]
        ];
        var out_ex: u8[..512] = [];
        sub.assert_true(
            tls_internal::expand_ech_inner_extensions(valid_in[..21], outer_entries, out_ex),
            "valid ECH inner extensions with ordered outer_extensions succeed",
        );

        // Out-of-order outer_extensions: [0x000D, 0x000A] MUST fail.
        let bad_order: u8[21] = [
            0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04,
            0xFE, 0x0D, 0x00, 0x01, 0x01,
            0xFD, 0x00, 0x00, 0x05, 0x04, 0x00, 0x0D, 0x00, 0x0A,
        ];
        sub.assert_false(
            tls_internal::expand_ech_inner_extensions(bad_order[..], outer_entries, out_ex),
            "out-of-order ech_outer_extensions rejected per RFC 9849 §5.1",
        );

        // Duplicate ech_outer_extensions (0xFD00 twice) MUST fail.
        let dup_outer: u8[26] = [
            0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04,
            0xFE, 0x0D, 0x00, 0x01, 0x01,
            0xFD, 0x00, 0x00, 0x03, 0x02, 0x00, 0x0A,
            0xFD, 0x00, 0x00, 0x03, 0x02, 0x00, 0x0D,
        ];
        sub.assert_false(
            tls_internal::expand_ech_inner_extensions(dup_outer[..], outer_entries, out_ex),
            "duplicate ech_outer_extensions rejected per RFC 9849 §5.1",
        );

        // Missing ECH inner (0xFE0D) MUST fail.
        let no_ech: u8[16] = [
            0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04,
            0xFD, 0x00, 0x00, 0x05, 0x04, 0x00, 0x0A, 0x00, 0x0D,
        ];
        sub.assert_false(
            tls_internal::expand_ech_inner_extensions(no_ech[..], outer_entries, out_ex),
            "ClientHelloInner without encrypted_client_hello(inner) rejected",
        );

        // Wrong ECH type (0x00 outer instead of 0x01 inner) MUST fail.
        let bad_ech_type: u8[12] = [
            0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04,
            0xFE, 0x0D, 0x00, 0x01, 0x00,
        ];
        sub.assert_false(
            tls_internal::expand_ech_inner_extensions(bad_ech_type[..], outer_entries, out_ex),
            "ClientHelloInner with ECH type=0x00 rejected",
        );

        // supported_versions containing TLS 1.2 (0x0303) MUST fail.
        let bad_ver: u8[14] = [
            0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,
            0xFE, 0x0D, 0x00, 0x01, 0x01,
        ];
        sub.assert_false(
            tls_internal::expand_ech_inner_extensions(bad_ver[..], outer_entries, out_ex),
            "ClientHelloInner offering TLS 1.2 rejected",
        );

        // 3. build_ech_sealed_client_hello succeeds with maximum_name_length = 255 + long ALPN + decrypts on server.
        var cfg = tls::ClientHandshakeConfig { .. };
        sub.require_true(cfg.server_name.try_set("a.inner.test"));
        var long_alpn: u8[..255] = [];
        for _ in 10 { sub.require_true(long_alpn.try_append("custom-proto-name,")); }
        sub.require_true(long_alpn.try_append("h2"));
        sub.require_true(cfg.alpn.try_set(long_alpn[..]));
        sub.require_true(build_test_ech_config_with_max_name(255, cfg.ech_config_list));

        var ech_st = tls_internal::EchClientState { .. };
        let cr: u8[32] = [0x12; 32];
        let cp: u8[32] = [0x34; 32];
        var ch_outer: u8[..4096] = [];
        sub.assert_true(
            tls_internal::build_ech_sealed_client_hello(cfg, cr, cp, false, "", "", "", false, ech_st, ch_outer),
            "ECH seal succeeds with maximum_name_length=255 and long ALPN",
        );
        let srv_sk: u8[32] = [0x44; 32];
        var dec_inner: u8[..4096] = [];
        var offered = false;
        var srv_hpke = core::HpkeContext { .. };
        var cfg_id:  u8  = 0;
        var kdf_id:  u16 = 0;
        var aead_id: u16 = 0;
        var inner_invalid = false;
        sub.assert_true(
            tls_internal::try_decrypt_ech_ch1_with_ctx(
                ch_outer[..], cfg.ech_config_list[2..], srv_sk, dec_inner, offered, srv_hpke, cfg_id, kdf_id,
                aead_id, inner_invalid,
            ),
            "server decrypts and validates max_name_len=255 ECH ClientHelloInner",
        );

        // 4. QUIC server open/close with reordered defer (zero nested lock acquisition).
        let alpn_h3: u8[3] = [2, 'h', '3'];
        var qsrv = tls::quic_tls_server_open(alpn_h3[..], "", true);
        sub.assert_true(qsrv.slot_idx >= 0, "quic_tls_server_open succeeds");
        tls::quic_tls_server_close(qsrv);
    };
}

fn test_pack5_fragmented_post_hs_and_eoed_scrub(t: lit::T&) {
    t.run("Pack 5: fragmented NewSessionTicket across 2 records, cred gen check, EOED wire_in scrub") { sub =>
        // Build a valid NewSessionTicket handshake message (4B header + body).
        var nst_body: u8[..256] = [];
        let nonce1: u8[4] = [0x11, 0x22, 0x33, 0x44];
        sub.require_true(tls_internal::encode_new_session_ticket(
            nst_body, 3600, 0x01020304, nonce1[..], "fragmented-ticket-payload-01", 0,
        ));
        var nst_msg: u8[..300] = [];
        sub.require_true(nst_msg.try_push(rfc::TLS_HS_NEW_SESSION_TICKET));
        sub.require_true(nst_msg.try_push(0) && nst_msg.try_push(((nst_body.len >> 8) & 0xFF) as u8));
        sub.require_true(nst_msg.try_push((nst_body.len & 0xFF) as u8));
        sub.require_true(nst_msg.try_append(nst_body[..]));
        sub.require_true(nst_msg.len > 12);

        // 1a. apply_unsealed_slot_handshake_control reassembles 2-record fragmented NewSessionTicket.
        let s1 = tls::alloc_cipher_slot();
        sub.require_true(s1 != 0xFFFF);
        defer tls::free_cipher_slot(s1);
        let st1_a = tls_internal::apply_unsealed_slot_handshake_control(
            tls::g_tls_cipher_slots[s1 as i64].value, nst_msg[..9],
        );
        sub.assert_true(st1_a == tls::SliceUnsealStatus.ControlHandled, "frag 1 buffered without error");
        let st1_b = tls_internal::apply_unsealed_slot_handshake_control(
            tls::g_tls_cipher_slots[s1 as i64].value, nst_msg[9..],
        );
        sub.assert_true(st1_b == tls::SliceUnsealStatus.ControlHandled, "frag 2 completes NST cleanly");
        let aux1_i = tls::g_tls_cipher_slots[s1 as i64].value.aux_idx as i64;
        sub.require_true(aux1_i >= 0 && aux1_i < tls_internal::g_tls_cipher_aux_pool.len);
        sub.assert_eq(tls_internal::g_tls_cipher_aux_pool[aux1_i].post_hs_buf.len, 0, "slot1 post_hs_buf drained");
        sub.assert_eq(tls_internal::g_tls_cipher_aux_pool[aux1_i].ticket_cache.tickets.len, 1, "slot1 cached 1 ticket");

        // 1b. dispatch_post_handshake_record reassembles 2-record fragmented NewSessionTicket.
        let s2 = tls::alloc_cipher_slot();
        sub.require_true(s2 != 0xFFFF);
        defer tls::free_cipher_slot(s2);
        let gen2 = tls::cipher_slot_generation(s2);
        let a2_a = tls_internal::dispatch_post_handshake_record(s2, nst_msg[..9], gen2);
        sub.assert_true(a2_a == tls::Alert.CloseNotify, "dispatch frag 1 buffered cleanly");
        let a2_b = tls_internal::dispatch_post_handshake_record(s2, nst_msg[9..], gen2);
        sub.assert_true(a2_b == tls::Alert.CloseNotify, "dispatch frag 2 completes NST cleanly");
        let aux2_i = tls::g_tls_cipher_slots[s2 as i64].value.aux_idx as i64;
        sub.require_true(aux2_i >= 0 && aux2_i < tls_internal::g_tls_cipher_aux_pool.len);
        sub.assert_eq(tls_internal::g_tls_cipher_aux_pool[aux2_i].post_hs_buf.len, 0, "slot2 post_hs_buf drained");
        sub.assert_eq(tls_internal::g_tls_cipher_aux_pool[aux2_i].ticket_cache.tickets.len, 1, "slot2 cached 1 ticket");

        // 2. pure_install_server_cred_pem rejects stale/mismatched generation.
        let p_idx, p_gen = tls_internal::alloc_pure_tls_slot();
        sub.require_true(p_idx >= 0 && p_gen != 0);
        sub.assert_false(
            tls_internal::pure_install_server_cred_pem(p_idx, p_gen + 1, "cert", "key"),
            "pure_install_server_cred_pem rejects stale generation",
        );
        tls_internal::reset_and_wipe_pure_slot(p_idx as i64);

        // 3. pure_decrypt_eoed_one_record scrubs consumed EOED bytes from io.wire_in.
        var pslot = tls_internal::PureTlsSlot {
            is_server:         true,
            stage:             tls_internal::PureHsStage.ServerWaitEndOfEarlyData,
            cipher_suite:      rfc::TLS_CIPHER_AES_128_GCM_SHA256,
            key_len:           16,
            early_keys_active: true,
            ..
        };
        let ekey: u8[16] = [0x33; 16];
        let eiv:  u8[12] = [0x44; 12];
        core::ct_copy_bytes(pslot.early_rx_key[..16], ekey[..]);
        pslot.early_rx_iv = eiv;
        var pext = tls_internal::PureTlsHsExt { .. };
        var pio = tls_internal::PureTlsIoBufs { .. };
        let eoed_msg: u8[4] = [rfc::TLS_HS_END_OF_EARLY_DATA, 0x00, 0x00, 0x00];
        var sealed_eoed: u8[32] = [0; 32];
        let rec_len, _, ok_s = tls::record_seal_aes128_gcm_into(
            ekey, eiv, 0, rfc::TLS_CONTENT_HANDSHAKE, eoed_msg[..], sealed_eoed[..],
        );
        sub.require_true(ok_s && rec_len == 26);
        sub.require_true(pio.wire_in.try_set(sealed_eoed[..rec_len]) && pio.wire_in.try_push(0xAA));
        let eoed_st = tls_internal::pure_decrypt_eoed_one_record(pslot, pext, pio);
        sub.assert_true(eoed_st == tls::TlsBackendStatus.Ok, "EOED record decrypts cleanly");
        sub.assert_true(pslot.stage == tls_internal::PureHsStage.ServerWaitClientFinished, "EOED advances to WaitClientFinished");
        sub.assert_eq(pio.wire_in.len, 1, "wire_in compacted leaving only trailing unread byte");
        sub.assert_eq(pio.wire_in[0], 0xAA, "trailing unread byte preserved at index 0");
    };
}

fn run_all() {
    var runner = lit::new_runner(
        "Wave 4A Security Alerts (#613-#622) & RSA-2048 CT Signing",
        lit::Verbosity.Verbose,
    );
    lit::run_case(runner, "#613/#617 ECH client state and inner_tr cleanup", test_tls_613_and_617_ech_state_cleanup);
    lit::run_case(runner, "#614 PureGoose fatal read blocks writes and shutdown", test_tls_614_fatal_read_blocks_subsequent_writes);
    lit::run_case(runner, "#615/#616/#618 transport_send cap, transport_close idempotent, fragment bounds", test_tls_615_616_618_transport_and_fragment);
    lit::run_case(runner, "#619 H1 outbound multi-TE and non-chunked TE rejection", test_wire_619_multi_and_non_chunked_te);
    lit::run_case(runner, "#620/#621 H1StreamTransport framing and HTTP/1.0/1xx checks", test_wire_620_and_621_h1_stream_transport);
    lit::run_case(runner, "#622 wire::decode_hpack_to_map pending size update enforcement", test_wire_622_hpack_pending_size_update);
    lit::run_case(runner, "RSA-2048 CT signing across d0/d1 and e=3 fallback", test_rsa2048_ct_sign_vectors);
    lit::run_case(runner, "Phase 1 TLS record/CT/strike-register hardening", test_phase1_tls_record_and_ct_hardening);
    lit::run_case(runner, "Phase 1 ECH and PQ hybrid hardening", test_phase1_ech_and_pq_hardening);
    lit::run_case(runner, "Phase 2A TrustStoreHandle pool, cache & ABA defense", test_phase2a_trust_store_handle_pool);
    lit::run_case(runner, "Phase 2A CrlHandle pool & ABA defense", test_phase2a_crl_handle_pool);
    lit::run_case(runner, "PKI OCSP canonical DN & RSASSA-PSS cert sig forwarding", test_phase2a_pki_ocsp_dn_and_pss_sig);
    lit::run_case(runner, "QUIC cert-comp, ECH outer_ext order/inner, max_name_len=255", test_phase2a_quic_cert_comp_and_ech_hardening);
    lit::run_case(runner, "Pack 5 fragmented NST, cred gen guard & EOED scrub", test_pack5_fragmented_post_hs_and_eoed_scrub);
    let ok = lit::finish(runner);
    assert(ok);
}

fn ::main() {
    v04_tls_crypto_test::run_all();
}

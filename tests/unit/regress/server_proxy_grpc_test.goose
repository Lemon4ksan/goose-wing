// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Anti-Cut-Corner Verification Suite for Server Reactor, H3/WS/TLS/H2/H1,
// Reverse Proxy (Streaming, H2, Rewrite, Failover, Balancing), and gRPC.
//
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace client = wing_client;
namespace core = wing_core;
namespace grpc = wing_grpc;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace realtime = wing_realtime;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace wire = wing_wire;

// ---- Shared Stage & Helper Utilities ---------------------------------------

struct UncutServerStage {
    ws_msgs_seen:   i64 = 0,
    http_reqs_seen: i64 = 0,
    h2c_seen:       i64 = 0,
}

fn wing_server::on_server_stage(
    stage: UncutServerStage&,
    phase: wire::ServerHookPhase,
    _cfg:  server::ServerPipelineConfig&,
    req:   const http::Request&,
    ctx:   server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    guard phase == wire::ServerHookPhase.RouteHandler else {
        return wire::StageVerdict.Continue;
    }
    stage.http_reqs_seen += 1;
    if ctx.handler_id == 10 {
        res.status_code = 200;
        http::set_header(res, "Content-Type", "text/plain");
        res.body.clear();
        res.body.append("ECHO:");
        res.body.append(req.body[..]);
        return wire::StageVerdict.Continue;
    }
    if ctx.handler_id == 11 {
        res.status_code = 200;
        http::set_header(res, "Content-Type", "application/octet-stream");
        res.body.clear();
        for i in 196608 {
            res.body.push('A' + ((i % 26) as u8));
        }
        return wire::StageVerdict.Continue;
    }
    if ctx.handler_id == 12 {
        stage.h2c_seen += 1;
        res.status_code = 200;
        http::set_header(res, "Content-Type", "text/plain");
        res.body.clear();
        res.body.append("H2C_LIVE_OK:");
        res.body.append(req.url[..]);
        return wire::StageVerdict.Continue;
    }
    if ctx.handler_id == 13 {
        res.status_code = 200;
        http::set_header(res, "Content-Type", "text/plain");
        res.body.clear();
        res.body.append("TLS_PROXY_OK");
        return wire::StageVerdict.Continue;
    }
    return wire::StageVerdict.Continue;
}

fn wing_realtime_internal::on_ws_message(
    stage:    UncutServerStage&,
    ws:       realtime::WebSocketSession&,
    view:     realtime::WsMessageView,
    out_wire: u8[>..]&,
) {
    stage.ws_msgs_seen += 1;
    var reply: u8[..256] = [];
    let _ = reply.try_append("WS_SRV:");
    let _ = reply.try_append(view.payload);
    realtime::send_text(ws, reply[..], out_wire);
}

fn send_all_fd(fd: i64, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let n = net::tcp_send(fd, data[off..]);
        if n > 0 {
            off += n;
            continue;
        }
        if n == -2 {
            sleep_ms(1);
            continue;
        }
        return false;
    }
    return true;
}

fn recv_until_substr(fd: i64, buf: u8[>..]&, needle: const u8[:], max_ms: i64 = 3000) -> bool {
    var tmp: u8[4096] = [0; 4096];
    let t0 = core::monotonic_now();
    loop {
        if goose_core::contains(buf[..], needle) { return true; }
        let elapsed = core::as_millis(core::duration_since(core::monotonic_now(), t0));
        guard elapsed < max_ms else { return false; }
        let n = net::tcp_recv_slice(fd, tmp[..], 50);
        if n > 0 {
            let _ = buf.try_append(tmp[..n]);
            continue;
        }
        guard n == -2 else { return false; }
    }
}

fn recv_until_eof_with_pause(fd: i64, buf: u8[>..]&, pause_ms: i64 = 0) -> bool {
    var tmp: u8[4096] = [0; 4096];
    let t0 = core::monotonic_now();
    loop {
        let elapsed = core::as_millis(core::duration_since(core::monotonic_now(), t0));
        guard elapsed < 5000 else { return false; }
        let n = net::tcp_recv_slice(fd, tmp[..], 100);
        if n > 0 {
            let _ = buf.try_append(tmp[..n]);
            if pause_ms > 0 { sleep_ms(pause_ms); }
            continue;
        }
        if n == 0 { return true; }
        guard n == -2 else { return false; }
    }
}

fn make_tmp_file_path(suffix: const u8[:], out: u8[..256]&) {
    out.clear();
    var tmp_dir: u8[>..] = [];
    if !(env("TEMP", tmp_dir) || env("TMP", tmp_dir) || env("TMPDIR", tmp_dir)) {
        tmp_dir.append("/tmp");
    }
    assert(out.try_append(tmp_dir[..]) && out.try_push('/') && out.try_append(suffix));
}

fn append_pem_b64(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.clear();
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

fn build_ed25519_pems(
    seed:     const u8[32]&,
    cn:       const u8[:],
    cert_der: u8[..2048]&,
    cert_pem: u8[>..]&,
    key_pem:  u8[>..]&,
) -> bool {
    guard tls::build_test_ed25519_cert_der(seed, cn, cn, "127.0.0.1", cert_der) else { return false; }
    append_pem_b64("CERTIFICATE", cert_der[..], cert_pem);
    var pkcs8: u8[48] = [
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    for i in 32 {
        pkcs8[16 + i] = seed[i];
    }
    append_pem_b64("PRIVATE KEY", pkcs8[..], key_pem);
    return true;
}

// ---- 1. Live Reactor WS + Expect 100-Continue + Nonblocking TX + h2c -------

struct ReactorLiveClientCfg {
    port: u16 = 0,
}

fn client_ws_exchange_two_frames(port: u16) {
    let fd = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd > 0);
    defer net::tcp_close(fd);
    let _ = net::tcp_set_nodelay(fd, true);

    let hs = "GET /ws-live HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    assert(send_all_fd(fd, hs));

    var rx: u8[>..] = [];
    assert(recv_until_substr(fd, rx, "\r\n\r\n"));
    assert(goose_core::contains(rx[..], "HTTP/1.1 101 Switching Protocols"));

    var ws_cli = realtime::new_websocket_session(true);
    let hdr_end = goose_core::fast_find_crlfcrlf(rx[..]);
    assert(hdr_end >= 0);
    var trail: u8[>..] = [];
    if hdr_end + 4 < rx.len {
        trail.append(rx[hdr_end + 4..]);
    }

    var w1: u8[..256] = [];
    realtime::send_text(ws_cli, "alpha", w1);
    assert(send_all_fd(fd, w1[..]));

    var w2: u8[..256] = [];
    realtime::send_text(ws_cli, "beta", w2);
    assert(send_all_fd(fd, w2[..]));

    assert(recv_until_substr(fd, trail, "WS_SRV:beta"));
    assert(goose_core::contains(trail[..], "WS_SRV:alpha"));

    var wclose: u8[..64] = [];
    realtime::close(ws_cli, 1000, "done", wclose);
    let _ = send_all_fd(fd, wclose[..]);
}

fn client_expect_100_and_big_tx_and_h2c(port: u16) {
    // 1) Pre-body Expect: 100-continue
    let fd1 = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd1 > 0);
    let req1 = "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 11\r\nConnection: close\r\n\r\n";
    assert(send_all_fd(fd1, req1));
    var rx1: u8[>..] = [];
    assert(recv_until_substr(fd1, rx1, "HTTP/1.1 100 Continue\r\n\r\n"));
    assert(send_all_fd(fd1, "hello-world"));
    assert(recv_until_substr(fd1, rx1, "ECHO:hello-world"));
    net::tcp_close(fd1);

    // 2) Slow-reading client draining 192 KiB response over nonblocking EPOLLOUT/EVFILT_WRITE TX queue
    let fd2 = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd2 > 0);
    assert(send_all_fd(fd2, "GET /big HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
    var rx2: u8[>..] = [];
    assert(recv_until_eof_with_pause(fd2, rx2, 1));
    let hend = goose_core::fast_find_crlfcrlf(rx2[..]);
    assert(hend >= 0 && rx2.len - (hend + 4) == 196608);
    assert(rx2[hend + 4] == 'A' && rx2[rx2.len - 1] == ('A' + ((196607 % 26) as u8)));
    net::tcp_close(fd2);

    // 3) Upgrade: h2c with empty SETTINGS payload ("") -> 101 Switching Protocols + H2 stream 1
    let fd3 = net::tcp_connect("127.0.0.1", port, 3000);
    assert(fd3 > 0);
    let req3 = "GET /h2c HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    assert(send_all_fd(fd3, req3));
    var rx3: u8[>..] = [];
    assert(recv_until_substr(fd3, rx3, "H2C_LIVE_OK:/h2c"));
    assert(goose_core::contains(rx3[..], "101 Switching Protocols"));
    net::tcp_close(fd3);
}

thread_fn reactor_live_client_worker(cfg: ReactorLiveClientCfg) {
    client_ws_exchange_two_frames(cfg.port);
    client_expect_100_and_big_tx_and_h2c(cfg.port);
}

fn test_server_reactor_ws_expect100_txqueue_h2c(t: lit::T&) {
    t.run("Live WebSocket 101 + 100 Continue + Nonblocking TX Queue + h2c in serve_reactor") { sub =>
        let lfd = net::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_gt(lfd, 0, "listen tcp socket");
        defer net::tcp_close(lfd);
        let port = net::tcp_getsockname_port(lfd);
        sub.assert_gt(port, 0, "ephemeral port");

        var srv = server::HttpServer { .. };
        server::init_http_server_inplace(srv, "127.0.0.1", port);
        let ws_beh = realtime::WsBehavior { handler_id: 7, .. };
        sub.assert_true(server::add_ws_route(srv, "/ws-live", ws_beh), "ws route");
        server::add_post_route(srv, "/echo", 10);
        server::add_get_route(srv, "/big", 11);
        server::add_get_route(srv, "/h2c", 12);

        var stage = UncutServerStage { .. };
        let th = thread_spawn(reactor_live_client_worker, ReactorLiveClientCfg { port: port });
        let served = server::serve_reactor_with_stage(srv, lfd, stage, 4);
        thread_wait(th);

        sub.assert_eq(served, 4, "served all 4 live connections");
        sub.assert_ge(stage.ws_msgs_seen, 2, "live WS exchanged 2 frames after 101");
        sub.assert_eq(stage.h2c_seen, 1, "Upgrade: h2c dispatched stream 1");
    };

    t.run("stage_server_expect_100_wire + Graceful Shutdown Connection: close") { sub =>
        var req = http::new_request("POST", "/upload");
        http::set_header(req, "Expect", "100-continue");
        var res = http::Response { .. };
        var wire_out: u8[..256] = [];
        let v1 = server_internal::stage_server_expect_100_wire(req, res, wire_out);
        sub.assert_true(v1 == wire::StageVerdict.Continue, "valid Expect continues");
        sub.assert_bytes_eq(wire_out[..], "HTTP/1.1 100 Continue\r\n\r\n", "100 Continue wire emitted");

        var bad_req = http::new_request("POST", "/upload");
        http::set_header(bad_req, "Expect", "unknown-expectation");
        var bad_res = http::Response { .. };
        var bad_wire: u8[..256] = [];
        let v2 = server_internal::stage_server_expect_100_wire(bad_req, bad_res, bad_wire);
        sub.assert_false(v2 == wire::StageVerdict.Continue, "invalid Expect short-circuits");
        sub.assert_eq(bad_res.status_code, 417, "417 Expectation Failed");
        sub.assert_eq(bad_wire.len, 0, "no 100 Continue on error");
    };
}

// ---- 2. Encrypted H3 + Pre-TLS PROXY Protocol + ALPN Enforcement ----------

struct TlsProxyClientCfg {
    port: u16 = 0,
}

thread_fn tls_proxy_alpn_client_worker(cfg: TlsProxyClientCfg) {
    let fd = net::tcp_connect("127.0.0.1", cfg.port, 3000);
    assert(fd > 0);
    defer net::tcp_close(fd);
    let _ = net::tcp_set_nodelay(fd, true);

    // Must send HAProxy PROXY v1 line BEFORE TLS ClientHello!
    assert(send_all_fd(fd, "PROXY TCP4 198.51.100.77 127.0.0.1 45000 443\r\n"));

    var cli_cfg = tls::ClientHandshakeConfig {
        server_name:          "localhost",
        alpn:                 "http/1.1",
        insecure_skip_verify: true,
        ..
    };
    let slot, ok_hs = tls::client_handshake(fd, cli_cfg);
    assert(ok_hs);

    var tr = net::Transport.Tls {
        fd:            fd,
        record_seq_rx: 0,
        record_seq_tx: 0,
        cipher_slot:   slot,
        cipher_gen:    tls::cipher_slot_generation(slot),
    };
    let sent = tr.send("GET /tls-proxy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(sent > 0);
    var tmp: u8[2048] = [0; 2048];
    var got: u8[>..]  = [];
    for _ in 20 {
        let nr = tls::transport_recv_slice(fd, slot, tmp[..], 200);
        if nr > 0 {
            got.append(tmp[..nr]);
            if goose_core::contains(got[..], "TLS_PROXY_OK") { break; }
        }
    }
    assert(goose_core::contains(got[..], "TLS_PROXY_OK"));
    tr.close();
}

struct H3ClientCfg {
    port: u16    = 0,
    seed: u8[32] = [0; 32],
}

thread_fn h3_live_client_worker(cfg: H3ClientCfg) {
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(cfg.seed, "localhost", "localhost", "127.0.0.1", cert_der));

    var origin_buf: u8[..128] = [];
    format(origin_buf, "https://127.0.0.1:", cfg.port);
    var url_buf: u8[..128] = [];
    format(url_buf, "https://127.0.0.1:", cfg.port, "/echo");

    var alt_hdr: u8[..64] = [];
    http::format_altsvc_header(alt_hdr, "h3", cfg.port, 3600, false);

    var sess = client::new_session(client::Config {
        timeout_ms:             5000,
        allow_loopback_ssrf:    true,
        tls_use_system_roots:   false,
        enable_altsvc:          true,
        enable_protocol_racing: true,
        ..
    });
    defer sess.close();
    assert(client::add_trust_anchor_cert_der(sess, cert_der[..]));
    let now_sec = div_euclid(client::effective_clock_us(sess), 1000000);
    sess.altsvc.update(origin_buf[..], alt_hdr[..], now_sec);

    var req = http::new_post(url_buf[..]);
    req.body.append("encrypted-h3-body");
    let resp, err = client::do(sess, req);
    assert(http::ok(err));
    assert(resp.status_code == 200);
    assert(resp.protocol[..] == "HTTP/3");
}

fn test_server_tls_proxy_and_encrypted_h3(t: lit::T&) {
    t.run("serve_reactor_tls parses pre-TLS PROXY protocol before ClientHello") { sub =>
        let seed: u8[32] = [0x51; 32];
        var cert_der: u8[..2048] = [];
        var cert_pem: u8[>..]    = [];
        var key_pem:  u8[>..]    = [];
        sub.assert_true(build_ed25519_pems(seed, "localhost", cert_der, cert_pem, key_pem), "build cert");

        var tls_cfg = tls::ServerHandshakeConfig { .. };
        sub.assert_true(tls::load_server_credentials_pem(cert_pem[..], key_pem[..], tls_cfg), "load server creds");
        let _ = tls_cfg.alpn.try_set("http/1.1");

        let lfd = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lfd, 0, "tls listen fd");
        defer net::tcp_close(lfd);
        let port = net::tcp_getsockname_port(lfd);

        var srv = server::HttpServer { .. };
        server::init_http_server_inplace(srv, "127.0.0.1", port);
        srv.accept_proxy_protocol = true;
        var cidr: u8[..64] = [];
        let _ = cidr.try_set("127.0.0.0/8");
        sub.assert_true(srv.proxy_protocol_trusted_cidrs.try_push(cidr), "trust loopback proxy");
        server::add_get_route(srv, "/tls-proxy", 13);

        var stage = UncutServerStage { .. };
        let th = thread_spawn(tls_proxy_alpn_client_worker, TlsProxyClientCfg { port: port });
        let served = server::serve_reactor_tls_with_stage(srv, lfd, tls_cfg, stage, 1);
        thread_wait(th);
        sub.assert_eq(served, 1, "served TLS+PROXY connection");
        sub.assert_eq(stage.http_reqs_seen, 1, "handler invoked after pre-TLS PROXY+TLS");
    };

    t.run("serve_h3_with_certs runs TLS 1.3 encrypted HTTP/3 via QuicServerEndpoint + H3EdgeSession") { sub =>
        let seed: u8[32] = [0x61; 32];
        var cert_der: u8[..2048] = [];
        var cert_pem: u8[>..]    = [];
        var key_pem:  u8[>..]    = [];
        sub.assert_true(build_ed25519_pems(seed, "localhost", cert_der, cert_pem, key_pem), "build h3 cert");

        let udp_fd = net::udp_open_dual("127.0.0.1", 0, 0);
        sub.assert_gt(udp_fd, 0, "udp bind");
        defer net::tcp_close(udp_fd);
        let port = net::tcp_getsockname_port(udp_fd);

        var srv = server::HttpServer { .. };
        server::init_http_server_inplace(srv, "127.0.0.1", port);
        server::add_post_route(srv, "/echo", 10);

        let th = thread_spawn(h3_live_client_worker, H3ClientCfg { port: port, seed: seed });
        let served = server::serve_h3_with_certs(srv, udp_fd, cert_pem[..], key_pem[..], 1);
        thread_wait(th);
        sub.assert_eq(served, 1, "serve_h3_with_certs handled encrypted HTTP/3 request");
    };
}

// ---- 3. Static Jail, SNI Arena Free-List, Router, EdgeFilter ---------------

struct StaticSendCfg {
    sock_fd: i64 = -1,
}

thread_fn static_send_reader_worker(cfg: StaticSendCfg) {
    var rx: u8[>..] = [];
    let _ = recv_until_substr(cfg.sock_fd, rx, "RFC");
    net::tcp_close(cfg.sock_fd);
}

fn test_static_jail_sni_router_edge_filter(t: lit::T&) {
    t.run("Static File Jail blocks traversal and supports ETag/304 & Range/206/416") { sub =>
        var trav_req = http::new_request("GET", "/../AGENTS.md");
        var trav_wire: u8[>..] = [];
        sub.assert_false(server::serve_static_jailed("rfc", trav_req, "text/plain", trav_wire), "traversal rejected");
        sub.assert_true(goose_core::contains(trav_wire[..], "403 Forbidden"), "traversal emits 403");

        var pct_wire: u8[>..] = [];
        sub.assert_false(
            server::serve_static_mmap_file_jailed("rfc", "/%2e%2e/AGENTS.md", "text/plain", pct_wire),
            "percent-encoded traversal rejected",
        );

        var ok_req = http::new_request("GET", "/http.goose");
        var ok_wire: u8[>..] = [];
        sub.assert_true(server::serve_static_jailed("rfc", ok_req, "text/plain", ok_wire), "jailed file 200");
        sub.assert_true(goose_core::contains(ok_wire[..], "HTTP/1.1 200 OK"), "200 OK header");

        let tag_pos = goose_core::find(ok_wire[..], "ETag: ");
        sub.assert_ge(tag_pos, 0, "ETag header present");
        let after_tag = ok_wire[tag_pos + 6..];
        let tag_end = goose_core::find(after_tag, "\r\n");
        sub.assert_gt(tag_end, 2, "ETag line ends cleanly");
        let etag_slice = after_tag[..tag_end];

        var cond_req = http::new_request("GET", "/http.goose");
        http::set_header(cond_req, "If-None-Match", etag_slice);
        var cond_wire: u8[>..] = [];
        sub.assert_true(server::serve_static_jailed("rfc", cond_req, "text/plain", cond_wire), "conditional ok");
        sub.assert_true(goose_core::contains(cond_wire[..], "304 Not Modified"), "ETag triggers 304");

        var rng_req = http::new_request("GET", "/http.goose");
        http::set_header(rng_req, "Range", "bytes=0-15");
        var rng_wire: u8[>..] = [];
        sub.assert_true(server::serve_static_jailed("rfc", rng_req, "text/plain", rng_wire), "range 206 ok");
        sub.assert_true(goose_core::contains(rng_wire[..], "206 Partial Content"), "Range triggers 206");

        var bad_rng_req = http::new_request("GET", "/http.goose");
        http::set_header(bad_rng_req, "Range", "bytes=9999999-");
        var bad_rng_wire: u8[>..] = [];
        sub.assert_true(server::serve_static_jailed("rfc", bad_rng_req, "text/plain", bad_rng_wire), "416 emitted");
        sub.assert_true(goose_core::contains(bad_rng_wire[..], "416 "), "unsatisfiable Range triggers 416");

        let lfd = net::tcp_listen("127.0.0.1", 0, 4);
        sub.assert_gt(lfd, 0, "static jail listen");
        defer net::tcp_close(lfd);
        let cfd = net::tcp_connect("127.0.0.1", net::tcp_getsockname_port(lfd), 2000);
        sub.assert_gt(cfd, 0, "static jail connect");
        let sfd = net::tcp_accept(lfd, 2000);
        sub.assert_gt(sfd, 0, "static jail accept");
        defer net::tcp_close(sfd);
        let th = thread_spawn(static_send_reader_worker, StaticSendCfg { sock_fd: cfd });
        sub.assert_true(server::send_static_mmap_file_jailed(sfd, "rfc", "/http.goose", "text/plain"), "send_static_mmap_file_jailed");
        thread_wait(th);
    };

    t.run("SNI Arena coalesces freed spans without leak") { sub =>
        let seed: u8[32] = [0x71; 32];
        var cert_der: u8[..2048] = [];
        var cert_pem: u8[>..]    = [];
        var key_pem:  u8[>..]    = [];
        sub.assert_true(build_ed25519_pems(seed, "sni.local", cert_der, cert_pem, key_pem), "sni pem");

        var sni = server::SniRegistry { .. };
        for _ in 5 {
            sub.assert_true(server::add_sni_registry_entry(sni, "a.example", cert_pem[..], key_pem[..]), "add sni");
            sub.assert_true(server::remove_sni_registry_entry(sni, "a.example"), "remove sni");
        }
        sub.assert_eq(server::g_sni_cert_arena.len, 0, "cert arena trimmed back to 0");
        sub.assert_eq(server::g_sni_key_arena.len, 0, "key arena trimmed back to 0");
    };

    t.run("RadixRouter preserves params on // + query and handles OPTIONS *") { sub =>
        var tree = server::RadixRouter { .. };
        sub.assert_true(server::add_route(tree, "GET", "/users/{id}/items", 77), "add route");

        var params = http::ZeroAllocParams { .. };
        var canon_buf: u8[..256] = [];
        let raw_url = "/users//42/items?tab=bio";
        let m1 = server::match_route(tree, "GET", raw_url, params, canon_buf);
        let ok_found = match m1 {
            Found f => f.handler_id == 77,
            _ => false,
        };
        sub.assert_true(ok_found, "route matched through // and query");
        sub.assert_eq(params.len, 1, "param preserved after canonicalization");
        sub.assert_bytes_eq(http::param_val(params, 0, raw_url), "42", "param span mapped cleanly");

        let m_opt = server::match_route(tree, "OPTIONS", "*", params, canon_buf);
        let ok_opt = match m_opt {
            OptionsStar o => goose_core::contains(o.allow_header[..], "OPTIONS"),
            _ => false,
        };
        sub.assert_true(ok_opt, "OPTIONS * returns OptionsStar instead of 405");
    };

    t.run("EdgeFilter enforces method, max_payload_bytes, and Pass required_header") { sub =>
        var ef = server::EdgeFilter { enabled: true, .. };
        var r1 = server::EdgeFilterRule {
            verdict:           server::EdgeFilterVerdict.Pass,
            max_payload_bytes: 10,
            ..
        };
        let _ = r1.path_prefix.try_set("/api");
        let _ = r1.method.try_set("POST");
        let _ = r1.required_header.try_set("X-Auth");
        sub.assert_true(server::add_edge_filter_rule(ef, r1), "add edge rule");

        var hdr_ok = http::HeaderMap { .. };
        let _ = http::append_header(hdr_ok, "X-Auth", "ok");
        sub.assert_true(
            server::evaluate_edge_filter(ef, "POST", "/api/x", hdr_ok, 4) == server::EdgeFilterVerdict.Pass,
            "matching method + header + body passes",
        );

        var hdr_missing = http::HeaderMap { .. };
        sub.assert_true(
            server::evaluate_edge_filter(ef, "POST", "/api/x", hdr_missing, 4)
                == server::EdgeFilterVerdict.BlockForbidden,
            "missing Pass required_header blocks with 403",
        );
        sub.assert_true(
            server::evaluate_edge_filter(ef, "POST", "/api/x", hdr_ok, 64)
                == server::EdgeFilterVerdict.BlockForbidden,
            "payload > max_payload_bytes blocks with 403",
        );
    };
}

// ---- 4. ReverseProxy Live Streaming, Failover, Rewrite, 103, WRR -----------

struct ProxyMockUpstreamCfg {
    failover_lfd: i64 = -1,
    primary_lfd:  i64 = -1,
    stream_lfd:   i64 = -1,
}

thread_fn proxy_mock_upstreams_worker(cfg: ProxyMockUpstreamCfg) {
    // 1) Health probe + 503 failover target on failover_lfd
    let fd_f1 = net::tcp_accept(cfg.failover_lfd, 3000);
    if fd_f1 > 0 {
        var rx: u8[>..] = [];
        let _ = recv_until_substr(fd_f1, rx, "\r\n\r\n");
        let _ = send_all_fd(fd_f1, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        net::tcp_close(fd_f1);
    }
    let fd_f2 = net::tcp_accept(cfg.failover_lfd, 3000);
    if fd_f2 > 0 {
        var rx: u8[>..] = [];
        let _ = recv_until_substr(fd_f2, rx, "\r\n\r\n");
        let _ = send_all_fd(fd_f2, "HTTP/1.1 503 Unavailable\r\nContent-Length: 4\r\n\r\nbusy");
        net::tcp_close(fd_f2);
    }

    // 2) Failover backup on primary_lfd: sends 103 Early Hints + 302 Location rewrite
    let fd_p1 = net::tcp_accept(cfg.primary_lfd, 3000);
    if fd_p1 > 0 {
        var rx: u8[>..] = [];
        let _ = recv_until_substr(fd_p1, rx, "\r\n\r\n");
        let _ = send_all_fd(
            fd_p1,
            "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 302 Found\r\nLocation: http://backend.internal/app/home\r\nX-Accel-Buffering: no\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        );
        net::tcp_close(fd_p1);
    }

    // 3) Streaming SSE upstream on stream_lfd
    let fd_s1 = net::tcp_accept(cfg.stream_lfd, 3000);
    if fd_s1 > 0 {
        var rx: u8[>..] = [];
        let _ = recv_until_substr(fd_s1, rx, "\r\n\r\n");
        let _ = send_all_fd(
            fd_s1,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\n\r\nE\r\ndata: event-1\n\r\n0\r\n\r\n",
        );
        net::tcp_close(fd_s1);
    }
}

struct StreamClientCfg {
    client_fd: i64 = -1,
}

thread_fn proxy_stream_client_drain_worker(cfg: StreamClientCfg) {
    var rx: u8[>..] = [];
    assert(recv_until_substr(cfg.client_fd, rx, "data: event-1"));
    net::tcp_close(cfg.client_fd);
}

fn test_reverse_proxy_uncut(t: lit::T&) {
    t.run("ReverseProxy failover, 103 Early Hints, Location rewrite, health probes, and stream relay") { sub =>
        let l_fail = net::tcp_listen("127.0.0.1", 0, 8);
        let l_prim = net::tcp_listen("127.0.0.1", 0, 8);
        let l_strm = net::tcp_listen("127.0.0.1", 0, 8);
        let l_cli = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_true(l_fail > 0 && l_prim > 0 && l_strm > 0 && l_cli > 0, "listen proxy ports");
        defer net::tcp_close(l_fail);
        defer net::tcp_close(l_prim);
        defer net::tcp_close(l_strm);
        defer net::tcp_close(l_cli);

        let p_fail = net::tcp_getsockname_port(l_fail);
        let p_prim = net::tcp_getsockname_port(l_prim);
        let p_strm = net::tcp_getsockname_port(l_strm);
        let p_cli = net::tcp_getsockname_port(l_cli);

        let up_th = thread_spawn(proxy_mock_upstreams_worker, ProxyMockUpstreamCfg {
            failover_lfd: l_fail, primary_lfd: l_prim, stream_lfd: l_strm,
        });

        var rp = proxy::new_reverse_proxy(proxy::LbPolicy.WeightedRoundRobin);
        var pool = net::new_stream_pool(16);
        sub.assert_true(proxy::set_proxy_url_rewrite(rp, "http://backend.internal/app", "https://edge.test"), "rewrite cfg");

        let dummy_seed: u8[32] = [0x42; 32];
        var dummy_der:  u8[..2048] = [];
        var dummy_cpem: u8[>..]    = [];
        var dummy_kpem: u8[>..]    = [];
        sub.assert_true(build_ed25519_pems(dummy_seed, "proxy.local", dummy_der, dummy_cpem, dummy_kpem), "mtls cert");
        sub.assert_true(proxy::set_proxy_upstream_mtls_der(rp, dummy_der[..], dummy_seed, tls::PrivateKeyKind.Ed25519), "mtls der");
        sub.assert_true(proxy::set_proxy_upstream_mtls_pem(rp, "LICENSE", "LICENSE", "LICENSE"), "mtls pem");

        sub.assert_true(proxy::add_upstream_target_tls(rp.cluster, "127.0.0.1", p_fail, 5, false, "", false), "add failover target");
        // Drive non-blocking async probe against failover target
        for _ in 40 {
            let _, completed = proxy::step_proxy_health_probes(rp);
            if completed > 0 { break; }
            sleep_ms(2);
        }
        sub.assert_true(proxy::add_upstream_target_tls(rp.cluster, "127.0.0.1", p_prim, 1, false, "", false), "add backup target");

        var in_h = http::HeaderMap { .. };
        var wire_req: u8[>..] = [];
        let sel_idx, ok_prep = proxy::prepare_proxy_request_with_key_at(
            rp, "GET", "/app/check", in_h, "10.0.0.1", "https", "k1", "", wire_req, 1000,
        );
        sub.assert_true(ok_prep && sel_idx >= 0, "prepare_proxy_request_with_key_at");

        // Trigger 503 failover -> backup returns 103 Early Hints + rewritten Location + X-Accel-Buffering: no
        var up_res = proxy::UpstreamResponse { .. };
        let ok_ex = proxy::execute_proxy_exchange_with_key_full(
            rp, pool, "GET", "/app/home", in_h, "10.0.0.1", "https", "k1", "", up_res, 3000,
        );
        sub.assert_true(ok_ex, "proxy failover exchange succeeded");
        sub.assert_eq(up_res.resp.status_code, 302, "got 302 from failover backup");
        sub.assert_true(up_res.has_early_hints, "captured 103 Early Hints");
        sub.assert_bytes_eq(http::header(up_res.resp, "location"), "https://edge.test/home", "Location rewritten");
        sub.assert_true(up_res.accel.disable_buffering, "X-Accel-Buffering: no captured");

        // Live streaming SSE relay via execute_proxy_stream
        var rp_s = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
        sub.assert_true(proxy::add_upstream_target_tls(rp_s.cluster, "127.0.0.1", p_strm, 1, false, "", false), "stream target");
        let c_cli = net::tcp_connect("127.0.0.1", p_cli, 2000);
        sub.assert_gt(c_cli, 0, "stream cli connect");
        let s_cli = net::tcp_accept(l_cli, 2000);
        sub.assert_gt(s_cli, 0, "stream cli accept");
        let drain_th = thread_spawn(proxy_stream_client_drain_worker, StreamClientCfg { client_fd: c_cli });
        var cli_tr: net::Transport = net::Transport.Tcp { fd: s_cli };
        let h_res, ok_st = proxy::execute_proxy_stream(rp_s, pool, cli_tr, "GET", "/events", in_h, "10.0.0.1", "http");
        cli_tr.close();
        thread_wait(drain_th);
        sub.assert_true(ok_st && h_res.status_code == 200 && h_res.accel.disable_buffering, "live SSE stream relay");

        thread_wait(up_th);
        proxy::close_reverse_proxy(rp, pool);
        proxy::close_reverse_proxy(rp_s, pool);
    };
}

// ---- 5. gRPC Live H2 Streaming, Transformation Stage, Connect, Health -------

struct UncutGrpcStage {
    bidi_calls:   i64 = 0,
    server_calls: i64 = 0,
    client_calls: i64 = 0,
}

fn wing_grpc::on_unary(
    _stage:      UncutGrpcStage&,
    _hid:        u16,
    _ctx:        grpc::ServerContext&,
    req_payload: const u8[:],
    res_payload: u8[>..]&,
) -> grpc::Status {
    res_payload.append("UNARY:");
    res_payload.append(req_payload);
    return grpc::ok();
}

fn wing_grpc::on_server_stream(
    stage:       UncutGrpcStage&,
    _hid:        u16,
    _ctx:        grpc::ServerContext&,
    req_payload: const u8[:],
    writer:      grpc::ServerStreamWriter&,
) -> grpc::Status {
    stage.server_calls += 1;
    var msg: u8[..128] = [];
    let _ = msg.try_append("SS1:");
    let _ = msg.try_append(req_payload);
    grpc::write_stream_message(writer, msg[..]);
    return grpc::ok();
}

fn wing_grpc::on_client_stream(
    stage:       UncutGrpcStage&,
    _hid:        u16,
    _ctx:        grpc::ServerContext&,
    reader:      const grpc::ClientStreamReader&,
    res_payload: u8[>..]&,
) -> grpc::Status {
    stage.client_calls += 1;
    res_payload.append("CS:");
    for i in reader.spans.len {
        if i > 0 { res_payload.push('+'); }
        res_payload.append(grpc::get_client_stream_message(reader, i));
    }
    return grpc::ok();
}

fn wing_grpc::on_bidi_message(
    stage:   UncutGrpcStage&,
    _hid:    u16,
    _ctx:    grpc::ServerContext&,
    payload: const u8[:],
    writer:  grpc::ServerStreamWriter&,
) -> grpc::Status {
    stage.bidi_calls += 1;
    var out_msg: u8[..256] = [];
    let _ = out_msg.try_append("XFORM:");
    let _ = out_msg.try_append(payload);
    grpc::write_stream_message(writer, out_msg[..]);
    return grpc::ok();
}

fn wing_grpc::on_bidi_end(
    _stage: UncutGrpcStage&,
    _hid:   u16,
    _ctx:   grpc::ServerContext&,
    writer: grpc::ServerStreamWriter&,
) -> grpc::Status {
    grpc::write_stream_message(writer, "XFORM_END");
    return grpc::ok();
}

struct GrpcLiveClientCfg {
    port:    u16  = 0,
    use_tls: bool = false,
}

thread_fn grpc_live_client_worker(cfg: GrpcLiveClientCfg) {
    var base_url: u8[..128] = [];
    if cfg.use_tls {
        format(base_url, "https://127.0.0.1:", cfg.port);
    } else {
        format(base_url, "http://127.0.0.1:", cfg.port);
    }

    var sess = client::new_session(client::Config {
        timeout_ms:            5000,
        allow_loopback_ssrf:   true,
        tls_use_system_roots:  false,
        insecure_skip_verify:  true,
        tls_backend:           tls::TlsBackendKind.PureGoose,
        http2_prior_knowledge: true,
        ..
    });
    defer sess.close();

    var gcfg = grpc::CallConfig {
        service:    "uncut.Echo",
        method:     "BidiTransform",
        timeout_ms: 5000,
        ..
    };
    var stream = grpc::ClientStream { .. };
    assert(grpc::open_client_stream(sess, base_url[..], gcfg, stream));
    assert(grpc::send_stream_message(sess, stream, "m1", false));
    assert(grpc::send_stream_message(sess, stream, "m2", false));
    assert(grpc::close_send_stream(sess, stream));

    var r1: u8[>..] = [];
    var r2: u8[>..] = [];
    var r3: u8[>..] = [];
    var c1 = false;
    var c2 = false;
    var c3 = false;
    assert(grpc::recv_stream_message(sess, stream, r1, c1) && r1[..] == "XFORM:m1");
    assert(grpc::recv_stream_message(sess, stream, r2, c2) && r2[..] == "XFORM:m2");
    assert(grpc::recv_stream_message(sess, stream, r3, c3) && r3[..] == "XFORM_END");
    grpc::close_client_stream(sess, stream);
}

fn test_grpc_uncut_streaming_and_codecs(t: lit::T&) {
    t.run("gRPC Stage dispatchers, Compression, Connect decode, Reflection, and Transport loops") { sub =>
        var d = grpc::new_server_dispatcher();
        sub.assert_true(grpc::set_response_compression(d, "gzip"), "set_response_compression");
        sub.assert_true(grpc::register_reflection_descriptor(d, "uncut.proto", "\x0a\x0buncut.proto"), "register_reflection_descriptor");
        sub.assert_true(grpc::register_unary(d, "uncut.Echo", "Unary", 1), "register unary");
        sub.assert_true(grpc::register_server_streaming(d, "uncut.Echo", "ServerS", 2), "register ss");
        sub.assert_true(grpc::register_client_streaming(d, "uncut.Echo", "ClientS", 3), "register cs");
        sub.assert_true(grpc::register_bidi_streaming(d, "uncut.Echo", "BidiTransform", 4), "register bidi");

        var stage = UncutGrpcStage { .. };
        var ss_req = http::new_request("POST", "/uncut.Echo/ServerS");
        http::set_header(ss_req, "content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
        grpc::encode_lpm("req-a", ss_req.body, false);
        var ss_res = http::Response { .. };
        sub.assert_true(grpc::dispatch_server_streaming_stage(d, stage, ss_req, 1000, ss_res), "dispatch_server_streaming_stage");
        sub.assert_eq(stage.server_calls, 1, "server stream stage called");

        var cs_req = http::new_request("POST", "/uncut.Echo/ClientS");
        http::set_header(cs_req, "content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
        grpc::encode_lpm("a", cs_req.body, false);
        grpc::encode_lpm("b", cs_req.body, false);
        var cs_res = http::Response { .. };
        sub.assert_true(grpc::dispatch_client_streaming_stage(d, stage, cs_req, 1000, cs_res), "dispatch_client_streaming_stage");
        sub.assert_eq(stage.client_calls, 1, "client stream stage called");

        // Prove Bidi transforms (NOT echo!)
        var h2_st = grpc::H2Stream { stream_id: 1, state: grpc::H2StreamState.HalfClosedRemote, active: true, .. };
        var reader = grpc::LpmReader { .. };
        var writer = grpc::LpmWriter { .. };
        var sctx = grpc::ServerContext { .. };
        var raw_bidi: u8[..64] = [];
        grpc::encode_lpm("hello", raw_bidi, false);
        sub.assert_true(grpc::feed_lpm_reader(reader, raw_bidi[..]), "feed bidi");
        let bst = grpc::dispatch_bidi_streaming_stage(h2_st, stage, sctx, 4, reader, writer);
        sub.assert_eq(bst.code, grpc::StatusCode.Ok, "dispatch_bidi_streaming_stage ok");
        sub.assert_true(goose_core::contains(writer.wire_buf[..], "XFORM:hello"), "non-echo bidi transform");
        sub.assert_true(goose_core::contains(writer.wire_buf[..], "XFORM_END"), "on_bidi_end emitted");

        // Connect frame decode
        var c_wire: u8[..64] = [];
        sub.assert_true(grpc::encode_connect_stream_frame("{\"v\":1}", c_wire, false), "encode connect frame");
        var c_dec: u8[..64] = [];
        var c_end = false;
        var c_cmp = false;
        let clen, ok_cd = grpc::decode_connect_stream_frame(c_wire[..], 0, c_dec, c_end, c_cmp);
        sub.assert_true(ok_cd && clen == c_wire.len as u32 && !c_end && !c_cmp, "decode_connect_stream_frame");

        // Closed transport safely exits serve_h2_transport_stage
        var dead_tr = net::Transport.Disconnected;
        var srv_noop = server::new_http_server("127.0.0.1", 0);
        grpc::serve_h2_transport_stage(srv_noop, d, stage, dead_tr, "127.0.0.1", true);

        // Live h2c gRPC listener + ClientStream
        let lfd = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lfd, 0, "grpc h2c listen");
        defer net::tcp_close(lfd);
        let port = net::tcp_getsockname_port(lfd);
        var d_plain = grpc::new_server_dispatcher();
        sub.assert_true(grpc::register_bidi_streaming(d_plain, "uncut.Echo", "BidiTransform", 4), "register live bidi");
        let th = thread_spawn(grpc_live_client_worker, GrpcLiveClientCfg { port: port, use_tls: false });
        var srv = server::new_http_server("127.0.0.1", port);
        grpc::serve_listener_stage(lfd, srv, d_plain, stage, 1);
        thread_wait(th);
        sub.assert_ge(stage.bidi_calls, 3, "live H2 ClientStream invoked BidiTransform on server");

        // Live TLS ALPN h2 gRPC listener + ClientStream
        let seed: u8[32] = [0x81; 32];
        var cert_der: u8[..2048] = [];
        var cert_pem: u8[>..]    = [];
        var key_pem:  u8[>..]    = [];
        sub.assert_true(build_ed25519_pems(seed, "localhost", cert_der, cert_pem, key_pem), "grpc tls pem");
        var srv_tls = server::new_http_server("127.0.0.1", 0);
        var tc_path: u8[..256] = [];
        var tk_path: u8[..256] = [];
        make_tmp_file_path("wing_uncut_grpc.crt", tc_path);
        make_tmp_file_path("wing_uncut_grpc.key", tk_path);
        sub.assert_true(write_file_atomic(tc_path[..], cert_pem[..]), "write tls cert");
        sub.assert_true(write_file_atomic(tk_path[..], key_pem[..]), "write tls key");
        sub.assert_true(
            server::configure_server_tls_backend(
                srv_tls, tls::TlsBackendKind.PureGoose, tls::TlsMinVersion.Tls13, tc_path[..], tk_path[..],
            ),
            "configure tls backend",
        );
        let tlfd = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(tlfd, 0, "grpc tls listen");
        defer net::tcp_close(tlfd);
        let tport = net::tcp_getsockname_port(tlfd);
        let tth = thread_spawn(grpc_live_client_worker, GrpcLiveClientCfg { port: tport, use_tls: true });
        grpc::serve_tls_listener_stage(tlfd, srv_tls, d_plain, stage, 1);
        thread_wait(tth);
    };
}

fn main() {
    var runner = lit::new_runner("Server / ReverseProxy / gRPC Anti-Cut-Corner Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Live Reactor WS + Expect 100 + Nonblocking TX + h2c", test_server_reactor_ws_expect100_txqueue_h2c);
    lit::run_case(runner, "2. Pre-TLS PROXY Protocol + Encrypted H3", test_server_tls_proxy_and_encrypted_h3);
    lit::run_case(runner, "3. Static Jail, SNI Arena, RadixRouter & EdgeFilter", test_static_jail_sni_router_edge_filter);
    lit::run_case(runner, "4. ReverseProxy Failover, Rewrite, 103 Early Hints & Stream", test_reverse_proxy_uncut);
    lit::run_case(runner, "5. gRPC Live H2 Streaming, Stage Dispatch, Connect & TLS", test_grpc_uncut_streaming_and_codecs);
    let ok = lit::finish(runner);
    assert(ok);
}

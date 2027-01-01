// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of SOLID zero-allocation composition:
// 1. Generic TlsIoStream<Io> wrapping an in-memory transport with zero OS sockets.
// 2. Composable WireEngine<H1StreamTransport<Io>, LayerStack<...>> combining independent
//    SSRF, HSTS, BearerAuth, and DefaultHeader layers without cross-layer coupling.
// 3. Interop with wire::RetryService and wire::CircuitBreakerService.
//
// RUN: goose %s | %FileCheck %s
// CHECK: TLS_IO_STREAM: OK
// CHECK: TLS_TRUNCATION_REJECTED: -1
// CHECK: SOLID_SSRF_BLOCK: 403
// CHECK: SOLID_H1_WIRE: 200 ok-solid auth=true hdr=true
// CHECK: SOLID_HSTS_UPGRADE: https://api.example.com/v1/items
// CHECK: SOLID_RETRY_BREAKER: attempts=2 open=true
// CHECK: SOLID_NOOP_ENGINE: 200
// CHECK: SOLID_SECURITY_REGRESSIONS: OK

namespace solid_test;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;
namespace security = wing_security;
namespace tls = wing_tls;
namespace wire = wing_wire;

// In-memory mock <Io> stream recording outbound bytes and serving a canned HTTP/1.1 wire response.
struct MockWireIo {
    tx_captured: u8[..4096] = [],
    rx_canned:   u8[..4096] = [],
    rx_pos:      i64        = 0,
    closed:      bool       = false,
}

fn send(io: MockWireIo&, data: const u8[:]) -> i32 {
    guard io.tx_captured.try_append(data) else { return -1; }
    return (data.len & 0x7FFFFFFF) as i32;
}

fn recv_slice(io: MockWireIo&, dst: u8[:], _timeout_ms: u32 = 5000) -> i32 {
    let rem = goose_core::sub_sat_i64(io.rx_canned.len, io.rx_pos);
    guard rem > 0 else { return 0; }
    let take = min(rem, dst.len);
    for i in take {
        dst[i] = io.rx_canned[goose_core::add_sat_i64(io.rx_pos, i)];
    }
    io.rx_pos = goose_core::add_sat_i64(io.rx_pos, take);
    return (take & 0x7FFFFFFF) as i32;
}

fn close(io: MockWireIo&) {
    io.closed = true;
}

// Flaky transport for testing WireEngine -> RetryService -> CircuitBreakerService composition.
struct FlakyTransport {
    fail_first: i32 = 1,
    attempts:   i32 = 0,
}

fn send_exchange(t: FlakyTransport&, _req: const http::Request&, res: http::Response&) -> core::LayerVerdict {
    t.attempts = goose_core::add_sat_i64(t.attempts, 1) as i32;
    if t.attempts <= t.fail_first {
        return core::LayerVerdict.Abort { err_code: -50 };
    }
    res.status_code = 200;
    return core::LayerVerdict.Continue;
}

fn is_retryable_request(req: const http::Request&) -> bool {
    return req.method[..] == "GET";
}

// In-memory half-duplex pipe endpoint for driving pure sans-IO TlsIoStream<PipeEndIo> with zero sockets.
struct PipeEndIo {
    tx:     core::RingBuffer = core::RingBuffer { .. },
    rx:     core::RingBuffer = core::RingBuffer { .. },
    closed: bool             = false,
}

fn send(p: PipeEndIo&, data: const u8[:]) -> i32 {
    guard !p.closed else { return -1; }
    let n = p.tx.write(data);
    return (n & 0x7FFFFFFF) as i32;
}

fn recv_slice(p: PipeEndIo&, dst: u8[:], _timeout_ms: u32 = 5000) -> i32 {
    if p.rx.count == 0 {
        return if p.closed { 0 } else { -2 };
    }
    let n = p.rx.read(dst);
    return (n & 0x7FFFFFFF) as i32;
}

fn close(p: PipeEndIo&) {
    p.closed = true;
}

fn pump_pipe_pair(a: PipeEndIo&, b: PipeEndIo&) {
    var tmp: u8[4096] = [0; 4096];
    let n1 = a.tx.read(tmp[..]);
    if n1 > 0 { let _ = b.rx.write(tmp[..n1]); }
    let n2 = b.tx.read(tmp[..]);
    if n2 > 0 { let _ = a.rx.write(tmp[..n2]); }
}

fn test_tls_io_stream_in_memory() {
    var srv_cert: u8[..2048] = [];
    let seed: u8[32] = [0x42; 32];
    assert(tls::build_test_ed25519_cert_der(seed, "solid.test", "solid.test", "", srv_cert));

    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, srv_cert[..]));
    defer tls::trust_store_release(trust);

    var cli_cfg = tls::TlsBackendConfig {
        kind:             tls::TlsBackendKind.PureGoose,
        is_server:        false,
        use_system_roots: false,
        trust_store:      trust,
        ..
    };
    let _ = cli_cfg.server_name.try_set("solid.test");

    var srv_cfg = tls::TlsBackendConfig {
        kind:      tls::TlsBackendKind.PureGoose,
        is_server: true,
        priv_seed: seed,
        ..
    };
    let _ = srv_cfg.cert_der.try_set(srv_cert[..]);

    var cli_s, st_c = tls::tls_io_open(PipeEndIo { .. }, cli_cfg);
    var srv_s, st_s = tls::tls_io_open(PipeEndIo { .. }, srv_cfg);
    assert(st_c == tls::TlsBackendStatus.Ok && st_s == tls::TlsBackendStatus.Ok);
    defer tls::close(cli_s);
    defer tls::close(srv_s);

    for _ in 16 {
        let _ = tls::tls_io_handshake(cli_s, 0);
        pump_pipe_pair(cli_s.io, srv_s.io);
        let _ = tls::tls_io_handshake(srv_s, 0);
        pump_pipe_pair(cli_s.io, srv_s.io);
        if tls::tls_endpoint_is_established(cli_s.ep) && tls::tls_endpoint_is_established(srv_s.ep) {
            break;
        }
    }
    assert(tls::tls_endpoint_is_established(cli_s.ep));
    assert(tls::tls_endpoint_is_established(srv_s.ep));

    let msg = "solid-tls-over-generic-io";
    assert(core::stream_send(cli_s, msg) == msg.len);
    pump_pipe_pair(cli_s.io, srv_s.io);
    var got: u8[64] = [0; 64];
    let n = core::stream_recv(srv_s, got[..], 0);
    assert(n == msg.len && got[..n] == msg);
    print("TLS_IO_STREAM: OK");

    // Abrupt transport EOF before authenticated close_notify MUST fail with -1 (RFC 8446 Section 6.1).
    srv_s.io.closed = true;
    let trunc_n = core::stream_recv(srv_s, got[..], 0);
    assert(trunc_n == -1);
    print("TLS_TRUNCATION_REJECTED: ", trunc_n);
}

fn test_solid_composed_wire_engine() {
    var bearer = auth::BearerAuthLayer { .. };
    let _ = bearer.token.try_set("secret-jwt-token");
    var def_hdr = http::DefaultHeaderLayer { .. };
    let _ = def_hdr.name.try_set("X-Client");
    let _ = def_hdr.value.try_set("wing-solid");
    var hsts = http::HstsUpgradeLayer { now_sec: 1700000000, .. };
    var ssrf = security::SsrfRequestLayer { .. };

    let inner_layers = wire::compose_layers(bearer, def_hdr);
    let mid_layers = wire::compose_layers(hsts, inner_layers);
    let all_layers = wire::compose_layers(ssrf, mid_layers);

    var mock_io = MockWireIo { .. };
    let canned = "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=3600\r\nContent-Length: 8\r\n\r\nok-solid";
    assert(mock_io.rx_canned.try_set(canned));

    var engine = wire::make_wire_engine(wire::H1StreamTransport<MockWireIo> { io: mock_io, .. }, all_layers);

    // 1. SSRF layer blocks loopback before touching transport.
    var bad_req = http::new_get("http://127.0.0.1/admin");
    var bad_res = http::Response { .. };
    let v_bad = wire::execute(engine, bad_req, bad_res);
    let sc_bad = match v_bad {
        ShortCircuit sc => sc.status_code,
        _ => 0,
    };
    assert(sc_bad == 403 && engine.transport.io.tx_captured.len == 0);
    print("SOLID_SSRF_BLOCK: ", sc_bad);

    // 2. Public HTTPS request runs all layers -> H1StreamTransport -> learns HSTS from response.
    var req1 = http::new_get("https://api.example.com/v1/items");
    var res1 = http::Response { .. };
    let v1 = wire::execute(engine, req1, res1);
    assert(v1 == core::LayerVerdict.Continue && res1.status_code == 200 && res1.body[..] == "ok-solid");
    let has_auth = goose_core::contains(engine.transport.io.tx_captured[..], "Authorization: Bearer secret-jwt-token\r\n");
    let has_hdr = goose_core::contains(engine.transport.io.tx_captured[..], "X-Client: wing-solid\r\n");
    assert(has_auth && has_hdr);
    print("SOLID_H1_WIRE: ", res1.status_code, " ", res1.body[..], " auth=", has_auth, " hdr=", has_hdr);

    // 3. Subsequent cleartext http:// request to same host is upgraded to https:// by HstsUpgradeLayer.
    engine.transport.io.tx_captured.clear();
    engine.transport.io.rx_pos = 0;
    var req2 = http::new_get("http://api.example.com/v1/items");
    var res2 = http::Response { .. };
    let v2 = wire::execute(engine, req2, res2);
    assert(v2 == core::LayerVerdict.Continue && req2.url[..] == "https://api.example.com/v1/items");
    print("SOLID_HSTS_UPGRADE: ", req2.url[..]);
}

fn test_retry_breaker_and_noop_composition() {
    // 1. RetryService wraps WireEngine<FlakyTransport, NoOpLayer>
    var flaky_eng = wire::make_wire_engine(FlakyTransport { fail_first: 1, .. }, wire::NoOpLayer {});
    var retrying = wire::new_retry_service(flaky_eng, 3);
    var req = http::new_get("https://api.example.com/retry");
    var res = http::Response { .. };
    let v_ok = wire::exchange(retrying, req, res);
    assert(v_ok == wire::StageVerdict.Continue && res.status_code == 200 && retrying.inner.transport.attempts == 2);

    // 2. CircuitBreakerService wraps failing WireEngine and trips Open after 2 aborts.
    var dead_eng = wire::make_wire_engine(FlakyTransport { fail_first: 99, .. }, wire::NoOpLayer {});
    var cb = wire::new_circuit_breaker_service(dead_eng, 2, 5000);
    let _ = wire::exchange(cb, req, res);
    let _ = wire::exchange(cb, req, res);
    let is_open = wire::is_breaker_open(cb);
    assert(is_open);
    print("SOLID_RETRY_BREAKER: attempts=", retrying.inner.transport.attempts, " open=", is_open);

    // 3. Minimal zero-layer NoOpLayer engine (pay only for transport).
    var min_io = MockWireIo { .. };
    assert(min_io.rx_canned.try_set("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"));
    var min_eng = wire::make_wire_engine(wire::H1StreamTransport<MockWireIo> { io: min_io, .. }, wire::NoOpLayer {});
    var min_res = http::Response { .. };
    let v_min = wire::execute(min_eng, req, min_res);
    assert(v_min == core::LayerVerdict.Continue && min_res.status_code == 200 && min_res.body[..] == "hi");
    print("SOLID_NOOP_ENGINE: ", min_res.status_code);
}

fn verdict_short_circuit_status(v: core::LayerVerdict) -> u16 {
    return match v {
        ShortCircuit sc => sc.status_code,
        _ => 0,
    };
}

fn verdict_abort_code(v: core::LayerVerdict) -> i32 {
    return match v {
        Abort ab => ab.err_code,
        _ => 0,
    };
}

fn test_solid_security_regressions() {
    // 1. SSRF layer enforces allowed_ports, denied_ports, and cloud metadata/non-canonical IPv4
    //    even when deny_local_network is false.
    var port_pol = url::SsrfPolicy { .. };
    let _ = port_pol.allowed_ports.try_push(443);
    let _ = port_pol.denied_ports.try_push(8443);
    var ssrf_ports = security::SsrfRequestLayer { policy: port_pol };
    var req_p80 = http::new_get("http://api.example.com/v1");
    var req_p8443 = http::new_get("https://api.example.com:8443/v1");
    var req_p443 = http::new_get("https://api.example.com/v1");
    var res = http::Response { .. };
    assert(verdict_short_circuit_status(ssrf_ports.on_request(req_p80, res)) == 403);
    assert(verdict_short_circuit_status(ssrf_ports.on_request(req_p8443, res)) == 403);
    assert(ssrf_ports.on_request(req_p443, res) == core::LayerVerdict.Continue);

    var open_lan = url::SsrfPolicy { deny_local_network: false, .. };
    var ssrf_meta = security::SsrfRequestLayer { policy: open_lan };
    var req_meta_dom = http::new_get("http://metadata.google.internal/computeMetadata/v1/");
    var req_meta_ip = http::new_get("http://169.254.169.254/latest/meta-data/");
    var req_meta_hex = http::new_get("http://0xA9FEA9FE/latest/meta-data/");
    assert(verdict_short_circuit_status(ssrf_meta.on_request(req_meta_dom, res)) == 403);
    assert(verdict_short_circuit_status(ssrf_meta.on_request(req_meta_ip, res)) == 403);
    assert(verdict_short_circuit_status(ssrf_meta.on_request(req_meta_hex, res)) == 403);

    // 2. H1StreamTransport skips 100 Continue and decodes Transfer-Encoding: chunked.
    var chunk_io = MockWireIo { .. };
    assert(chunk_io.rx_canned.try_append("HTTP/1.1 100 Continue\r\n\r\n"));
    assert(chunk_io.rx_canned.try_append("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"));
    assert(chunk_io.rx_canned.try_append("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"));
    var chunk_eng = wire::make_wire_engine(wire::H1StreamTransport<MockWireIo> { io: chunk_io, .. }, wire::NoOpLayer {});
    var req_ok = http::new_get("https://api.example.com/chunked");
    var res_ok = http::Response { .. };
    assert(wire::execute(chunk_eng, req_ok, res_ok) == core::LayerVerdict.Continue);
    assert(res_ok.status_code == 200 && res_ok.body[..] == "hello world");

    // 3. H1StreamTransport suppresses body on 204 No Content and drains close-delimited EOF bodies.
    var no_body_io = MockWireIo { .. };
    assert(no_body_io.rx_canned.try_set("HTTP/1.1 204 No Content\r\n\r\n"));
    var no_body_eng = wire::make_wire_engine(
        wire::H1StreamTransport<MockWireIo> { io: no_body_io, .. }, wire::NoOpLayer {},
    );
    var res_204 = http::Response { .. };
    assert(wire::execute(no_body_eng, req_ok, res_204) == core::LayerVerdict.Continue);
    assert(res_204.status_code == 204 && res_204.body.len == 0);

    var eof_io = MockWireIo { .. };
    assert(eof_io.rx_canned.try_set("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\neof-body"));
    var eof_eng = wire::make_wire_engine(wire::H1StreamTransport<MockWireIo> { io: eof_io, .. }, wire::NoOpLayer {});
    var res_eof = http::Response { .. };
    assert(wire::execute(eof_eng, req_ok, res_eof) == core::LayerVerdict.Continue);
    assert(res_eof.status_code == 200 && res_eof.body[..] == "eof-body");

    // 4. Truncated chunked response aborts cleanly with empty body.
    var trunc_io = MockWireIo { .. };
    assert(trunc_io.rx_canned.try_set("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"));
    var trunc_eng = wire::make_wire_engine(wire::H1StreamTransport<MockWireIo> { io: trunc_io, .. }, wire::NoOpLayer {});
    var res_trunc = http::Response { .. };
    let v_trunc = wire::execute(trunc_eng, req_ok, res_trunc);
    assert(verdict_abort_code(v_trunc) == wire::H1_STREAM_ERR_BODY_TRUNC && res_trunc.body.len == 0);
    print("SOLID_SECURITY_REGRESSIONS: OK");
}

fn ::main() {
    solid_test::test_tls_io_stream_in_memory();
    solid_test::test_solid_composed_wire_engine();
    solid_test::test_retry_breaker_and_noop_composition();
    solid_test::test_solid_security_regressions();
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP/2 Client Stream Multiplexing Benchmark (`client::send_batch` vs sequential H2 and H1.1).
// Compares:
//   1. HTTP/1.1 TLS 1.3 sequential (1c x 1s)
//   2. HTTP/2   TLS 1.3 sequential (1c x 1s)
//   3. HTTP/2   TLS 1.3 multiplexed (1c x 16s via `send_batch`, asserting `conn_count == 1`)
//   4. HTTP/2   TLS 1.3 multiplexed (1c x 32s via `send_batch`, asserting `conn_count == 1`)
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace net = wing_net;
namespace server = wing_server;
namespace tls = wing_tls;

var g_mux_bench_srv: server::HttpServer = server::HttpServer { .. };

struct BenchServerArgs {
    listener_fd: i64  = -1,
    port:        u16  = 0,
    max_conns:   i64  = 1,
    h2_enabled:  bool = true,
}

fn format_ms_x100<B>(ns: i64, out: B&) {
    let clamped = max(ns, 0);
    let scaled = goose_core::div_euclid_i64(clamped, 10000);
    let whole = goose_core::div_euclid_i64(scaled, 100) as u64;
    let frac = goose_core::rem_euclid_i64(scaled, 100) as u64;
    whole.format_u64_dec(out);
    let _ = out.try_push('.');
    if frac < 10 {
        let _ = out.try_push('0');
    }
    frac.format_u64_dec(out);
}

fn build_bench_cert(out_der: u8[..2048]&) {
    let seed: u8[32] = [0x42; 32];
    out_der.clear();
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", out_der));
}

fn init_bench_server(port: u16) {
    server::init_http_server_inplace(g_mux_bench_srv, "127.0.0.1", port);
    g_mux_bench_srv.pipeline.enable_csrf_guard = false;
    g_mux_bench_srv.pipeline.enable_cors = false;
    g_mux_bench_srv.pipeline.enable_rate_limiter = false;
    g_mux_bench_srv.pipeline.enable_slowloris_timer = false;
    g_mux_bench_srv.accel_mode = net::ReactorAccelMode.PollFallback;

    assert(server::add_static_route(
        g_mux_bench_srv.pipeline.router,
        "GET",
        "/plaintext",
        "text/plain",
        "Hello, HTTP/2 over TLS 1.3!",
    ));
}

thread_fn bench_server_worker(cfg: BenchServerArgs) {
    var cert_der: u8[..2048] = [];
    build_bench_cert(cert_der);
    var tls_cfg = tls::ServerHandshakeConfig { priv_seed: [0x42; 32], .. };
    assert(tls_cfg.cert_der.try_set(cert_der[..]));
    let alpn: const u8[:] = if cfg.h2_enabled { "h2,http/1.1" } else { "http/1.1" };
    assert(tls_cfg.alpn.try_set(alpn));

    let _ = server::serve_reactor_tls(g_mux_bench_srv, cfg.listener_fd, tls_cfg, cfg.max_conns);
}

fn print_bench_stats(
    label:      const u8[:],
    total_reqs: i64,
    elapsed_ns: i64,
    latencies:  i64[:],
    conn_count: i32,
) {
    let eff_ns = max(elapsed_ns, 1);
    let n = latencies.len;
    assert(n > 0);
    let p50_ns = latencies[(n * 50) / 100];
    let p90_ns = latencies[(n * 90) / 100];
    let p99_ns = latencies[(n * 99) / 100];
    let rps = goose_core::div_euclid_i64(
        goose_core::mul_sat_u64(total_reqs as u64, 1000000000) as i64,
        eff_ns,
    ) as u64;

    var p50_b: u8[..32] = [];
    var p90_b: u8[..32] = [];
    var p99_b: u8[..32] = [];
    format_ms_x100(p50_ns, p50_b);
    format_ms_x100(p90_ns, p90_b);
    format_ms_x100(p99_ns, p99_b);
    print(
        label,
        " requests=", total_reqs,
        " conn_count=", conn_count,
        " elapsed_ms=", goose_core::div_euclid_i64(eff_ns, 1000000),
        " rps=", rps,
        " p50_ms=", p50_b[..],
        " p90_ms=", p90_b[..],
        " p99_ms=", p99_b[..],
    );
}

fn new_bench_session(cert_der: const u8[:], alpn: const u8[:]) -> client::Session {
    var sess = client::new_session(client::Config {
        profile:     fingerprint::Profile.None,
        timeout_ms:  15000,
        tls_backend: tls::TlsBackendKind.PureGoose,
        tls_alpn:    alpn,
        ..
    });
    sess.ssrf_guard.enabled = false;
    sess.insecure_skip_verify = false;
    assert(client::add_trust_anchor_cert_der(sess, cert_der));
    return sess;
}

fn run_sequential_mode(
    label:    const u8[:],
    port:     u16,
    cert_der: const u8[:],
    alpn:     const u8[:],
    iters:    i64,
) {
    var sess = new_bench_session(cert_der, alpn);
    defer sess.close();
    var url: u8[..128] = "https://127.0.0.1:";
    port.format_u64_dec(url);
    let _ = url.try_append("/plaintext");

    for _ in 32 {
        var req = http::new_get(url[..]);
        let res, err = client::execute_request(sess, req);
        if !http::ok(err) || res.status_code != 200 {
            print(
                "SEQ_ERR ", label, " status=", res.status_code,
                " code=", err.code, " stage=", err.stage[..], " msg=", err.message[..],
            );
        }
        assert(http::ok(err) && res.status_code == 200);
    }
    var latencies: i64[>..] = [];
    let w_total = core::stopwatch();
    for _ in iters {
        let w_req = core::stopwatch();
        var req = http::new_get(url[..]);
        let res, err = client::execute_request(sess, req);
        let dt = core::elapsed(w_req).as_nanos();
        assert(http::ok(err) && res.status_code == 200);
        latencies.push(dt);
    }
    let total_ns = core::elapsed(w_total).as_nanos();
    let conns = sess.pool.conns.len as i32;
    assert(conns == 1);
    sort(latencies[..]);
    print_bench_stats(label, iters, total_ns, latencies[..], conns);
}

fn run_mux_batch_mode(
    label:      const u8[:],
    port:       u16,
    cert_der:   const u8[:],
    batch_size: i64,
    batches:    i64,
) {
    var sess = new_bench_session(cert_der, "h2");
    defer sess.close();
    var url: u8[..128] = "https://127.0.0.1:";
    port.format_u64_dec(url);
    let _ = url.try_append("/plaintext");

    var reqs: client::BatchRequest[..64] = [];
    for _ in batch_size {
        assert(reqs.try_push(client::new_batch_request("GET", url[..])));
    }
    var res = client::BatchResult { .. };
    for _ in 4 {
        assert(client::send_batch(sess, reqs[..], res));
        assert(res.conn_count == 1);
    }

    var batch_lats: i64[>..] = [];
    let w_total = core::stopwatch();
    for _ in batches {
        let w_b = core::stopwatch();
        let ok = client::send_batch(sess, reqs[..], res);
        let dt = core::elapsed(w_b).as_nanos();
        assert(ok && res.conn_count == 1 && res.items.len == batch_size);
        batch_lats.push(dt);
    }
    let total_ns = core::elapsed(w_total).as_nanos();
    assert(sess.pool.conns.len == 1);
    sort(batch_lats[..]);
    print_bench_stats(label, batch_size * batches, total_ns, batch_lats[..], 1);
}

fn main() {
    var cert_der: u8[..2048] = [];
    build_bench_cert(cert_der);

    // 1. HTTP/1.1 TLS 1.3 sequential baseline (1c x 1s).
    let l1 = net::tcp_listen("127.0.0.1", 0, 128);
    assert(l1 > 0);
    let p1 = net::tcp_getsockname_port(l1);
    init_bench_server(p1);
    let th1 = thread_spawn(bench_server_worker, BenchServerArgs {
        listener_fd: l1, port: p1, max_conns: 1, h2_enabled: false,
    });
    run_sequential_mode("H1_TLS_SEQ_1c_x_1s", p1, cert_der[..], "http/1.1", 1000);
    assert(thread_wait(th1));
    net::tcp_close(l1);

    // 2. HTTP/2 TLS 1.3 sequential (1c x 1s) + multiplexed (1c x 16s & 1c x 32s).
    let l2 = net::tcp_listen("127.0.0.1", 0, 128);
    assert(l2 > 0);
    let p2 = net::tcp_getsockname_port(l2);
    init_bench_server(p2);
    let th2 = thread_spawn(bench_server_worker, BenchServerArgs {
        listener_fd: l2, port: p2, max_conns: 3, h2_enabled: true,
    });
    run_sequential_mode("H2_TLS_SEQ_1c_x_1s", p2, cert_der[..], "h2", 1000);
    run_mux_batch_mode("H2_TLS_MUX_1c_x_16s", p2, cert_der[..], 16, 100);
    run_mux_batch_mode("H2_TLS_MUX_1c_x_32s", p2, cert_der[..], 32, 100);
    assert(thread_wait(th2));
    net::tcp_close(l2);
}

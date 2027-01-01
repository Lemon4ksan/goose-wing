// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Server Pipeline Hardware Cycle & Memory Watermark Profiling Benchmark
// Measures serialized RDTSC clock cycles, p50/p99 tail latency, and three-channel
// Goose memory watermarks across HTTP/1.1 framing and L7 pipeline stages.
//
// RUN: goose build --include %prof_hook -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace http = wing_http;
namespace net = wing_net;
namespace security = wing_security;
namespace server = wing_server;
namespace wire = wing_wire;

struct MetricsStage {
    payload: u8[..2048] = [],
}

fn wing_server::on_server_stage(
    stage: MetricsStage&,
    phase: wire::ServerHookPhase,
    _cfg:  server::ServerPipelineConfig&,
    _req:  const http::Request&,
    ctx:   server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    guard phase == wire::ServerHookPhase.RouteHandler && ctx.handler_id == 1003 else {
        return wire::StageVerdict.Continue;
    }
    http::set_header(res, "content-type", "application/json");
    let _ = res.body.try_set(stage.payload[..]);
    res.status_code = 200;
    return wire::StageVerdict.ShortCircuit { status_code: 200 };
}

fn build_metrics_gzip_payload() -> u8[..2048] {
    var out: u8[..2048] = [];
    out.append("{\"service\":\"goose-wing\",\"metrics\":[");
    for i in 24 {
        if i > 0 { out.append(","); }
        out.append("{\"node\":\"worker-");
        (i as u64).format_u64_dec(out);
        out.append("\",\"rps\":61420,\"p99_us\":710,\"allocs\":0,\"status\":\"healthy\"}");
    }
    out.append("]}");
    return out;
}

fn wire_req_plaintext() -> u8[..256] {
    var out: u8[..256] = [];
    out.append("GET /plaintext HTTP/1.1\r\nHost: localhost:8080\r\n");
    out.append("User-Agent: goose-client/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n");
    return out;
}

fn wire_req_api() -> u8[..256] {
    var out: u8[..256] = [];
    out.append("GET /api/v1/users/42 HTTP/1.1\r\nHost: example.com\r\n");
    out.append("Accept: application/json\r\nUser-Agent: goose-bench/1.0\r\nConnection: keep-alive\r\n\r\n");
    return out;
}

fn wire_req_gzip() -> u8[..256] {
    var out: u8[..256] = [];
    out.append("GET /metrics HTTP/1.1\r\nHost: example.com\r\n");
    out.append("Accept-Encoding: gzip\r\nUser-Agent: goose-bench/1.0\r\nConnection: keep-alive\r\n\r\n");
    return out;
}

fn setup_l0_server() -> server::HttpServer {
    var server = server::new_http_server("127.0.0.1", 8080);
    server.pipeline.enable_rate_limiter = false;
    server.pipeline.enable_csrf_guard = false;
    server.pipeline.enable_cors = false;
    server.pipeline.enable_slowloris_timer = false;
    let _ = server::add_static_route(
        server.pipeline.router,
        "GET",
        "/plaintext",
        "text/plain",
        "Hello, World!",
        1001,
    );
    return server;
}

fn setup_full_pipeline_server() -> server::HttpServer {
    var server = server::new_http_server("127.0.0.1", 8080);
    server.pipeline.enable_rate_limiter = true;
    server.pipeline.limiter = security::new_sharded_limiter(
        security::new_gcra_quota(100000000, wing::secs(1), 10000000),
    );
    server.pipeline.enable_csrf_guard = true;
    server.pipeline.enable_cors = true;
    server.pipeline.enable_slowloris_timer = true;

    let in_mask = wire::STAGE_SRV_IN_DEFAULT_MASK | wire::STAGE_SRV_IN_CACHE_LOOKUP;
    let out_mask = wire::STAGE_SRV_OUT_CACHE_STORE
        | wire::STAGE_SRV_OUT_ETAG
        | wire::STAGE_SRV_OUT_SECURITY_HEADERS
        | wire::STAGE_SRV_OUT_METRICS;
    let _ = server::add_route_pso(
        server.pipeline.router,
        "GET",
        "/api/v1/users/{id}",
        1002,
        in_mask,
        out_mask,
    );

    let gz_in_mask = wire::STAGE_SRV_IN_DEFAULT_MASK;
    let gz_out_mask = wire::STAGE_SRV_OUT_COMPRESS_GZIP
        | wire::STAGE_SRV_OUT_ETAG
        | wire::STAGE_SRV_OUT_SECURITY_HEADERS;
    let _ = server::add_route_pso(
        server.pipeline.router,
        "GET",
        "/metrics",
        1003,
        gz_in_mask,
        gz_out_mask,
    );
    return server;
}

fn main() {
    var suite = lit::new_bench_suite("Goose-Wing L7 Server Stage Profiling Suite", 25);

    lit::bench(suite, "L0_Plaintext_GET") { b =>
        var server = setup_l0_server();
        let req_buf = wire_req_plaintext();
        let req_wire = req_buf[..];
        var resp_wire: u8[..2048] = [];
        lit::bench_set_bytes(b, req_wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", req_wire, 1000000000, resp_wire,
            );
        }
    };

    lit::bench(suite, "L0_Plaintext_GET_Memoized") { b =>
        var server = setup_l0_server();
        server::set_header_memoization(server, true);
        let req_buf = wire_req_plaintext();
        let req_wire = req_buf[..];
        var resp_wire: u8[..2048] = [];
        lit::bench_set_bytes(b, req_wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", req_wire, 1000000000, resp_wire,
            );
        }
        server::set_header_memoization(server, false);
    };

    lit::bench(suite, "Dynamic_Route_JSON_Serialize") { b =>
        var server = setup_full_pipeline_server();
        server.pipeline.enable_rate_limiter = false;
        server.pipeline.enable_csrf_guard = false;
        server.pipeline.enable_cors = false;
        server.pipeline.enable_slowloris_timer = false;
        let req_buf = wire_req_api();
        let req_wire = req_buf[..];
        var resp_wire: u8[..2048] = [];
        lit::bench_set_bytes(b, req_wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            server::cache_invalidate(server.pipeline.route_cache);
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", req_wire, 1000000000, resp_wire,
            );
        }
    };

    lit::bench(suite, "Full_Pipeline_Auth_Cache_Hit") { b =>
        var server = setup_full_pipeline_server();
        let req_buf = wire_req_api();
        let req_wire = req_buf[..];
        var resp_wire: u8[..2048] = [];
        let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
            server, "127.0.0.1", req_wire, 1000000000, resp_wire,
        );
        lit::bench_set_bytes(b, req_wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", req_wire, 1000000000, resp_wire,
            );
        }
    };

    lit::bench(suite, "Full_Pipeline_Auth_Cache_Miss") { b =>
        var server = setup_full_pipeline_server();
        let req_buf = wire_req_api();
        let req_wire = req_buf[..];
        var resp_wire: u8[..2048] = [];
        lit::bench_set_bytes(b, req_wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            server::cache_invalidate(server.pipeline.route_cache);
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", req_wire, 1000000000, resp_wire,
            );
        }
    };

    lit::bench(suite, "Full_Pipeline_Gzip_Compress") { b =>
        var server = setup_full_pipeline_server();
        var metrics_stage = MetricsStage { payload: build_metrics_gzip_payload() };
        let req_buf = wire_req_gzip();
        let req_wire = req_buf[..];
        var resp_wire: u8[..4096] = [];
        lit::bench_set_bytes(b, metrics_stage.payload.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", req_wire, 1000000000, resp_wire, metrics_stage,
            );
        }
    };

    lit::bench(suite, "HTTP1_Pipelined_16x") { b =>
        var server = setup_l0_server();
        let single_buf = wire_req_plaintext();
        let single_req = single_buf[..];
        var batch_wire: u8[..4096] = [];
        for _ in 16 {
            batch_wire.append(single_req);
        }
        var resp_wire: u8[..8192] = [];
        lit::bench_set_bytes(b, batch_wire.len);
        lit::bench_report_metric(b, 16.0, "reqs/op");
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", batch_wire[..], 1000000000, resp_wire,
            );
        }
    };

    lit::bench(suite, "HTTP1_Pipelined_16x_Memoized") { b =>
        var server = setup_l0_server();
        server::set_header_memoization(server, true);
        let single_buf = wire_req_plaintext();
        let single_req = single_buf[..];
        var batch_wire: u8[..4096] = [];
        for _ in 16 {
            batch_wire.append(single_req);
        }
        var resp_wire: u8[..8192] = [];
        lit::bench_set_bytes(b, batch_wire.len);
        lit::bench_report_metric(b, 16.0, "reqs/op");
        lit::bench_reset_timer(b);
        for _ in b.n {
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", batch_wire[..], 1000000000, resp_wire,
            );
        }
        server::set_header_memoization(server, false);
    };

    lit::bench(suite, "Live_TCP_Roundtrip") { b =>
        var server = setup_l0_server();
        let req_buf = wire_req_plaintext();
        let req_wire = req_buf[..];
        let listener = net::tcp_listen("127.0.0.1", 0, 16);
        guard listener > 0 else { return; }
        let srv_port = net::tcp_getsockname_port(listener);
        guard srv_port > 0 else {
            net::tcp_close(listener);
            return;
        }
        let client = net::tcp_connect("127.0.0.1", srv_port, 2000);
        guard client > 0 else {
            net::tcp_close(listener);
            return;
        }
        let server_conn = net::tcp_accept(listener, 2000);
        guard server_conn > 0 else {
            net::tcp_close(client);
            net::tcp_close(listener);
            return;
        }

        var srv_buf:   u8[..2048] = [];
        var cli_buf:   u8[..2048] = [];
        var resp_wire: u8[..2048] = [];
        lit::bench_set_bytes(b, req_wire.len);
        lit::bench_reset_timer(b);

        for _ in b.n {
            let _ = net::tcp_send(client, req_wire);

            srv_buf.clear();
            let tok_r = lit::prof_enter("net.tcp_recv");
            let recvd = net::tcp_recv(server_conn, srv_buf, 2048, 2000);
            lit::prof_leave(tok_r);

            resp_wire.clear();
            let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
                server, "127.0.0.1", srv_buf[..max(recvd as i64, 0)], 1000000000, resp_wire,
            );

            let tok_s = lit::prof_enter("net.tcp_send");
            let _ = net::tcp_send(server_conn, resp_wire[..]);
            lit::prof_leave(tok_s);

            cli_buf.clear();
            let _ = net::tcp_recv(client, cli_buf, 2048, 2000);
        }

        lit::bench_stop_timer(b);
        net::tcp_close(client);
        net::tcp_close(server_conn);
        net::tcp_close(listener);
    };

    lit::finish_bench_suite(suite);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build --cc gcc -O2 --standalone -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

// Live zero-crypto wing_h1 + h1/event_loop.goose E2E loopback test and benchmark server.
// Default (no --serve / H1_PORT): runs an ephemeral-port loopback test and exits 0.
// With H1_PORT=<port> or --serve: runs a multi-worker SO_REUSEPORT HTTP/1.1 server.
import std;
import os;
import wing_h1 from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace h1 = wing_h1;

struct FastServerApp {}

fn handle_fast(_app: FastServerApp&, req: const h1::H1Req&, rep: h1::H1Reply&) -> bool {
    if req.path == "/plaintext" &&
       (req.method_id == h1::H1_METH_GET || req.method_id == h1::H1_METH_HEAD) {
        return h1::fast_reply_static(rep, 200, "text/plain", "Hello, World!");
    }
    if req.path == "/json" &&
       (req.method_id == h1::H1_METH_GET || req.method_id == h1::H1_METH_HEAD) {
        return h1::fast_reply_static(rep, 200, "application/json", "{\"message\":\"Hello, World!\"}");
    }
    let uid, ok_id = h1::fast_match_param(req.path, "/api/v1/users/");
    if ok_id && req.method_id == h1::H1_METH_GET {
        let region = h1::fast_header(req, "X-Client-Region");
        var body: u8[..1024] = [];
        guard h1::buf_append(body, "{\"id\":\"") &&
              h1::fast_json_escape_append(body, uid) &&
              h1::buf_append(body, "\",\"region\":\"") &&
              h1::fast_json_escape_append(body, region) &&
              h1::buf_append(body, "\",\"engine\":\"goose-wing\"}") else {
            return h1::fast_reply_static(rep, 414, "text/plain", "URI Too Long");
        }
        return h1::fast_reply_static(rep, 200, "application/json", body[..]);
    }
    return h1::fast_reply_static(rep, 404, "text/plain", "Not Found");
}

struct WorkerArgs {
    host:            u8[..64]        = "0.0.0.0",
    port:            u16             = 8080,
    backend:         h1::LoopBackend = h1::LoopBackend.Auto,
    lis_fd:          i64             = -1,
    pin_cpu:         i32             = -1,
    opts:            u32             = 0,
    server_hdr:      u8[..96]        = "Server: goose-wing\r\n",
    ring_entries:    u32             = 512,
    pbuf_entries:    u32             = 64,
    pbuf_size:       u32             = 4096,
    max_conns:       i32             = 4096,
    idle_timeout_ms: u32             = 60000,
}

fn run_worker(args: const WorkerArgs&) -> i32 {
    var ctx = h1::init_fast_ctx(FastServerApp {}, args.server_hdr[..], args.opts);
    let cfg = h1::LoopConfig {
        host:            args.host[..],
        port:            args.port,
        backend:         args.backend,
        idle_timeout_ms: args.idle_timeout_ms,
        max_conns:       args.max_conns,
        ring_entries:    args.ring_entries,
        pbuf_entries:    args.pbuf_entries,
        pbuf_size:       args.pbuf_size,
        pin_cpu:         args.pin_cpu,
        ..
    };
    if args.lis_fd >= 0 {
        return h1::run_loop_on_listener(cfg, args.lis_fd, ctx);
    }
    return h1::serve_loop(cfg, ctx);
}

thread_fn worker_entry(args: WorkerArgs) {
    let _ = run_worker(args);
}

fn env_u32(name: const u8[:], fallback: u32) -> u32 {
    var buf: u8[>..] = [];
    guard env(name, buf) && buf.len > 0 else { return fallback; }
    let v, ok = goose_core::parse_u32_dec(buf[..]);
    return if ok { v } else { fallback };
}

fn env_i32(name: const u8[:], fallback: i32) -> i32 {
    var buf: u8[>..] = [];
    guard env(name, buf) && buf.len > 0 else { return fallback; }
    let v, ok = goose_core::parse_i32_dec(buf[..]);
    return if ok { v } else { fallback };
}

fn env_backend() -> h1::LoopBackend {
    var buf: u8[>..] = [];
    guard env("H1_BACKEND", buf) && buf.len > 0 else { return h1::LoopBackend.Auto; }
    if buf[..] == "epoll" { return h1::LoopBackend.Epoll; }
    if buf[..] == "uring" || buf[..] == "io_uring" { return h1::LoopBackend.IoUring; }
    if buf[..] == "portable" { return h1::LoopBackend.Portable; }
    return h1::LoopBackend.Auto;
}

fn run_split_rx_keepalive_probe(port: u16) -> bool {
    var cli, ok_c = h1::tcp_connect("127.0.0.1", port, 2000);
    guard ok_c else { return false; }
    defer h1::close(cli);

    guard h1::send_all(cli, "GET /plain") else { return false; }
    sleep_ms(15);
    guard h1::send_all(cli, "text HTTP/1.1\r\nHost: 127.0.0.1\r\n") else { return false; }
    sleep_ms(15);
    guard h1::send_all(cli, "\r\n") else { return false; }

    var rx1:   u8[..1024] = [];
    var chunk: u8[512]    = [0; 512];
    var got_r1 = false;
    for _ in 16 {
        let got = h1::recv_slice(cli, chunk[..], 2000);
        guard got > 0 && h1::buf_append(rx1, chunk[..got]) else { break; }
        let r1, n1, s1 = h1::parse_response_view(rx1[..], false);
        if s1 == h1::ParseStatus.Complete {
            got_r1 = r1.status_code == 200 && r1.body == "Hello, World!" && n1 == rx1.len;
            break;
        }
    }
    guard got_r1 else { return false; }

    guard h1::send_all(cli, "GET /json HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n") else {
        return false;
    }
    var rx2: u8[..1024] = [];
    loop {
        let got = h1::recv_slice(cli, chunk[..], 2000);
        if got <= 0 { break; }
        guard h1::buf_append(rx2, chunk[..got]) else { break; }
    }
    let r2, n2, s2 = h1::parse_response_view(rx2[..], false);
    return s2 == h1::ParseStatus.Complete && r2.status_code == 200 &&
        r2.body == "{\"message\":\"Hello, World!\"}" && n2 == rx2.len;
}

fn run_self_test() {
    h1::reset_loop_stop();
    let backend = env_backend();
    let avail_ok = h1::loop_backend_available(backend);
    let stop_before = h1::loop_stop_requested();
    let _ = h1::loop_pin_cpu(-1);
    var lis_fd = h1::bind_loop_listener("127.0.0.1", 0, 64, false);
    let port = if lis_fd >= 0 { h1::loop_listener_port(lis_fd) } else { 0 as u16 };
    guard lis_fd >= 0 && port > 0 else {
        print("h1_fast_server: ok=false");
        return;
    }
    defer h1::close_loop_listener(lis_fd);

    let wa = WorkerArgs {
        host:            "127.0.0.1",
        port:            port,
        backend:         backend,
        lis_fd:          lis_fd,
        opts:            h1::H1_CTX_MEMO,
        idle_timeout_ms: 5000,
        ..
    };
    let tid = thread_spawn(worker_entry, wa);

    var cli, ok_c = h1::tcp_connect("127.0.0.1", port, 2000);
    guard ok_c else {
        h1::request_loop_stop();
        thread_wait(tid);
        print("h1_fast_server: ok=false");
        return;
    }
    defer h1::close(cli);

    var req_wire: u8[..512] = [];
    req_wire.append("GET /plaintext HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    req_wire.append("GET /json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    req_wire.append(
        "GET /api/v1/users/42 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Client-Region: eu-\"c\"\\1\r\nConnection: close\r\n\r\n",
    );
    let sent = h1::send_all(cli, req_wire[..]);

    var rx:    u8[..4096] = [];
    var chunk: u8[1024]   = [0; 1024];
    loop {
        let got = h1::recv_slice(cli, chunk[..], 2000);
        if got <= 0 { break; }
        guard h1::buf_append(rx, chunk[..got]) else { break; }
    }
    let split_ok = run_split_rx_keepalive_probe(port);
    h1::request_loop_stop();
    thread_wait(tid);

    let r1, n1, s1 = h1::parse_response_view(rx[..], false);
    let r2, n2, s2 = h1::parse_response_view(rx[n1..], false);
    let r3, n3, s3 = h1::parse_response_view(rx[n1 + n2..], false);
    let ok = sent && split_ok && avail_ok && !stop_before &&
        s1 == h1::ParseStatus.Complete && r1.status_code == 200 && r1.body == "Hello, World!" &&
        s2 == h1::ParseStatus.Complete && r2.status_code == 200 &&
        r2.body == "{\"message\":\"Hello, World!\"}" &&
        s3 == h1::ParseStatus.Complete && r3.status_code == 200 &&
        r3.body == "{\"id\":\"42\",\"region\":\"eu-\\\"c\\\"\\\\1\",\"engine\":\"goose-wing\"}" &&
        n1 + n2 + n3 == rx.len;
    h1::close_loop_listener(lis_fd);
    print("h1_fast_server: ok=", ok && lis_fd == -1);
}

fn run_serve_mode(port: u16) {
    h1::install_loop_signals();
    var host_buf: u8[>..]  = [];
    var host_arr: u8[..64] = "0.0.0.0";
    if env("H1_HOST", host_buf) && host_buf.len > 0 && host_buf.len <= host_arr.cap {
        let _ = h1::buf_set(host_arr, host_buf[..]);
    }
    var srv_buf: u8[>..]  = [];
    var srv_arr: u8[..96] = "Server: goose-wing\r\n";
    if env("H1_SERVER_HDR", srv_buf) && srv_buf.len > 0 && srv_buf.len <= srv_arr.cap - 2 {
        srv_arr.clear();
        if h1::buf_append(srv_arr, srv_buf[..]) && !goose_core::ends_with(srv_arr[..], "\r\n") {
            let _ = h1::buf_append(srv_arr, "\r\n");
        }
    }
    var opts: u32 = 0;
    if env_u32("H1_MEMO", 1) != 0 { opts = opts | h1::H1_CTX_MEMO; }
    if env_u32("H1_KEEPALIVE_HDR", 0) != 0 { opts = opts | h1::H1_CTX_EMIT_KEEP_ALIVE; }
    let workers = max<i32>(1, min<i32>(64, env_i32("H1_WORKERS", 1)));
    let pin_base = env_i32("H1_PIN_CPU", -1);
    let pin_stride = max<i32>(1, env_i32("H1_PIN_STRIDE", 2));
    let backend = env_backend();
    let ring_entries = env_u32("H1_RING_ENTRIES", 512);
    let pbuf_entries = env_u32("H1_PBUF_ENTRIES", 64);
    let pbuf_size = env_u32("H1_PBUF_SIZE", 4096);
    let max_conns = env_i32("H1_MAX_CONNS", 4096);
    let idle_ms = env_u32("H1_IDLE_MS", 60000);

    if workers == 1 {
        let wa = WorkerArgs {
            host:            host_arr,
            port:            port,
            backend:         backend,
            pin_cpu:         pin_base,
            opts:            opts,
            server_hdr:      srv_arr,
            ring_entries:    ring_entries,
            pbuf_entries:    pbuf_entries,
            pbuf_size:       pbuf_size,
            max_conns:       max_conns,
            idle_timeout_ms: idle_ms,
            ..
        };
        let _ = run_worker(wa);
        return;
    }

    var tids: i64[..64] = [];
    for i in workers {
        let cpu = if pin_base >= 0 { pin_base + i * pin_stride } else { -1 };
        let wa = WorkerArgs {
            host:            host_arr,
            port:            port,
            backend:         backend,
            pin_cpu:         cpu,
            opts:            opts,
            server_hdr:      srv_arr,
            ring_entries:    ring_entries,
            pbuf_entries:    pbuf_entries,
            pbuf_size:       pbuf_size,
            max_conns:       max_conns,
            idle_timeout_ms: idle_ms,
            ..
        };
        tids.push(thread_spawn(worker_entry, wa));
    }
    for tid in tids {
        thread_wait(tid);
    }
}

fn main() {
    let argv = args();
    var pbuf: u8[>..] = [];
    let has_env_port = env("H1_PORT", pbuf) && pbuf.len > 0;
    let has_serve_arg = argv.len >= 2 && argv[1] == "--serve";
    if has_env_port || has_serve_arg {
        let port = env_u32("H1_PORT", 8080) as u16;
        run_serve_mode(port);
        return;
    }
    run_self_test();
}

// CHECK: h1_fast_server: ok=true

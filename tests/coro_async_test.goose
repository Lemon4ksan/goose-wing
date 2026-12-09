// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// End-to-end verification of `wing_async` stackless coroutines + linear pools over `wing_net::Host`:
// virtual duplex keep-alive HTTP/1.1, fragmented ingress, timers, cancellation, and real loopback TCP.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "..";
import wing_async from "../async";

namespace async_io = wing_async;
namespace core = wing_core;
namespace net = wing_net;
namespace net_internal = wing_net_internal;

struct FragmentProbeDriver {
    cli_link: core::IoLink = core::IoLink { .. },
    rx_buf:   u8[..4096]   = [],
    got_eof:  bool         = false,
}

fn wing_core::on_link_event(drv: FragmentProbeDriver&, _host: net::Host&, ev: const core::LinkEvent&) {
    guard ev.link.raw == drv.cli_link.raw else { return; }
    if ev.kind == core::LinkEventKind.Data {
        let _ = drv.rx_buf.try_append(ev.data);
    } else if ev.kind == core::LinkEventKind.Eof || ev.kind == core::LinkEventKind.Closed {
        drv.got_eof = true;
    }
}

fn make_standard_host() -> net::Host {
    var dcfg = net_internal::TransportDriverConfig {
        active_kind: net_internal::TransportDriverKind.Standard,
        is_probed:   true,
        ..
    };
    return net::new_host(dcfg);
}

fn assert_zero_async_leaks() {
    let conns, bufs = async_io::async_conn_pool_leased();
    let frames = async_io::async_frame_pools_leased();
    assert(conns == 0 && bufs == 0 && frames == 0);
}

fn test_virtual_keepalive_exchange() {
    var host = make_standard_host();
    defer net::close_host(host);
    var rt = async_io::CoroRuntime { .. };
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, async_io::OWNER_CORO_ASYNC, async_io::OWNER_CORO_ASYNC, 1, 2,
    );
    assert(ok_pair);

    let srv_idx = async_io::spawn_h1_server_task(rt, host, srv_link);
    let cli_idx = async_io::spawn_h1_client_task(rt, host, cli_link, true, 5);

    var now_ns: u64 = 1000000;
    for _ in 64 {
        let srv_done, _ = async_io::task_status(rt, srv_idx);
        let cli_done, _ = async_io::task_status(rt, cli_idx);
        if srv_done && cli_done {
            break;
        }
        now_ns = core::add_sat_u64(now_ns, 1000000);
        let _ = async_io::step_coro_runtime(rt, host, 1, now_ns);
    }

    let srv_done, srv_res = async_io::task_status(rt, srv_idx);
    let cli_done, cli_res = async_io::task_status(rt, cli_idx);
    assert(srv_done && cli_done);
    assert(srv_res == 5 && cli_res == 5);
    assert_zero_async_leaks();
}

fn test_fragmented_ingress_and_shutdown() {
    var host = make_standard_host();
    defer net::close_host(host);
    var rt = async_io::CoroRuntime { .. };
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 1, 2,
    );
    assert(ok_pair);

    let srv_idx = async_io::spawn_h1_server_task(rt, host, srv_link);
    var probe = FragmentProbeDriver { cli_link: cli_link, .. };

    let wire: const u8[:] = "GET /frag HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    var off:    i64 = 0;
    var now_ns: u64 = 1000000;
    for _ in 64 {
        if off < wire.len {
            let chunk_end = min(off + 3, wire.len);
            let sent, err = core::host_send(host, cli_link, wire[off..chunk_end]);
            assert(err == core::IoError.None && sent > 0);
            off = chunk_end;
        }
        now_ns = core::add_sat_u64(now_ns, 1000000);
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 1, now_ns);
        let srv_done, _ = async_io::task_status(rt, srv_idx);
        if srv_done && probe.rx_buf.len > 0 {
            break;
        }
    }

    let srv_done, srv_res = async_io::task_status(rt, srv_idx);
    assert(srv_done && srv_res == 1);
    assert(core::contains(probe.rx_buf[..], "HTTP/1.1 200 OK"));
    assert(core::contains(probe.rx_buf[..], "GET /frag"));
    let _ = core::host_close(host, cli_link);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_timers_and_cooperative_cancel() {
    var host = make_standard_host();
    defer net::close_host(host);
    var rt = async_io::CoroRuntime { now_ns: 1000000, .. };
    defer async_io::shutdown_coro_runtime(rt, host);

    let t_exp = async_io::spawn_timer_task(rt, host, 20);
    let _ = async_io::step_coro_runtime(rt, host, 0, 5000000);
    let early_done, _ = async_io::task_status(rt, t_exp);
    assert(!early_done);

    let _ = async_io::step_coro_runtime(rt, host, 0, 25000000);
    let exp_done, exp_res = async_io::task_status(rt, t_exp);
    assert(exp_done && exp_res == 1);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 3, 4,
    );
    assert(ok_pair);
    let srv_idle = async_io::spawn_h1_server_task(rt, host, srv_link);
    let t_long = async_io::spawn_timer_task(rt, host, 60000);

    let conns_mid, bufs_mid = async_io::async_conn_pool_leased();
    let frames_mid = async_io::async_frame_pools_leased();
    assert(conns_mid == 1 && bufs_mid == 2 && frames_mid == 2);

    assert(async_io::cancel_coro_task(rt, host, srv_idle));
    assert(async_io::cancel_coro_task(rt, host, t_long));

    let s_done, s_res = async_io::task_status(rt, srv_idle);
    let l_done, l_res = async_io::task_status(rt, t_long);
    assert(s_done && s_res == 0);
    assert(l_done && l_res == 2);
    let _ = core::host_close(host, cli_link);
    assert_zero_async_leaks();
}

fn test_loopback_tcp_keepalive() {
    var host = make_standard_host();
    defer net::close_host(host);
    var rt = async_io::CoroRuntime { .. };
    defer async_io::shutdown_coro_runtime(rt, host);

    let listener, l_err = core::host_listen(
        host, core::ConnectAddr.Tcp { host: "127.0.0.1", port: 0 }, async_io::OWNER_CORO_ASYNC, 10, 16,
    );
    assert(l_err == core::IoError.None && core::io_link_is_valid(listener));
    let port = net::link_local_port(host, listener);
    assert(port > 0);
    async_io::runtime_attach_listener(rt, listener);

    let cli_link, c_st = core::host_connect(
        host, core::ConnectAddr.Tcp { host: "127.0.0.1", port: port }, async_io::OWNER_CORO_ASYNC, 20,
    );
    assert(core::io_link_is_valid(cli_link));
    assert(c_st == core::ConnectStatus.Connected || c_st == core::ConnectStatus.InProgress);

    let cli_idx = async_io::spawn_h1_client_task(rt, host, cli_link, c_st == core::ConnectStatus.Connected, 3);
    var now_ns: u64 = 1000000;
    for _ in 128 {
        now_ns = core::add_sat_u64(now_ns, 5000000);
        let _ = async_io::step_coro_runtime(rt, host, 10, now_ns);
        let cli_done, _ = async_io::task_status(rt, cli_idx);
        if cli_done && rt.completed_count >= 2 {
            break;
        }
    }

    let cli_done, cli_res = async_io::task_status(rt, cli_idx);
    assert(cli_done && cli_res == 3);
    assert(rt.completed_count >= 2);
    let _ = core::host_close(host, listener);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn main() {
    test_virtual_keepalive_exchange();
    test_fragmented_ingress_and_shutdown();
    test_timers_and_cooperative_cancel();
    test_loopback_tcp_keepalive();
    // CHECK: coro_async_test: PASS
    print("coro_async_test: PASS\n");
}

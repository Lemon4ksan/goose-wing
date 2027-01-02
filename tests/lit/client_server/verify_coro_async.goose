// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// End-to-end verification of `wing_async` stackless coroutines + linear pools over `wing_net::Host`:
// virtual duplex keep-alive HTTP/1.1, fragmented ingress, timers, cancellation, and real loopback TCP.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "../../..";
import wing_async from "../../../async";

namespace async_io = wing_async;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace server = wing_server;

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
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, async_io::OWNER_CORO_ASYNC, async_io::OWNER_CORO_ASYNC, 1, 2,
    );
    assert(ok_pair);

    let srv_idx = async_io::spawn_h1_server_task(rt, host, srv_link);
    assert(srv_idx);
    let cli_idx = async_io::spawn_h1_client_task(rt, host, cli_link, true, 5);

    var now_ns: u64 = 1000000;
    for _ in 64 {
        let srv_done, _ = async_io::task_status(rt, srv_idx);
        let cli_done, _ = async_io::task_status(rt, cli_idx);
        if srv_done && cli_done {
            break;
        }
        now_ns = goose_core::add_sat_u64(now_ns, 1000000);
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
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 1, 2,
    );
    assert(ok_pair);

    let srv_idx = async_io::spawn_h1_server_task(rt, host, srv_link);
    assert(srv_idx);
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
        now_ns = goose_core::add_sat_u64(now_ns, 1000000);
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 1, now_ns);
        let srv_done, _ = async_io::task_status(rt, srv_idx);
        if srv_done && probe.rx_buf.len > 0 {
            break;
        }
    }

    let srv_done, srv_res = async_io::task_status(rt, srv_idx);
    assert(srv_done && srv_res == 1);
    assert(goose_core::contains(probe.rx_buf[..], "HTTP/1.1 200 OK"));
    assert(goose_core::contains(probe.rx_buf[..], "GET /frag"));
    let _ = core::host_close(host, cli_link);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_timers_and_cooperative_cancel() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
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
    assert(srv_idle);
    let t_long = async_io::spawn_timer_task(rt, host, 60000);
    assert(t_long);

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
    let rt = async_io::g_coro_runtime;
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
        now_ns = goose_core::add_sat_u64(now_ns, 5000000);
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

fn test_pipelined_rx_during_flush_and_yield() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 1, 2,
    );
    assert(ok_pair);
    let srv_idx = async_io::spawn_h1_server_task(rt, host, srv_link);
    assert(srv_idx);
    var probe = FragmentProbeDriver { cli_link: cli_link, .. };

    var filler: u8[4096] = ['A'; 4096];
    let f_sent, f_err = core::host_send(host, srv_link, filler[..]);
    assert(f_err == core::IoError.None && f_sent == 4096);

    let req1: const u8[:] = "GET /pipe1 HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let s1, e1 = core::host_send(host, cli_link, req1);
    assert(e1 == core::IoError.None && s1 == req1.len);

    let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 0, 1000000);
    assert(probe.rx_buf.len == 4096);
    probe.rx_buf.clear();
    assert(rt.tasks[srv_idx].wait_kind == async_io::TaskWaitKind.Flush);

    let req2: const u8[:] = "GET /pipe2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let s2, e2 = core::host_send(host, cli_link, req2);
    assert(e2 == core::IoError.None && s2 == req2.len);

    for _ in 16 {
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 0, 2000000);
        let srv_done, _ = async_io::task_status(rt, srv_idx);
        if srv_done && goose_core::contains(probe.rx_buf[..], "GET /pipe2") {
            break;
        }
    }

    let srv_done, srv_res = async_io::task_status(rt, srv_idx);
    assert(srv_done && srv_res == 2);
    assert(goose_core::contains(probe.rx_buf[..], "GET /pipe1"));
    assert(goose_core::contains(probe.rx_buf[..], "GET /pipe2"));
    let _ = core::host_close(host, cli_link);

    let cli2, srv2, ok2 = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 3, 4,
    );
    assert(ok2);
    let srv2_idx = async_io::spawn_h1_server_task(rt, host, srv2);
    assert(srv2_idx);
    var probe2 = FragmentProbeDriver { cli_link: cli2, .. };
    var unused = net_internal::UnusedHostArg {};

    let burst: const u8[:] = "GET /y1 HTTP/1.1\r\nHost: localhost\r\n\r\nGET /y2 HTTP/1.1\r\nHost: localhost\r\n\r\nGET /y3 HTTP/1.1\r\nHost: localhost\r\n\r\nGET /y4 HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let sb, eb = core::host_send(host, cli2, burst);
    assert(eb == core::IoError.None && sb == burst.len);

    let _ = net::link_poll_dispatch_ctx(host, rt, probe2, unused, 0, 3000000);
    for _ in 4 {
        async_io::drain_ready_batch_step(rt, host);
    }
    assert(rt.tasks[srv2_idx].wait_kind == async_io::TaskWaitKind.YieldNow);

    let req5: const u8[:] = "GET /y5 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let s5, e5 = core::host_send(host, cli2, req5);
    assert(e5 == core::IoError.None && s5 == req5.len);
    let _ = net::link_poll_dispatch_ctx(host, rt, probe2, unused, 0, 4000000);
    assert(rt.tasks[srv2_idx].wait_kind == async_io::TaskWaitKind.YieldNow);

    for _ in 16 {
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe2, 0, 5000000);
        let done2, _ = async_io::task_status(rt, srv2_idx);
        if done2 && goose_core::contains(probe2.rx_buf[..], "GET /y5") {
            break;
        }
    }

    let done2, res2 = async_io::task_status(rt, srv2_idx);
    assert(done2 && res2 == 5);
    assert(goose_core::contains(probe2.rx_buf[..], "GET /y5"));
    let _ = core::host_close(host, cli2);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_ready_queue_overflow_safety() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    var task_ids: async_io::TaskId[>..] = [];
    for _ in 4500 {
        let tid = async_io::spawn_h1_server_task(rt, host, core::IoLink { .. });
        assert(tid);
        task_ids.push(tid);
    }
    for &tid in task_ids {
        async_io::apply_task_wait(rt, host, tid, async_io::Wait.YieldNow);
        async_io::apply_task_wait(rt, host, tid, async_io::Wait.YieldNow);
    }
    assert(rt.ready_queue.len == 4500);

    let _ = async_io::step_coro_runtime(rt, host, 0, 1000000);
    assert(rt.ready_queue.len == 0);
    for &tid in task_ids {
        let t .= rt.tasks[tid];
        assert(t.in_use && !t.done && t.wait_kind == async_io::TaskWaitKind.Recv);
    }

    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_task_slot_reuse_and_gen_guard() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    var now_ns: u64 = 1000000;
    for _ in 16 {
        let tid = async_io::spawn_timer_task(rt, host, 5);
        assert(tid);
    }
    now_ns = goose_core::add_sat_u64(now_ns, 10000000);
    let _ = async_io::step_coro_runtime(rt, host, 0, now_ns);
    assert(rt.completed_count == 16);
    let peak_len = rt.tasks.len;
    assert(peak_len == 16);

    for _ in 30 {
        for _ in 16 {
            let tid = async_io::spawn_timer_task(rt, host, 5);
            assert(tid);
        }
        now_ns = goose_core::add_sat_u64(now_ns, 10000000);
        let _ = async_io::step_coro_runtime(rt, host, 0, now_ns);
        assert(rt.tasks.len == peak_len);
    }
    assert(rt.completed_count == 496);
    assert(rt.free_tasks.len == peak_len);

    let s_old = async_io::spawn_h1_server_task(rt, host, core::IoLink { .. });
    assert(s_old);
    async_io::apply_task_wait(rt, host, s_old, async_io::Wait.YieldNow);
    assert(rt.ready_queue.len == 1);
    assert(async_io::cancel_coro_task(rt, host, s_old));

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 5, 6,
    );
    assert(ok_pair);
    let srv_idx = async_io::spawn_h1_server_task(rt, host, srv_link);
    assert(srv_idx);
    assert(srv_idx == s_old);

    var filler: u8[4096] = ['B'; 4096];
    let f_sent, f_err = core::host_send(host, srv_link, filler[..]);
    assert(f_err == core::IoError.None && f_sent == 4096);
    let req: const u8[:] = "GET /gen HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let s_req, e_req = core::host_send(host, cli_link, req);
    assert(e_req == core::IoError.None && s_req == req.len);

    var noop = core::NoOpIoDriver {};
    var unused = net_internal::UnusedHostArg {};
    let _ = net::link_poll_dispatch_ctx(host, rt, noop, unused, 0, now_ns);
    assert(rt.tasks[srv_idx].wait_kind == async_io::TaskWaitKind.Flush);
    assert(rt.ready_queue.len > 0);
    async_io::drain_ready_queue(rt, host);
    assert(rt.ready_queue.len == 0);
    assert(rt.tasks[srv_idx].wait_kind == async_io::TaskWaitKind.Flush);
    assert(!rt.tasks[srv_idx].done);

    var probe = FragmentProbeDriver { cli_link: cli_link, .. };
    let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 0, now_ns);
    probe.rx_buf.clear();
    for _ in 16 {
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 0, now_ns);
        let done_g, _ = async_io::task_status(rt, srv_idx);
        if done_g && goose_core::contains(probe.rx_buf[..], "GET /gen") {
            break;
        }
    }
    let done_g, res_g = async_io::task_status(rt, srv_idx);
    assert(done_g && res_g == 1);
    let _ = core::host_close(host, cli_link);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_writable_hard_failure_cleanup() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 7, 8,
    );
    assert(ok_pair);
    let srv_idx = async_io::spawn_h1_server_task(rt, host, srv_link);
    assert(srv_idx);

    var filler: u8[4096] = ['W'; 4096];
    let f_sent, f_err = core::host_send(host, srv_link, filler[..]);
    assert(f_err == core::IoError.None && f_sent == 4096);

    let req: const u8[:] = "GET /fail HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let s_req, e_req = core::host_send(host, cli_link, req);
    assert(e_req == core::IoError.None && s_req == req.len);

    let _ = async_io::step_coro_runtime(rt, host, 0, 1000000);
    assert(rt.tasks[srv_idx].in_use && rt.tasks[srv_idx].wait_kind == async_io::TaskWaitKind.Flush);
    assert(core::host_shutdown_write(host, srv_link));

    var probe = FragmentProbeDriver { cli_link: cli_link, .. };
    for _ in 4 {
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 0, 2000000);
        let done_f, _ = async_io::task_status(rt, srv_idx);
        if done_f {
            break;
        }
    }

    let done_f, _ = async_io::task_status(rt, srv_idx);
    assert(done_f);
    assert(!rt.tasks[srv_idx].in_use);
    let _ = core::host_close(host, cli_link);
    assert_zero_async_leaks();
}

fn test_closed_link_slot_reuse_safety() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli1, srv1, ok1 = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 11, 12,
    );
    assert(ok1);
    let srv1_slot = core::io_link_slot(srv1);
    let srv1_idx = async_io::spawn_h1_server_task(rt, host, srv1);
    assert(srv1_idx);

    async_io::apply_task_wait(rt, host, srv1_idx, async_io::Wait.YieldNow);
    assert(rt.tasks[srv1_idx].wait_kind == async_io::TaskWaitKind.YieldNow);
    assert(net::link_abort(host, cli1));

    var noop = core::NoOpIoDriver {};
    var unused = net_internal::UnusedHostArg {};
    let _ = net::link_poll_dispatch_ctx(host, rt, noop, unused, 0, 1000000);
    assert(rt.tasks[srv1_idx].in_use && !rt.tasks[srv1_idx].done);
    assert(!core::io_link_is_valid(rt.tasks[srv1_idx].link));

    let cli2, srv2, ok2 = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 13, 14,
    );
    assert(ok2);
    let target_link = if core::io_link_slot(srv2) == srv1_slot { srv2 } else { cli2 };
    let peer_link = if core::io_link_slot(srv2) == srv1_slot { cli2 } else { srv2 };
    assert(core::io_link_slot(target_link) == srv1_slot);
    let srv2_idx = async_io::spawn_h1_server_task(rt, host, target_link);
    assert(srv2_idx);
    assert(srv2_idx != srv1_idx);
    assert(rt.link_to_task[srv1_slot] == srv2_idx);

    async_io::drain_ready_queue(rt, host);
    let s1_done, _ = async_io::task_status(rt, srv1_idx);
    assert(s1_done);
    assert(rt.link_to_task[srv1_slot] == srv2_idx);

    var probe = FragmentProbeDriver { cli_link: peer_link, .. };
    let req: const u8[:] = "GET /reused HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let sent, err = core::host_send(host, peer_link, req);
    assert(err == core::IoError.None && sent == req.len);
    for _ in 16 {
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 0, 2000000);
        let s2_done, _ = async_io::task_status(rt, srv2_idx);
        if s2_done && goose_core::contains(probe.rx_buf[..], "GET /reused") {
            break;
        }
    }
    let s2_done, s2_res = async_io::task_status(rt, srv2_idx);
    assert(s2_done && s2_res == 1);
    assert(goose_core::contains(probe.rx_buf[..], "GET /reused"));
    let _ = core::host_close(host, peer_link);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_flush_survives_peer_eof_half_close() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, core::IO_OWNER_USER_START, async_io::OWNER_CORO_ASYNC, 15, 16,
    );
    assert(ok_pair);
    let srv_idx = async_io::spawn_h1_server_task(rt, host, srv_link);
    assert(srv_idx);
    var probe = FragmentProbeDriver { cli_link: cli_link, .. };

    var filler: u8[4096] = ['F'; 4096];
    let f_sent, f_err = core::host_send(host, srv_link, filler[..]);
    assert(f_err == core::IoError.None && f_sent == 4096);

    let req: const u8[:] = "GET /halfclose HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let s_req, e_req = core::host_send(host, cli_link, req);
    assert(e_req == core::IoError.None && s_req == req.len);

    let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 0, 1000000);
    assert(probe.rx_buf.len == 4096);
    probe.rx_buf.clear();
    assert(rt.tasks[srv_idx].in_use && !rt.tasks[srv_idx].done);
    assert(rt.tasks[srv_idx].wait_kind == async_io::TaskWaitKind.Flush);

    async_io::handle_coro_end_event(rt, host, srv_idx, false);
    assert(rt.tasks[srv_idx].in_use && !rt.tasks[srv_idx].done);
    assert(rt.tasks[srv_idx].wait_kind == async_io::TaskWaitKind.Flush);

    for _ in 16 {
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 0, 2000000);
        let done_s, _ = async_io::task_status(rt, srv_idx);
        if done_s && goose_core::contains(probe.rx_buf[..], "GET /halfclose") {
            break;
        }
    }
    let done_s, res_s = async_io::task_status(rt, srv_idx);
    assert(done_s && res_s == 1);
    assert(goose_core::contains(probe.rx_buf[..], "HTTP/1.1 200 OK"));
    assert(goose_core::contains(probe.rx_buf[..], "GET /halfclose"));
    let _ = core::host_close(host, cli_link);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_loopback_tcp_half_close_response() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let listener, l_err = core::host_listen(
        host, core::ConnectAddr.Tcp { host: "127.0.0.1", port: 0 }, async_io::OWNER_CORO_ASYNC, 30, 16,
    );
    assert(l_err == core::IoError.None && core::io_link_is_valid(listener));
    let port = net::link_local_port(host, listener);
    async_io::runtime_attach_listener(rt, listener);

    let cli_link, _ = core::host_connect(
        host, core::ConnectAddr.Tcp { host: "127.0.0.1", port: port }, core::IO_OWNER_USER_START, 31,
    );
    assert(core::io_link_is_valid(cli_link));
    var probe = FragmentProbeDriver { cli_link: cli_link, .. };
    let req: const u8[:] = "GET /tcp-half HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var sent_req = false;
    var now_ns: u64 = 1000000;
    for _ in 128 {
        now_ns = goose_core::add_sat_u64(now_ns, 5000000);
        let _ = async_io::step_coro_runtime_with_app(rt, host, probe, 10, now_ns);
        if !sent_req {
            let s, e = core::host_send(host, cli_link, req);
            if e == core::IoError.None && s == req.len {
                assert(core::host_shutdown_write(host, cli_link));
                sent_req = true;
            }
        }
        if probe.got_eof && goose_core::contains(probe.rx_buf[..], "GET /tcp-half") {
            break;
        }
    }
    assert(sent_req && goose_core::contains(probe.rx_buf[..], "HTTP/1.1 200 OK"));
    assert(goose_core::contains(probe.rx_buf[..], "GET /tcp-half"));
    let _ = core::host_close(host, cli_link);
    let _ = core::host_close(host, listener);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_request_wants_close_variants() {
    var req_list = http::Request { .. };
    assert(server::parse_http1_wire_request(
        "GET /a HTTP/1.1\r\nHost: localhost\r\nConnection: TE, close\r\n\r\n",
        req_list,
    ));
    assert(async_io::request_wants_close(req_list));

    var req_rep = http::Request { .. };
    assert(server::parse_http1_wire_request(
        "GET /b HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
        req_rep,
    ));
    assert(async_io::request_wants_close(req_rep));

    var req_conn = http::Request { .. };
    assert(server::parse_http1_wire_request(
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: keep-alive\r\n\r\n",
        req_conn,
    ));
    assert(async_io::request_wants_close(req_conn));

    var req_h10_def = http::Request { .. };
    assert(server::parse_http1_wire_request("GET /c HTTP/1.0\r\nHost: localhost\r\n\r\n", req_h10_def));
    assert(async_io::request_wants_close(req_h10_def));

    var req_h10_ka = http::Request { .. };
    assert(server::parse_http1_wire_request(
        "GET /d HTTP/1.0\r\nHost: localhost\r\nConnection: x-opt, keep-alive\r\n\r\n",
        req_h10_ka,
    ));
    assert(!async_io::request_wants_close(req_h10_ka));

    var req_h11_ka = http::Request { .. };
    assert(server::parse_http1_wire_request(
        "GET /e HTTP/1.1\r\nHost: localhost\r\nConnection: TE, keep-alive\r\n\r\n",
        req_h11_ka,
    ));
    assert(!async_io::request_wants_close(req_h11_ka));
}

fn test_client_response_1xx_and_chunked() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, async_io::OWNER_CORO_ASYNC, core::IO_OWNER_USER_START, 17, 18,
    );
    assert(ok_pair);
    let cli_idx = async_io::spawn_h1_client_task(rt, host, cli_link, true, 1);
    var srv_drv = FragmentProbeDriver { cli_link: srv_link, .. };
    let _ = async_io::step_coro_runtime_with_app(rt, host, srv_drv, 0, 1000000);
    assert(goose_core::contains(srv_drv.rx_buf[..], "GET /ping"));

    let h100: const u8[:] = "HTTP/1.1 100 Continue\r\n\r\n";
    let s1, e1 = core::host_send(host, srv_link, h100);
    assert(e1 == core::IoError.None && s1 == h100.len);
    let _ = async_io::step_coro_runtime_with_app(rt, host, srv_drv, 0, 2000000);
    let done_mid, _ = async_io::task_status(rt, cli_idx);
    assert(!done_mid);

    var rest_buf: u8[..256] = [];
    assert(rest_buf.try_append("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n") &&
        rest_buf.try_append("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"));
    let s2, e2 = core::host_send(host, srv_link, rest_buf[..]);
    assert(e2 == core::IoError.None && s2 == rest_buf.len);
    let _ = async_io::step_coro_runtime_with_app(rt, host, srv_drv, 0, 3000000);
    let done_part, _ = async_io::task_status(rt, cli_idx);
    assert(!done_part);

    let tail: const u8[:] = "lo\r\n0\r\n\r\n";
    let s3, e3 = core::host_send(host, srv_link, tail);
    assert(e3 == core::IoError.None && s3 == tail.len);
    let _ = async_io::step_coro_runtime_with_app(rt, host, srv_drv, 0, 4000000);
    let done_ok, res_ok = async_io::task_status(rt, cli_idx);
    assert(done_ok && res_ok == 1);
    let _ = core::host_close(host, srv_link);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_client_response_close_delimited_and_malformed() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);

    let cli1, srv1, ok1 = net::open_virtual_pair(
        host, async_io::OWNER_CORO_ASYNC, core::IO_OWNER_USER_START, 19, 20,
    );
    assert(ok1);
    let c1_idx = async_io::spawn_h1_client_task(rt, host, cli1, true, 1);
    var drv1 = FragmentProbeDriver { cli_link: srv1, .. };
    let _ = async_io::step_coro_runtime_with_app(rt, host, drv1, 0, 1000000);

    let p1: const u8[:] = "HTTP/1.1 200 OK\r\n\r\npart1";
    let sp1, ep1 = core::host_send(host, srv1, p1);
    assert(ep1 == core::IoError.None && sp1 == p1.len);
    let _ = async_io::step_coro_runtime_with_app(rt, host, drv1, 0, 2000000);
    let d1, _ = async_io::task_status(rt, c1_idx);
    assert(!d1);

    let p2: const u8[:] = "part2";
    let sp2, ep2 = core::host_send(host, srv1, p2);
    assert(ep2 == core::IoError.None && sp2 == p2.len);
    let _ = async_io::step_coro_runtime_with_app(rt, host, drv1, 0, 3000000);
    let d2, _ = async_io::task_status(rt, c1_idx);
    assert(!d2);

    assert(core::host_shutdown_write(host, srv1));
    let _ = async_io::step_coro_runtime_with_app(rt, host, drv1, 0, 4000000);
    let d3, r3 = async_io::task_status(rt, c1_idx);
    assert(d3 && r3 == 1);
    let _ = core::host_close(host, srv1);

    let cli2, srv2, ok2 = net::open_virtual_pair(
        host, async_io::OWNER_CORO_ASYNC, core::IO_OWNER_USER_START, 21, 22,
    );
    assert(ok2);
    let c2_idx = async_io::spawn_h1_client_task(rt, host, cli2, true, 1);
    var drv2 = FragmentProbeDriver { cli_link: srv2, .. };
    let _ = async_io::step_coro_runtime_with_app(rt, host, drv2, 0, 5000000);

    let bad: const u8[:] = "GARBAGE_WIRE_DATA\r\n\r\n";
    let sb, eb = core::host_send(host, srv2, bad);
    assert(eb == core::IoError.None && sb == bad.len);
    let _ = async_io::step_coro_runtime_with_app(rt, host, drv2, 0, 6000000);
    let bad_done, bad_res = async_io::task_status(rt, c2_idx);
    assert(bad_done && bad_res == 0);
    let _ = core::host_close(host, srv2);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_h1_client_response_framing_and_interim_cap() {
    var res = http::Response { .. };
    let te_cl: const u8[:] =
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let st_te_cl, c_te_cl = async_io::parse_h1_client_response_once(te_cl, false, res);
    assert(st_te_cl == async_io::H1ClientRespStatus.Malformed && c_te_cl == 0);

    res = http::Response { .. };
    let c204_cl: const u8[:] = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
    let st_204, c_204 = async_io::parse_h1_client_response_once(c204_cl, false, res);
    assert(st_204 == async_io::H1ClientRespStatus.Malformed && c_204 == 0);

    res = http::Response { .. };
    let c304_te: const u8[:] = "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n";
    let st_304, c_304 = async_io::parse_h1_client_response_once(c304_te, false, res);
    assert(st_304 == async_io::H1ClientRespStatus.Complete && c_304 == c304_te.len);

    res = http::Response { .. };
    let ok304: const u8[:] = "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n";
    let st_ok, c_ok = async_io::parse_h1_client_response_once(ok304, false, res);
    assert(st_ok == async_io::H1ClientRespStatus.Complete && c_ok == ok304.len);

    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);
    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, async_io::OWNER_CORO_ASYNC, core::IO_OWNER_USER_START, 31, 32,
    );
    assert(ok_pair);
    let cli_idx = async_io::spawn_h1_client_task(rt, host, cli_link, true, 1);
    var srv_drv = FragmentProbeDriver { cli_link: srv_link, .. };
    let _ = async_io::step_coro_runtime_with_app(rt, host, srv_drv, 0, 1000000);

    let h100: const u8[:] = "HTTP/1.1 100 Continue\r\n\r\n";
    for i in 9 {
        let sent, serr = core::host_send(host, srv_link, h100);
        assert(serr == core::IoError.None && sent == h100.len);
        let _ = async_io::step_coro_runtime_with_app(
            rt, host, srv_drv, 0, ((2 + i) * 1000000) as u64,
        );
        let done, result = async_io::task_status(rt, cli_idx);
        if i < 8 {
            assert(!done);
        } else {
            assert(done && result == 0);
        }
    }
    let _ = core::host_close(host, srv_link);
    async_io::shutdown_coro_runtime(rt, host);
    assert_zero_async_leaks();
}

fn test_h1_client_eight_interim_then_final() {
    var host = make_standard_host();
    defer net::close_host(host);
    let rt = async_io::g_coro_runtime;
    defer async_io::shutdown_coro_runtime(rt, host);
    let cli_link, srv_link, ok_pair = net::open_virtual_pair(
        host, async_io::OWNER_CORO_ASYNC, core::IO_OWNER_USER_START, 33, 34,
    );
    assert(ok_pair);
    let cli_idx = async_io::spawn_h1_client_task(rt, host, cli_link, true, 1);
    var srv_drv = FragmentProbeDriver { cli_link: srv_link, .. };
    let _ = async_io::step_coro_runtime_with_app(rt, host, srv_drv, 0, 1000000);

    var buf: u8[..512] = [];
    for _ in 8 {
        assert(buf.try_append("HTTP/1.1 100 Continue\r\n\r\n"));
    }
    assert(buf.try_append("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    let sent, serr = core::host_send(host, srv_link, buf[..]);
    assert(serr == core::IoError.None && sent == buf.len);
    let _ = async_io::step_coro_runtime_with_app(rt, host, srv_drv, 0, 2000000);
    let done, result = async_io::task_status(rt, cli_idx);
    assert(done && result == 1);
    let _ = core::host_close(host, srv_link);
}

fn main() {
    test_task_slot_reuse_and_gen_guard();
    test_virtual_keepalive_exchange();
    test_fragmented_ingress_and_shutdown();
    test_timers_and_cooperative_cancel();
    test_loopback_tcp_keepalive();
    test_pipelined_rx_during_flush_and_yield();
    test_ready_queue_overflow_safety();
    test_writable_hard_failure_cleanup();
    test_closed_link_slot_reuse_safety();
    test_flush_survives_peer_eof_half_close();
    test_loopback_tcp_half_close_response();
    test_request_wants_close_variants();
    test_client_response_1xx_and_chunked();
    test_client_response_close_delimited_and_malformed();
    test_h1_client_response_framing_and_interim_cap();
    test_h1_client_eight_interim_then_final();
    // CHECK: coro_async_test: PASS
    print("coro_async_test: PASS\n");
}

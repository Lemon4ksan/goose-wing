// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for net/ code-scanning alerts #734-#740.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace server = wing_server;
namespace server_internal = wing_server_internal;

// CHECK: #734_OK
fn test_734_uring_send_zc_terminal_cqe() {
    assert(net_internal::is_terminal_uring_cqe(0));
    assert(!net_internal::is_terminal_uring_cqe(net_internal::URING_CQE_F_MORE));
    assert(net_internal::is_terminal_uring_cqe(net_internal::URING_CQE_F_NOTIF));
    let more_buf = net_internal::URING_CQE_F_BUFFER | net_internal::URING_CQE_F_MORE;
    let notif_buf = net_internal::URING_CQE_F_BUFFER | net_internal::URING_CQE_F_NOTIF;
    let both = net_internal::URING_CQE_F_MORE | net_internal::URING_CQE_F_NOTIF;
    assert(!net_internal::is_terminal_uring_cqe(more_buf));
    assert(net_internal::is_terminal_uring_cqe(notif_buf));
    assert(!net_internal::is_terminal_uring_cqe(both));
    print("#734_OK");
}

// CHECK: #735_OK
fn test_735_rio_slot_reset_quarantines() {
    var accel = net::ReactorAccelRuntime { mode: net::ReactorAccelMode.Rio, .. };
    accel.slot_accel[3] = true;
    accel.slot_rx_inflight[3] = true;
    accel.active_accel_slots = 1;
    let gen3 = accel.slot_gen[3];
    net::reactor_reset_accel_slot(accel, 3);
    assert(accel.slot_quarantined[3]);
    assert(accel.quarantined_slots == 1);
    assert(!accel.slot_accel[3]);
    assert(accel.active_accel_slots == 0);
    assert(accel.slot_rx_inflight[3]);
    assert(accel.slot_gen[3] == gen3);

    accel.slot_rx_inflight[3] = false;
    assert(net::reactor_finalize_quarantined_slot(accel, 3));
    assert(!accel.slot_quarantined[3]);
    assert(accel.quarantined_slots == 0);
    assert(accel.slot_gen[3] != gen3);

    accel.slot_accel[4] = true;
    accel.slot_tx_inflight[4] = true;
    accel.active_accel_slots = 1;
    let gen4 = accel.slot_gen[4];
    net::reactor_reset_accel_slot(accel, 4);
    assert(accel.slot_quarantined[4] && accel.slot_tx_inflight[4] && accel.slot_gen[4] == gen4);

    accel.slot_accel[5] = true;
    accel.active_accel_slots = 1;
    let gen5 = accel.slot_gen[5];
    net::reactor_reset_accel_slot(accel, 5);
    assert(!accel.slot_quarantined[5] && !accel.slot_accel[5] && accel.slot_gen[5] != gen5);

    var srv = server::new_http_server("127.0.0.1", 8080);
    var wk = server_internal::ReactorWorkerContext { .. };
    var table = server::SoAConnTable { .. };
    var leftover_pool = slice_pool<u8> {};
    var slot_pool = server_internal::ReactorSlotPool { .. };
    var total_served: i64 = 0;
    wk.accel.mode = net::ReactorAccelMode.Rio;
    wk.accel.slot_quarantined[2] = true;
    wk.accel.quarantined_slots = 1;
    wk.accel.slot_rx_inflight[2] = true;
    wk.accel.slot_tx_inflight[2] = true;
    wk.accel.slot_rio_tx_inflight[2] = 1;
    let q_gen = wk.accel.slot_gen[2];
    server_internal::reactor_handle_corrupt_rio_cq(
        wk, srv, table, leftover_pool, slot_pool, total_served,
    );
    assert(!wk.accel.slot_quarantined[2] && wk.accel.quarantined_slots == 0);
    assert(!wk.accel.slot_rx_inflight[2] && !wk.accel.slot_tx_inflight[2]);
    assert(wk.accel.slot_rio_tx_inflight[2] == 0 && wk.accel.slot_gen[2] != q_gen);
    print("#735_OK");
}

struct CorruptRioRecorder {
    closed_count: i32 = 0,
}

fn wing_core::on_link_event(
    drv:  CorruptRioRecorder&,
    host: net::Host&,
    ev:   const core::LinkEvent&,
) {
    let _ = host;
    if ev.kind == core::LinkEventKind.Closed {
        drv.closed_count += 1;
    }
}

// CHECK: #736_OK
fn test_736_corrupt_rio_finalizes_slots() {
    let std_cfg = net_internal::TransportDriverConfig {
        active_kind: net_internal::TransportDriverKind.Standard,
        is_probed:   true,
        ..
    };
    var host = net::new_host(std_cfg);
    defer net::close_host(host);

    let s1 = net_internal::alloc_host_slot(host, 1, 10, net_internal::LinkKind.Tcp);
    let s2 = net_internal::alloc_host_slot(host, 1, 20, net_internal::LinkKind.Tcp);
    let s3 = net_internal::alloc_host_slot(host, 1, 30, net_internal::LinkKind.Tcp);
    assert(s1 >= 0 && s2 >= 0 && s3 >= 0);
    let g1 = host.links[s1].gen;
    let g2 = host.links[s2].gen;

    host.links[s1].is_rio = true;
    host.links[s1].rx_inflight = true;
    host.links[s1].tx_inflight = true;

    host.links[s2].is_rio = true;
    host.links[s2].rx_inflight = true;
    net_internal::release_host_slot(host, s2);
    assert(host.links[s2].state == net_internal::LinkSlotState.Closing);

    host.links[s3].is_rio = false;
    host.links[s3].rx_inflight = true;
    net_internal::release_host_slot(host, s3);
    assert(host.links[s3].state == net_internal::LinkSlotState.Free);

    var drv = CorruptRioRecorder { .. };
    var a = net_internal::UnusedHostArg {};
    var b = net_internal::UnusedHostArg {};
    var count: i32 = 0;
    net_internal::close_corrupt_rio_links(host, drv, a, b, count);

    assert(drv.closed_count == 1);
    assert(host.links[s1].state == net_internal::LinkSlotState.Free && !host.links[s1].in_use);
    assert(host.links[s1].gen != g1);
    assert(host.links[s2].state == net_internal::LinkSlotState.Free && !host.links[s2].in_use);
    assert(host.links[s2].gen != g2);
    assert(host.active_links == 0);

    // Healthy RIO slot passed directly to release_host_slot still enters quarantine.
    let s4 = net_internal::alloc_host_slot(host, 1, 40, net_internal::LinkKind.Tcp);
    assert(s4 >= 0);
    host.links[s4].is_rio = true;
    host.links[s4].rx_inflight = true;
    net_internal::release_host_slot(host, s4);
    assert(host.links[s4].state == net_internal::LinkSlotState.Closing);
    host.links[s4].rx_inflight = false;
    net_internal::finalize_closing_host_slot(host, s4);
    assert(host.links[s4].state == net_internal::LinkSlotState.Free);
    print("#736_OK");
}

// CHECK: #737_OK
fn test_737_pool_skips_peek_on_synthetic_fds() {
    // 1. Live vs peer-closed tunnel wrapping Transport.Virtual (exact CodeRabbit scenario).
    var ta, tb, ok_vp1 = net::open_virtual_pipe_pair();
    assert(ok_vp1);
    let tun_fd, ok_tun = net::alloc_tunnel_fd(ta);
    assert(ok_tun);
    var c_tun = net::PooledConnection {
        transport:  net::Transport.Tcp { fd: tun_fd },
        idle_at_ns: 0,
        ..
    };
    assert(net::is_connection_healthy(c_tun, 5000000000, true) && !c_tun.closed);
    tb.close();
    assert(!net::is_connection_healthy(c_tun, 5000000000, true) && c_tun.closed);

    // 2. Live vs unread-H1 vs RST vs closed virtual pipe fd.
    let ps2, ok_p2 = net::alloc_virtual_pipe_slot();
    assert(ok_p2);
    let vp_a2 = net::virtual_pipe_to_fd(ps2, false);
    var c_virt = net::PooledConnection {
        transport:  net::Transport.Tcp { fd: vp_a2 },
        idle_at_ns: 0,
        ..
    };
    assert(net::is_connection_healthy(c_virt, 5000000000, true) && !c_virt.closed);
    assert(net::virtual_pipe_send(ps2, true, "X") == 1);
    assert(!net::is_connection_healthy(c_virt, 5000000000, true) && c_virt.closed);
    net::virtual_pipe_close(ps2, true);

    let ps3, ok_p3 = net::alloc_virtual_pipe_slot();
    assert(ok_p3);
    let vp_a3 = net::virtual_pipe_to_fd(ps3, false);
    var c_rst = net::PooledConnection {
        transport:  net::Transport.Tcp { fd: vp_a3 },
        idle_at_ns: 0,
        ..
    };
    assert(net::virtual_pipe_inject_rst(ps3, true));
    assert(!net::is_connection_healthy(c_rst, 5000000000, true) && c_rst.closed);
    net::virtual_pipe_close(ps3, true);

    // 3. Direct Transport.Virtual and PureTls-over-virtual tunnel fd.
    var va, vb, ok_v4 = net::open_virtual_pipe_pair();
    assert(ok_v4);
    var c_dv = net::PooledConnection { transport: va, idle_at_ns: 0, .. };
    assert(net::is_connection_healthy(c_dv, 5000000000, true) && !c_dv.closed);
    vb.close();
    assert(!net::is_connection_healthy(c_dv, 5000000000, true) && c_dv.closed);

    let ps5, ok_p5 = net::alloc_virtual_pipe_slot();
    assert(ok_p5);
    let vp_a5 = net::virtual_pipe_to_fd(ps5, false);
    var outer_tls: net::Transport = net::Transport.Tls {
        fd: vp_a5, record_seq_rx: 0, record_seq_tx: 0, cipher_slot: 0, cipher_gen: 0,
    };
    let tls_tun_fd, ok_tt = net::alloc_tunnel_fd(outer_tls);
    assert(ok_tt);
    assert(net::is_tunnel_fd_healthy(tls_tun_fd, true));
    // Outer TLS with unread bytes (e.g. NewSessionTicket) stays healthy until peer closes.
    assert(net::virtual_pipe_send(ps5, true, "T") == 1);
    assert(net::is_tunnel_fd_healthy(tls_tun_fd, true));
    net::virtual_pipe_close(ps5, true);
    let ps5_b_empty, ok_p5e = net::alloc_virtual_pipe_slot();
    assert(ok_p5e);
    let vp_a5e = net::virtual_pipe_to_fd(ps5_b_empty, false);
    var outer_tls_e: net::Transport = net::Transport.Tls {
        fd: vp_a5e, record_seq_rx: 0, record_seq_tx: 0, cipher_slot: 0, cipher_gen: 0,
    };
    let tls_tun_e, ok_tte = net::alloc_tunnel_fd(outer_tls_e);
    assert(ok_tte);
    net::virtual_pipe_close(ps5_b_empty, true);
    assert(!net::is_tunnel_fd_healthy(tls_tun_e, true));
    // Free test tunnel slots without invoking tls::transport_close on dummy cipher_slot 0.
    let idx1, ok_d1 = net::decode_tunnel_slot_fd(tls_tun_fd);
    if ok_d1 && idx1 >= 0 && idx1 < net::g_tunnel_slots.len {
        net::g_tunnel_slots[idx1].in_use = false;
    }
    let idx2, ok_d2 = net::decode_tunnel_slot_fd(tls_tun_e);
    if ok_d2 && idx2 >= 0 && idx2 < net::g_tunnel_slots.len {
        net::g_tunnel_slots[idx2].in_use = false;
    }
    net::free_virtual_pipe_slot(ps5);
    net::free_virtual_pipe_slot(ps5_b_empty);

    // 4. Stale/unallocated tagged descriptors are rejected and closed.
    let stale_tun = net::TUNNEL_FD_TAG | (99 << 16) | 30;
    let stale_virt = net::VIRTUAL_FD_TAG | (99 << 16) | 30;
    var c_st = net::PooledConnection { transport: net::Transport.Tcp { fd: stale_tun }, .. };
    var c_sv = net::PooledConnection { transport: net::Transport.Tcp { fd: stale_virt }, .. };
    assert(!net::is_connection_healthy(c_st, 5000000000, true) && c_st.closed);
    assert(!net::is_connection_healthy(c_sv, 5000000000, true) && c_sv.closed);

    // 5. Unread bytes below Transport.Tls / TlsBackend over virtual pipe or tunnel stay healthy.
    let ps6, ok_p6 = net::alloc_virtual_pipe_slot();
    assert(ok_p6);
    let vp_a6 = net::virtual_pipe_to_fd(ps6, false);
    assert(net::virtual_pipe_send(ps6, true, "R") == 1);
    var c_tls_vp = net::PooledConnection {
        transport: net::Transport.Tls {
            fd: vp_a6, record_seq_rx: 0, record_seq_tx: 0, cipher_slot: 0, cipher_gen: 0,
        },
        protocol:   net::NegotiatedProtocol.Http11,
        idle_at_ns: 0,
        ..
    };
    assert(net::is_connection_healthy(c_tls_vp, 5000000000, true) && !c_tls_vp.closed);
    var c_tb_vp = net::PooledConnection {
        transport:  net::Transport.TlsBackend { fd: vp_a6, endpoint_slot: 0 },
        protocol:   net::NegotiatedProtocol.Http11,
        idle_at_ns: 0,
        ..
    };
    assert(net::is_connection_healthy(c_tb_vp, 5000000000, true) && !c_tb_vp.closed);
    net::free_virtual_pipe_slot(ps6);

    var ta7, tb7, ok_vp7 = net::open_virtual_pipe_pair();
    assert(ok_vp7);
    let tun7, ok_tun7 = net::alloc_tunnel_fd(ta7);
    assert(ok_tun7);
    assert(tb7.send("R") == 1);
    var c_tls_tun7 = net::PooledConnection {
        transport: net::Transport.Tls {
            fd: tun7, record_seq_rx: 0, record_seq_tx: 0, cipher_slot: 0, cipher_gen: 0,
        },
        protocol:   net::NegotiatedProtocol.Http11,
        idle_at_ns: 0,
        ..
    };
    assert(net::is_connection_healthy(c_tls_tun7, 5000000000, true) && !c_tls_tun7.closed);
    net::tunnel_fd_close(tun7);
    tb7.close();
    print("#737_OK");
}

fn rewrite_ipv4_frag_and_checksum(frame: u8[:], flags_frag: u16) {
    let l3 = net_internal::ETH_HDR_LEN;
    frame[l3 + 6] = (flags_frag >> 8) as u8;
    frame[l3 + 7] = (flags_frag & 0xFF) as u8;
    frame[l3 + 10] = 0;
    frame[l3 + 11] = 0;
    let csum = net_internal::fold_internet_checksum(
        net_internal::sum_be16_slice(0, frame[l3..l3 + net_internal::IPV4_MIN_HDR_LEN]),
    );
    frame[l3 + 10] = (csum >> 8) as u8;
    frame[l3 + 11] = (csum & 0xFF) as u8;
}

// CHECK: #738_OK
fn test_738_icmp_rejects_ipv4_fragments() {
    let src_ep = net_internal::L2UdpEndpoint {
        mac:     [0x02, 0, 0, 0, 0, 1],
        ip:      [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        is_ipv6: false,
        port:    0,
    };
    let dst_ep = net_internal::L2UdpEndpoint {
        mac:     [0x02, 0, 0, 0, 0, 2],
        ip:      [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        is_ipv6: false,
        port:    0,
    };
    let icmp_pkt = net_internal::L2IcmpPacket {
        icmp_type:  8,
        icmp_code:  0,
        identifier: 42,
        sequence:   7,
        ..
    };
    var wire: u8[..2048] = [];
    assert(net_internal::encode_l2_icmp_frame(src_ep, dst_ep, icmp_pkt, "ping", 2, wire));
    let _, ok_df = net_internal::decode_l2_icmp_frame(wire[..]);
    assert(ok_df);

    rewrite_ipv4_frag_and_checksum(wire[..], 0x2000);
    let _, ok_mf = net_internal::decode_l2_icmp_frame(wire[..]);
    assert(!ok_mf);

    rewrite_ipv4_frag_and_checksum(wire[..], 0x0001);
    let _, ok_off = net_internal::decode_l2_icmp_frame(wire[..]);
    assert(!ok_off);

    rewrite_ipv4_frag_and_checksum(wire[..], 0x0000);
    let _, ok_plain = net_internal::decode_l2_icmp_frame(wire[..]);
    assert(ok_plain);
    print("#738_OK");
}

// CHECK: #739_OK
fn test_739_rio_drain_or_wait_locked_paths() {
    let saved = net_internal::g_rio_hs;
    defer { net_internal::g_rio_hs = saved; };

    net_internal::g_rio_hs = net_internal::RioHsCtx { .. };
    let has_rio = net_internal::detect_target_platform() == net_internal::TargetPlatform.Windows &&
        net_internal::native_rio_available() == 1;
    let cq: u64 = if has_rio { net_internal::native_rio_create_cq(16) } else { 99999 };
    assert(cq != 0);
    defer if has_rio { net_internal::native_rio_close_cq(cq); };

    let item = net_internal::RioDeferredItem {
        cq_id: cq,
        res:   net_internal::RioResult { socket_context: 77, request_context: 1, .. },
    };
    assert(net_internal::g_rio_hs.def_rx.try_push(item));
    var out: net_internal::RioResult[..64] = [];
    let n1 = net_internal::rio_drain_or_wait_completions(cq, out, 0);
    assert(n1 == 1 && out.len == 1 && net_internal::g_rio_hs.def_rx.len == 0);

    net_internal::g_rio_hs.slab_quarantined = true;
    net_internal::g_rio_hs.rx_inflight = true;
    net_internal::g_rio_hs.quarantined_rx_cq = cq;
    net_internal::g_rio_hs.quarantined_sock_ctx = 77;
    assert(net_internal::g_rio_hs.def_rx.try_push(item));
    // Retired item leaves out empty so rio_drain_or_wait_completions falls through to dequeue.
    let n2 = net_internal::rio_drain_or_wait_completions(cq, out, 0);
    assert(n2 == 0 && out.len == 0 && net_internal::g_rio_hs.def_rx.len == 0);
    assert(!net_internal::g_rio_hs.rx_inflight && !net_internal::g_rio_hs.slab_quarantined);
    assert(!net_internal::g_rio_hs.corrupt);
    assert(net_internal::rio_drain_or_wait_completions(0, out, 0) == 0);
    print("#739_OK");
}

var g_full_requeued: bool = false;
var g_full_saw_1000: bool = false;

fn full_queue_cb(tag: u64, _udata: u64, _tid: u32, el: net::EventLoop&) {
    if tag == 1 {
        g_full_requeued = net::defer_task(el, 1000, 0, 2);
    } else if tag == 1000 {
        g_full_saw_1000 = true;
    }
}

var g_reent_inner_ran: u32  = 0;
var g_reent_saw_20:    bool = false;

fn reentrant_inner_cb(tag: u64, _udata: u64, _tid: u32, el: net::EventLoop&) {
    if tag == 10 {
        assert(net::defer_task(el, 20, 0, 3));
    } else if tag == 20 {
        g_reent_saw_20 = true;
    }
}

fn reentrant_outer_cb(tag: u64, _udata: u64, _tid: u32, el: net::EventLoop&) {
    if tag == 1 {
        assert(net::defer_task(el, 10, 0, 2));
        g_reent_inner_ran = net::drain_deferred_tasks(el, reentrant_inner_cb);
    }
}

// CHECK: #740_OK
fn test_740_deferred_task_snapshot_and_reentrancy() {
    let std_cfg = net_internal::TransportDriverConfig {
        active_kind: net_internal::TransportDriverKind.Standard,
        is_probed:   true,
        ..
    };
    var el1 = net::new_event_loop(std_cfg);
    defer net::close_event_loop(el1);
    for i in 64 {
        assert(net::defer_task(el1, (i + 1) as u64, 0, 1));
    }
    assert(!net::defer_task(el1, 999, 0, 1));
    let ran1 = net::drain_deferred_tasks(el1, full_queue_cb);
    assert(ran1 == 64 && g_full_requeued && el1.deferred_count == 1 && !g_full_saw_1000);
    let ran2 = net::drain_deferred_tasks(el1, full_queue_cb);
    assert(ran2 == 1 && g_full_saw_1000 && el1.deferred_count == 0);

    var el2 = net::new_event_loop(std_cfg);
    defer net::close_event_loop(el2);
    assert(net::defer_task(el2, 1, 0, 1));
    assert(net::defer_task(el2, 2, 0, 1));
    let outer_ran = net::drain_deferred_tasks(el2, reentrant_outer_cb);
    assert(outer_ran == 2 && g_reent_inner_ran == 1 && el2.deferred_count == 1 && !g_reent_saw_20);
    let final_ran = net::drain_deferred_tasks(el2, reentrant_inner_cb);
    assert(final_ran == 1 && g_reent_saw_20 && el2.deferred_count == 0);
    print("#740_OK");
}

fn main() {
    test_734_uring_send_zc_terminal_cqe();
    test_735_rio_slot_reset_quarantines();
    test_736_corrupt_rio_finalizes_slots();
    test_737_pool_skips_peek_on_synthetic_fds();
    test_738_icmp_rejects_ipv4_fragments();
    test_739_rio_drain_or_wait_locked_paths();
    test_740_deferred_task_snapshot_and_reentrancy();
}

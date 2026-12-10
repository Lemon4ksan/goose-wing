// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal OS/NIC accelerated datapaths: Windows RIO, Linux io_uring, HTTP/3 UDP/QUIC, and AF_XDP/DPDK L2.
namespace wing_server_internal;

import std;
import slice_pool;
import core;
import rfc.http;
import rfc.h3_quic;
import http.headers;
import http.request;
import http.response;
import net.tcp;
import net.udp;
import net.transport;
import net.poller;
import net.accel;
import net.io_host;
import net.driver;
import tls.session;
import tls.handshake;
import tls.backend;
import tls.server_handshake;
import quic.packet;
import quic.frames;
import quic.connection;
import http3.types;
import http3.framing;
import http3.connection;
import wire.pipeline;
import .router;
import .router_internal;
import .router_l0_internal;
import .pool;
import .pipeline;
import .pipeline_internal;
import .h1_codec;
import .h1_codec_internal;
import .h1_serialize_internal;
import .h2_mux_types_internal;
import .h2_mux_frames_internal;
import .h2_mux_streams_internal;
import .soa_timer;
import .internal;
import .cork;
import .sni;
import .server;
import .server_h1_internal;
import .server_fast_l0_internal;
import .server_transport_internal;
import .reactor;
import .async_reactor;
import .reactor_conn_internal;
import .reactor_io_internal;

namespace core = wing_core;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;

var g_uring_tx_rem_len: i64[2048] = [0; 2048];
var g_uring_tx_gen:     u16[2048] = [0; 2048];

inline fn reactor_finalize_quarantined(slot_pool: ReactorSlotPool&, slot: i64) {
    if net::reactor_finalize_quarantined_slot(server::g_reactor_accel, slot) {
        free_reactor_conn_slot(slot_pool, slot);
    }
}

fn reactor_dispatch_single_rio_result<Stage>(
    server:        server::HttpServer&,
    res:           const net_internal::RioResult&,
    tls_config:    const tls::ServerHandshakeConfig&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let slot, ok_tok, is_quarantined = net::reactor_accel_match_any_token(
        server::g_reactor_accel, res.socket_context,
    );
    guard ok_tok && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return; }
    let epfd = server::g_reactor_accel.epfd;

    if res.request_context == net::REACTOR_REQ_TX_TAG {
        server::g_reactor_accel.slot_tx_inflight[slot] = false;
        if is_quarantined {
            reactor_finalize_quarantined(slot_pool, slot);
            return;
        }
        guard is_active_slot(table, slot) else { return; }
        if slot < table.tx_stall_deadlines_ms.len {
            table.tx_stall_deadlines_ms[slot] = 0;
        }
        if res.status != 0 || server::g_reactor_accel.slot_close_after_tx[slot] {
            reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        return;
    }
    guard res.request_context == net::REACTOR_REQ_RX_TAG else { return; }
    server::g_reactor_accel.slot_rx_inflight[slot] = false;
    if is_quarantined {
        reactor_finalize_quarantined(slot_pool, slot);
        return;
    }
    guard is_active_slot(table, slot) else { return; }
    if res.status != 0 || res.bytes_transferred == 0 {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }

    let rx_len = min(res.bytes_transferred as i64, net::REACTOR_ACCEL_BUF_SIZE);
    let rx_off = slot << 13;
    let rx_end = rx_off + rx_len;
    guard rx_off >= 0 && rx_len >= 0 && rx_end <= server::g_reactor_accel.slab.len else { return; }
    reactor_handle_completed_rx(
        server, epfd, table, leftover_pool, slot, server::g_reactor_accel.slab[rx_off..rx_end],
        tls_config, slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
    );
    if is_active_slot(table, slot) && !server::g_reactor_accel.slot_close_after_tx[slot] {
        if !net::reactor_post_rio_slot_rx(server::g_reactor_accel, slot) {
            reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
    }
}

fn reactor_accept_rio_tls_fd(
    server:        server::HttpServer&,
    client_fd:     i64,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    total_served:  i64&,
) {
    if server.tcp_user_timeout_ms > 0 {
        let _ = net::tcp_set_user_timeout(client_fd, server.tcp_user_timeout_ms);
    }
    let _ = net::tcp_set_nonblocking(client_fd, true);
    let slot = reactor_alloc_or_evict_slot(
        server.pipeline, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served,
    );
    guard slot >= 0 && slot < net::REACTOR_RIO_SLOTS else {
        if slot >= 0 {
            free_reactor_conn_slot(slot_pool, slot);
        }
        net::tcp_close(client_fd);
        total_served += 1;
        return;
    }
    reactor_init_slot_record(
        table, leftover_pool, client_fd, slot, timer_wheel, resolve_reactor_header_sec(server),
    );
    net::ensure_reactor_accel_slab(server::g_reactor_accel);
    let tok = net::reactor_accel_slot_token(server::g_reactor_accel, slot);
    let rq = net_internal::native_rio_create_rq_ctx(
        client_fd, 16, 16, server::g_reactor_accel.rio_cq, server::g_reactor_accel.rio_tx_cq, tok,
    );
    guard rq != 0 else {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    server::g_reactor_accel.slot_rio_rq[slot] = rq;
    server::g_reactor_accel.slot_accel[slot] = true;
    server::g_reactor_accel.active_accel_slots += 1;

    var hs_idx: i16 = REACTOR_TLS_HS_WAIT_SNI;
    if server::sni_registry_count(server.sni_registry) == 0 {
        hs_idx = reactor_alloc_hs_from_cfg(tls_config);
        guard hs_idx >= 0 else {
            reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
    }
    if slot < table.tls_hs_map.len {
        table.tls_hs_map[slot] = hs_idx;
    }
    let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
    arm_slot_phase_deadline(table, slot, now_ms, server.tls_handshake_timeout_ms);
    if !net::reactor_post_rio_slot_rx(server::g_reactor_accel, slot) {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

fn reactor_poll_rio_listener(
    server:        server::HttpServer&,
    draining:      bool,
    tls_config:    const tls::ServerHandshakeConfig&,
    is_tls:        bool,
    timeout_ms:    i32,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    total_served:  i64&,
) {
    let lfd = server::g_reactor_accel.rio_listener_fd;
    guard !draining && lfd > 0 else { return; }
    let initial_wait_ms = if server::g_reactor_accel.active_accel_slots == 0 && timeout_ms > 0 {
        min(timeout_ms, 5)
    } else {
        0
    };
    let epfd = server::g_reactor_accel.epfd;
    for attempt in 16 {
        let wait_ms = if attempt == 0 { initial_wait_ms } else { 0 };
        let cfd = net_internal::native_rio_poll_accept(lfd, wait_ms);
        if cfd <= 0 { break; }
        if is_tls {
            reactor_accept_rio_tls_fd(
                server, cfd, epfd, table, leftover_pool, slot_pool, timer_wheel,
                tls_config, total_served,
            );
        } else {
            reactor_accept_plain_fd(server, cfd, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served);
        }
    }
}

fn reactor_flush_rio_tx_closes(
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    let epfd = server::g_reactor_accel.epfd;
    for i in server::g_reactor_accel.rio_tx_close_queue.len {
        guard i < server::g_reactor_accel.rio_tx_close_queue.len else { break; }
        let s = server::g_reactor_accel.rio_tx_close_queue[i];
        if is_active_slot(table, s) {
            reactor_close_and_inc(server, epfd, table, leftover_pool, s, slot_pool, total_served);
        }
    }
    server::g_reactor_accel.rio_tx_close_queue.clear();
}

fn reactor_release_finished_rio_quarantine(slot_pool: ReactorSlotPool&) {
    for q in net::REACTOR_RIO_SLOTS {
        if server::g_reactor_accel.slot_quarantined[q] &&
            net::reactor_finalize_quarantined_slot(server::g_reactor_accel, q) {
            free_reactor_conn_slot(slot_pool, q);
        }
    }
}

fn reactor_handle_corrupt_rio_cq(
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    let epfd = server::g_reactor_accel.epfd;
    for s in net::REACTOR_RIO_SLOTS {
        if is_active_slot(table, s) && server::g_reactor_accel.slot_rio_rq[s] != 0 {
            server::g_reactor_accel.slot_rx_inflight[s] = false;
            server::g_reactor_accel.slot_tx_inflight[s] = false;
            reactor_close_and_inc(server, epfd, table, leftover_pool, s, slot_pool, total_served);
        } else if server::g_reactor_accel.slot_quarantined[s] {
            net::reactor_reset_accel_slot(server::g_reactor_accel, s);
            free_reactor_conn_slot(slot_pool, s);
        }
    }
    if server::g_reactor_accel.rio_buf_id != 0 {
        net_internal::native_rio_deregister_buffer(server::g_reactor_accel.rio_buf_id);
        server::g_reactor_accel.rio_buf_id = 0;
    }
    if server::g_reactor_accel.rio_cq != 0 {
        net_internal::native_rio_close_cq(server::g_reactor_accel.rio_cq);
        server::g_reactor_accel.rio_cq = 0;
    }
    if server::g_reactor_accel.rio_tx_cq != 0 {
        net_internal::native_rio_close_cq(server::g_reactor_accel.rio_tx_cq);
        server::g_reactor_accel.rio_tx_cq = 0;
    }
}

inline fn reactor_has_quarantined_rio_slot() -> bool {
    for q in net::REACTOR_RIO_SLOTS {
        if server::g_reactor_accel.slot_quarantined[q] {
            return true;
        }
    }
    return false;
}

fn reactor_step_rio_completions<Stage>(
    server:        server::HttpServer&,
    draining:      bool,
    tls_config:    const tls::ServerHandshakeConfig&,
    is_tls:        bool,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    timeout_ms:    i32,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) -> u32 {
    guard server::g_reactor_accel.mode == net::ReactorAccelMode.Rio &&
        server::g_reactor_accel.rio_cq != 0 else {
        return 0;
    }
    reactor_poll_rio_listener(
        server, draining, tls_config, is_tls, timeout_ms,
        table, leftover_pool, slot_pool, timer_wheel, total_served,
    );
    guard server::g_reactor_accel.active_accel_slots > 0 || reactor_has_quarantined_rio_slot() else {
        return 0;
    }
    let tx_n = net::reactor_drain_rio_tx_cq(server::g_reactor_accel);
    reactor_flush_rio_tx_closes(server, table, leftover_pool, slot_pool, total_served);
    reactor_release_finished_rio_quarantine(slot_pool);
    if tx_n < 0 {
        reactor_handle_corrupt_rio_cq(server, table, leftover_pool, slot_pool, total_served);
        return 0;
    }
    var rio_results: net_internal::RioResult[..64] = [];
    var n = net_internal::rio_drain_completions(server::g_reactor_accel.rio_cq, rio_results);
    if n == 0 && tx_n == 0 && timeout_ms > 0 && server::g_reactor_accel.active_accel_slots > 0 {
        let wait_rc = net_internal::rio_wait_cq(server::g_reactor_accel.rio_cq, min(timeout_ms, 5));
        if wait_rc < 0 {
            n = -1;
        } else {
            n = net_internal::rio_drain_completions(server::g_reactor_accel.rio_cq, rio_results);
        }
    }
    if n < 0 {
        reactor_handle_corrupt_rio_cq(server, table, leftover_pool, slot_pool, total_served);
        return 0;
    }
    for &res in rio_results {
        reactor_dispatch_single_rio_result(
            server, res, tls_config, table, leftover_pool, slot_pool,
            timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
    if net::reactor_drain_rio_tx_cq(server::g_reactor_accel) < 0 {
        reactor_handle_corrupt_rio_cq(server, table, leftover_pool, slot_pool, total_served);
        return n as u32;
    }
    reactor_flush_rio_tx_closes(server, table, leftover_pool, slot_pool, total_served);
    reactor_release_finished_rio_quarantine(slot_pool);
    return n as u32;
}

inline fn reactor_dispatch_uring_tls_recv_cqe<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    has_buf:       bool,
    bid:           u16,
    cqe_res:       i32,
    tls_config:    const tls::ServerHandshakeConfig&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let rx_tmp .= reactor_tls_rx_scratch();
    var copied: i64 = 0;
    if has_buf {
        copied = net_internal::uring_read_pbuf(server::g_reactor_accel.uring_pbuf, bid, cqe_res, rx_tmp[..]);
        net_internal::uring_recycle_pbuf(server::g_reactor_accel.uring_pbuf, bid);
    }
    if copied > 0 {
        let rx_n = min(copied, rx_tmp.len);
        reactor_handle_completed_rx(
            server, epfd, table, leftover_pool, slot, rx_tmp[..rx_n],
            tls_config, slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
}

inline fn reactor_dispatch_uring_plain_recv_cqe<Stage>(
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    has_buf:       bool,
    bid:           u16,
    cqe_res:       i32,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    guard slot >= 0 && slot < table.fds.len && table.fds[slot] > 0 else {
        if has_buf {
            net_internal::uring_recycle_pbuf(server::g_reactor_accel.uring_pbuf, bid);
        }
        return;
    }
    let conn = table.fds[slot];
    if server.pipeline.enable_slowloris_timer {
        let phase_sec = resolve_slot_phase_timeout_sec(server, table, slot);
        table.soa_table_touch(slot, core::tick_timer_arm(timer_wheel, phase_sec));
    }
    chunk.len = 0;
    reactor_load_leftover(table, leftover_pool, slot, chunk);
    if has_buf {
        let start = chunk.len;
        guard start >= 0 && start < REACTOR_INGRESS_CAP && REACTOR_INGRESS_CAP <= chunk.bytes.len else {
            net_internal::uring_recycle_pbuf(server::g_reactor_accel.uring_pbuf, bid);
            reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        let copied: i64 = net_internal::uring_read_pbuf(
            server::g_reactor_accel.uring_pbuf, bid, cqe_res, chunk.bytes[start..REACTOR_INGRESS_CAP],
        );
        net_internal::uring_recycle_pbuf(server::g_reactor_accel.uring_pbuf, bid);
        if copied > 0 {
            chunk.len = min(start + copied, REACTOR_INGRESS_CAP);
        }
    }
    if chunk.len > 0 {
        reactor_process_slot_plaintext(
            server, epfd, table, leftover_pool, slot, conn, slot_pool, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
}

fn reactor_dispatch_uring_recv_cqe<Stage>(
    server:        server::HttpServer&,
    cqe:           const net_internal::UringCqe&,
    tls_config:    const tls::ServerHandshakeConfig&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let has_buf = (cqe.flags & net_internal::URING_CQE_F_BUFFER) != 0;
    let bid = ((cqe.flags >> 16) & 0xFFFF) as u16;
    var pbuf_pending = has_buf;
    defer if pbuf_pending {
        net_internal::uring_recycle_pbuf(server::g_reactor_accel.uring_pbuf, bid);
    };
    let slot, ok_tok, is_quarantined = net::reactor_accel_match_any_token(
        server::g_reactor_accel, cqe.user_data,
    );
    guard ok_tok && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return; }
    if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 {
        server::g_reactor_accel.slot_rx_armed[slot] = false;
        server::g_reactor_accel.slot_rx_canceling[slot] = false;
    }
    if is_quarantined {
        reactor_finalize_quarantined(slot_pool, slot);
        return;
    }
    guard is_active_slot(table, slot) else { return; }
    let epfd = server::g_reactor_accel.epfd;
    if cqe.res == net_internal::URING_ERR_ENOBUFS || cqe.res == net_internal::URING_ERR_ECANCELED {
        if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 &&
            !server::g_reactor_accel.slot_close_after_tx[slot] && slot < table.fds.len {
            net::reactor_arm_uring_slot_rx(server::g_reactor_accel, slot, table.fds[slot]);
        }
        return;
    }
    if cqe.res <= 0 {
        reactor_request_slot_close(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }

    pbuf_pending = false;
    let is_tls_hs = slot < table.tls_hs_map.len && table.tls_hs_map[slot] != -1;
    let is_tls = slot < table.has_tls.len && slot < table.tls_slots.len &&
        table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF;
    if is_tls || is_tls_hs {
        reactor_dispatch_uring_tls_recv_cqe(
            server, epfd, table, leftover_pool, slot, has_buf, bid, cqe.res,
            tls_config, slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    } else {
        reactor_dispatch_uring_plain_recv_cqe(
            server, epfd, table, leftover_pool, slot, has_buf, bid, cqe.res,
            slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    }

    if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 && is_active_slot(table, slot) &&
        !server::g_reactor_accel.slot_close_after_tx[slot] && slot < table.fds.len {
        net::reactor_arm_uring_slot_rx(server::g_reactor_accel, slot, table.fds[slot]);
    }
}

fn reactor_dispatch_uring_accept_cqe(
    server:        server::HttpServer&,
    listener_fd:   i64,
    draining:      bool,
    tls_config:    const tls::ServerHandshakeConfig&,
    is_tls:        bool,
    cqe:           const net_internal::UringCqe&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    total_served:  i64&,
) {
    let epfd = server::g_reactor_accel.epfd;
    if cqe.res > 0 {
        let cfd = cqe.res as i64;
        net::tcp_set_nonblocking(cfd, true);
        let _ = net::tcp_set_nodelay(cfd, true);
        let _ = net::tcp_set_quickack(cfd, true);
        if server.tcp_user_timeout_ms > 0 {
            let _ = net::tcp_set_user_timeout(cfd, server.tcp_user_timeout_ms);
        }
        if is_tls {
            reactor_accept_single_tls_fd(
                server, cfd, epfd, table, leftover_pool, slot_pool, timer_wheel, tls_config, total_served,
            );
        } else {
            reactor_accept_plain_fd(server, cfd, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served);
        }
    }
    if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 && !draining && listener_fd > 0 {
        net::reactor_arm_uring_accept(server::g_reactor_accel, listener_fd);
    }
}

// Shifts unsent io_uring TX slab bytes to `base_off` and re-queues `URING_OP_SEND` for a partial CQE.
fn requeue_uring_short_tx(
    accel: net::ReactorAccelRuntime&,
    table: server::SoAConnTable&,
    slot:  i64,
    sent:  i64,
) -> bool {
    guard slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS
        && slot < g_uring_tx_rem_len.len && slot < table.fds.len else {
        return false;
    }
    let bid = accel.slot_tx_buf_id[slot];
    guard bid >= 0 else { return false; }
    let base_off, buf_cap = net::uring_tx_buf_span(bid);
    let total_rem = g_uring_tx_rem_len[slot];
    let left_len = core::sub_sat_i64(total_rem, sent);
    guard buf_cap > 0 && sent > 0 && total_rem <= buf_cap && left_len > 0 else { return false; }
    let src_off = core::add_sat_i64(base_off, sent);
    let src_end = core::add_sat_i64(base_off, total_rem);
    let dst_end = core::add_sat_i64(base_off, left_len);
    guard base_off >= 0 && base_off <= dst_end && dst_end <= accel.slab.len
        && src_off >= base_off && src_off <= src_end && src_end <= accel.slab.len else {
        return false;
    }
    let dst = accel.slab[base_off..dst_end];
    let src = accel.slab[src_off..src_end];
    let n = min(dst.len, src.len);
    for i in n {
        dst[i] = src[i];
    }
    var sqe = net_internal::UringSqe { .. };
    let tok = net::reactor_accel_slot_token(accel, slot);
    net_internal::uring_prep_send_slice(
        sqe, table.fds[slot] as i32, accel.slab[base_off..dst_end], net::REACTOR_URING_TAG_SEND | tok,
    );
    var queued = net::reactor_queue_uring_sqe(accel, sqe);
    if !queued {
        let _ = net::reactor_flush_uring_sqes(accel);
        queued = net::reactor_queue_uring_sqe(accel, sqe);
    }
    guard queued else { return false; }
    accel.slot_tx_buf_id[slot] = bid;
    accel.slot_tx_inflight[slot] = true;
    g_uring_tx_rem_len[slot] = left_len;
    return true;
}

fn try_handle_uring_short_tx_cqe(
    server:        server::HttpServer&,
    cqe:           const net_internal::UringCqe&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    slot:          i64,
    total_served:  i64&,
) -> bool {
    guard is_active_slot(table, slot) && cqe.res > 0
        && !server::g_reactor_accel.slot_tx_notif_pending[slot] else {
        return false;
    }
    let sent = cqe.res as i64;
    guard g_uring_tx_gen[slot] != 0
        && g_uring_tx_gen[slot] == server::g_reactor_accel.slot_gen[slot]
        && sent < g_uring_tx_rem_len[slot] else {
        return false;
    }
    if requeue_uring_short_tx(server::g_reactor_accel, table, slot, sent) {
        return true;
    }
    g_uring_tx_rem_len[slot] = 0;
    g_uring_tx_gen[slot] = 0;
    server::g_reactor_accel.slot_tx_inflight[slot] = false;
    net::release_uring_tx_buf(server::g_reactor_accel, slot);
    reactor_close_and_inc(
        server, server::g_reactor_accel.epfd, table, leftover_pool, slot, slot_pool, total_served,
    );
    return true;
}

fn finish_uring_send_cqe_slot(
    server:        server::HttpServer&,
    cqe_res:       i32,
    is_notif:      bool,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    slot:          i64,
    total_served:  i64&,
) {
    guard is_active_slot(table, slot) else { return; }
    if is_notif {
        if server::g_reactor_accel.slot_close_after_tx[slot] &&
            !server::g_reactor_accel.slot_tx_inflight[slot] {
            reactor_close_and_inc(
                server, server::g_reactor_accel.epfd, table, leftover_pool, slot, slot_pool, total_served,
            );
        }
        return;
    }
    if (cqe_res <= 0 || server::g_reactor_accel.slot_close_after_tx[slot]) &&
        !server::g_reactor_accel.slot_tx_notif_pending[slot] {
        reactor_close_and_inc(
            server, server::g_reactor_accel.epfd, table, leftover_pool, slot, slot_pool, total_served,
        );
    }
}

fn reactor_dispatch_uring_send_cqe(
    server:        server::HttpServer&,
    cqe:           const net_internal::UringCqe&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    let slot, ok_tok, is_quarantined = net::reactor_accel_match_any_token(
        server::g_reactor_accel, cqe.user_data,
    );
    guard ok_tok && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return; }
    let is_notif = (cqe.flags & net_internal::URING_CQE_F_NOTIF) != 0;
    let has_more = (cqe.flags & net_internal::URING_CQE_F_MORE) != 0;
    if !is_notif && !has_more && !is_quarantined && try_handle_uring_short_tx_cqe(
        server, cqe, table, leftover_pool, slot_pool, slot, total_served,
    ) {
        return;
    }
    if is_notif {
        server::g_reactor_accel.slot_tx_notif_pending[slot] = false;
    } else {
        server::g_reactor_accel.slot_tx_inflight[slot] = false;
        if has_more {
            server::g_reactor_accel.slot_tx_notif_pending[slot] = true;
        }
    }
    if !server::g_reactor_accel.slot_tx_inflight[slot] &&
        !server::g_reactor_accel.slot_tx_notif_pending[slot] {
        g_uring_tx_rem_len[slot] = 0;
        g_uring_tx_gen[slot] = 0;
        net::release_uring_tx_buf(server::g_reactor_accel, slot);
        if slot < table.tx_stall_deadlines_ms.len {
            table.tx_stall_deadlines_ms[slot] = 0;
        }
    }
    if is_quarantined {
        reactor_finalize_quarantined(slot_pool, slot);
        return;
    }
    finish_uring_send_cqe_slot(
        server, cqe.res, is_notif, table, leftover_pool, slot_pool, slot, total_served,
    );
}

fn reactor_dispatch_uring_poll_cqe<Stage>(
    server:        server::HttpServer&,
    cqe:           const net_internal::UringCqe&,
    tls_config:    const tls::ServerHandshakeConfig&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let slot, ok_tok, is_quarantined = net::reactor_accel_match_any_token(
        server::g_reactor_accel, cqe.user_data,
    );
    guard ok_tok && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return; }
    if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 {
        server::g_reactor_accel.slot_rx_armed[slot] = false;
        server::g_reactor_accel.slot_rx_canceling[slot] = false;
    }
    if is_quarantined {
        reactor_finalize_quarantined(slot_pool, slot);
        return;
    }
    guard is_active_slot(table, slot) else { return; }
    let epfd = server::g_reactor_accel.epfd;
    if cqe.res == net_internal::URING_ERR_ECANCELED {
        return;
    }
    if cqe.res < 0 {
        reactor_close_and_inc(server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    reactor_handle_ingress(
        server, epfd, table, leftover_pool, slot, slot_pool,
        timer_wheel, tls_config, now_ns, chunk, cork_wire, total_served, stage,
    );
    if is_active_slot(table, slot) && !server::g_reactor_accel.slot_close_after_tx[slot] && slot < table.fds.len {
        net::reactor_arm_uring_slot_rx(server::g_reactor_accel, slot, table.fds[slot]);
    }
}

fn reactor_dispatch_single_uring_cqe<Stage>(
    server:        server::HttpServer&,
    listener_fd:   i64,
    draining:      bool,
    tls_config:    const tls::ServerHandshakeConfig&,
    is_tls:        bool,
    cqe:           const net_internal::UringCqe&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let kind = cqe.user_data & net::REACTOR_URING_TAG_KIND_MASK;
    if kind == net::REACTOR_URING_TAG_ACCEPT {
        reactor_dispatch_uring_accept_cqe(
            server, listener_fd, draining, tls_config, is_tls, cqe,
            table, leftover_pool, slot_pool, timer_wheel, total_served,
        );
    } else if kind == net::REACTOR_URING_TAG_SEND {
        reactor_dispatch_uring_send_cqe(server, cqe, table, leftover_pool, slot_pool, total_served);
    } else if kind == net::REACTOR_URING_TAG_POLL {
        reactor_dispatch_uring_poll_cqe(
            server, cqe, tls_config, table, leftover_pool, slot_pool,
            timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    } else if kind == net::REACTOR_URING_TAG_EPOLL {
        server::g_reactor_accel.uring_epoll_armed = false;
    } else if kind == net::REACTOR_URING_TAG_RECV {
        reactor_dispatch_uring_recv_cqe(
            server, cqe, tls_config, table, leftover_pool, slot_pool,
            timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
}

fn reactor_step_uring_completions<Stage>(
    server:        server::HttpServer&,
    listener_fd:   i64,
    draining:      bool,
    tls_config:    const tls::ServerHandshakeConfig&,
    is_tls:        bool,
    timeout_ms:    i32,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) -> i32 {
    guard server::g_reactor_accel.mode == net::ReactorAccelMode.IoUring &&
        server::g_reactor_accel.uring_fd >= 0 else {
        return 0;
    }
    net::reactor_arm_uring_epoll_poll(server::g_reactor_accel);
    let _ = net::reactor_stage_uring_sqes(server::g_reactor_accel);
    var cqes: net_internal::UringCqe[256] = [net_internal::UringCqe { .. }; 256];
    let min_c: u32 = if timeout_ms > 0 { 1 } else { 0 };
    let timeout_ns = net_internal::timeout_ms_to_ns(timeout_ms);
    let n = net_internal::uring_wait_cqes(server::g_reactor_accel.uring_fd, cqes[..], min_c, timeout_ns);
    guard n > 0 else { return 0; }
    let n64: i64 = n;
    let limit = min(n64, cqes.len);
    for pass in 2 {
        for i in limit {
            let kind = cqes[i].user_data & net::REACTOR_URING_TAG_KIND_MASK;
            let is_prio = kind == net::REACTOR_URING_TAG_SEND || kind == net::REACTOR_URING_TAG_EPOLL;
            guard (pass == 0) == is_prio else { continue; }
            reactor_dispatch_single_uring_cqe(
                server, listener_fd, draining, tls_config, is_tls, cqes[i], table,
                leftover_pool, slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
            );
        }
    }
    if server::g_reactor_accel.epfd_registered_count > 0 && server::g_reactor_accel.uring_sqe_batch.len > 0 {
        let _ = net::reactor_flush_uring_sqes(server::g_reactor_accel);
    }
    return n;
}

inline fn reset_h3_stream_slot(conn: http3::Connection&, stream_id: u64) {
    for &st in conn.streams {
        if st.stream_id == stream_id {
            st = http3::StreamEntry { stream_id: stream_id, .. };
        }
    }
}

inline fn format_ipv4_octets<B>(a: u64, b: u64, c: u64, d: u64, out: B&) {
    core::format_u64_dec(a, out);
    let _ = out.try_push('.');
    core::format_u64_dec(b, out);
    let _ = out.try_push('.');
    core::format_u64_dec(c, out);
    let _ = out.try_push('.');
    core::format_u64_dec(d, out);
}

inline fn dispatch_h3_udp_datagram(
    server:    server::HttpServer&,
    udp_fd:    i64,
    h3_conn:   http3::Connection&,
    served:    i64,
    peer_ip4:  u32,
    peer_port: u16,
    rx_slice:  const u8[:],
    now_ns:    u64,
    tx_wire:   u8[..1472]&,
    tx_queue:  net::UdpBatchQueue&,
) {
    let stream_id = ((served & 15) as u64) << 2;
    reset_h3_stream_slot(h3_conn, stream_id);
    var peer_ip_str: u8[..32] = [];
    format_ipv4_octets(
        (peer_ip4 >> 24) & 0xFF, (peer_ip4 >> 16) & 0xFF, (peer_ip4 >> 8) & 0xFF, peer_ip4 & 0xFF, peer_ip_str,
    );
    let _ = server_internal::with_connection_slot(server::g_reactor_conn_pool, udp_fd, now_ns as i64) { conn_slot =>
        server_internal::notify_request_start(conn_slot.timer);
        if server.handle_h3_server_datagram(h3_conn, stream_id, peer_ip_str[..], rx_slice, now_ns, tx_wire) {
            let dgram, ok_dg = net::build_udp_datagram(tx_wire[..], peer_ip4, peer_port);
            if ok_dg {
                let _, _ = net::enqueue_udp_datagram(tx_queue, udp_fd as i32, dgram);
            }
        }
        reset_h3_stream_slot(h3_conn, stream_id);
        server_internal::notify_request_end(conn_slot.timer);
    };
}

fn encode_h3_connection_close<B>(err_code: u64, out_wire: B&) {
    out_wire.clear();
    rfc::encode_varint(0x1D, out_wire);
    rfc::encode_varint(err_code, out_wire);
    rfc::encode_varint(0, out_wire);
}

fn handle_h3_endpoint_settings<B>(
    ep:       server::H3ServerEndpoint&,
    hdr:      const http3::FrameHeader&,
    payload:  const u8[:],
    out_wire: B&,
) -> bool {
    let err = http3::handle_peer_control_frame(ep.conn, hdr, payload);
    guard err == rfc::H3_ERR_NO_ERROR else {
        encode_h3_connection_close(err, out_wire);
        return true;
    }
    out_wire.clear();
    out_wire.push(0x04);
    out_wire.push(0x00);
    return true;
}

fn handle_h3_endpoint_request<B>(
    server:    server::HttpServer&,
    ep:        server::H3ServerEndpoint&,
    client_ip: const u8[:],
    datagram:  const u8[:],
    now_ns:    u64,
    out_wire:  B&,
) -> bool {
    reset_h3_stream_slot(ep.conn, 0);
    ep.conn.state = http3::ConnState.Active;
    ep.conn.error_code = rfc::H3_ERR_NO_ERROR;

    let ok = server::handle_h3_server_datagram(
        server, ep.conn, 0, client_ip, datagram, now_ns, out_wire, ep.tls_sni[..],
    );
    if ok && out_wire.len > 0 {
        return true;
    }
    let err_code = if ep.conn.error_code != rfc::H3_ERR_NO_ERROR {
        ep.conn.error_code
    } else {
        rfc::H3_ERR_GENERAL_PROTOCOL
    };
    encode_h3_connection_close(err_code, out_wire);
    return true;
}

fn handle_h3_endpoint_frame<B>(
    server:    server::HttpServer&,
    ep:        server::H3ServerEndpoint&,
    client_ip: const u8[:],
    datagram:  const u8[:],
    now_ns:    u64,
    out_wire:  B&,
) -> bool {
    let hdr, ok_hdr = http3::parse_frame_header(datagram, 0);
    let start = hdr.header_len as i64;
    let plen = hdr.payload_len as i64;
    let end = start + plen;
    guard ok_hdr && start >= 0 && plen >= 0 && start <= end && end <= datagram.len else { return false; }
    let payload = datagram[start..end];

    if hdr.frame_type == rfc::H3_FRAME_SETTINGS {
        return handle_h3_endpoint_settings(ep, hdr, payload, out_wire);
    }
    if hdr.frame_type == rfc::H3_FRAME_HEADERS || hdr.frame_type == rfc::H3_FRAME_DATA {
        return handle_h3_endpoint_request(server, ep, client_ip, datagram, now_ns, out_wire);
    }
    return false;
}

fn encode_quic_version_negotiation<B>(hdr: const quic::QuicHeader&, out_wire: B&) {
    out_wire.clear();
    out_wire.push(0xC0);
    out_wire.append_u32_be(rfc::QUIC_VERSION_NEGOTIATION);
    out_wire.push(hdr.scid.len as u8);
    out_wire.append(hdr.scid[..]);
    out_wire.push(hdr.dcid.len as u8);
    out_wire.append(hdr.dcid[..]);
    out_wire.append_u32_be(rfc::QUIC_VERSION_1);
}

fn encode_quic_server_initial<B>(
    ep:       const server::H3ServerEndpoint&,
    hdr:      const quic::QuicHeader&,
    out_wire: B&,
) {
    out_wire.clear();
    out_wire.push(0xC1);
    out_wire.append_u32_be(rfc::QUIC_VERSION_1);
    out_wire.push(hdr.scid.len as u8);
    out_wire.append(hdr.scid[..]);
    let srv_cid: const u8[:] = "\x01\x02\x03\x04\x05\x06\x07\x08";
    out_wire.push(srv_cid.len as u8);
    out_wire.append(srv_cid);
    out_wire.push(0);

    var h3_ctrl: u8[..128] = [];
    rfc::encode_varint(rfc::H3_STREAM_CONTROL, h3_ctrl);
    http3::encode_settings_frame(h3_ctrl, ep.conn.local_settings);
    http3::encode_frame_header(h3_ctrl, 0x21, 0);

    let payload_len = (2 + h3_ctrl.len) as u64;
    rfc::encode_varint(payload_len, out_wire);
    out_wire.append_u16_be(1);
    out_wire.append(h3_ctrl[..]);
}

fn format_l2_client_ip(ep: const net_internal::L2UdpEndpoint&) -> u8[..48] {
    var out_ip: u8[..48] = [];
    if ep.is_ipv6 {
        let _ = out_ip.try_append("ipv6-l2");
        return out_ip;
    }
    format_ipv4_octets(ep.ip[0], ep.ip[1], ep.ip[2], ep.ip[3], out_ip);
    return out_ip;
}

fn process_h3_l2_frame<B>(
    server:       server::HttpServer&,
    ep:           server::H3ServerEndpoint&,
    local_ep:     const net_internal::L2UdpEndpoint&,
    rx_frame:     const u8[:],
    ip_id:        u16,
    now_ns:       u64,
    out_tx_frame: B&,
) -> bool {
    let parsed, ok_dec = net_internal::decode_l2_udp_frame(rx_frame);
    guard ok_dec else { return false; }
    guard local_ep.port == 0 || parsed.dst.port == local_ep.port else { return false; }
    let pay_off = parsed.payload_offset;
    let pay_len = parsed.payload_len;
    let pay_end = pay_off + pay_len;
    guard pay_off >= 0 && pay_len >= 0 && pay_off <= pay_end && pay_end <= rx_frame.len else { return false; }
    let cli_ip = format_l2_client_ip(parsed.src);
    var udp_reply: u8[..1472] = [];
    guard server::handle_h3_quic_datagram(
        server, ep, cli_ip[..], rx_frame[pay_off..pay_end], now_ns, udp_reply,
    ) else {
        return false;
    }
    out_tx_frame.clear();
    return net_internal::encode_l2_udp_frame(parsed.dst, parsed.src, udp_reply[..], ip_id, out_tx_frame);
}

fn recycle_af_xdp_completions(xsk: net_internal::AfXdpSocket&) {
    for _ in 64 {
        let comp_addr, ok_c = net_internal::af_xdp_complete_pop(xsk);
        guard ok_c else { break; }
        let _ = net_internal::af_xdp_fill_push(xsk, comp_addr);
    }
}

fn serve_h3_af_xdp(
    server:      server::HttpServer&,
    ep:          server::H3ServerEndpoint&,
    cfg:         const server::H3L2Config&,
    xsk:         net_internal::AfXdpSocket&,
    max_packets: i64,
) -> i64 {
    var rx_frame: u8[..2048] = [];
    var tx_frame: u8[..2048] = [];
    var served:   i64        = 0;
    var ip_seq:   i64        = 1;

    while max_packets == 0 || served < max_packets {
        recycle_af_xdp_completions(xsk);
        let desc, ok_rx = net_internal::af_xdp_rx_poll(xsk);
        guard ok_rx else { break; }
        if !net_internal::af_xdp_umem_read(xsk, desc.addr, desc.len, rx_frame) {
            let _ = net_internal::af_xdp_fill_push(xsk, desc.addr);
            continue;
        }
        let now_ns = core::monotonic_now().as_nanos();
        let pkt_id = (ip_seq & 0xFFFF) as u16;
        ip_seq = (ip_seq + 1) & 0xFFFF;
        let built = process_h3_l2_frame(server, ep, cfg.local_ep, rx_frame[..], pkt_id, now_ns, tx_frame);
        guard built && net_internal::af_xdp_umem_write(xsk, desc.addr, tx_frame[..]) else {
            let _ = net_internal::af_xdp_fill_push(xsk, desc.addr);
            continue;
        }
        let tx_desc = net_internal::XdpDesc { addr: desc.addr, len: tx_frame.len as u32, options: 0 };
        if net_internal::af_xdp_tx_submit(xsk, tx_desc) {
            served += 1;
        } else {
            let _ = net_internal::af_xdp_fill_push(xsk, desc.addr);
        }
    }
    return served;
}

fn serve_h3_dpdk(
    server:      server::HttpServer&,
    ep:          server::H3ServerEndpoint&,
    cfg:         const server::H3L2Config&,
    max_packets: i64,
) -> i64 {
    var rx_burst: u8[..2048][..32] = [];
    var tx_frame: u8[..2048]       = [];
    var served:   i64              = 0;
    var ip_seq:   u16              = 1;

    while max_packets == 0 || served < max_packets {
        let n_rx: i64 = net_internal::dpdk_rx_burst_read(cfg.dpdk_port_id, cfg.dpdk_queue_id, rx_burst);
        guard n_rx > 0 else { break; }
        let now_ns = core::monotonic_now().as_nanos();
        let avail = min(n_rx, rx_burst.len);
        let limit = if max_packets > 0 { min(avail, max(0, max_packets - served)) } else { avail };
        guard limit >= 0 && limit <= rx_burst.len else { continue; }
        for &frame in rx_burst[..limit] {
            let pkt_id = ip_seq;
            ip_seq += 1;
            let encoded = process_h3_l2_frame(server, ep, cfg.local_ep, frame[..], pkt_id, now_ns, tx_frame);
            if encoded && net_internal::dpdk_tx_packet_push(cfg.dpdk_port_id, cfg.dpdk_queue_id, tx_frame[..]) {
                served += 1;
            }
        }
    }
    return served;
}

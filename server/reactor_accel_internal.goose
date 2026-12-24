// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal OS/NIC accelerated datapaths: Windows RIO, Linux io_uring, HTTP/3 UDP/QUIC, and AF_XDP/DPDK L2.

// ============================================================================
// Accelerated Slot Quarantine, CQE Tag Layout, and Zero-Copy SEND Ownership
//
//   [Active: slot_accel=true] --(close / error)--> reactor_quarantine_or_reset
//       |                                                |
//       | (no inflight ops)            (RX/TX/F_NOTIF inflight on RIO/uring)
//       v                                                v
//   reset + slot_gen++                 [Quarantined: slot_quarantined=true]
//   free_reactor_conn_slot               |-- uring: cancel slot SQEs
//       ^                                |-- wait for RX, TX, F_NOTIF CQEs
//       |                                v
//       +--- reactor_finalize_quarantined_slot (all inflight flags false)
//
//   io_uring user_data (net/accel.goose):
//     bits 32..35  kind (1=ACCEPT, 2=RECV, 3=SEND, 4=POLL, 5=EPOLL)
//     bits 16..31  slot_gen (non-zero, wraps 65535 -> 1)
//     bits  0..15  slot (< REACTOR_ACCEL_SLOTS = 2048)
//
//   RIO tokens (net/accel.goose):
//     socket_context   bits 16..31 slot_gen | bits 0..15 slot (< 256)
//     request_context  bits  8..23 tx bid (when rio_tx_cq == 0) | bits 0..7 tag
//                      (1=RX, 2=TX)
//
//   Zero-copy SEND lifetime:
//     SEND CQE -> tx_inflight = false
//       |-- F_MORE set   -> tx_notif_pending = true (slab & close held)
//       |-- F_NOTIF CQE  -> tx_notif_pending = false -> release slab / close
// ============================================================================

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
import quic.server_endpoint;
import http3.types;
import http3.framing;
import http3.connection;
import http3.server_session;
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
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;

// Quirk(uring-tx-split-brain): These globals hardcode 2048 elements separately from
// wk.accel.slot_uring_tx_rem_len/gen in net/accel.goose (also 2048). Legacy
// server::g_reactor_accel short-TX handlers read these arrays while worker handlers
// read wk.accel.slot_uring_tx_*; keep both sizes aligned with REACTOR_ACCEL_SLOTS.
var g_uring_tx_rem_len: i64[2048] = [0; 2048];
var g_uring_tx_gen:     u16[2048] = [0; 2048];

// Defense(uaf-quarantine): Frees the reactor slot only after
// net::reactor_finalize_quarantined_slot verifies slot_rx_inflight, slot_rx_armed,
// slot_tx_inflight, and slot_tx_notif_pending are all false and bumps slot_gen.
// Freeing earlier lets in-flight RIO/io_uring DMA or late CQEs hit a recycled slot.
inline fn reactor_finalize_quarantined(
    wk:        ReactorWorkerContext&,
    slot_pool: ReactorSlotPool&,
    slot:      i64,
) {
    if net::reactor_finalize_quarantined_slot(wk.accel, slot) {
        free_reactor_conn_slot(slot_pool, slot);
    }
}

inline fn reactor_finalize_quarantined_accel(
    accel:     net::ReactorAccelRuntime&,
    slot_pool: ReactorSlotPool&,
    slot:      i64,
) {
    if net::reactor_finalize_quarantined_slot(accel, slot) {
        free_reactor_conn_slot(slot_pool, slot);
    }
}

// Invariant(rio-completion-drain): Matches socket_context with
// reactor_accel_match_any_token so quarantined slots still drain with matching
// non-zero slot_gen. When rio_tx_cq == 0, releases the TX pool bid from bits 8..23
// of request_context and decrements slot_rio_tx_inflight before close/finalize.
// RX slab stride is 4 KiB (slot << 12) when rio_tx_cq == 0, else 8 KiB (slot << 13).
fn reactor_dispatch_single_rio_result<Stage>(
    wk:            ReactorWorkerContext&,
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
        wk.accel, res.socket_context,
    );
    guard ok_tok && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return; }
    let epfd = wk.accel.epfd;

    let req_tag = res.request_context & net::REACTOR_REQ_TAG_MASK;
    if req_tag == net::REACTOR_REQ_TX_TAG {
        if wk.accel.rio_tx_cq == 0 {
            let bid = ((res.request_context >> net::REACTOR_REQ_TX_BID_SHIFT) & 0xFFFF) as i16;
            net::release_rio_tx_buf(wk.accel, bid);
            if wk.accel.slot_rio_tx_inflight[slot] > 0 {
                wk.accel.slot_rio_tx_inflight[slot] -= 1;
            }
            wk.accel.slot_tx_inflight[slot] = wk.accel.slot_rio_tx_inflight[slot] > 0;
        } else {
            wk.accel.slot_tx_inflight[slot] = false;
        }
        if is_quarantined {
            reactor_finalize_quarantined(wk, slot_pool, slot);
            return;
        }
        guard is_active_slot(table, slot) else { return; }
        if slot < table.tx_stall_deadlines_ms.len {
            table.tx_stall_deadlines_ms[slot] = 0;
        }
        if res.status != 0 {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        if slot < table.tx_lens.len && table.tx_lens[slot] > 0 {
            let _ = reactor_flush_slot_tx(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        if !wk.accel.slot_tx_inflight[slot] &&
            (wk.accel.slot_close_after_tx[slot] || (slot < table.close_after_tx.len && table.close_after_tx[slot])) {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        return;
    }
    guard req_tag == net::REACTOR_REQ_RX_TAG else { return; }
    wk.accel.slot_rx_inflight[slot] = false;
    if is_quarantined {
        reactor_finalize_quarantined(wk, slot_pool, slot);
        return;
    }
    guard is_active_slot(table, slot) && !is_slot_closing_after_tx(wk, slot) &&
        !(slot < table.close_after_tx.len && table.close_after_tx[slot]) else { return; }
    if res.status != 0 || res.bytes_transferred == 0 {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }

    let rx_len = min(res.bytes_transferred as i64, net::REACTOR_ACCEL_BUF_SIZE);
    let rx_off = if wk.accel.rio_tx_cq == 0 { slot << 12 } else { slot << 13 };
    let rx_end = rx_off + rx_len;
    guard rx_off >= 0 && rx_len >= 0 && rx_end <= wk.accel.slab.len else { return; }
    reactor_handle_completed_rx(
        wk, server, epfd, table, leftover_pool, slot, wk.accel.slab[rx_off..rx_end],
        tls_config, slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
    );
    if is_active_slot(table, slot) && !is_slot_closing_after_tx(wk, slot) &&
        !(slot < table.close_after_tx.len && table.close_after_tx[slot]) {
        if !net::reactor_post_rio_slot_rx(wk.accel, slot) {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
    }
}

fn reactor_accept_rio_tls_fd(
    wk:            ReactorWorkerContext&,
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
        wk, server.pipeline, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served,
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
        wk, table, leftover_pool, client_fd, slot, timer_wheel, resolve_reactor_header_sec(server),
    );
    net::ensure_reactor_accel_slab(wk.accel);
    let tok = net::reactor_accel_slot_token(wk.accel, slot);
    let tx_cq = if wk.accel.rio_tx_cq != 0 { wk.accel.rio_tx_cq } else { wk.accel.rio_cq };
    let rq = net_internal::native_rio_create_rq_ctx(
        client_fd, 16, 16, wk.accel.rio_cq, tx_cq, tok,
    );
    guard rq != 0 else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    wk.accel.slot_rio_rq[slot] = rq;
    wk.accel.slot_accel[slot] = true;
    wk.accel.active_accel_slots += 1;

    guard reactor_init_accepted_tls_slot_state(wk, server, client_fd, table, slot, tls_config) else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
    arm_slot_phase_deadline(table, slot, now_ms, server.tls_handshake_timeout_ms);
    if !net::reactor_post_rio_slot_rx(wk.accel, slot) {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

fn reactor_poll_rio_listener(
    wk:            ReactorWorkerContext&,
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
    let lfd = wk.accel.rio_listener_fd;
    guard !draining && lfd > 0 else { return; }
    let initial_wait_ms = if wk.accel.active_accel_slots == 0 && timeout_ms > 0 {
        min(timeout_ms, 5)
    } else {
        0
    };
    let epfd = wk.accel.epfd;
    for attempt in 16 {
        let wait_ms = if attempt == 0 { initial_wait_ms } else { 0 };
        let cfd = net_internal::native_rio_poll_accept(lfd, wait_ms);
        if cfd <= 0 { break; }
        if is_tls {
            reactor_accept_rio_tls_fd(
                wk, server, cfd, epfd, table, leftover_pool, slot_pool, timer_wheel,
                tls_config, total_served,
            );
        } else {
            reactor_accept_plain_fd(wk, server, cfd, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served);
        }
    }
}

fn reactor_release_finished_rio_quarantine(wk: ReactorWorkerContext&, slot_pool: ReactorSlotPool&) {
    for q in net::REACTOR_RIO_SLOTS {
        if wk.accel.slot_quarantined[q] &&
            net::reactor_finalize_quarantined_slot(wk.accel, q) {
            free_reactor_conn_slot(slot_pool, q);
        }
    }
}

// Defense(rio-cq-teardown): Closes active slots with slot_rio_rq != 0 and resets
// quarantined slots before deregistering the slab buffer and closing RIO CQs.
// Reversing this order leaves live request queues pointing at deregistered memory.
fn reactor_handle_corrupt_rio_cq(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    let epfd = wk.accel.epfd;
    for s in net::REACTOR_RIO_SLOTS {
        if is_active_slot(table, s) && wk.accel.slot_rio_rq[s] != 0 {
            wk.accel.slot_rx_inflight[s] = false;
            wk.accel.slot_tx_inflight[s] = false;
            wk.accel.slot_rio_tx_inflight[s] = 0;
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, s, slot_pool, total_served);
        } else if wk.accel.slot_quarantined[s] {
            // Defense(corrupt-rio-quarantine-retire): Clear stale RIO inflight flags
            // so reactor_reset_accel_slot clears quarantine before returning slot to pool.
            wk.accel.slot_rx_inflight[s] = false;
            wk.accel.slot_tx_inflight[s] = false;
            wk.accel.slot_rio_tx_inflight[s] = 0;
            net::reactor_reset_accel_slot(wk.accel, s);
            free_reactor_conn_slot(slot_pool, s);
        }
    }
    wk.accel.rio_tx_pool_starved = false;
    if wk.accel.rio_buf_id != 0 {
        net_internal::native_rio_deregister_buffer(wk.accel.rio_buf_id);
        wk.accel.rio_buf_id = 0;
    }
    if wk.accel.rio_cq != 0 {
        net_internal::native_rio_close_cq(wk.accel.rio_cq);
        wk.accel.rio_cq = 0;
    }
    if wk.accel.rio_tx_cq != 0 {
        net_internal::native_rio_close_cq(wk.accel.rio_tx_cq);
        wk.accel.rio_tx_cq = 0;
    }
    // Defense(rio-corrupt-no-spin): Disables RIO mode and listener tag after CQ teardown so epoll waits.
    wk.accel.rio_listener_fd = -1;
    wk.accel.mode = net::ReactorAccelMode.PollFallback;
}

inline fn reactor_has_quarantined_rio_slot(accel: const net::ReactorAccelRuntime&) -> bool {
    return accel.quarantined_slots > 0;
}

// Invariant(rio-batch-order): Runs multi-result RIO batches in two passes, dispatching
// TX completions (pass 0) before RX completions (pass 1) so TX pool buffers free
// before RX handlers serialize replies. Retries queued writes if rio_tx_pool_starved
// and tx_small_free_len > 0 afterward.
inline fn reactor_dispatch_rio_batch<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    rio_results:   const net_internal::RioResult[:],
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
    // Defense(rio-single-unstarve): Runs starvation recovery after 1-element TX completion batches too.
    let n_passes = if rio_results.len <= 1 { 1 } else { 2 };
    for pass in n_passes {
        for &res in rio_results {
            let is_tx = (res.request_context & net::REACTOR_REQ_TAG_MASK) == net::REACTOR_REQ_TX_TAG;
            if n_passes == 2 && (pass == 0) != is_tx { continue; }
            reactor_dispatch_single_rio_result(
                wk, server, res, tls_config, table, leftover_pool, slot_pool,
                timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
            );
        }
    }
    if wk.accel.rio_tx_pool_starved && wk.accel.tx_small_free_len > 0 {
        var still_starved = false;
        let epfd = wk.accel.epfd;
        for s in net::REACTOR_RIO_SLOTS {
            guard s < table.tx_lens.len && table.tx_lens[s] > 0 && is_active_slot(table, s) &&
                wk.accel.slot_accel[s] && wk.accel.slot_rio_tx_inflight[s] == 0 else {
                continue;
            }
            if wk.accel.tx_small_free_len > 0 {
                let _ = reactor_flush_slot_tx(wk, server, epfd, table, leftover_pool, s, slot_pool, total_served);
            }
            if s < table.tx_lens.len && table.tx_lens[s] > 0 && wk.accel.slot_rio_tx_inflight[s] == 0 {
                still_starved = true;
            }
        }
        wk.accel.rio_tx_pool_starved = still_starved;
    }
}

fn reactor_step_rio_completions<Stage>(
    wk:            ReactorWorkerContext&,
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
    guard wk.accel.mode == net::ReactorAccelMode.Rio &&
        wk.accel.rio_cq != 0 else {
        return 0;
    }
    reactor_poll_rio_listener(
        wk, server, draining, tls_config, is_tls, timeout_ms,
        table, leftover_pool, slot_pool, timer_wheel, total_served,
    );
    guard wk.accel.active_accel_slots > 0 || reactor_has_quarantined_rio_slot(wk.accel) else {
        return 0;
    }
    var rio_results:      net_internal::RioResult[..64] = [];
    var total_dispatched: u32                           = 0;
    let eff_wait = if timeout_ms > 0 && wk.accel.active_accel_slots > 0 {
        min(timeout_ms, 5)
    } else {
        0
    };
    for pass in 32 {
        rio_results.clear();
        let n = if pass == 0 {
            net_internal::rio_drain_or_wait_completions(wk.accel.rio_cq, rio_results, eff_wait)
        } else {
            net_internal::rio_drain_completions(wk.accel.rio_cq, rio_results)
        };
        if n < 0 {
            reactor_handle_corrupt_rio_cq(wk, server, table, leftover_pool, slot_pool, total_served);
            return total_dispatched;
        }
        if n == 0 { break; }
        reactor_dispatch_rio_batch(
            wk, server, rio_results[..], tls_config, table, leftover_pool, slot_pool,
            timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
        total_dispatched += n as u32;
    }
    if wk.accel.quarantined_slots > 0 {
        reactor_release_finished_rio_quarantine(wk, slot_pool);
    }
    return total_dispatched;
}

inline fn reactor_dispatch_uring_tls_recv_cqe<Stage>(
    wk:            ReactorWorkerContext&,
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
    var copied: i64 = 0;
    if has_buf {
        ensure_wk_tls_rx_buf(wk);
        copied = net_internal::uring_read_pbuf(wk.accel.uring_pbuf, bid, cqe_res, wk.tls_rx_buf[..]);
        net_internal::uring_recycle_pbuf(wk.accel.uring_pbuf, bid);
    }
    if copied > 0 {
        let rx_n = min(copied, wk.tls_rx_buf.len);
        reactor_handle_completed_rx(
            wk, server, epfd, table, leftover_pool, slot, wk.tls_rx_buf[..rx_n],
            tls_config, slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
}

inline fn reactor_dispatch_uring_plain_recv_cqe<Stage>(
    wk:            ReactorWorkerContext&,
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
            net_internal::uring_recycle_pbuf(wk.accel.uring_pbuf, bid);
        }
        return;
    }
    let conn = table.fds[slot];
    if server.pipeline.enable_slowloris_timer {
        let phase_sec = resolve_slot_phase_timeout_sec(server, table, slot);
        table.soa_table_touch(slot, core::tick_timer_arm(timer_wheel, phase_sec));
    }
    chunk.len = 0;
    reactor_load_leftover(wk, table, leftover_pool, slot, chunk);
    if has_buf {
        let start = chunk.len;
        let need_n = max(cqe_res as i64, 4096);
        guard start >= 0 && ensure_reactor_chunk_cap(chunk, start + need_n) else {
            net_internal::uring_recycle_pbuf(wk.accel.uring_pbuf, bid);
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        let cap = min(REACTOR_INGRESS_CAP, chunk.bytes.len);
        guard start >= 0 && start <= cap && cap <= chunk.bytes.len else {
            net_internal::uring_recycle_pbuf(wk.accel.uring_pbuf, bid);
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        let copied: i64 = net_internal::uring_read_pbuf(
            wk.accel.uring_pbuf, bid, cqe_res, chunk.bytes[start..cap],
        );
        net_internal::uring_recycle_pbuf(wk.accel.uring_pbuf, bid);
        if copied > 0 {
            chunk.len = min(start + copied, cap);
        }
    }
    if chunk.len > 0 {
        reactor_process_slot_plaintext(
            wk, server, epfd, table, leftover_pool, slot, conn, slot_pool,
            now_ns, chunk, cork_wire, total_served, stage,
        );
    }
}

// Defense(pbuf-leak-enobufs): Arms defer uring_recycle_pbuf right after extracting
// bid and clears pbuf_pending only immediately before TLS/plain helpers that recycle
// bid unconditionally on every branch. Any missed recycle permanently exhausts
// provided buffers until recv fails with ENOBUFS.
//
// Invariant(uring-multishot-rearm): Clears slot_rx_armed/slot_rx_canceling and
// re-arms multishot RX only when URING_CQE_F_MORE == 0 (including ENOBUFS/ECANCELED)
// on active non-closing slots. Re-arming while F_MORE is set duplicates SQEs;
// omitting re-arm when F_MORE == 0 stops reads on the socket.
fn reactor_dispatch_uring_recv_cqe<Stage>(
    wk:            ReactorWorkerContext&,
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
        net_internal::uring_recycle_pbuf(wk.accel.uring_pbuf, bid);
    };
    let slot, ok_tok, is_quarantined = net::reactor_accel_match_any_token(
        wk.accel, cqe.user_data,
    );
    guard ok_tok && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return; }
    if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 {
        wk.accel.slot_rx_armed[slot] = false;
        wk.accel.slot_rx_canceling[slot] = false;
    }
    if is_quarantined {
        reactor_finalize_quarantined(wk, slot_pool, slot);
        return;
    }
    guard is_active_slot(table, slot) else { return; }
    let slot_closing = is_slot_closing_after_tx(wk, slot) ||
        (slot < table.close_after_tx.len && table.close_after_tx[slot]);
    let epfd = wk.accel.epfd;
    if cqe.res == net_internal::URING_ERR_ENOBUFS || cqe.res == net_internal::URING_ERR_ECANCELED {
        if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 && !slot_closing && slot < table.fds.len {
            net::reactor_arm_uring_slot_rx(wk.accel, slot, table.fds[slot]);
        }
        return;
    }
    if slot_closing { return; }
    if cqe.res <= 0 {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }

    pbuf_pending = false;
    let is_tls_hs = slot < table.tls_hs_map.len && table.tls_hs_map[slot] != -1;
    let is_tls = (slot < table.tls_ep_map.len && table.tls_ep_map[slot] >= 0) ||
        (slot < table.has_tls.len && slot < table.tls_slots.len &&
         table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF);
    if is_tls || is_tls_hs {
        reactor_dispatch_uring_tls_recv_cqe(
            wk, server, epfd, table, leftover_pool, slot, has_buf, bid, cqe.res,
            tls_config, slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    } else {
        reactor_dispatch_uring_plain_recv_cqe(
            wk, server, epfd, table, leftover_pool, slot, has_buf, bid, cqe.res,
            slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    }

    if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 && is_active_slot(table, slot) &&
        !is_slot_closing_after_tx(wk, slot) && !(slot < table.close_after_tx.len && table.close_after_tx[slot]) &&
        slot < table.fds.len {
        net::reactor_arm_uring_slot_rx(wk.accel, slot, table.fds[slot]);
    }
}

// Invariant(uring-multishot-accept): Re-arms multishot accept only when
// URING_CQE_F_MORE == 0 && !draining && listener_fd > 0 so kernel termination of
// the multishot SQE does not stop accepting new connections.
fn reactor_dispatch_uring_accept_cqe(
    wk:            ReactorWorkerContext&,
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
    let epfd = wk.accel.epfd;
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
                wk, server, cfd, epfd, table, leftover_pool, slot_pool, timer_wheel, tls_config, total_served,
            );
        } else {
            reactor_accept_plain_fd(wk, server, cfd, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served);
        }
    }
    if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 && !draining && listener_fd > 0 {
        net::reactor_arm_uring_accept(wk.accel, listener_fd);
    }
}

// Invariant(uring-short-tx-compact): Bounds partial-TX compaction with
// sub_sat_i64/add_sat_i64 and explicit checks against accel.slab.len, copies unsent
// bytes to base_off, and re-queues URING_OP_SEND before updating rem_len.
// Shifts unsent io_uring TX slab bytes to `base_off` and re-queues `URING_OP_SEND` for a partial CQE.
fn requeue_uring_short_tx_span(
    accel:   net::ReactorAccelRuntime&,
    table:   server::SoAConnTable&,
    slot:    i64,
    sent:    i64,
    rem_len: i64&,
) -> bool {
    guard slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && slot < table.fds.len else {
        return false;
    }
    let bid = accel.slot_tx_buf_id[slot];
    guard bid >= 0 else { return false; }
    let base_off, buf_cap = net::uring_tx_buf_span(bid);
    let total_rem = rem_len;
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
    rem_len = left_len;
    return true;
}

fn requeue_uring_short_tx(
    accel: net::ReactorAccelRuntime&,
    table: server::SoAConnTable&,
    slot:  i64,
    sent:  i64,
) -> bool {
    guard slot >= 0 && slot < g_uring_tx_rem_len.len else { return false; }
    return requeue_uring_short_tx_span(accel, table, slot, sent, g_uring_tx_rem_len[slot]);
}

inline fn reactor_close_legacy_accel_slot(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    slot:          i64,
    total_served:  i64&,
) {
    if slot >= 0 && slot < table.fds.len && table.fds[slot] > 0 {
        let _ = reactor_free_pooled_slice(table.leftover_lens, table.leftover_offs, leftover_pool, slot);
        reactor_free_slot_tls_ct(table, leftover_pool, slot);
        // Defense(reactor-quarantine-order): Cancels/quarantines async ops before closing FD and
        // only frees SoA slot when retired.
        let accel_freed = net::reactor_quarantine_or_reset_slot(server::g_reactor_accel, slot);
        var tr = table.slot_transport(slot);
        tr.close();
        if accel_freed {
            table.soa_table_free(slot);
            free_reactor_conn_slot(slot_pool, slot);
        }
    }
    total_served = core::add_sat_i64(total_served, 1);
}

// Defense(stale-tx-gen): Requires !slot_tx_notif_pending and a non-zero
// g_uring_tx_gen[slot] matching slot_gen[slot] before re-sending rem_len - sent.
// Without the generation check, a recycled slot can re-send a closed conn's slab.
fn try_handle_uring_short_tx_cqe(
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
    reactor_close_legacy_accel_slot(table, leftover_pool, slot_pool, slot, total_served);
    return true;
}

fn finish_uring_send_cqe_slot(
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
            reactor_close_legacy_accel_slot(table, leftover_pool, slot_pool, slot, total_served);
        }
        return;
    }
    if (cqe_res <= 0 || server::g_reactor_accel.slot_close_after_tx[slot]) &&
        !server::g_reactor_accel.slot_tx_notif_pending[slot] {
        reactor_close_legacy_accel_slot(table, leftover_pool, slot_pool, slot, total_served);
    }
}

inline fn update_uring_send_cqe_pending(
    accel:     net::ReactorAccelRuntime&,
    slot:      i64,
    cqe_flags: u32,
) {
    if (cqe_flags & net_internal::URING_CQE_F_NOTIF) != 0 {
        accel.slot_tx_notif_pending[slot] = false;
        return;
    }
    accel.slot_tx_inflight[slot] = false;
    if (cqe_flags & net_internal::URING_CQE_F_MORE) != 0 {
        accel.slot_tx_notif_pending[slot] = true;
    }
}

inline fn release_uring_tx_if_idle(
    accel: net::ReactorAccelRuntime&,
    table: server::SoAConnTable&,
    slot:  i64,
) -> bool {
    guard !accel.slot_tx_inflight[slot] && !accel.slot_tx_notif_pending[slot] else { return false; }
    net::release_uring_tx_buf(accel, slot);
    if slot < table.tx_stall_deadlines_ms.len {
        table.tx_stall_deadlines_ms[slot] = 0;
    }
    return true;
}

// Defense(zerocopy-notif-lifetime): Legacy g_reactor_accel SEND handler sets
// slot_tx_notif_pending on URING_CQE_F_MORE and holds release_uring_tx_buf, short-TX
// state reset, and close teardown until !slot_tx_inflight && !slot_tx_notif_pending
// after the matching URING_CQE_F_NOTIF. Early release causes DMA UAF or data leaks.
fn reactor_dispatch_uring_send_cqe(
    _server:       server::HttpServer&,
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
        cqe, table, leftover_pool, slot_pool, slot, total_served,
    ) {
        return;
    }
    update_uring_send_cqe_pending(server::g_reactor_accel, slot, cqe.flags);
    if release_uring_tx_if_idle(server::g_reactor_accel, table, slot) {
        g_uring_tx_rem_len[slot] = 0;
        g_uring_tx_gen[slot] = 0;
    }
    if is_quarantined {
        reactor_finalize_quarantined_accel(server::g_reactor_accel, slot_pool, slot);
        return;
    }
    finish_uring_send_cqe_slot(
        cqe.res, is_notif, table, leftover_pool, slot_pool, slot, total_served,
    );
}

// Defense(stale-tx-gen): Worker-local short-TX check requiring !slot_tx_notif_pending
// and wk.accel.slot_uring_tx_gen[slot] != 0 matching wk.accel.slot_gen[slot] before
// compacting and re-queuing unsent bytes.
fn try_handle_wk_uring_short_tx_cqe(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    cqe:           const net_internal::UringCqe&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    slot:          i64,
    total_served:  i64&,
) -> bool {
    guard is_active_slot(table, slot) && cqe.res > 0 && !wk.accel.slot_tx_notif_pending[slot] else {
        return false;
    }
    let sent = cqe.res as i64;
    guard wk.accel.slot_uring_tx_gen[slot] != 0
        && wk.accel.slot_uring_tx_gen[slot] == wk.accel.slot_gen[slot]
        && sent < wk.accel.slot_uring_tx_rem_len[slot] else {
        return false;
    }
    if requeue_uring_short_tx_span(wk.accel, table, slot, sent, wk.accel.slot_uring_tx_rem_len[slot]) {
        return true;
    }
    wk.accel.slot_tx_inflight[slot] = false;
    net::release_uring_tx_buf(wk.accel, slot);
    reactor_close_and_inc(wk, server, wk.accel.epfd, table, leftover_pool, slot, slot_pool, total_served);
    return true;
}

inline fn finish_wk_uring_send_notif(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    slot:          i64,
    total_served:  i64&,
) {
    if slot < table.tx_lens.len && table.tx_lens[slot] > 0 && !wk.accel.slot_tx_inflight[slot] {
        let _ = reactor_flush_slot_tx(
            wk, server, wk.accel.epfd, table, leftover_pool, slot, slot_pool, total_served,
        );
        return;
    }
    let close_requested = wk.accel.slot_close_after_tx[slot] ||
        (slot < table.close_after_tx.len && table.close_after_tx[slot]);
    if close_requested && !wk.accel.slot_tx_inflight[slot] {
        reactor_close_and_inc(
            wk, server, wk.accel.epfd, table, leftover_pool, slot, slot_pool, total_served,
        );
    }
}

inline fn finish_wk_uring_send_data(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    cqe_res:       i32,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    slot:          i64,
    total_served:  i64&,
) {
    if cqe_res <= 0 {
        reactor_close_and_inc(
            wk, server, wk.accel.epfd, table, leftover_pool, slot, slot_pool, total_served,
        );
        return;
    }
    let has_tx = slot < table.tx_lens.len && table.tx_lens[slot] > 0;
    if !wk.accel.slot_tx_notif_pending[slot] && has_tx {
        let _ = reactor_flush_slot_tx(
            wk, server, wk.accel.epfd, table, leftover_pool, slot, slot_pool, total_served,
        );
        return;
    }
    let close_requested = wk.accel.slot_close_after_tx[slot] ||
        (slot < table.close_after_tx.len && table.close_after_tx[slot]);
    if close_requested && !wk.accel.slot_tx_notif_pending[slot] {
        reactor_close_and_inc(
            wk, server, wk.accel.epfd, table, leftover_pool, slot, slot_pool, total_served,
        );
    }
}

// Defense(zerocopy-notif-lifetime): Worker-local SEND handler keeps the TX slab,
// pending flushes, and close_after_tx teardown pinned until both slot_tx_inflight
// and slot_tx_notif_pending clear after URING_CQE_F_NOTIF, preventing buffer reuse
// while zero-copy send pages are still referenced by the kernel.
fn reactor_dispatch_uring_send_cqe(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    cqe:           const net_internal::UringCqe&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    let slot, ok_tok, is_quarantined = net::reactor_accel_match_any_token(
        wk.accel, cqe.user_data,
    );
    guard ok_tok && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return; }
    let is_notif = (cqe.flags & net_internal::URING_CQE_F_NOTIF) != 0;
    let has_more = (cqe.flags & net_internal::URING_CQE_F_MORE) != 0;
    if !is_notif && !has_more && !is_quarantined && try_handle_wk_uring_short_tx_cqe(
        wk, server, cqe, table, leftover_pool, slot_pool, slot, total_served,
    ) {
        return;
    }
    update_uring_send_cqe_pending(wk.accel, slot, cqe.flags);
    let _ = release_uring_tx_if_idle(wk.accel, table, slot);
    if is_quarantined {
        reactor_finalize_quarantined(wk, slot_pool, slot);
        return;
    }
    guard is_active_slot(table, slot) else { return; }
    if is_notif {
        finish_wk_uring_send_notif(
            wk, server, table, leftover_pool, slot_pool, slot, total_served,
        );
        return;
    }
    finish_wk_uring_send_data(
        wk, server, cqe.res, table, leftover_pool, slot_pool, slot, total_served,
    );
}

fn reactor_dispatch_uring_poll_cqe<Stage>(
    wk:            ReactorWorkerContext&,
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
        wk.accel, cqe.user_data,
    );
    guard ok_tok && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return; }
    if (cqe.flags & net_internal::URING_CQE_F_MORE) == 0 {
        wk.accel.slot_rx_armed[slot] = false;
        wk.accel.slot_rx_canceling[slot] = false;
    }
    if is_quarantined {
        reactor_finalize_quarantined(wk, slot_pool, slot);
        return;
    }
    guard is_active_slot(table, slot) else { return; }
    let epfd = wk.accel.epfd;
    if cqe.res == net_internal::URING_ERR_ECANCELED {
        return;
    }
    if cqe.res < 0 {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    reactor_handle_ingress(
        wk, server, epfd, table, leftover_pool, slot, slot_pool,
        timer_wheel, tls_config, now_ns, chunk, cork_wire, total_served, stage,
    );
    if is_active_slot(table, slot) && !wk.accel.slot_close_after_tx[slot] && slot < table.fds.len {
        net::reactor_arm_uring_slot_rx(wk.accel, slot, table.fds[slot]);
    }
}

fn reactor_dispatch_single_uring_cqe<Stage>(
    wk:            ReactorWorkerContext&,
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
            wk, server, listener_fd, draining, tls_config, is_tls, cqe,
            table, leftover_pool, slot_pool, timer_wheel, total_served,
        );
    } else if kind == net::REACTOR_URING_TAG_SEND {
        reactor_dispatch_uring_send_cqe(wk, server, cqe, table, leftover_pool, slot_pool, total_served);
    } else if kind == net::REACTOR_URING_TAG_POLL {
        reactor_dispatch_uring_poll_cqe(
            wk, server, cqe, tls_config, table, leftover_pool, slot_pool,
            timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    } else if kind == net::REACTOR_URING_TAG_EPOLL {
        wk.accel.uring_epoll_armed = false;
    } else if kind == net::REACTOR_URING_TAG_RECV {
        reactor_dispatch_uring_recv_cqe(
            wk, server, cqe, tls_config, table, leftover_pool, slot_pool,
            timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
        );
    }
}

// Invariant(uring-cqe-priority): Dispatches CQEs in two passes, handling SEND and
// EPOLL tags (pass 0) before ACCEPT, POLL, and RECV (pass 1) so completed TX slabs
// return to the pool before incoming requests allocate new send buffers.
fn reactor_step_uring_completions<Stage>(
    wk:            ReactorWorkerContext&,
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
    guard wk.accel.mode == net::ReactorAccelMode.IoUring &&
        wk.accel.uring_fd >= 0 else {
        return 0;
    }
    net::reactor_arm_uring_epoll_poll(wk.accel);
    let _ = net::reactor_stage_uring_sqes(wk.accel);
    var cqes: net_internal::UringCqe[256] = [net_internal::UringCqe { .. }; 256];
    let min_c: u32 = if timeout_ms > 0 { 1 } else { 0 };
    let timeout_ns = net_internal::timeout_ms_to_ns(timeout_ms);
    let n = net_internal::uring_wait_cqes(wk.accel.uring_fd, cqes[..], min_c, timeout_ns);
    guard n > 0 else { return 0; }
    let n64: i64 = n;
    let limit = min(n64, cqes.len);
    for pass in 2 {
        for i in limit {
            let kind = cqes[i].user_data & net::REACTOR_URING_TAG_KIND_MASK;
            let is_prio = kind == net::REACTOR_URING_TAG_SEND || kind == net::REACTOR_URING_TAG_EPOLL;
            guard (pass == 0) == is_prio else { continue; }
            reactor_dispatch_single_uring_cqe(
                wk, server, listener_fd, draining, tls_config, is_tls, cqes[i], table,
                leftover_pool, slot_pool, timer_wheel, now_ns, chunk, cork_wire, total_served, stage,
            );
        }
    }
    if wk.accel.epfd_registered_count > 0 && wk.accel.uring_sqe_batch.len > 0 {
        let _ = net::reactor_flush_uring_sqes(wk.accel);
    }
    return n;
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

struct H3EncryptedConn {
    active:   bool                 = false,
    conn_id:  u64                  = 0,
    pre_sent: bool                 = false,
    peer_ip:  u8[..64]             = [],
    tls_sni:  u8[..255]            = [],
    h3_sess:  http3::H3EdgeSession = http3::H3EdgeSession { .. },
}

struct H3EdgeActiveStream {
    active:        bool            = false,
    conn_id:       u64             = 0,
    stream_id:     u64             = 0,
    has_req:       bool            = false,
    req_method:    u8[..16]        = [],
    req_path:      u8[..2048]      = [],
    req_authority: u8[..256]       = [],
    req_headers:   http::HeaderMap = http::HeaderMap { .. },
    body_off:      i32             = -1,
    body_cap:      i32             = 0,
    body_len:      i32             = 0,
}

struct H3PendingTxStream {
    active:    bool = false,
    conn_id:   u64  = 0,
    stream_id: u64  = 0,
    fin:       bool = false,
    is_resp:   bool = false,
    off:       i32  = -1,
    cap:       i32  = 0,
    len:       i32  = 0,
    sent:      i32  = 0,
}

root struct H3EdgeServerState {
    conns:      H3EncryptedConn[>..]    = [],
    streams:    H3EdgeActiveStream[>..] = [],
    tx_streams: H3PendingTxStream[>..]  = [],
    body_buf:   u8[>..]                 = [],
    body_free:  PooledBufSpan[>..<]     = [],
    stream_rx:  u8[>..]                 = [],
    resp_wire:  u8[>..]                 = [],
    qpack_tx:   u8[>..]                 = [],
}

fn h3_read_pem_file_into<B>(path: const u8[:], out: B&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    guard path.len > 0 else { return false; }
    var mf, ok = core::mmap_file_open(path);
    guard ok && mf.size > 0 && mf.size <= 65536 else {
        if ok { mf.mmap_file_close(); }
        return false;
    }
    defer mf.mmap_file_close();
    var chunk: u8[4096] = [0; 4096];
    // Defense(h3-pem-zeroize): Wipes PEM read scratch chunk before returning.
    defer core::secure_zeroize_slice(chunk[..]);
    let total = mf.size as i64;
    var off: i64 = 0;
    while off < total {
        let ask = min(total - off, chunk.len);
        guard ask > 0 && ask <= chunk.len else { return false; }
        let n, r_ok = mf.mmap_file_read(off as u64, chunk[..ask]);
        guard r_ok && n > 0 && n <= chunk.len else { return false; }
        guard out.try_append(chunk[..n]) else { return false; }
        off += n;
    }
    committed = out.len > 0;
    return committed;
}

inline fn h3_find_or_alloc_conn(state: H3EdgeServerState&, conn_id: u64) -> i64 {
    for i in state.conns.len {
        if state.conns[i].active && state.conns[i].conn_id == conn_id { return i; }
    }
    // Defense(h3-edge-conn-cap): Checks h3_edge_open() validity and caps tracked connections at 1024.
    for i in state.conns.len {
        guard i < state.conns.len else { break; }
        if !state.conns[i].active {
            let sess = http3::h3_edge_open();
            guard sess.slot_idx >= 0 else { return -1; }
            guard i < state.conns.len else {
                http3::h3_edge_close(sess);
                return -1;
            }
            state.conns[i] = H3EncryptedConn { active: true, conn_id: conn_id, h3_sess: sess, .. };
            return i;
        }
    }
    guard state.conns.len < 1024 else { return -1; }
    let sess = http3::h3_edge_open();
    guard sess.slot_idx >= 0 else { return -1; }
    state.conns.push(H3EncryptedConn { active: true, conn_id: conn_id, h3_sess: sess, .. });
    return state.conns.len - 1;
}

inline fn h3_release_stream_slot(state: H3EdgeServerState&, idx: i64) {
    guard idx >= 0 && idx < state.streams.len else { return; }
    let st .= state.streams[idx];
    pooled_buf_free(state.body_buf, state.body_free, st.body_off, st.body_cap, st.body_len);
    st = H3EdgeActiveStream { .. };
}

inline fn h3_find_or_alloc_stream(state: H3EdgeServerState&, conn_id: u64, stream_id: u64) -> i64 {
    for i in state.streams.len {
        let s .= state.streams[i];
        if s.active && s.conn_id == conn_id && s.stream_id == stream_id { return i; }
    }
    for i in state.streams.len {
        if !state.streams[i].active {
            state.streams[i] = H3EdgeActiveStream { active: true, conn_id: conn_id, stream_id: stream_id, .. };
            return i;
        }
    }
    state.streams.push(H3EdgeActiveStream { active: true, conn_id: conn_id, stream_id: stream_id, .. });
    return state.streams.len - 1;
}

inline fn h3_release_tx_slot(state: H3EdgeServerState&, idx: i64) {
    guard idx >= 0 && idx < state.tx_streams.len else { return; }
    let tx .= state.tx_streams[idx];
    pooled_buf_free(state.body_buf, state.body_free, tx.off, tx.cap, tx.len);
    tx = H3PendingTxStream { .. };
}

enum H3EdgeWriteMode {
    ControlNoFin,
    ResponseFin,
}

inline fn h3_queue_edge_tx_suffix(
    state:     H3EdgeServerState&,
    conn_id:   u64,
    stream_id: u64,
    rem:       const u8[:],
    mode:      H3EdgeWriteMode,
) -> bool {
    let fin = mode == H3EdgeWriteMode.ResponseFin;
    let is_resp = mode == H3EdgeWriteMode.ResponseFin;
    for &tx in state.tx_streams {
        if tx.active && tx.conn_id == conn_id && tx.stream_id == stream_id {
            guard pooled_buf_append(
                state.body_buf, state.body_free, tx.off, tx.cap, tx.len, rem, 1024, 67108864,
            ) else { return false; }
            if fin { tx.fin = true; }
            if is_resp { tx.is_resp = true; }
            return true;
        }
    }
    var off: i32 = -1;
    var cap: i32 = 0;
    var len: i32 = 0;
    if rem.len > 0 {
        guard pooled_buf_append(
            state.body_buf, state.body_free, off, cap, len, rem, 1024, 67108864,
        ) else { return false; }
    }
    let rec = H3PendingTxStream {
        active: true, conn_id: conn_id, stream_id: stream_id,
        fin:    fin, is_resp: is_resp, off: off, cap: cap, len: len, sent: 0,
    };
    for &tx in state.tx_streams {
        if !tx.active {
            tx = rec;
            return true;
        }
    }
    state.tx_streams.push(rec);
    return true;
}

inline fn h3_flush_single_edge_tx(
    qep:    quic::QuicServerEndpoint&,
    state:  H3EdgeServerState&,
    idx:    i64,
    served: i64&,
) -> bool {
    guard idx >= 0 && idx < state.tx_streams.len && state.tx_streams[idx].active else { return true; }
    let tx .= state.tx_streams[idx];
    let full = pooled_buf_slice(state.body_buf[..], tx.off, tx.len);
    let pos = min(max(tx.sent as i64, 0), full.len);
    let rem = full[pos..];
    let written, ok_w = quic::quic_server_stream_write(qep, tx.conn_id, tx.stream_id, rem, tx.fin);
    if written > 0 && written <= rem.len {
        tx.sent = core::add_sat_i64(pos, written) as i32;
    }
    if ok_w && written == rem.len {
        let was_resp = tx.is_resp;
        h3_release_tx_slot(state, idx);
        if was_resp { served += 1; }
        return true;
    }
    return false;
}

fn h3_flush_pending_edge_tx(qep: quic::QuicServerEndpoint&, state: H3EdgeServerState&, served: i64&) {
    for i in state.tx_streams.len {
        guard i < state.tx_streams.len else { break; }
        if state.tx_streams[i].active {
            let _ = h3_flush_single_edge_tx(qep, state, i, served);
        }
    }
}

fn h3_write_or_queue_edge_stream(
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeServerState&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    mode:      H3EdgeWriteMode,
    served:    i64&,
) -> bool {
    let fin = mode == H3EdgeWriteMode.ResponseFin;
    let is_resp = mode == H3EdgeWriteMode.ResponseFin;
    for i in state.tx_streams.len {
        guard i < state.tx_streams.len else { break; }
        let tx .= state.tx_streams[i];
        if tx.active && tx.conn_id == conn_id && tx.stream_id == stream_id {
            if !h3_queue_edge_tx_suffix(state, conn_id, stream_id, data, mode) {
                return false;
            }
            return h3_flush_single_edge_tx(qep, state, i, served);
        }
    }
    let written, ok_w = quic::quic_server_stream_write(qep, conn_id, stream_id, data, fin);
    if ok_w && written == data.len {
        if is_resp { served += 1; }
        return true;
    }
    let off = min(max(written, 0), data.len);
    let _ = h3_queue_edge_tx_suffix(state, conn_id, stream_id, data[off..], mode);
    return false;
}

inline fn h3_close_conn_state(state: H3EdgeServerState&, conn_id: u64) {
    for i in state.streams.len {
        guard i < state.streams.len else { break; }
        if state.streams[i].active && state.streams[i].conn_id == conn_id {
            h3_release_stream_slot(state, i);
        }
    }
    for i in state.tx_streams.len {
        guard i < state.tx_streams.len else { break; }
        if state.tx_streams[i].active && state.tx_streams[i].conn_id == conn_id {
            h3_release_tx_slot(state, i);
        }
    }
    for i in state.conns.len {
        guard i < state.conns.len else { break; }
        if state.conns[i].active && state.conns[i].conn_id == conn_id {
            http3::h3_edge_close(state.conns[i].h3_sess);
            if i < state.conns.len {
                state.conns[i] = H3EncryptedConn { .. };
            }
            break;
        }
    }
}

inline fn h3_cleanup_edge_state(state: H3EdgeServerState&) {
    for i in state.streams.len {
        guard i < state.streams.len else { break; }
        if state.streams[i].active { h3_release_stream_slot(state, i); }
    }
    for i in state.tx_streams.len {
        guard i < state.tx_streams.len else { break; }
        if state.tx_streams[i].active { h3_release_tx_slot(state, i); }
    }
    for i in state.conns.len {
        guard i < state.conns.len else { break; }
        if state.conns[i].active {
            http3::h3_edge_close(state.conns[i].h3_sess);
            if i < state.conns.len {
                state.conns[i] = H3EncryptedConn { .. };
            }
        }
    }
}

enum H3QpackStreamKind {
    Encoder,
    Decoder,
}

inline fn h3_peek_qpack_kind(
    h3_sess: http3::H3EdgeSession&,
    kind:    H3QpackStreamKind,
    buf:     u8[>..]&,
) -> i64 {
    return match kind {
        Encoder => http3::h3_edge_peek_qpack_encoder(h3_sess, buf),
        Decoder => http3::h3_edge_peek_qpack_decoder(h3_sess, buf),
    };
}

inline fn h3_consume_qpack_kind(
    h3_sess: http3::H3EdgeSession&,
    kind:    H3QpackStreamKind,
    n_bytes: i64,
) -> bool {
    return match kind {
        Encoder => http3::h3_edge_consume_qpack_encoder(h3_sess, n_bytes),
        Decoder => http3::h3_edge_consume_qpack_decoder(h3_sess, n_bytes),
    };
}

// Invariant(rfc-9204-qpack-order): Peeks QPACK instructions via h3_peek_qpack_kind
// and consumes only bytes written to QUIC or queued into state.tx_streams, keeping
// strict in-order delivery on encoder/decoder unidirectional streams (RFC 9204).
fn h3_drain_one_qpack_stream(
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeServerState&,
    conn_id:   u64,
    stream_id: u64,
    h3_sess:   http3::H3EdgeSession&,
    kind:      H3QpackStreamKind,
    buf:       u8[>..]&,
) {
    buf.clear();
    guard h3_peek_qpack_kind(h3_sess, kind, buf) > 0 && buf.len > 0 else { return; }
    var has_pending = false;
    for &tx in state.tx_streams {
        if tx.active && tx.conn_id == conn_id && tx.stream_id == stream_id {
            has_pending = true;
            break;
        }
    }
    if has_pending {
        if h3_queue_edge_tx_suffix(state, conn_id, stream_id, buf[..], H3EdgeWriteMode.ControlNoFin) {
            let _ = h3_consume_qpack_kind(h3_sess, kind, buf.len);
        }
        return;
    }
    let written, _ = quic::quic_server_stream_write(qep, conn_id, stream_id, buf[..], false);
    let off = min(max(written, 0), buf.len);
    if off > 0 {
        let _ = h3_consume_qpack_kind(h3_sess, kind, off);
    }
    if off < buf.len &&
        h3_queue_edge_tx_suffix(state, conn_id, stream_id, buf[off..], H3EdgeWriteMode.ControlNoFin) {
        let _ = h3_consume_qpack_kind(h3_sess, kind, buf.len - off);
    }
}

// Quirk(h3-uni-stream-ids): Hardcodes server-initiated QUIC unidirectional stream
// IDs 3 (control in h3_send_uni_preambles), 7 (QPACK encoder), and 11 (QPACK
// decoder), relying on opening those three streams in fixed order (RFC 9000
// Section 2.1).
fn h3_drain_qpack_streams(
    qep:     quic::QuicServerEndpoint&,
    state:   H3EdgeServerState&,
    conn_id: u64,
    h3_sess: http3::H3EdgeSession&,
    buf:     u8[>..]&,
    served:  i64&,
) {
    let _ = served;
    h3_drain_one_qpack_stream(qep, state, conn_id, 7, h3_sess, H3QpackStreamKind.Encoder, buf);
    h3_drain_one_qpack_stream(qep, state, conn_id, 11, h3_sess, H3QpackStreamKind.Decoder, buf);
}

fn h3_encode_and_send_edge_response(
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeServerState&,
    conn_id:   u64,
    stream_id: u64,
    h3_sess:   http3::H3EdgeSession&,
    res:       const http::Response&,
    resp_wire: u8[>..]&,
    qpack_tx:  u8[>..]&,
    served:    i64&,
) -> bool {
    var extra_map = http::HeaderMap { .. };
    for &e in res.headers.entries {
        let hdr_name = http::entry_name(res.headers, e);
        let hdr_val = http::entry_value(res.headers, e);
        var lname: u8[..256] = [];
        guard hdr_name.len <= lname.cap else { continue; }
        hdr_name.to_lower_ascii(lname);
        let _ = extra_map.append_header(lname[..], hdr_val);
    }
    resp_wire.clear();
    guard http3::h3_edge_encode_response_headers(
        h3_sess, res.status_code, extra_map, resp_wire, stream_id,
    ) else {
        return false;
    }
    if res.body.len > 0 {
        guard http3::h3_edge_encode_data_frame(res.body[..], resp_wire) else { return false; }
    }
    if res.trailers.entries.len > 0 {
        guard http3::h3_edge_encode_response_trailers(h3_sess, res.trailers, resp_wire, stream_id) else {
            return false;
        }
    }
    let ok_w = h3_write_or_queue_edge_stream(
        qep, state, conn_id, stream_id, resp_wire[..], H3EdgeWriteMode.ResponseFin, served,
    );
    h3_drain_qpack_streams(qep, state, conn_id, h3_sess, qpack_tx, served);
    return ok_w;
}

fn h3_copy_edge_non_pseudo_headers(
    headers:   const http::HeaderMap&,
    authority: const u8[:],
    req:       http::Request&,
) -> bool {
    for &e in headers.entries {
        let k = http::entry_name(headers, e);
        if k.len > 0 && k[0] == ':' { continue; }
        let v = http::entry_value(headers, e);
        // Defense(h3-host-authority-match): Rejects mismatched :authority and host and suppresses
        // duplicate host (RFC 9114 Section 4.3.1).
        if authority.len > 0 && k.eq_ascii_fold("host") {
            guard v.eq_ascii_fold(authority) else { return false; }
            continue;
        }
        let _ = http::append_header(req.headers, k, v);
        let known_id = http::identify_known_header(k);
        req.presence_mask |= http::header_id_to_bit(known_id);
    }
    return true;
}

// Defense(h3-sni-coalescing): Rejects requests whose :authority or Host conflicts
// with tls_sni (or resolves to a configured vhost when tls_sni is empty) with 421
// Misdirected Request (RFC 9110, RFC 9114), blocking cross-vhost coalescing.
fn h3_dispatch_edge_pipeline(
    server:    server::HttpServer&,
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeServerState&,
    conn_id:   u64,
    stream_id: u64,
    h3_sess:   http3::H3EdgeSession&,
    tls_sni:   const u8[:],
    peer_ip:   const u8[:],
    method:    const u8[:],
    path:      const u8[:],
    authority: const u8[:],
    headers:   const http::HeaderMap&,
    body:      const u8[:],
    now_ns:    u64,
    resp_wire: u8[>..]&,
    qpack_tx:  u8[>..]&,
    served:    i64&,
) -> bool {
    if server.trust_proxy_headers {
        server.pipeline.trust_proxy_headers = true;
    }
    var req = http::new_request(
        if method.len > 0 { method } else { "GET" },
        if path.len > 0 { path } else { "/" },
    );
    if authority.len > 0 {
        let _ = http::append_header(req.headers, "host", authority);
        req.presence_mask |= http::HDR_PRESENCE_HOST;
    }
    if !h3_copy_edge_non_pseudo_headers(headers, authority, req) {
        let bad_res = http::Response { status_code: rfc::STATUS_BAD_REQUEST, .. };
        return h3_encode_and_send_edge_response(
            qep, state, conn_id, stream_id, h3_sess, bad_res, resp_wire, qpack_tx, served,
        );
    }
    let sni_conflict = if tls_sni.len > 0 {
        server_internal::h2_stream_conflicts_with_sni(tls_sni, authority, req.headers)
    } else if server::sni_registry_count(server.sni_registry) > 0 {
        let raw_h = if authority.len > 0 { authority } else { http::header(req, "host") };
        let norm_h = server_internal::strip_authority_port_and_dot(raw_h);
        let _, has_vhost = server::resolve_sni_credentials(server, norm_h);
        has_vhost
    } else {
        false
    };
    if sni_conflict {
        let mis_res = http::Response { status_code: rfc::STATUS_MISDIRECTED_REQUEST, .. };
        return h3_encode_and_send_edge_response(
            qep, state, conn_id, stream_id, h3_sess, mis_res, resp_wire, qpack_tx, served,
        );
    }
    if body.len > 0 { req.body.append(body); }
    var res = http::Response { .. };
    var future = server_internal::new_inline_handler_future(0);
    server::execute_pipeline(server.pipeline, server.timer, peer_ip, req, now_ns, res, future);
    server.requests_processed = core::add_sat_u64(server.requests_processed, 1);
    return h3_encode_and_send_edge_response(
        qep, state, conn_id, stream_id, h3_sess, res, resp_wire, qpack_tx, served,
    );
}

fn h3_copy_edge_request_headers(
    hev:       const http3::H3EdgeEvent&,
    method:    u8[..16]&,
    path:      u8[..2048]&,
    authority: u8[..256]&,
    dst_hdrs:  http::HeaderMap&,
) {
    let m = http::get_header(hev.headers, ":method");
    let p = http::get_header(hev.headers, ":path");
    let a = http::get_header(hev.headers, ":authority");
    let _ = method.try_set(if m.len > 0 { m } else { "GET" });
    let _ = path.try_set(if p.len > 0 { p } else { "/" });
    let _ = authority.try_set(a);
    dst_hdrs = hev.headers;
}

fn h3_find_active_stream_slot(state: const H3EdgeServerState&, conn_id: u64, stream_id: u64) -> i64 {
    for si in state.streams.len {
        if state.streams[si].active && state.streams[si].conn_id == conn_id &&
            state.streams[si].stream_id == stream_id {
            return si;
        }
    }
    return -1;
}

fn h3_dispatch_completed_edge_stream(
    server:       server::HttpServer&,
    qep:          quic::QuicServerEndpoint&,
    state:        H3EdgeServerState&,
    conn_idx:     i64,
    conn_id:      u64,
    s_idx:        i64,
    now_ns:       u64,
    req_body_tmp: u8[>..]&,
    served:       i64&,
) {
    guard conn_idx >= 0 && conn_idx < state.conns.len &&
        s_idx >= 0 && s_idx < state.streams.len else {
        return;
    }
    let conn_ent .= state.conns[conn_idx];
    let st .= state.streams[s_idx];
    req_body_tmp.clear();
    let body_slice = pooled_buf_slice(state.body_buf[..], st.body_off, st.body_len);
    if body_slice.len > 0 { req_body_tmp.append(body_slice); }
    let _ = h3_dispatch_edge_pipeline(
        server, qep, state, conn_id, st.stream_id, conn_ent.h3_sess,
        conn_ent.tls_sni[..], conn_ent.peer_ip[..],
        st.req_method[..], st.req_path[..], st.req_authority[..], st.req_headers,
        req_body_tmp[..], now_ns, state.resp_wire, state.qpack_tx, served,
    );
    h3_release_stream_slot(state, s_idx);
}

fn h3_poll_conn_edge_events(
    server:   server::HttpServer&,
    qep:      quic::QuicServerEndpoint&,
    state:    H3EdgeServerState&,
    conn_idx: i64,
    now_ns:   u64,
    served:   i64&,
) {
    guard conn_idx >= 0 && conn_idx < state.conns.len else { return; }
    var hev = http3::H3EdgeEvent { .. };
    var req_body_tmp: u8[>..] = [];
    for _ in 64 {
        guard conn_idx >= 0 && conn_idx < state.conns.len else { break; }
        let conn_id = state.conns[conn_idx].conn_id;
        let h3_sess .= state.conns[conn_idx].h3_sess;
        guard http3::h3_edge_poll_event(h3_sess, hev) else { break; }
        // Defense(h3-edge-event-filter): Handles control/reset events before allocating stream
        // slots and resets overflowed streams.
        if hev.kind == http3::H3EdgeEventKind.GoAway || hev.kind == http3::H3EdgeEventKind.ProtocolError {
            continue;
        }
        let existing_only = hev.kind == http3::H3EdgeEventKind.RequestEnd ||
            hev.kind == http3::H3EdgeEventKind.StreamReset;
        if existing_only {
            let found_s = h3_find_active_stream_slot(state, conn_id, hev.stream_id);
            if found_s < 0 { continue; }
            if hev.kind == http3::H3EdgeEventKind.StreamReset {
                h3_release_stream_slot(state, found_s);
                continue;
            }
        }
        let s_idx = h3_find_or_alloc_stream(state, conn_id, hev.stream_id);
        guard s_idx >= 0 && s_idx < state.streams.len else { continue; }
        if hev.kind == http3::H3EdgeEventKind.RequestHead {
            state.streams[s_idx].has_req = true;
            h3_copy_edge_request_headers(
                hev, state.streams[s_idx].req_method, state.streams[s_idx].req_path,
                state.streams[s_idx].req_authority, state.streams[s_idx].req_headers,
            );
        } else if hev.kind == http3::H3EdgeEventKind.RequestData && hev.data.len > 0 {
            let st .= state.streams[s_idx];
            if !pooled_buf_append(
                state.body_buf, state.body_free, st.body_off, st.body_cap, st.body_len,
                hev.data, 1024, max(server.max_body_bytes, 65536),
            ) {
                http3::h3_edge_reset_stream(h3_sess, hev.stream_id);
                h3_release_stream_slot(state, s_idx);
                continue;
            }
        }
        guard s_idx >= 0 && s_idx < state.streams.len else { continue; }
        let done_req = state.streams[s_idx].has_req &&
            (hev.kind == http3::H3EdgeEventKind.RequestEnd ||
             ((hev.kind == http3::H3EdgeEventKind.RequestHead ||
               hev.kind == http3::H3EdgeEventKind.RequestData) && hev.end_stream));
        if done_req {
            h3_dispatch_completed_edge_stream(
                server, qep, state, conn_idx, conn_id, s_idx, now_ns, req_body_tmp, served,
            );
        } else if hev.kind == http3::H3EdgeEventKind.StreamReset {
            h3_release_stream_slot(state, s_idx);
        }
    }
}

fn h3_send_uni_preambles(
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeServerState&,
    conn_id:   u64,
    h3_sess:   http3::H3EdgeSession&,
    ctrl_wire: u8[>..]&,
    qenc_wire: u8[>..]&,
    qdec_wire: u8[>..]&,
    served:    i64&,
) {
    ctrl_wire.clear();
    qenc_wire.clear();
    qdec_wire.clear();
    if http3::h3_edge_encode_uni_preambles(h3_sess, ctrl_wire, qenc_wire, qdec_wire) {
        let _ = h3_write_or_queue_edge_stream(
            qep, state, conn_id, 3, ctrl_wire[..], H3EdgeWriteMode.ControlNoFin, served,
        );
        let _ = h3_write_or_queue_edge_stream(
            qep, state, conn_id, 7, qenc_wire[..], H3EdgeWriteMode.ControlNoFin, served,
        );
        let _ = h3_write_or_queue_edge_stream(
            qep, state, conn_id, 11, qdec_wire[..], H3EdgeWriteMode.ControlNoFin, served,
        );
    }
}

fn h3_provide_sni_or_default_creds(
    server:   const server::HttpServer&,
    qep:      quic::QuicServerEndpoint&,
    conn_id:  u64,
    sni:      const u8[:],
    def_cert: const u8[:],
    def_key:  const u8[:],
) {
    let creds, ok_sni = server::resolve_sni_credentials(server, sni);
    if ok_sni {
        let _ = quic::quic_server_set_credentials_pem(qep, conn_id, creds.cert_pem, creds.key_pem);
        return;
    }
    if def_cert.len > 0 && def_key.len > 0 {
        let _ = quic::quic_server_set_credentials_pem(qep, conn_id, def_cert, def_key);
        return;
    }
    quic::quic_server_close_conn(qep, conn_id, 0x128, "missing server TLS credentials");
}

// Invariant(rfc-9000-stream-demux): Demuxes StreamReadable events by stream ID low
// bits (& 0x03): 2 routes client-initiated unidirectional streams to
// h3_edge_feed_uni_stream, 0 routes client-initiated bidirectional streams to
// h3_edge_feed_bidi_stream (RFC 9000 Section 2.1).
fn h3_dispatch_quic_event(
    server:   server::HttpServer&,
    qep:      quic::QuicServerEndpoint&,
    state:    H3EdgeServerState&,
    qev:      const quic::QuicServerEvent&,
    def_cert: const u8[:],
    def_key:  const u8[:],
    peer_ip:  const u8[:],
    now_ns:   u64,
    served:   i64&,
) {
    if qev.kind == quic::QuicServerEventKind.NeedSniCredentials {
        let c_idx = h3_find_or_alloc_conn(state, qev.conn_id);
        if c_idx >= 0 && c_idx < state.conns.len {
            let _ = state.conns[c_idx].tls_sni.try_set(qev.sni[..]);
            let _ = state.conns[c_idx].peer_ip.try_set(peer_ip);
        }
        h3_provide_sni_or_default_creds(server, qep, qev.conn_id, qev.sni[..], def_cert, def_key);
        return;
    }
    if qev.kind == quic::QuicServerEventKind.ConnectionClosed {
        h3_close_conn_state(state, qev.conn_id);
        return;
    }
    let c_idx = h3_find_or_alloc_conn(state, qev.conn_id);
    guard c_idx >= 0 && c_idx < state.conns.len else { return; }
    if peer_ip.len > 0 && state.conns[c_idx].peer_ip.len == 0 {
        let _ = state.conns[c_idx].peer_ip.try_set(peer_ip);
    }
    if qev.kind == quic::QuicServerEventKind.HandshakeComplete {
        if qev.sni.len > 0 {
            let _ = state.conns[c_idx].tls_sni.try_set(qev.sni[..]);
            let _ = http3::h3_edge_set_tls_sni(state.conns[c_idx].h3_sess, qev.sni[..]);
        }
        guard c_idx < state.conns.len else { return; }
        if !state.conns[c_idx].pre_sent {
            state.conns[c_idx].pre_sent = true;
            h3_send_uni_preambles(
                qep, state, qev.conn_id, state.conns[c_idx].h3_sess,
                state.resp_wire, state.qpack_tx, state.stream_rx, served,
            );
        }
        return;
    }
    guard qev.kind == quic::QuicServerEventKind.StreamReadable else { return; }
    state.stream_rx.clear();
    var fin = false;
    let nr = quic::quic_server_stream_read(qep, qev.conn_id, qev.stream_id, state.stream_rx, fin);
    guard nr >= 0 && c_idx < state.conns.len else { return; }
    if (qev.stream_id & 0x03) == 2 {
        let _ = http3::h3_edge_feed_uni_stream(
            state.conns[c_idx].h3_sess, qev.stream_id, state.stream_rx[..], fin,
        );
        h3_poll_conn_edge_events(server, qep, state, c_idx, now_ns, served);
    } else if (qev.stream_id & 0x03) == 0 {
        let _ = http3::h3_edge_feed_bidi_stream(
            state.conns[c_idx].h3_sess, qev.stream_id, state.stream_rx[..], fin,
        );
        h3_poll_conn_edge_events(server, qep, state, c_idx, now_ns, served);
    }
}

fn h3_step_quic_events(
    server:   server::HttpServer&,
    qep:      quic::QuicServerEndpoint&,
    state:    H3EdgeServerState&,
    def_cert: const u8[:],
    def_key:  const u8[:],
    peer_ip:  const u8[:],
    now_ns:   u64,
    served:   i64&,
) {
    h3_flush_pending_edge_tx(qep, state, served);
    var qev = quic::QuicServerEvent { .. };
    for _ in 64 {
        guard quic::quic_server_poll_event(qep, qev) else { break; }
        h3_dispatch_quic_event(server, qep, state, qev, def_cert, def_key, peer_ip, now_ns, served);
    }
    h3_flush_pending_edge_tx(qep, state, served);
}

fn h3_flush_quic_udp_tx(qep: quic::QuicServerEndpoint&, udp_fd: i64, now_ns: u64) {
    var out_pkt: u8[..1500] = [];
    var out_ip:  u8[..64]   = [];
    var out_p:   u16        = 0;
    for _ in 64 {
        guard quic::quic_server_poll_transmit(qep, now_ns, out_pkt, out_ip, out_p) else { break; }
        let _ = net::udp_sendto_dual(udp_fd, out_pkt[..], out_ip[..], out_p);
    }
}

struct H3EdgeSmallReq {
    active:        bool            = false,
    overflowed:    bool            = false,
    conn_id:       u64             = 0,
    stream_id:     u64             = 0,
    has_req:       bool            = false,
    req_method:    u8[..16]        = [],
    req_path:      u8[..2048]      = [],
    req_authority: u8[..256]       = [],
    req_headers:   http::HeaderMap = http::HeaderMap { .. },
    body:          u8[..16384]     = [],
}

struct H3SmallPendingTx {
    active:    bool        = false,
    conn_id:   u64         = 0,
    stream_id: u64         = 0,
    fin:       bool        = false,
    buf:       u8[..16384] = [],
    sent:      i32         = 0,
}

struct H3L2PeerRoute {
    active: bool                        = false,
    ip:     u8[..48]                    = [],
    port:   u16                         = 0,
    ep:     net_internal::L2UdpEndpoint = net_internal::L2UdpEndpoint { .. },
}

struct H3EdgeSmallState {
    conns:      H3EncryptedConn[..8]  = [],
    reqs:       H3EdgeSmallReq[..4]   = [],
    tx_streams: H3SmallPendingTx[..4] = [],
    l2_peers:   H3L2PeerRoute[..8]    = [],
}

fn h3_cleanup_small_state(state: H3EdgeSmallState&) {
    for &c in state.conns {
        if c.active {
            http3::h3_edge_close(c.h3_sess);
            c = H3EncryptedConn { .. };
        }
    }
    state.reqs.clear();
    state.tx_streams.clear();
    state.l2_peers.clear();
}

fn h3_small_find_or_alloc_conn(state: H3EdgeSmallState&, conn_id: u64) -> i64 {
    for i in state.conns.len {
        if state.conns[i].active && state.conns[i].conn_id == conn_id { return i; }
    }
    for i in state.conns.len {
        guard i < state.conns.len else { break; }
        if !state.conns[i].active {
            let sess = http3::h3_edge_open();
            guard sess.slot_idx >= 0 else { return -1; }
            guard i < state.conns.len else {
                http3::h3_edge_close(sess);
                return -1;
            }
            state.conns[i] = H3EncryptedConn {
                active: true, conn_id: conn_id, h3_sess: sess, ..
            };
            return i;
        }
    }
    guard state.conns.len < state.conns.cap else { return -1; }
    let sess = http3::h3_edge_open();
    guard sess.slot_idx >= 0 else { return -1; }
    guard state.conns.try_push(H3EncryptedConn {
        active: true, conn_id: conn_id, h3_sess: sess, ..
    }) else {
        http3::h3_edge_close(sess);
        return -1;
    }
    return state.conns.len - 1;
}

inline fn h3_small_find_or_alloc_req(
    state:     H3EdgeSmallState&,
    conn_id:   u64,
    stream_id: u64,
) -> i64 {
    for i in state.reqs.len {
        let r .= state.reqs[i];
        if r.active && r.conn_id == conn_id && r.stream_id == stream_id {
            return i;
        }
    }
    for i in state.reqs.len {
        guard i < state.reqs.len else { break; }
        if !state.reqs[i].active {
            state.reqs[i] = H3EdgeSmallReq { active: true, conn_id: conn_id, stream_id: stream_id, .. };
            return i;
        }
    }
    guard state.reqs.try_push(H3EdgeSmallReq { active: true, conn_id: conn_id, stream_id: stream_id, .. }) else {
        return -1;
    }
    return state.reqs.len - 1;
}

inline fn h3_small_release_req(state: H3EdgeSmallState&, idx: i64) {
    guard idx >= 0 && idx < state.reqs.len else { return; }
    state.reqs[idx] = H3EdgeSmallReq { .. };
}

inline fn h3_small_release_conn_records(state: H3EdgeSmallState&, conn_id: u64) {
    for i in state.reqs.len {
        guard i < state.reqs.len else { break; }
        if state.reqs[i].active && state.reqs[i].conn_id == conn_id {
            state.reqs[i] = H3EdgeSmallReq { .. };
        }
    }
    for i in state.tx_streams.len {
        guard i < state.tx_streams.len else { break; }
        if state.tx_streams[i].active && state.tx_streams[i].conn_id == conn_id {
            state.tx_streams[i] = H3SmallPendingTx { .. };
        }
    }
}

inline fn h3_small_flush_pending_tx(qep: quic::QuicServerEndpoint&, state: H3EdgeSmallState&) {
    for i in state.tx_streams.len {
        guard i < state.tx_streams.len else { break; }
        let tx .= state.tx_streams[i];
        guard tx.active else { continue; }
        let pos = min(max(tx.sent as i64, 0), tx.buf.len);
        let rem = tx.buf[pos..];
        let written, ok_w = quic::quic_server_stream_write(qep, tx.conn_id, tx.stream_id, rem, tx.fin);
        if written > 0 && written <= rem.len {
            tx.sent = (pos + written) as i32;
        }
        if ok_w && written == rem.len {
            tx = H3SmallPendingTx { .. };
        }
    }
}

fn h3_small_queue_tail(
    state:     H3EdgeSmallState&,
    conn_id:   u64,
    stream_id: u64,
    rem:       const u8[:],
    fin:       bool,
) -> bool {
    for &tx in state.tx_streams {
        if tx.active && tx.conn_id == conn_id && tx.stream_id == stream_id {
            guard tx.buf.try_append(rem) else { return false; }
            if fin { tx.fin = true; }
            return true;
        }
    }
    for &tx in state.tx_streams {
        if !tx.active {
            tx = H3SmallPendingTx {
                active: true, conn_id: conn_id, stream_id: stream_id, fin: fin, sent: 0, ..
            };
            guard tx.buf.try_set(rem) else {
                tx = H3SmallPendingTx { .. };
                return false;
            }
            return true;
        }
    }
    var rec = H3SmallPendingTx {
        active: true, conn_id: conn_id, stream_id: stream_id, fin: fin, sent: 0, ..
    };
    guard rec.buf.try_set(rem) else { return false; }
    return state.tx_streams.try_push(rec);
}

fn h3_small_write_or_queue(
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeSmallState&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) {
    for &tx in state.tx_streams {
        if tx.active && tx.conn_id == conn_id && tx.stream_id == stream_id {
            let _ = h3_small_queue_tail(state, conn_id, stream_id, data, fin);
            return;
        }
    }
    let written, ok_w = quic::quic_server_stream_write(qep, conn_id, stream_id, data, fin);
    if ok_w && written == data.len { return; }
    let off = min(max(written, 0), data.len);
    let _ = h3_small_queue_tail(state, conn_id, stream_id, data[off..], fin);
}

// Invariant(rfc-9204-qpack-order): Mirrors peek-then-consume ordering on
// H3EdgeSmallState, draining queued QPACK bytes ahead of new direct writes.
fn h3_small_drain_one_qpack_stream(
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeSmallState&,
    conn_id:   u64,
    stream_id: u64,
    h3_sess:   http3::H3EdgeSession&,
    kind:      H3QpackStreamKind,
    qpack_tx:  u8[>..]&,
) {
    qpack_tx.clear();
    guard h3_peek_qpack_kind(h3_sess, kind, qpack_tx) > 0 && qpack_tx.len > 0 else { return; }
    var has_pending = false;
    for &tx in state.tx_streams {
        if tx.active && tx.conn_id == conn_id && tx.stream_id == stream_id {
            has_pending = true;
            break;
        }
    }
    if has_pending {
        if h3_small_queue_tail(state, conn_id, stream_id, qpack_tx[..], false) {
            let _ = h3_consume_qpack_kind(h3_sess, kind, qpack_tx.len);
        }
        return;
    }
    let written, _ = quic::quic_server_stream_write(qep, conn_id, stream_id, qpack_tx[..], false);
    let off = min(max(written, 0), qpack_tx.len);
    if off > 0 {
        let _ = h3_consume_qpack_kind(h3_sess, kind, off);
    }
    if off < qpack_tx.len && h3_small_queue_tail(state, conn_id, stream_id, qpack_tx[off..], false) {
        let _ = h3_consume_qpack_kind(h3_sess, kind, qpack_tx.len - off);
    }
}

inline fn h3_small_send_uni_preambles(
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeSmallState&,
    conn_id:   u64,
    h3_sess:   http3::H3EdgeSession&,
    ctrl_wire: u8[>..]&,
    qenc_wire: u8[>..]&,
    qdec_wire: u8[>..]&,
) {
    ctrl_wire.clear();
    qenc_wire.clear();
    qdec_wire.clear();
    if http3::h3_edge_encode_uni_preambles(h3_sess, ctrl_wire, qenc_wire, qdec_wire) {
        h3_small_write_or_queue(qep, state, conn_id, 3, ctrl_wire[..], false);
        h3_small_write_or_queue(qep, state, conn_id, 7, qenc_wire[..], false);
        h3_small_write_or_queue(qep, state, conn_id, 11, qdec_wire[..], false);
    }
}

inline fn h3_build_small_request(req_rec: const H3EdgeSmallReq&) -> http::Request {
    var req = http::new_request(
        if req_rec.req_method.len > 0 { req_rec.req_method[..] } else { "GET" },
        if req_rec.req_path.len > 0 { req_rec.req_path[..] } else { "/" },
    );
    if req_rec.req_authority.len > 0 {
        let _ = http::append_header(req.headers, "host", req_rec.req_authority[..]);
        req.presence_mask |= http::HDR_PRESENCE_HOST;
    }
    for &e in req_rec.req_headers.entries {
        let k = http::entry_name(req_rec.req_headers, e);
        if k.len > 0 && k[0] == ':' { continue; }
        let _ = http::append_header(req.headers, k, http::entry_value(req_rec.req_headers, e));
        req.presence_mask |= http::header_id_to_bit(http::identify_known_header(k));
    }
    return req;
}

// Defense(h3-sni-coalescing): Applies the same 421 Misdirected Request SNI/vhost
// conflict guard on the small-footprint HTTP/3 state path before execute_pipeline.
inline fn h3_small_send_response(
    server:    server::HttpServer&,
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeSmallState&,
    conn_slot: H3EncryptedConn&,
    req_rec:   const H3EdgeSmallReq&,
    now_ns:    u64,
    resp_wire: u8[>..]&,
    qpack_tx:  u8[>..]&,
) {
    var req = h3_build_small_request(req_rec);
    let sni_conflict = if conn_slot.tls_sni.len > 0 {
        server_internal::h2_stream_conflicts_with_sni(
            conn_slot.tls_sni[..], req_rec.req_authority[..], req.headers,
        )
    } else if server::sni_registry_count(server.sni_registry) > 0 {
        let raw_h = if req_rec.req_authority.len > 0 { req_rec.req_authority[..] } else { http::header(req, "host") };
        let norm_h = server_internal::strip_authority_port_and_dot(raw_h);
        let _, has_vhost = server::resolve_sni_credentials(server, norm_h);
        has_vhost
    } else {
        false
    };
    var res = http::Response { .. };
    if sni_conflict {
        res.status_code = rfc::STATUS_MISDIRECTED_REQUEST;
    } else {
        if server.trust_proxy_headers { server.pipeline.trust_proxy_headers = true; }
        if req_rec.body.len > 0 { req.body.append(req_rec.body[..]); }
        var future = server_internal::new_inline_handler_future(0);
        server::execute_pipeline(server.pipeline, server.timer, conn_slot.peer_ip[..], req, now_ns, res, future);
        server.requests_processed = core::add_sat_u64(server.requests_processed, 1);
    }
    var extra_map = http::HeaderMap { .. };
    for &e in res.headers.entries {
        let hdr_name = http::entry_name(res.headers, e);
        var lname: u8[..256] = [];
        guard hdr_name.len <= lname.cap else { continue; }
        hdr_name.to_lower_ascii(lname);
        let _ = extra_map.append_header(lname[..], http::entry_value(res.headers, e));
    }
    resp_wire.clear();
    guard http3::h3_edge_encode_response_headers(
        conn_slot.h3_sess, res.status_code, extra_map, resp_wire, req_rec.stream_id,
    ) else { return; }
    if res.body.len > 0 {
        guard http3::h3_edge_encode_data_frame(res.body[..], resp_wire) else { return; }
    }
    if res.trailers.entries.len > 0 {
        guard http3::h3_edge_encode_response_trailers(
            conn_slot.h3_sess, res.trailers, resp_wire, req_rec.stream_id,
        ) else { return; }
    }
    h3_small_write_or_queue(qep, state, req_rec.conn_id, req_rec.stream_id, resp_wire[..], true);
    h3_small_drain_one_qpack_stream(
        qep, state, req_rec.conn_id, 7, conn_slot.h3_sess, H3QpackStreamKind.Encoder, qpack_tx,
    );
    h3_small_drain_one_qpack_stream(
        qep, state, req_rec.conn_id, 11, conn_slot.h3_sess, H3QpackStreamKind.Decoder, qpack_tx,
    );
}

inline fn h3_small_send_413_or_response(
    server:    server::HttpServer&,
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeSmallState&,
    conn_slot: H3EncryptedConn&,
    rec:       const H3EdgeSmallReq&,
    now_ns:    u64,
    resp_wire: u8[>..]&,
    qpack_tx:  u8[>..]&,
) {
    if !rec.overflowed {
        h3_small_send_response(server, qep, state, conn_slot, rec, now_ns, resp_wire, qpack_tx);
        return;
    }
    resp_wire.clear();
    let empty_hdrs = http::HeaderMap { .. };
    if http3::h3_edge_encode_response_headers(
        conn_slot.h3_sess, rfc::STATUS_CONTENT_TOO_LARGE, empty_hdrs, resp_wire, rec.stream_id,
    ) {
        h3_small_write_or_queue(qep, state, rec.conn_id, rec.stream_id, resp_wire[..], true);
    }
}

fn h3_small_find_active_req(state: const H3EdgeSmallState&, conn_id: u64, stream_id: u64) -> i64 {
    for ri in state.reqs.len {
        if state.reqs[ri].active && state.reqs[ri].conn_id == conn_id &&
            state.reqs[ri].stream_id == stream_id {
            return ri;
        }
    }
    return -1;
}

inline fn h3_poll_small_edge_events(
    server:    server::HttpServer&,
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeSmallState&,
    conn_slot: H3EncryptedConn&,
    conn_id:   u64,
    now_ns:    u64,
    hev:       http3::H3EdgeEvent&,
    resp_wire: u8[>..]&,
    qpack_tx:  u8[>..]&,
) {
    while http3::h3_edge_poll_event(conn_slot.h3_sess, hev) {
        if hev.kind == http3::H3EdgeEventKind.GoAway || hev.kind == http3::H3EdgeEventKind.ProtocolError {
            continue;
        }
        if hev.kind == http3::H3EdgeEventKind.RequestEnd || hev.kind == http3::H3EdgeEventKind.StreamReset {
            let found_r = h3_small_find_active_req(state, conn_id, hev.stream_id);
            if found_r < 0 { continue; }
            if hev.kind == http3::H3EdgeEventKind.StreamReset {
                h3_small_release_req(state, found_r);
                continue;
            }
        }
        let r_idx = h3_small_find_or_alloc_req(state, conn_id, hev.stream_id);
        guard r_idx >= 0 && r_idx < state.reqs.len else { continue; }
        if hev.kind == http3::H3EdgeEventKind.RequestHead {
            state.reqs[r_idx].has_req = true;
            h3_copy_edge_request_headers(
                hev, state.reqs[r_idx].req_method, state.reqs[r_idx].req_path,
                state.reqs[r_idx].req_authority, state.reqs[r_idx].req_headers,
            );
        } else if hev.kind == http3::H3EdgeEventKind.RequestData && hev.data.len > 0 {
            let eff_cap = if server.max_body_bytes > 0 {
                min(server.max_body_bytes, state.reqs[r_idx].body.cap)
            } else {
                state.reqs[r_idx].body.cap
            };
            let cur_blen = state.reqs[r_idx].body.len;
            if cur_blen > eff_cap || hev.data.len > eff_cap - cur_blen ||
                !state.reqs[r_idx].body.try_append(hev.data) {
                state.reqs[r_idx].overflowed = true;
            }
        } else if hev.kind == http3::H3EdgeEventKind.StreamReset {
            h3_small_release_req(state, r_idx);
            continue;
        }
        guard r_idx >= 0 && r_idx < state.reqs.len else { continue; }
        let rec .= state.reqs[r_idx];
        let done_req = rec.active && rec.has_req &&
            (hev.kind == http3::H3EdgeEventKind.RequestEnd ||
             ((hev.kind == http3::H3EdgeEventKind.RequestHead ||
               hev.kind == http3::H3EdgeEventKind.RequestData) && hev.end_stream));
        if done_req {
            h3_small_send_413_or_response(server, qep, state, conn_slot, rec, now_ns, resp_wire, qpack_tx);
            h3_small_release_req(state, r_idx);
        }
    }
}

fn h3_dispatch_small_quic_event(
    server:    server::HttpServer&,
    qep:       quic::QuicServerEndpoint&,
    state:     H3EdgeSmallState&,
    qev:       const quic::QuicServerEvent&,
    def_cert:  const u8[:],
    def_key:   const u8[:],
    peer_ip:   const u8[:],
    now_ns:    u64,
    hev:       http3::H3EdgeEvent&,
    stream_rx: u8[>..]&,
    resp_wire: u8[>..]&,
    qpack_tx:  u8[>..]&,
) {
    if qev.kind == quic::QuicServerEventKind.ConnectionClosed {
        h3_small_release_conn_records(state, qev.conn_id);
        for &c in state.conns {
            if c.active && c.conn_id == qev.conn_id { http3::h3_edge_close(c.h3_sess); c = H3EncryptedConn { .. }; }
        }
        return;
    }
    let c_idx = h3_small_find_or_alloc_conn(state, qev.conn_id);
    guard c_idx >= 0 && c_idx < state.conns.len else {
        quic::quic_server_close_conn(qep, qev.conn_id, 0x100, "connection limit reached");
        return;
    }
    let conn_slot .= state.conns[c_idx];
    if peer_ip.len > 0 && conn_slot.peer_ip.len == 0 { let _ = conn_slot.peer_ip.try_set(peer_ip); }
    if qev.kind == quic::QuicServerEventKind.NeedSniCredentials {
        let _ = conn_slot.tls_sni.try_set(qev.sni[..]);
        h3_provide_sni_or_default_creds(server, qep, qev.conn_id, qev.sni[..], def_cert, def_key);
        return;
    }
    if qev.kind == quic::QuicServerEventKind.HandshakeComplete && !conn_slot.pre_sent {
        conn_slot.pre_sent = true;
        if qev.sni.len > 0 {
            let _ = conn_slot.tls_sni.try_set(qev.sni[..]);
            let _ = http3::h3_edge_set_tls_sni(conn_slot.h3_sess, qev.sni[..]);
        }
        h3_small_send_uni_preambles(qep, state, qev.conn_id, conn_slot.h3_sess, resp_wire, qpack_tx, stream_rx);
        return;
    }
    guard qev.kind == quic::QuicServerEventKind.StreamReadable else { return; }
    stream_rx.clear();
    var fin = false;
    guard quic::quic_server_stream_read(qep, qev.conn_id, qev.stream_id, stream_rx, fin) >= 0 else { return; }
    if (qev.stream_id & 0x03) == 2 {
        let _ = http3::h3_edge_feed_uni_stream(conn_slot.h3_sess, qev.stream_id, stream_rx[..], fin);
        h3_poll_small_edge_events(server, qep, state, conn_slot, qev.conn_id, now_ns, hev, resp_wire, qpack_tx);
        return;
    }
    guard (qev.stream_id & 0x03) == 0 else { return; }
    let _ = http3::h3_edge_feed_bidi_stream(conn_slot.h3_sess, qev.stream_id, stream_rx[..], fin);
    h3_poll_small_edge_events(server, qep, state, conn_slot, qev.conn_id, now_ns, hev, resp_wire, qpack_tx);
}

fn h3_step_small_quic_events(
    server:   server::HttpServer&,
    qep:      quic::QuicServerEndpoint&,
    state:    H3EdgeSmallState&,
    def_cert: const u8[:],
    def_key:  const u8[:],
    peer_ip:  const u8[:],
    now_ns:   u64,
) {
    h3_small_flush_pending_tx(qep, state);
    var stream_rx: u8[>..] = [];
    var resp_wire: u8[>..] = [];
    var qpack_tx:  u8[>..] = [];
    var qev = quic::QuicServerEvent { .. };
    var hev = http3::H3EdgeEvent { .. };
    var req_body_tmp: u8[>..] = [];
    for _ in 64 {
        guard quic::quic_server_poll_event(qep, qev) else { break; }
        h3_dispatch_small_quic_event(
            server, qep, state, qev, def_cert, def_key, peer_ip, now_ns, hev, stream_rx, resp_wire, qpack_tx,
        );
    }
    h3_small_flush_pending_tx(qep, state);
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

// Defense(l2-ipv6-distinct-ip): Formats all 16 IPv6 bytes instead of a constant "ipv6-l2" tag so
// distinct peers sharing a UDP port keep separate L2 routes and rate-limit keys.
fn format_l2_client_ip(ep: const net_internal::L2UdpEndpoint&) -> u8[..48] {
    var out_ip: u8[..48] = [];
    if ep.is_ipv6 {
        let hex: const u8[16] = "0123456789abcdef";
        for g in 8 {
            if g > 0 {
                let _ = out_ip.try_push(':');
            }
            let b0 = ep.ip[g * 2] as i64;
            let b1 = ep.ip[g * 2 + 1] as i64;
            let _ = out_ip.try_push(hex[(b0 >> 4) & 0xF]);
            let _ = out_ip.try_push(hex[b0 & 0xF]);
            let _ = out_ip.try_push(hex[(b1 >> 4) & 0xF]);
            let _ = out_ip.try_push(hex[b1 & 0xF]);
        }
        return out_ip;
    }
    format_ipv4_octets(ep.ip[0], ep.ip[1], ep.ip[2], ep.ip[3], out_ip);
    return out_ip;
}

inline fn record_l2_peer_route(
    state: H3EdgeSmallState&,
    ip:    const u8[:],
    ep:    const net_internal::L2UdpEndpoint&,
) {
    for &r in state.l2_peers {
        if r.active && r.port == ep.port && r.ip[..] == ip {
            r.ep = ep;
            return;
        }
    }
    for &r in state.l2_peers {
        if !r.active {
            r = H3L2PeerRoute { active: true, port: ep.port, ep: ep, .. };
            let _ = r.ip.try_set(ip);
            return;
        }
    }
    var rec = H3L2PeerRoute { active: true, port: ep.port, ep: ep, .. };
    if rec.ip.try_set(ip) {
        let _ = state.l2_peers.try_push(rec);
    }
}

fn resolve_l2_peer_route(
    state:    const H3EdgeSmallState&,
    ip:       const u8[:],
    port:     u16,
    fallback: const net_internal::L2UdpEndpoint&,
) -> net_internal::L2UdpEndpoint, bool {
    for &r in state.l2_peers {
        if r.active && r.port == port && r.ip[..] == ip {
            return r.ep, true;
        }
    }
    if port == fallback.port {
        return fallback, true;
    }
    return net_internal::L2UdpEndpoint { .. }, false;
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
    record_l2_peer_route(ep.edge_state, cli_ip[..], parsed.src);
    var udp_reply: u8[..1472] = [];
    var dst_ip:    u8[..64]   = [];
    var dst_port:  u16        = 0;
    guard server::handle_h3_quic_datagram_peer(
        server, ep, cli_ip[..], parsed.src.port, rx_frame[pay_off..pay_end],
        now_ns, udp_reply, dst_ip, dst_port,
    ) else {
        return false;
    }
    let dst_ep, ok_dst = resolve_l2_peer_route(ep.edge_state, dst_ip[..], dst_port, parsed.src);
    guard ok_dst else { return false; }
    out_tx_frame.clear();
    return net_internal::encode_l2_udp_frame(parsed.dst, dst_ep, udp_reply[..], ip_id, out_tx_frame);
}

fn recycle_af_xdp_completions(xsk: net_internal::AfXdpSocket&) {
    for _ in 64 {
        let comp_addr, ok_c = net_internal::af_xdp_complete_pop(xsk);
        guard ok_c else { break; }
        let _ = net_internal::af_xdp_fill_push(xsk, comp_addr);
    }
}

// Defense(umem-leak): Returns desc.addr via af_xdp_fill_push on every drop, failed
// decode/write, or failed af_xdp_tx_submit branch, and drains completed TX frames in
// recycle_af_xdp_completions. Missing any return path permanently leaks UMEM frames.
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

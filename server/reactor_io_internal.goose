// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal reactor socket/kTLS/TLS ingress reads, H1/H2 dispatch, TLS unsealing, and readiness event loops.
// ============================================================================
// Internal Reactor Socket/kTLS/TLS I/O Loops (server/reactor_io_internal.goose)
// ----------------------------------------------------------------------------
//   reactor_dispatch_events -> accept TLS / handle completed RX / flush TX
//     -> reactor_handle_ingress -> reactor_process_slot_plaintext (H1/H2/WS)
//     -> reactor_send_slot_wire / reactor_request_slot_close
//
// Usage:
//   server_internal::reactor_dispatch_events(wk, srv, stage, n_events);
//   server_internal::reactor_request_slot_close(wk, slot);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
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
import net.proxy_protocol;
import net.proxy_protocol_internal;
import net.io_host;
import net.driver;
import net.proxy_protocol;
import tls.session;
import tls.handshake;
import tls.backend;
import tls.pem;
import tls.server_handshake;
import realtime.websocket;
import realtime.ws_handshake;
import realtime.ws_pmd_internal;
import realtime.internal;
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
import .reactor_dispatch;
import .reactor_plaintext;
import .reactor_tls;
import .reactor_events;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace realtime = wing_realtime;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
inline fn is_slot_proxy_verified(table: const server::SoAConnTable&, slot: i64, conn: i64) -> bool {
    guard slot >= 0 && slot < table.peers.len && slot < table.meta.len
        && slot < table.peers.len else {
        return false;
    }
    let cur_gen = table.meta[slot].generation;
    return cur_gen != 0
        && table.peers[slot].proxy_verified_gen == cur_gen
        && table.peers[slot].proxy_verified_conn == conn
        && table.peers[slot].proxy_verified_hash == table.peers[slot].peer_ip_hash;
}

inline fn mark_slot_proxy_verified(table: server::SoAConnTable&, slot: i64, conn: i64) {
    guard slot >= 0 && slot < table.peers.len && slot < table.meta.len
        && slot < table.peers.len else {
        return;
    }
    table.peers[slot].proxy_verified_gen = table.meta[slot].generation;
    table.peers[slot].proxy_verified_conn = conn;
    table.peers[slot].proxy_verified_hash = table.peers[slot].peer_ip_hash;
}

struct SmartNicKtlsSender {
    _unused: u8 = 0,
}

inline fn ktls_send_record(
    _sender:     SmartNicKtlsSender&,
    conn:        i64,
    wire:        const u8[:],
    record_type: u8,
) -> i32 {
    return net_internal::smartnic_send_record(conn, wire, record_type);
}

// Drains all application record bytes through kTLS `sender`, retrying `EAGAIN` (-2).
inline fn reactor_drain_ktls_wire<KtlsSender>(
    sender: KtlsSender&,
    conn:   i64,
    wire:   const u8[:],
) -> bool {
    var sent_total: i64 = 0;
    var retries:    i32 = 0;
    let wire_len = wire.len;
    while sent_total < wire_len {
        guard sent_total >= 0 && sent_total < wire.len else { break; }
        let sent = sender.ktls_send_record(
            conn, wire[sent_total..], rfc::TLS_CONTENT_APPLICATION_DATA,
        );
        if sent > 0 {
            let chunk_sent = min(sent as i64, wire.len - sent_total);
            sent_total += chunk_sent;
            retries = 0;
            continue;
        }
        // Defense(ktls-no-worker-sleep): Bounds EAGAIN spins to 64 tries without sleeping 1.5s
        // inside the reactor worker.
        guard sent == -2 && retries < 64 else { return false; }
        retries += 1;
    }
    return true;
}

const REACTOR_TLS_HS_WAIT_SNI: i32 = -2;

const REACTOR_TLS_HS_WAIT_PROXY: i32 = -3;

// Drains up to 4 turns of non-blocking TCP ingress into dynamically bounded chunk buffer.
// Returns (any_recvd, is_closed).
// Defense(reactor-eof-after-data): Returns any_recvd || chunk.len > 0 and suppresses close when
// EOF/-1 follows earlier bytes; removing drops complete pipelined requests.
fn reactor_read_bounded_turns(conn: i64, chunk: ReactorIngressBuf&) -> bool, bool {
    var any_recvd = false;
    for _ in 4 {
        let offset = chunk.len;
        if offset >= chunk.bytes.len {
            guard ensure_reactor_chunk_cap(chunk, offset + REACTOR_INGRESS_INIT_CAP) else { break; }
        }
        let cap = min(REACTOR_INGRESS_CAP, chunk.bytes.len);
        guard offset >= 0 && offset < cap && cap <= chunk.bytes.len else { break; }
        let recvd: i64 = net::tcp_recv_nonblocking_slice(conn, chunk.bytes[offset..cap]);
        if recvd <= 0 {
            let closed = recvd == 0 || recvd == -1;
            return any_recvd || (closed && chunk.len > 0), closed && !any_recvd;
        }
        chunk.len = min(offset + recvd, cap);
        any_recvd = true;
        if chunk.len < cap { break; }
    }
    return any_recvd, false;
}

// Restores buffered leftover bytes into active chunk and frees the pooled slice immediately.
fn reactor_load_leftover(
    wk:            ReactorWorkerContext&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    chunk:         ReactorIngressBuf&,
) {
    guard slot >= 0 && slot < table.meta.len else { return; }
    let prev_len = table.meta[slot].leftover_len as i64;
    let prev_off = table.meta[slot].leftover_off;
    let end_off = prev_off + prev_len;
    guard prev_len > 0 && prev_len <= REACTOR_LEFTOVER_CAP &&
        ensure_reactor_chunk_cap(chunk, prev_len) else {
        table.meta[slot].leftover_len = 0;
        table.meta[slot].leftover_off = -1;
        return;
    }
    guard prev_off >= 0 && prev_off <= end_off && end_off <= leftover_pool.items.len else {
        table.meta[slot].leftover_len = 0;
        table.meta[slot].leftover_off = -1;
        return;
    }
    let src_bytes = leftover_pool.items[prev_off..end_off];
    core::copy_bytes_fast(chunk.bytes[..], 0, src_bytes);
    chunk.len = prev_len;
    reactor_free_slot_leftover(wk, table, leftover_pool, slot);
}

// Leases exact byte length from `slice_pool<u8>` to carry unconsumed wire bytes across turns.
fn reactor_save_leftover(
    wk:            ReactorWorkerContext&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    rem:           const u8[:],
) -> bool {
    guard is_valid_slot(table, slot) && rem.len <= REACTOR_LEFTOVER_CAP else { return false; }
    reactor_free_slot_leftover(wk, table, leftover_pool, slot);
    guard rem.len > 0 else { return true; }
    let leased = leftover_pool.realloc_slice(leftover_pool.items[0..0], rem.len);
    if leased.len >= rem.len {
        core::copy_bytes_fast(leased, 0, rem);
    }
    let off = leftover_pool.items.range_index(leased, "reactor_save_leftover: invalid pool slice");
    guard slot >= 0 && slot < table.meta.len else { return false; }
    table.meta[slot].leftover_off = off;
    table.meta[slot].leftover_len = rem.len as u32;
    wk.state.leftover_leased_bytes += rem.len;
    wk.state.leftover_leased_slots += 1;
    wk.state.leftover_pool_hwm = leftover_pool.items.len;
    return true;
}

inline fn reactor_arm_slot_write(
    accel: net::ReactorAccelRuntime&,
    table: server::SoAConnTable&,
    slot:  i64,
    conn:  i64,
) {
    guard slot >= 0 && slot < table.meta.len && conn > 0 && !table.meta[slot].tx_write_armed else {
        return;
    }
    if accel.mode == net::ReactorAccelMode.Kqueue && accel.kq_fd >= 0 {
        let kq_udata = net::reactor_readiness_udata(accel, slot);
        guard kq_udata != 0 else { return; }
        let ev = net_internal::Kevent {
            ident:  conn as u64,
            filter: net_internal::EVFILT_WRITE,
            flags:  net_internal::EV_ADD | net_internal::EV_ENABLE,
            fflags: 0,
            data:   0,
            udata:  kq_udata,
        };
        if accel.kq_changes.try_push(ev) {
            table.meta[slot].tx_write_armed = true;
        }
        return;
    }
    guard accel.epfd >= 0 else { return; }
    let ep_udata = net::reactor_readiness_udata(accel, slot);
    guard ep_udata != 0 else { return; }
    let is_accel = slot >= 0 && slot < accel.slot_accel.len && accel.slot_accel[slot];
    if is_accel {
        if accel.mode == net::ReactorAccelMode.Rio { return; }
        if slot < accel.slot_tx_inflight.len && accel.slot_tx_inflight[slot] { return; }
        if slot < accel.slot_tx_notif_pending.len && accel.slot_tx_notif_pending[slot] { return; }
    }
    let want_ev = if is_accel { net::EPOLL_WRITE } else { net::EPOLL_READ | net::EPOLL_WRITE };
    var armed = net::epoll_mod(accel.epfd, conn, want_ev, ep_udata);
    if !armed && is_accel {
        armed = net::epoll_add(accel.epfd, conn, net::EPOLL_WRITE, ep_udata);
        if armed {
            accel.epfd_registered_count = goose_core::add_sat_i64(accel.epfd_registered_count, 1) as i32;
        }
    }
    if armed {
        table.meta[slot].tx_write_armed = true;
        if accel.mode == net::ReactorAccelMode.IoUring {
            net::reactor_arm_uring_epoll_poll(accel);
        }
    }
}

inline fn reactor_disarm_slot_write(
    accel: net::ReactorAccelRuntime&,
    table: server::SoAConnTable&,
    slot:  i64,
    conn:  i64,
) {
    guard slot >= 0 && slot < table.meta.len && conn > 0 && table.meta[slot].tx_write_armed else {
        return;
    }
    if accel.mode == net::ReactorAccelMode.Kqueue && accel.kq_fd >= 0 {
        reactor_disarm_kq_write(accel, conn);
        table.meta[slot].tx_write_armed = false;
        return;
    }
    guard accel.epfd >= 0 else { return; }
    if slot < net::REACTOR_ACCEL_SLOTS && accel.slot_accel[slot] {
        if net::epoll_del(accel.epfd, conn) {
            accel.epfd_registered_count = max(0, goose_core::sub_sat_i64(accel.epfd_registered_count, 1)) as i32;
        }
        table.meta[slot].tx_write_armed = false;
        return;
    }
    let ep_udata = net::reactor_readiness_udata(accel, slot);
    if ep_udata != 0 {
        let _ = net::epoll_mod(accel.epfd, conn, net::EPOLL_READ, ep_udata);
    }
    table.meta[slot].tx_write_armed = false;
}

inline fn reactor_arm_tx_stall_deadline(table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.tx_stall_deadlines_ms.len else { return; }
    if table.tx_stall_deadlines_ms[slot] == 0 {
        let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
        table.tx_stall_deadlines_ms[slot] = goose_core::add_sat_i64(now_ms, 30000);
    }
}

fn reactor_queue_slot_tx_bytes(
    accel:    net::ReactorAccelRuntime&,
    tx_items: u8[>..]&,
    tx_free:  PooledBufSpan[>..<]&,
    table:    server::SoAConnTable&,
    slot:     i64,
    conn:     i64,
    raw_wire: const u8[:],
) -> bool {
    guard raw_wire.len > 0 else { return true; }
    guard slot >= 0 && slot < table.meta.len else {
        return false;
    }
    guard pooled_buf_append(
        tx_items, tx_free,
        table.meta[slot].tx_off, table.meta[slot].tx_cap, table.meta[slot].tx_len,
        raw_wire, 1024, REACTOR_MAX_SLOT_TX_CAP,
    ) else {
        return false;
    }
    reactor_arm_tx_stall_deadline(table, slot);
    reactor_arm_slot_write(accel, table, slot, conn);
    return true;
}

inline fn reactor_flush_rio_slot_tx(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) -> bool {
    guard slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS &&
        slot < table.meta.len else {
        return false;
    }
    let pend = pooled_buf_slice(wk.tx_items[..], table.meta[slot].tx_off, table.meta[slot].tx_len);
    let pend_len = pend.len;
    var off: i64 = 0;
    while off < pend_len &&
        wk.accel.slot_rio_tx_inflight[slot] < net::REACTOR_RIO_MAX_TX_INFLIGHT &&
        wk.accel.tx_small_free_len > 0 {
        let chunk_n = min(pend_len - off, net::REACTOR_ACCEL_BUF_SIZE);
        let end_off = off + chunk_n;
        guard off >= 0 && off <= end_off && chunk_n > 0 && end_off <= pend.len else { break; }
        if !net::reactor_submit_accel_async_tx(wk.accel, slot, conn, pend[off..end_off]) {
            if off == 0 && wk.accel.slot_rio_tx_inflight[slot] == 0 {
                reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
                return false;
            }
            break;
        }
        off = end_off;
    }
    if off > 0 && slot < table.meta.len {
        pooled_buf_consume(
            wk.tx_items, wk.tx_free,
            table.meta[slot].tx_off, table.meta[slot].tx_cap, table.meta[slot].tx_len, off,
        );
    }
    if slot < table.meta.len && table.meta[slot].tx_len > 0 && wk.accel.slot_rio_tx_inflight[slot] == 0 {
        wk.accel.rio_tx_pool_starved = true;
    }
    return true;
}

fn reactor_flush_slot_tx(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) -> bool {
    guard is_active_slot(table, slot) &&
        slot >= 0 && slot < table.fds.len &&
        slot < table.meta.len else {
        return false;
    }
    let conn = table.fds[slot];
    if table.meta[slot].tx_len == 0 {
        reactor_disarm_slot_write(wk.accel, table, slot, conn);
        let accel_busy = slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_tx_inflight[slot];
        if slot < table.meta.len && table.meta[slot].close_after_tx && !accel_busy {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return false;
        }
        return true;
    }
    if slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_accel[slot] {
        if wk.accel.mode == net::ReactorAccelMode.Rio && wk.accel.rio_tx_cq == 0 {
            return reactor_flush_rio_slot_tx(
                wk, server, epfd, table, leftover_pool, slot, conn, slot_pool, total_served,
            );
        }
        if wk.accel.slot_tx_inflight[slot] || wk.accel.slot_tx_notif_pending[slot] {
            reactor_disarm_slot_write(wk.accel, table, slot, conn);
            return true;
        }
        let pend_a = pooled_buf_slice(wk.tx_items[..], table.meta[slot].tx_off, table.meta[slot].tx_len);
        let max_chunk = if wk.accel.mode == net::ReactorAccelMode.IoUring {
            net::REACTOR_URING_TX_BUF_SIZE
        } else if wk.accel.mode == net::ReactorAccelMode.Rio {
            net::REACTOR_ACCEL_BUF_SIZE
        } else {
            65536
        };
        let chunk_n = min(pend_a.len, max_chunk);
        let ok_sub = chunk_n >= 0 && chunk_n <= pend_a.len &&
            net::reactor_submit_accel_async_tx(wk.accel, slot, conn, pend_a[..chunk_n]);
        if ok_sub && slot < table.meta.len {
            pooled_buf_consume(
                wk.tx_items, wk.tx_free,
                table.meta[slot].tx_off, table.meta[slot].tx_cap, table.meta[slot].tx_len, chunk_n,
            );
            if slot >= 0 && slot < table.meta.len && table.meta[slot].tx_len == 0 {
                reactor_disarm_slot_write(wk.accel, table, slot, conn);
            }
            return true;
        }
        if ok_sub { return true; }
        if wk.accel.mode == net::ReactorAccelMode.Rio {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return false;
        }
    }
    guard slot < table.meta.len else { return false; }
    let pending = pooled_buf_slice(wk.tx_items[..], table.meta[slot].tx_off, table.meta[slot].tx_len);
    var sent_out: i64 = 0;
    let rc = net::reactor_drain_cork_wire_nb(conn, pending, sent_out);
    if sent_out > 0 && slot < table.meta.len {
        pooled_buf_consume(
            wk.tx_items, wk.tx_free,
            table.meta[slot].tx_off, table.meta[slot].tx_cap, table.meta[slot].tx_len, sent_out,
        );
        if slot < table.tx_stall_deadlines_ms.len {
            table.tx_stall_deadlines_ms[slot] = 0;
        }
    }
    if rc == -1 {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    if slot < table.meta.len && table.meta[slot].tx_len == 0 {
        reactor_disarm_slot_write(wk.accel, table, slot, conn);
        if slot < table.meta.len && table.meta[slot].close_after_tx {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return false;
        }
        return true;
    }
    reactor_arm_tx_stall_deadline(table, slot);
    reactor_arm_slot_write(wk.accel, table, slot, conn);
    return true;
}

inline fn reactor_send_slot_rio_pipelined(
    accel:    net::ReactorAccelRuntime&,
    tx_items: u8[>..]&,
    tx_free:  PooledBufSpan[>..<]&,
    table:    server::SoAConnTable&,
    slot:     i64,
    conn:     i64,
    wire:     const u8[:],
) -> bool {
    guard slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS else { return false; }
    let wire_len = wire.len;
    var off: i64 = 0;
    while off < wire_len &&
        accel.slot_rio_tx_inflight[slot] < net::REACTOR_RIO_MAX_TX_INFLIGHT &&
        accel.tx_small_free_len > 0 {
        let chunk_n = min(wire_len - off, net::REACTOR_ACCEL_BUF_SIZE);
        let end_off = off + chunk_n;
        guard off >= 0 && off <= end_off && chunk_n > 0 && end_off <= wire.len else { return false; }
        if !net::reactor_submit_accel_async_tx(accel, slot, conn, wire[off..end_off]) {
            if off == 0 && accel.slot_rio_tx_inflight[slot] == 0 { return false; }
            break;
        }
        off = end_off;
    }
    guard off < wire.len else { return true; }
    guard off >= 0 && off <= wire.len else { return false; }
    if accel.slot_rio_tx_inflight[slot] == 0 {
        accel.rio_tx_pool_starved = true;
    }
    return reactor_queue_slot_tx_bytes(accel, tx_items, tx_free, table, slot, conn, wire[off..]);
}

inline fn reactor_try_inline_uring_tx(
    accel:    net::ReactorAccelRuntime&,
    tx_items: u8[>..]&,
    tx_free:  PooledBufSpan[>..<]&,
    table:    server::SoAConnTable&,
    slot:     i64,
    conn:     i64,
    wire:     const u8[:],
) -> bool {
    // Fast inline non-blocking send avoids slab copy, SEND SQE/CQE, and epoll spill under load.
    var sent_out: i64 = 0;
    let rc = net::reactor_drain_cork_wire_nb(conn, wire, sent_out);
    if rc == 0 {
        return true;
    }
    guard rc != -1 else { return false; }
    let rem_off = clamp(sent_out, 0, wire.len);
    guard rem_off >= 0 && rem_off <= wire.len else { return false; }
    let rem_wire = wire[rem_off..];
    if net::reactor_submit_accel_async_tx(accel, slot, conn, rem_wire) {
        return true;
    }
    return reactor_queue_slot_tx_bytes(accel, tx_items, tx_free, table, slot, conn, rem_wire);
}

inline fn reactor_send_slot_raw_wire(
    accel:    net::ReactorAccelRuntime&,
    tx_items: u8[>..]&,
    tx_free:  PooledBufSpan[>..<]&,
    table:    server::SoAConnTable&,
    slot:     i64,
    conn:     i64,
    wire:     const u8[:],
) -> bool {
    guard wire.len > 0 else { return true; }
    guard slot >= 0 && slot < table.meta.len else { return false; }
    if table.meta[slot].tx_len > 0 {
        return reactor_queue_slot_tx_bytes(accel, tx_items, tx_free, table, slot, conn, wire);
    }
    if slot < net::REACTOR_ACCEL_SLOTS && accel.slot_accel[slot] {
        if accel.mode == net::ReactorAccelMode.Rio && accel.rio_tx_cq == 0 {
            return reactor_send_slot_rio_pipelined(accel, tx_items, tx_free, table, slot, conn, wire);
        }
        let max_async = if accel.mode == net::ReactorAccelMode.IoUring {
            net::REACTOR_URING_TX_BUF_SIZE
        } else if accel.mode == net::ReactorAccelMode.Rio {
            net::REACTOR_ACCEL_BUF_SIZE
        } else {
            65536
        };
        let can_async = !accel.slot_tx_inflight[slot] && !accel.slot_tx_notif_pending[slot];
        if accel.mode == net::ReactorAccelMode.Rio {
            if !can_async {
                return reactor_queue_slot_tx_bytes(accel, tx_items, tx_free, table, slot, conn, wire);
            }
            let first_n = min(wire.len, max_async);
            guard first_n > 0 && first_n <= wire.len &&
                net::reactor_submit_accel_async_tx(accel, slot, conn, wire[..first_n]) else {
                return false;
            }
            if first_n < wire.len {
                return reactor_queue_slot_tx_bytes(accel, tx_items, tx_free, table, slot, conn, wire[first_n..]);
            }
            return true;
        }
        if can_async && wire.len <= max_async {
            if accel.mode == net::ReactorAccelMode.IoUring {
                return reactor_try_inline_uring_tx(accel, tx_items, tx_free, table, slot, conn, wire);
            }
            if net::reactor_submit_accel_async_tx(accel, slot, conn, wire) {
                return true;
            }
        }
        guard reactor_queue_slot_tx_bytes(accel, tx_items, tx_free, table, slot, conn, wire) else {
            return false;
        }
        let sent_first = can_async && wire.len > max_async && max_async >= 0 && max_async <= wire.len &&
            net::reactor_submit_accel_async_tx(accel, slot, conn, wire[..max_async]);
        guard sent_first && slot >= 0 && slot < table.meta.len else {
            return true;
        }
        reactor_disarm_slot_write(accel, table, slot, conn);
        pooled_buf_consume(
            tx_items, tx_free, table.meta[slot].tx_off, table.meta[slot].tx_cap, table.meta[slot].tx_len, max_async,
        );
        return true;
    }
    var sent_out: i64 = 0;
    let rc = net::reactor_drain_cork_wire_nb(conn, wire, sent_out);
    if rc == 0 {
        return true;
    }
    if rc == -2 {
        let rem_off = clamp(sent_out, 0, wire.len);
        guard rem_off >= 0 && rem_off <= wire.len else { return false; }
        return reactor_queue_slot_tx_bytes(accel, tx_items, tx_free, table, slot, conn, wire[rem_off..]);
    }
    return false;
}

inline fn reactor_seal_and_send_tls_chunk(
    accel:        net::ReactorAccelRuntime&,
    tx_items:     u8[>..]&,
    tx_free:      PooledBufSpan[>..<]&,
    tls_seal_buf: u8[..65536]&,
    table:        server::SoAConnTable&,
    tls_slot:     u16,
    slot:         i64,
    conn:         i64,
    chunk:        const u8[:],
) -> bool {
    tls_seal_buf.clear();
    guard tls::cipher_slot_seal_app_data(tls_slot, chunk, tls_seal_buf) else { return false; }
    return reactor_send_slot_raw_wire(accel, tx_items, tx_free, table, slot, conn, tls_seal_buf[..]);
}

fn reactor_send_tls_ep_wire(
    accel:    net::ReactorAccelRuntime&,
    tx_items: u8[>..]&,
    tx_free:  PooledBufSpan[>..<]&,
    table:    server::SoAConnTable&,
    slot:     i64,
    conn:     i64,
    ep:       tls::TlsEndpoint&,
    wire:     const u8[:],
) -> bool {
    let wire_len = wire.len;
    var rem_off:       i64 = 0;
    var zero_progress: i32 = 0;
    while rem_off >= 0 && rem_off < wire_len {
        guard rem_off <= wire.len else { break; }
        let written, wst = tls::tls_endpoint_write_app(ep, wire[rem_off..]);
        guard wst == tls::TlsBackendStatus.Ok || wst == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        if written > 0 && rem_off + written <= wire.len {
            rem_off += written;
            zero_progress = 0;
        } else {
            guard wst == tls::TlsBackendStatus.WantWrite && zero_progress < 8 else { return false; }
            zero_progress += 1;
        }
        if !reactor_drain_tls_ep_tx(accel, tx_items, tx_free, table, slot, conn, ep) { return false; }
    }
    return reactor_drain_tls_ep_tx(accel, tx_items, tx_free, table, slot, conn, ep);
}

fn reactor_send_tls_wire(
    accel:        net::ReactorAccelRuntime&,
    tx_items:     u8[>..]&,
    tx_free:      PooledBufSpan[>..<]&,
    tls_seal_buf: u8[..65536]&,
    tls_ep_slots: ReactorTlsEpSlot[>..]&,
    table:        server::SoAConnTable&,
    slot:         i64,
    conn:         i64,
    wire:         const u8[:],
) -> bool {
    if slot >= 0 && slot < table.meta.len && table.meta[slot].tls_ep >= 0 {
        let ep_i = table.meta[slot].tls_ep as i64;
        guard ep_i >= 0 && ep_i < tls_ep_slots.len && tls_ep_slots[ep_i].in_use else {
            return false;
        }
        return reactor_send_tls_ep_wire(
            accel, tx_items, tx_free, table, slot, conn, tls_ep_slots[ep_i].ep, wire,
        );
    }
    guard slot >= 0 && slot < table.meta.len else { return false; }
    let tls_slot = table.meta[slot].tls_slot;
    let n_chunks = (wire.len + 16383) >> 14;
    for i in n_chunks {
        let u_i = i as u64;
        let off = (u_i << 14) as i64;
        let end = min(((u_i + 1) << 14) as i64, wire.len);
        guard off >= 0 && off <= end &&
            reactor_seal_and_send_tls_chunk(
                accel, tx_items, tx_free, tls_seal_buf, table, tls_slot, slot, conn, wire[off..end],
            ) else {
                return false;
            }
    }
    return true;
}

fn reactor_send_slot_wire<KtlsSender>(
    wk:     ReactorWorkerContext&,
    sender: KtlsSender&,
    table:  server::SoAConnTable&,
    slot:   i64,
    conn:   i64,
    wire:   const u8[:],
) -> bool {
    guard slot >= 0 && wire.len > 0 else { return slot >= 0; }
    if slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_ktls_rx[slot] {
        return reactor_drain_ktls_wire(sender, conn, wire);
    }
    return reactor_send_slot_raw_wire(
        wk.accel, wk.tx_items, wk.tx_free,
        table, slot, conn, wire,
    );
}

fn reactor_send_slot_wire(
    wk:      ReactorWorkerContext&,
    _server: server::HttpServer&,
    table:   server::SoAConnTable&,
    slot:    i64,
    conn:    i64,
    wire:    const u8[:],
) -> bool {
    guard slot >= 0 && wire.len > 0 else { return slot >= 0; }
    if slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_ktls_rx[slot] {
        var sender = SmartNicKtlsSender {};
        return reactor_drain_ktls_wire(sender, conn, wire);
    }
    let has_tls_ep = slot < table.meta.len && table.meta[slot].tls_ep >= 0;
    let has_tls_slot = slot < table.meta.len &&
        table.meta[slot].has_tls && table.meta[slot].tls_slot != 0xFFFF;
    if has_tls_ep || has_tls_slot {
        guard ensure_wk_tls_bufs(wk) else { return false; }
        guard wk.tls_bufs.len > 0 else { return false; }
        let tb .= wk.tls_bufs[0];
        return reactor_send_tls_wire(
            wk.accel, wk.tx_items, wk.tx_free, tb.seal, wk.tls_ep_slots,
            table, slot, conn, wire,
        );
    }
    return reactor_send_slot_raw_wire(wk.accel, wk.tx_items, wk.tx_free, table, slot, conn, wire);
}

fn reactor_handle_h2_ingress<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    conn:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    stage:         Stage&,
) -> bool {
    guard slot >= 0 && chunk.len >= 0 && chunk.len <= chunk.bytes.len else { return false; }
    let now_ms = div_euclid(now_ns, 1000000);
    cork_wire.clear();
    let h2_idx = server::ensure_worker_h2_session(
        wk.state, table, slot, server.pipeline, server.server_name[..], now_ms,
        server.max_h2_concurrent_streams,
    );
    guard h2_idx >= 0 && h2_idx < wk.state.h2_sessions.len else { return false; }
    let sess .= wk.state.h2_sessions[h2_idx];
    sess.is_tls_conn = reactor_slot_is_tls(wk, table, slot);
    if sess.tls_sni.len == 0 {
        let sni = server::soa_table_get_tls_sni(table, slot);
        if sni.len > 0 { let _ = sess.tls_sni.try_set(sni); }
    }
    let peer_ip_slice = reactor_resolve_slot_peer_ip(table, slot, conn);
    let chunk_len = chunk.len;
    guard chunk_len >= 0 && chunk_len <= chunk.bytes.len else { return false; }
    let raw = chunk.bytes[..chunk_len];
    let consumed_h2, ok_h2 = server_internal::handle_h2_server_ingress(
        sess, server.pipeline, server.timer, peer_ip_slice, raw, now_ms, cork_wire, stage,
    );
    if cork_wire.len > 0 && !reactor_send_slot_wire(wk, server, table, slot, conn, cork_wire[..]) {
        return false;
    }
    guard ok_h2 else { return false; }
    server.requests_processed += 1;
    if consumed_h2 >= 0 && consumed_h2 < raw.len {
        return reactor_save_leftover(wk, table, leftover_pool, slot, raw[consumed_h2..]);
    }
    return true;
}

inline fn reactor_close_and_inc(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    reactor_cleanup_slot(wk, epfd, table, leftover_pool, slot, slot_pool, server.pipeline);
    total_served = goose_core::add_sat_i64(total_served, 1);
}

inline fn reactor_request_slot_close(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    slot_pool:     ReactorSlotPool&,
    total_served:  i64&,
) {
    let has_tx_queue = slot >= 0 && slot < table.meta.len && table.meta[slot].tx_len > 0;
    let has_accel_tx = slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_tx_inflight[slot];
    if has_tx_queue || has_accel_tx {
        if slot >= 0 && slot < table.meta.len {
            table.meta[slot].close_after_tx = true;
        }
        if slot >= 0 && slot < wk.accel.slot_close_after_tx.len {
            wk.accel.slot_close_after_tx[slot] = true;
        }
        if slot >= 0 && slot < table.meta.len &&
            server.half_close_timeout_ms > 0 &&
            table.meta[slot].half_close_deadline_ms == 0 {
            let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
            table.meta[slot].half_close_deadline_ms = goose_core::add_sat_i64(now_ms, server.half_close_timeout_ms);
        }
        return;
    }
    reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
}

fn reactor_read_ktls_slot(conn: i64, chunk: ReactorIngressBuf&) -> bool, bool {
    let start = chunk.len;
    guard start >= 0 && ensure_reactor_chunk_cap(chunk, start + REACTOR_INGRESS_INIT_CAP) else {
        return false, false;
    }
    let cap = min(REACTOR_INGRESS_CAP, chunk.bytes.len);
    guard start >= 0 && start <= cap && cap <= chunk.bytes.len else { return false, false; }
    let recvd, rtype = net_internal::smartnic_recv_record(conn, chunk.bytes[start..cap]);
    let added, any_recvd, should_close = classify_ktls_recv_turn(
        recvd, rtype, chunk.bytes[start..cap], start,
    );
    if added > 0 {
        chunk.len = min(start + added, cap);
    }
    return any_recvd, should_close;
}

fn reactor_read_slot_turns(
    wk:     const ReactorWorkerContext&,
    _table: const server::SoAConnTable&,
    slot:   i64,
    conn:   i64,
    chunk:  ReactorIngressBuf&,
) -> bool, bool {
    if slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_ktls_rx[slot] {
        return reactor_read_ktls_slot(conn, chunk);
    }
    return reactor_read_bounded_turns(conn, chunk);
}

fn reactor_select_slot_peer_ip(
    server: const server::HttpServer&,
    table:  server::SoAConnTable&,
    slot:   i64,
    conn:   i64,
) -> const u8[:] {
    if server.pipeline.enable_rate_limiter || server.trust_proxy_headers ||
        server.pipeline.trust_proxy_headers || server.accept_proxy_protocol ||
        (slot >= 0 && slot < table.peers.len && table.peers[slot].has_peer_ip) {
        return reactor_resolve_slot_peer_ip(table, slot, conn);
    }
    return "0.0.0.0";
}

inline fn is_partial_proxy_preface(raw: const u8[:], max_len: i64) -> bool {
    guard raw.len > 0 else { return false; }
    if raw.len < 6 && net_internal::PROXY_V1_PREFIX[..raw.len] == raw {
        return true;
    }
    if raw.len < 12 && net_internal::PROXY_V2_PREAMBLE[..raw.len] == raw {
        return true;
    }
    let ver = net::detect_proxy_protocol(raw);
    if ver == net::ProxyProtocolVersion.V1 {
        return raw.len < 108 && !raw.contains_byte('\r') && !raw.contains_byte('\n');
    }
    if ver == net::ProxyProtocolVersion.V2 {
        if raw.len < 16 { return true; }
        let v2_total = goose_core::add_sat_i64(16, goose_core::read_be_u16(raw, 14));
        return v2_total <= max_len && raw.len < v2_total;
    }
    return false;
}

inline fn reject_slot_proxy_preface(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
) {
    cork_wire.clear();
    server::serialize_bad_request_error(
        server.server_name[..], cork_wire, resolve_server_header_policy(server),
    );
    if cork_wire.len > 0 && !reactor_send_slot_wire(wk, server, table, slot, conn, cork_wire[..]) {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
}

inline fn reactor_shift_chunk_prefix(chunk: ReactorIngressBuf&, slen: i64, stripped: const u8[:]) {
    guard slen > 0 && slen <= chunk.bytes.len else { return; }
    let dst = chunk.bytes[..slen];
    let n = min(dst.len, stripped.len);
    for i in n {
        dst[i] = stripped[i];
    }
    chunk.len = slen;
}

// Verifies peer trust and strips the mandatory PROXY protocol v1/v2 header once per connection.
fn reactor_ensure_slot_proxy_verified(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    now_ms:        i64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
) -> bool {
    guard slot >= 0 && slot < table.meta.len
        && chunk.len >= 0 && chunk.len <= chunk.bytes.len else {
        return false;
    }
    if table.meta[slot].generation == 0 {
        table.meta[slot].generation = 1;
    }
    if is_slot_proxy_verified(table, slot, conn) {
        return true;
    }
    let peer_ip = reactor_resolve_slot_peer_ip(table, slot, conn);
    guard server::is_trusted_proxy_protocol_peer(server, peer_ip) else {
        reject_slot_proxy_preface(
            wk, server, epfd, table, leftover_pool, slot, conn, slot_pool, cork_wire, total_served,
        );
        return false;
    }
    let clen = chunk.len;
    guard clen >= 0 && clen <= chunk.bytes.len else { return false; }
    let raw = chunk.bytes[..clen];
    if is_partial_proxy_preface(raw, chunk.bytes.len) {
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        if !reactor_save_leftover(wk, table, leftover_pool, slot, raw) {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        return false;
    }
    var proxy_hdr = net::ProxyHeader { .. };
    let stripped, ok_pp = net::detect_and_strip_proxy_header(raw, proxy_hdr);
    guard ok_pp else {
        reject_slot_proxy_preface(
            wk, server, epfd, table, leftover_pool, slot, conn, slot_pool, cork_wire, total_served,
        );
        return false;
    }
    if proxy_hdr.src_ip_str.len > 0 {
        table.soa_table_set_peer_ip(slot, proxy_hdr.src_ip_str[..]);
    }
    if slot < table.peers.len { table.peers[slot].proxy_verified = true; }
    mark_slot_proxy_verified(table, slot, conn);
    let slen = stripped.len;
    if slen == 0 {
        chunk.len = 0;
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        return false;
    }
    guard slen > 0 && slen <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    reactor_shift_chunk_prefix(chunk, slen, stripped);
    return true;
}

inline fn reactor_slot_is_tls(wk: const ReactorWorkerContext&, table: const server::SoAConnTable&, slot: i64) -> bool {
    guard slot >= 0 && slot < table.meta.len else { return false; }
    if table.meta[slot].tls_hs != -1 || table.meta[slot].tls_ep != -1 { return true; }
    if slot < table.meta.len && table.meta[slot].has_tls { return true; }
    return slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_ktls_rx[slot];
}

inline fn shift_chunk_prefix(chunk: ReactorIngressBuf&, consumed: i64) {
    guard consumed > 0 && consumed <= chunk.len && chunk.len <= chunk.bytes.len else {
        if consumed >= chunk.len { chunk.len = 0; }
        return;
    }
    let rem_len = chunk.len - consumed;
    for i in rem_len {
        let src_i = consumed + i;
        guard i < chunk.bytes.len && src_i >= 0 && src_i < chunk.bytes.len else { break; }
        chunk.bytes[i] = chunk.bytes[src_i];
    }
    chunk.len = rem_len;
}

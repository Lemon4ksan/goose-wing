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
    guard slot >= 0 && slot < table.proxy_verified_gen.len && slot < table.proxy_verified_conn.len
        && slot < table.proxy_verified_hash.len && slot < table.generations.len
        && slot < table.peer_ip_hashes.len else {
        return false;
    }
    let cur_gen = table.generations[slot];
    return cur_gen != 0
        && table.proxy_verified_gen[slot] == cur_gen
        && table.proxy_verified_conn[slot] == conn
        && table.proxy_verified_hash[slot] == table.peer_ip_hashes[slot];
}

inline fn mark_slot_proxy_verified(table: server::SoAConnTable&, slot: i64, conn: i64) {
    guard slot >= 0 && slot < table.proxy_verified_gen.len && slot < table.proxy_verified_conn.len
        && slot < table.proxy_verified_hash.len && slot < table.generations.len
        && slot < table.peer_ip_hashes.len else {
        return;
    }
    table.proxy_verified_gen[slot] = table.generations[slot];
    table.proxy_verified_conn[slot] = conn;
    table.proxy_verified_hash[slot] = table.peer_ip_hashes[slot];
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
    guard slot >= 0 && slot < table.leftover_lens.len && slot < table.leftover_offs.len else { return; }
    let prev_len = table.leftover_lens[slot] as i64;
    let prev_off = table.leftover_offs[slot];
    let end_off = prev_off + prev_len;
    guard prev_len > 0 && prev_len <= REACTOR_LEFTOVER_CAP &&
        ensure_reactor_chunk_cap(chunk, prev_len) else {
        table.leftover_lens[slot] = 0;
        table.leftover_offs[slot] = -1;
        return;
    }
    guard prev_off >= 0 && prev_off <= end_off && end_off <= leftover_pool.items.len else {
        table.leftover_lens[slot] = 0;
        table.leftover_offs[slot] = -1;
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
    guard slot >= 0 && slot < table.leftover_offs.len && slot < table.leftover_lens.len else { return false; }
    table.leftover_offs[slot] = off;
    table.leftover_lens[slot] = rem.len as u32;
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
    guard slot >= 0 && slot < table.tx_write_armed.len && conn > 0 && !table.tx_write_armed[slot] else {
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
            table.tx_write_armed[slot] = true;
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
            accel.epfd_registered_count = core::add_sat_i64(accel.epfd_registered_count, 1) as i32;
        }
    }
    if armed {
        table.tx_write_armed[slot] = true;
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
    guard slot >= 0 && slot < table.tx_write_armed.len && conn > 0 && table.tx_write_armed[slot] else {
        return;
    }
    if accel.mode == net::ReactorAccelMode.Kqueue && accel.kq_fd >= 0 {
        reactor_disarm_kq_write(accel, conn);
        table.tx_write_armed[slot] = false;
        return;
    }
    guard accel.epfd >= 0 else { return; }
    if slot < net::REACTOR_ACCEL_SLOTS && accel.slot_accel[slot] {
        if net::epoll_del(accel.epfd, conn) {
            accel.epfd_registered_count = max(0, core::sub_sat_i64(accel.epfd_registered_count, 1)) as i32;
        }
        table.tx_write_armed[slot] = false;
        return;
    }
    let ep_udata = net::reactor_readiness_udata(accel, slot);
    if ep_udata != 0 {
        let _ = net::epoll_mod(accel.epfd, conn, net::EPOLL_READ, ep_udata);
    }
    table.tx_write_armed[slot] = false;
}

inline fn reactor_arm_tx_stall_deadline(table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.tx_stall_deadlines_ms.len else { return; }
    if table.tx_stall_deadlines_ms[slot] == 0 {
        let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
        table.tx_stall_deadlines_ms[slot] = core::add_sat_i64(now_ms, 30000);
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
    guard slot >= 0 && slot < table.tx_offs.len && slot < table.tx_caps.len &&
        slot < table.tx_lens.len else {
        return false;
    }
    guard pooled_buf_append(
        tx_items, tx_free,
        table.tx_offs[slot], table.tx_caps[slot], table.tx_lens[slot],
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
        slot < table.tx_offs.len && slot < table.tx_caps.len && slot < table.tx_lens.len else {
        return false;
    }
    let pend = pooled_buf_slice(wk.tx_items[..], table.tx_offs[slot], table.tx_lens[slot]);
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
    if off > 0 && slot < table.tx_offs.len && slot < table.tx_caps.len && slot < table.tx_lens.len {
        pooled_buf_consume(
            wk.tx_items, wk.tx_free,
            table.tx_offs[slot], table.tx_caps[slot], table.tx_lens[slot], off,
        );
    }
    if slot < table.tx_lens.len && table.tx_lens[slot] > 0 && wk.accel.slot_rio_tx_inflight[slot] == 0 {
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
        slot < table.tx_offs.len && slot < table.tx_caps.len &&
        slot < table.tx_lens.len && slot < table.close_after_tx.len else {
        return false;
    }
    let conn = table.fds[slot];
    if table.tx_lens[slot] == 0 {
        reactor_disarm_slot_write(wk.accel, table, slot, conn);
        let accel_busy = slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_tx_inflight[slot];
        if slot < table.close_after_tx.len && table.close_after_tx[slot] && !accel_busy {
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
        let pend_a = pooled_buf_slice(wk.tx_items[..], table.tx_offs[slot], table.tx_lens[slot]);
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
        if ok_sub && slot < table.tx_offs.len && slot < table.tx_caps.len && slot < table.tx_lens.len {
            pooled_buf_consume(
                wk.tx_items, wk.tx_free,
                table.tx_offs[slot], table.tx_caps[slot], table.tx_lens[slot], chunk_n,
            );
            if slot >= 0 && slot < table.tx_lens.len && table.tx_lens[slot] == 0 {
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
    guard slot < table.tx_offs.len && slot < table.tx_lens.len else { return false; }
    let pending = pooled_buf_slice(wk.tx_items[..], table.tx_offs[slot], table.tx_lens[slot]);
    var sent_out: i64 = 0;
    let rc = net::reactor_drain_cork_wire_nb(conn, pending, sent_out);
    if sent_out > 0 && slot < table.tx_offs.len && slot < table.tx_caps.len && slot < table.tx_lens.len {
        pooled_buf_consume(
            wk.tx_items, wk.tx_free,
            table.tx_offs[slot], table.tx_caps[slot], table.tx_lens[slot], sent_out,
        );
        if slot < table.tx_stall_deadlines_ms.len {
            table.tx_stall_deadlines_ms[slot] = 0;
        }
    }
    if rc == -1 {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    if slot < table.tx_lens.len && table.tx_lens[slot] == 0 {
        reactor_disarm_slot_write(wk.accel, table, slot, conn);
        if slot < table.close_after_tx.len && table.close_after_tx[slot] {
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
    guard slot >= 0 && slot < table.tx_lens.len else { return false; }
    if table.tx_lens[slot] > 0 {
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
        guard sent_first && slot >= 0 && slot < table.tx_offs.len &&
            slot < table.tx_caps.len && slot < table.tx_lens.len else {
            return true;
        }
        reactor_disarm_slot_write(accel, table, slot, conn);
        pooled_buf_consume(
            tx_items, tx_free, table.tx_offs[slot], table.tx_caps[slot], table.tx_lens[slot], max_async,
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

fn reactor_send_tls_wire(
    accel:          net::ReactorAccelRuntime&,
    tx_items:       u8[>..]&,
    tx_free:        PooledBufSpan[>..<]&,
    tls_seal_buf:   u8[..65536]&,
    tls_active_eps: tls::TlsEndpoint[>..]&,
    tls_ep_in_use:  const bool[>..]&,
    table:          server::SoAConnTable&,
    slot:           i64,
    conn:           i64,
    wire:           const u8[:],
) -> bool {
    if slot >= 0 && slot < table.tls_ep_map.len && table.tls_ep_map[slot] >= 0 {
        let ep_i = table.tls_ep_map[slot] as i64;
        guard ep_i >= 0 && ep_i < tls_active_eps.len && ep_i < tls_ep_in_use.len && tls_ep_in_use[ep_i] else {
            return false;
        }
        let ep .= tls_active_eps[ep_i];
        let wire_len = wire.len;
        var rem_off: i64 = 0;
        while rem_off >= 0 && rem_off < wire_len {
            guard rem_off <= wire.len else { break; }
            let written, wst = tls::tls_endpoint_write_app(ep, wire[rem_off..]);
            guard wst == tls::TlsBackendStatus.Ok || wst == tls::TlsBackendStatus.WantWrite else {
                return false;
            }
            if written > 0 && rem_off + written <= wire.len {
                rem_off += written;
            } else if wst == tls::TlsBackendStatus.Ok {
                return false;
            }
            if !reactor_drain_tls_ep_tx(accel, tx_items, tx_free, table, slot, conn, ep) { return false; }
        }
        return reactor_drain_tls_ep_tx(accel, tx_items, tx_free, table, slot, conn, ep);
    }
    guard slot >= 0 && slot < table.tls_slots.len else { return false; }
    let tls_slot = table.tls_slots[slot];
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
    let has_tls_ep = slot < table.tls_ep_map.len && table.tls_ep_map[slot] >= 0;
    let has_tls_slot = slot < table.has_tls.len && slot < table.tls_slots.len &&
        table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF;
    if has_tls_ep || has_tls_slot {
        guard ensure_wk_tls_bufs(wk) else { return false; }
        guard wk.tls_bufs.len > 0 else { return false; }
        let tb .= wk.tls_bufs[0];
        return reactor_send_tls_wire(
            wk.accel, wk.tx_items, wk.tx_free, tb.seal, wk.tls_active_eps, wk.tls_ep_in_use,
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
    total_served = core::add_sat_i64(total_served, 1);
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
    let has_tx_queue = slot >= 0 && slot < table.tx_lens.len && table.tx_lens[slot] > 0;
    let has_accel_tx = slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_tx_inflight[slot];
    if has_tx_queue || has_accel_tx {
        if slot >= 0 && slot < table.close_after_tx.len {
            table.close_after_tx[slot] = true;
        }
        if slot >= 0 && slot < wk.accel.slot_close_after_tx.len {
            wk.accel.slot_close_after_tx[slot] = true;
        }
        if slot >= 0 && slot < table.half_close_deadlines_ms.len &&
            server.half_close_timeout_ms > 0 &&
            table.half_close_deadlines_ms[slot] == 0 {
            let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
            table.half_close_deadlines_ms[slot] = core::add_sat_i64(now_ms, server.half_close_timeout_ms);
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
        (slot >= 0 && slot < table.has_peer_ip.len && table.has_peer_ip[slot]) {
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
        let v2_total = core::add_sat_i64(16, core::read_be_u16(raw, 14));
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
    guard slot >= 0 && slot < table.generations.len
        && chunk.len >= 0 && chunk.len <= chunk.bytes.len else {
        return false;
    }
    if table.generations[slot] == 0 {
        table.generations[slot] = 1;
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
    if slot < table.proxy_verified.len { table.proxy_verified[slot] = true; }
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
    guard slot >= 0 && slot < table.tls_hs_map.len && slot < table.tls_ep_map.len else { return false; }
    if table.tls_hs_map[slot] != -1 || table.tls_ep_map[slot] != -1 { return true; }
    if slot < table.has_tls.len && table.has_tls[slot] { return true; }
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

struct ReactorSlotStep {
    epfd:   i64 = -1,
    slot:   i64 = -1,
    conn:   i64 = -1,
    now_ns: u64 = 0,
}

struct ReactorWsFrameStep {
    epfd:   i64 = -1,
    slot:   i64 = -1,
    conn:   i64 = -1,
    ws_idx: i64 = -1,
}

struct ReactorH1DispatchMeta {
    epfd:          i64         = -1,
    slot:          i64         = -1,
    conn:          i64         = -1,
    now_ns:        u64         = 0,
    raw:           const u8[:] = "",
    first_hdr_end: i64         = -1,
    skip_fast_l0:  bool        = false,
}

struct ReactorTlsHsStep {
    epfd:     i64         = -1,
    slot:     i64         = -1,
    conn:     i64         = -1,
    hs_stage: const u8[:] = "",
    rx_len:   i64         = 0,
    now_ns:   u64         = 0,
}

struct ReactorTlsFinishMeta {
    target: ReactorConnRef = ReactorConnRef { .. },
    hs_i:   i64            = -1,
    rem:    const u8[:]    = "",
    now_ns: u64            = 0,
}

fn reactor_step_one_ws_frame<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    step:          ReactorWsFrameStep,
    raw_unread:    u8[:],
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) -> i32, i64 {
    let ws_idx = step.ws_idx;
    guard ws_idx >= 0 && ws_idx < wk.ws_sessions.len else { return 0, 0; }
    let ws .= wk.ws_sessions[ws_idx];
    var reply: u8[..16384] = [];
    let c, handled, view = realtime_internal::consume_frame_view_into(
        ws, raw_unread, ws.frag_buffer, ws.frag_buffer.cap, reply,
    );
    if reply.len > 0 && !reactor_send_slot_wire(wk, server, table, step.slot, step.conn, reply[..]) {
        reactor_close_and_inc(wk, server, step.epfd, table, leftover_pool, step.slot, slot_pool, total_served);
        return -1, 0;
    }
    guard handled else { return 0, 0; }
    if realtime_internal::is_ws_data_message(view) {
        cork_wire.clear();
        realtime_internal::on_ws_message(stage, ws, view, cork_wire);
        if cork_wire.len > 0 && !reactor_send_slot_wire(wk, server, table, step.slot, step.conn, cork_wire[..]) {
            reactor_close_and_inc(wk, server, step.epfd, table, leftover_pool, step.slot, slot_pool, total_served);
            return -1, 0;
        }
    }
    return 1, c;
}

fn reactor_handle_ws_frames<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    step:          ReactorSlotStep,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = step.epfd;
    let slot = step.slot;
    let conn = step.conn;
    guard slot >= 0 && slot < table.ws_slot_map.len &&
        chunk.len >= 0 && chunk.len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let ws_i = table.ws_slot_map[slot] as i64;
    guard ws_i >= 0 && ws_i < wk.ws_sessions.len && ws_i < wk.ws_in_use.len && wk.ws_in_use[ws_i] else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    var consumed_total: i64 = 0;
    var frames_done:    i64 = 0;
    let ws_step = ReactorWsFrameStep { epfd: epfd, slot: slot, conn: conn, ws_idx: ws_i };
    for _ in 64 {
        let clen = chunk.len;
        let rem_len = clen - consumed_total;
        guard rem_len >= 2 && ws_i < wk.ws_sessions.len && !wk.ws_sessions[ws_i].is_closed else { break; }
        guard consumed_total >= 0 && consumed_total <= clen && clen <= chunk.bytes.len else { break; }
        let rc, step_c = reactor_step_one_ws_frame(
            wk, server, table, leftover_pool, slot_pool, ws_step,
            chunk.bytes[consumed_total..clen], cork_wire, total_served, stage,
        );
        if rc < 0 { return; }
        guard rc > 0 && step_c > 0 && consumed_total + step_c <= chunk.len else { break; }
        consumed_total += step_c;
        frames_done += 1;
        clear_slot_phase_deadline(table, slot);
    }
    if ws_i < wk.ws_sessions.len && wk.ws_sessions[ws_i].is_closed {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let rem_clen = chunk.len;
    guard consumed_total >= 0 && consumed_total < rem_clen && rem_clen <= chunk.bytes.len else { return; }
    let rem_slice = chunk.bytes[consumed_total..rem_clen];
    let has_next_frame = frames_done == 64 && has_complete_ws_frame(rem_slice);
    if !has_next_frame {
        let now_ms = (step.now_ns / 1000000) as i64;
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
    }
    guard reactor_save_leftover(wk, table, leftover_pool, slot, rem_slice) else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    reactor_sync_leftover_telemetry(wk, server);
    if has_next_frame && !(slot < table.close_after_tx.len && table.close_after_tx[slot]) {
        wk.ws_pending_slots.push(slot);
    }
}

fn reactor_drain_pending_ws_slots<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    guard wk.ws_pending_slots.len > 0 else { return; }
    var batch: i64[>..] = [];
    for &s in wk.ws_pending_slots {
        batch.push(s);
    }
    wk.ws_pending_slots.clear();
    for s_ref in batch {
        let s = s_ref;
        guard s >= 0 && s < table.is_ws.len && s < table.fds.len else { continue; }
        let is_ws_slot = table.is_ws[s];
        let conn = table.fds[s];
        guard is_ws_slot && is_active_slot(table, s) && !is_slot_closing_after_tx(wk, s) else {
            continue;
        }
        chunk.len = 0;
        reactor_load_leftover(wk, table, leftover_pool, s, chunk);
        if chunk.len > 0 {
            let step = ReactorSlotStep { epfd: epfd, slot: s, conn: conn, now_ns: now_ns };
            reactor_handle_ws_frames(
                wk, server, table, leftover_pool, slot_pool, step, chunk, cork_wire, total_served, stage,
            );
        }
    }
}

fn reactor_try_prebody_100_continue(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    raw:           const u8[:],
    hdr_end:       i64,
    total_served:  i64&,
) -> bool {
    guard slot >= 0 && slot < table.sent_100_continue.len && !table.sent_100_continue[slot] else { return true; }
    guard hdr_end >= 0 && !server::is_http1_request_ready(raw, hdr_end) else { return true; }
    let exp_rc = server_internal::inspect_h1_expect_100_prebody(raw, hdr_end, server.max_header_bytes);
    if exp_rc == 1 {
        if !reactor_send_slot_wire(wk, server, table, slot, conn, "HTTP/1.1 100 Continue\r\n\r\n") {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return false;
        }
        if slot >= 0 && slot < table.sent_100_continue.len {
            table.sent_100_continue[slot] = true;
        }
    } else if exp_rc < 0 {
        var err_wire: u8[..256] = [];
        let _ = server_internal::try_serialize_empty_close_response(
            rfc::STATUS_EXPECTATION_FAILED, server.server_name[..], err_wire, 0,
            server_internal::resolve_server_header_policy(server),
        );
        if err_wire.len > 0 {
            let _ = reactor_send_slot_wire(wk, server, table, slot, conn, err_wire[..]);
        }
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    return true;
}

fn reactor_promote_ws_slot<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    consumed:      i64,
    ws_sess:       const realtime::WebSocketSession&,
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    let conn = target.conn;
    let ws_slot = reactor_alloc_ws_slot(wk, ws_sess);
    guard ws_slot >= 0 else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if slot >= 0 && slot < table.ws_slot_map.len { table.ws_slot_map[slot] = ws_slot as i32; }
    if wk.wire_cork.len > 0 && !reactor_send_slot_wire(wk, server, table, slot, conn, wk.wire_cork[..]) {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if slot >= 0 && slot < table.is_ws.len { table.is_ws[slot] = true; }
    if slot >= 0 && slot < table.sent_100_continue.len { table.sent_100_continue[slot] = false; }
    clear_slot_phase_deadline(table, slot);
    shift_chunk_prefix(wk.chunk, consumed);
    if wk.chunk.len > 0 {
        let step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: now_ns };
        reactor_handle_ws_frames(
            wk, server, table, leftover_pool, slot_pool, step, wk.chunk, wk.wire_cork, total_served, stage,
        );
    }
}

fn reactor_try_upgrade_h2c_slot<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    now_ns:        u64,
    peer_ip:       const u8[:],
    req:           const http::Request&,
    consumed:      i64,
    total_served:  i64&,
    stage:         Stage&,
) -> bool {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    let conn = target.conn;
    guard !reactor_slot_is_tls(wk, table, slot) else { return false; }
    let now_ms = div_euclid(now_ns, 1000000);
    let h2_idx = server::ensure_worker_h2_session(
        wk.state, table, slot, server.pipeline, server.server_name[..], now_ms, server.max_h2_concurrent_streams,
    );
    guard h2_idx >= 0 && h2_idx < wk.state.h2_sessions.len else { return false; }
    wk.wire_cork.clear();
    guard server_internal::try_upgrade_h1_to_h2c(
        wk.state.h2_sessions[h2_idx], server.pipeline, server.timer, server.server_name[..],
        server.max_h2_concurrent_streams, server.max_header_bytes, server.omit_server_header,
        peer_ip, req, now_ns, wk.wire_cork, stage,
    ) else {
        server::release_worker_h2_session(wk.state, table, slot, server.pipeline);
        return false;
    }
    if !reactor_send_slot_wire(wk, server, table, slot, conn, wk.wire_cork[..]) {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return true;
    }
    if slot >= 0 && slot < table.is_h2.len { table.is_h2[slot] = true; }
    if slot >= 0 && slot < table.sent_100_continue.len { table.sent_100_continue[slot] = false; }
    server.requests_processed = core::add_sat_u64(server.requests_processed, 1);
    clear_slot_phase_deadline(table, slot);
    shift_chunk_prefix(wk.chunk, consumed);
    if wk.chunk.len > 0 && !reactor_handle_h2_ingress(
        wk, server, conn, table, leftover_pool, slot, now_ns, wk.chunk, wk.wire_cork, stage,
    ) {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
    return true;
}

fn reactor_try_upgrade_h1_slot<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    step:          const ReactorH1DispatchMeta&,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) -> bool {
    let epfd = step.epfd;
    let slot = step.slot;
    let conn = step.conn;
    let now_ns = step.now_ns;
    let hdr_end = step.first_hdr_end;
    let clen = chunk.len;
    guard slot >= 0 && hdr_end >= 0 && clen >= 0 && clen <= chunk.bytes.len else { return false; }
    let raw = chunk.bytes[..clen];
    var req = http::new_request("GET", "");
    let parse_st, consumed = server::parse_http1_wire_request_with_limits(
        raw, req, server.max_header_bytes, server.max_body_bytes,
    );
    guard parse_st == server::H1WireParseStatus.Ok && consumed > 0 else { return false; }

    let is_tls_slot = (slot < table.has_tls.len && table.has_tls[slot]) || reactor_slot_is_tls(wk, table, slot);
    req.is_https = is_tls_slot;
    let h1_sec = if is_tls_slot {
        server_internal::H1TransportSecurity.Tls
    } else {
        server_internal::H1TransportSecurity.Plaintext
    };
    let slot_sni = server::soa_table_get_tls_sni(table, slot);
    cork_wire.clear();
    let sni_mismatch, sni_ok = server_internal::try_reject_sni_host_mismatch(
        server, slot_sni, req, cork_wire, h1_sec,
    );
    if sni_mismatch {
        if sni_ok && cork_wire.len > 0 {
            let _ = reactor_send_slot_wire(wk, server, table, slot, conn, cork_wire[..]);
        }
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return true;
    }

    let peer_ip = reactor_select_slot_peer_ip(server, table, slot, conn);
    let target = ReactorConnRef { slot: slot, conn: conn };
    if reactor_try_upgrade_h2c_slot(
        wk, server, table, leftover_pool, slot_pool, target,
        now_ns, peer_ip, req, consumed, total_served, stage,
    ) {
        return true;
    }

    guard server.ws_route_count > 0 && realtime::is_websocket_upgrade_request(req) else { return false; }
    let ws_idx = server::find_ws_route(server, req.url[..]);
    guard ws_idx >= 0 && ws_idx < server.ws_routes.len else { return false; }
    var res = http::Response { .. };
    cork_wire.clear();
    if !server_internal::authorize_ws_upgrade_stage(server, req, ws_idx, now_ns, res, cork_wire, stage) {
        if cork_wire.len > 0 {
            let _ = reactor_send_slot_wire(wk, server, table, slot, conn, cork_wire[..]);
        }
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return true;
    }
    let routes = server.ws_routes[..];
    guard ws_idx < routes.len else { return false; }
    let ws_sess, ok_ws = server::complete_ws_upgrade(server, req, routes[ws_idx], cork_wire);
    guard ok_ws else { return false; }
    reactor_promote_ws_slot(
        wk, server, table, leftover_pool, slot_pool, target, consumed, ws_sess, now_ns, total_served, stage,
    );
    return true;
}

inline fn reactor_finish_h1_dispatch<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    now_ns:        u64,
    raw:           const u8[:],
    outcome:       const H1DispatchOutcome&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    let conn = target.conn;
    let now_ms = (now_ns / 1000000) as i64;
    if outcome.handled > 0 && slot >= 0 && slot < table.sent_100_continue.len {
        table.sent_100_continue[slot] = false;
    }
    if outcome.ok && outcome.wants_close && outcome.handled > 0 && outcome.ws_handoff.upgraded {
        let ws_sess = server_internal::materialize_ws_session(outcome.ws_handoff);
        reactor_promote_ws_slot(
            wk, server, table, leftover_pool, slot_pool, target, outcome.consumed, ws_sess,
            now_ns, total_served, stage,
        );
        return;
    }
    if wk.wire_cork.len > 0 && !reactor_send_slot_wire(wk, server, table, slot, conn, wk.wire_cork[..]) {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if !outcome.ok || outcome.wants_close {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if outcome.handled > 0 { clear_slot_phase_deadline(table, slot); }
    let cons = outcome.consumed;
    if cons >= 0 && cons < raw.len {
        let rem_raw = raw[cons..];
        let rem_hdr_end = core::fast_find_crlfcrlf(rem_raw);
        guard reactor_try_prebody_100_continue(
            wk, server, epfd, table, leftover_pool, slot, conn, slot_pool, rem_raw, rem_hdr_end, total_served,
        ) else {
            return;
        }
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        if !reactor_save_leftover(wk, table, leftover_pool, slot, rem_raw) {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        reactor_sync_leftover_telemetry(wk, server);
    }
}

inline fn reactor_dispatch_plaintext_h1<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    step:          const ReactorH1DispatchMeta&,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let slot = step.slot;
    guard slot >= 0 else { return; }
    let conn = step.conn;
    let now_ns = step.now_ns;
    let raw = step.raw;
    let first_hdr_end = step.first_hdr_end;
    let skip_fast_l0 = step.skip_fast_l0;
    let client_ip_slice = reactor_select_slot_peer_ip(server, table, slot, conn);
    let slot_sni = server::soa_table_get_tls_sni(table, slot);
    let sent_100 = slot < table.sent_100_continue.len && table.sent_100_continue[slot];
    let is_tls_slot = (slot < table.has_tls.len && table.has_tls[slot]) || reactor_slot_is_tls(wk, table, slot);
    let h1_sec = if is_tls_slot {
        server_internal::H1TransportSecurity.Tls
    } else {
        server_internal::H1TransportSecurity.Plaintext
    };
    let skip_proxy = !server.accept_proxy_protocol || (slot < table.proxy_verified.len && table.proxy_verified[slot]);
    cork_wire.clear();
    var handled:     i64  = 0;
    var consumed:    i64  = 0;
    var ok:          bool = false;
    var wants_close: bool = false;
    var ws_handoff = server_internal::H1WsUpgradeHandoff { .. };
    if skip_proxy {
        if !g_wk_scratch_busy {
            g_wk_scratch_busy = true;
            defer g_wk_scratch_busy = false;
            handled, consumed, ok, wants_close, ws_handoff = server::handle_wire_pipelined_stream_reused(
                server, client_ip_slice, raw, now_ns, g_wk_req_scratch, g_wk_res_scratch,
                cork_wire, stage, slot_sni, sent_100, h1_sec, first_hdr_end, skip_fast_l0,
            );
        } else {
            handled, consumed, ok, wants_close, ws_handoff = server::handle_wire_pipelined_stream_inner(
                server, client_ip_slice, raw, now_ns, cork_wire, stage, slot_sni, sent_100, h1_sec, first_hdr_end,
            );
        }
    } else {
        handled, consumed, ok, wants_close = server::handle_connection_wire_pipelined_stream(
            server, client_ip_slice, raw, now_ns, cork_wire, stage, slot_sni, sent_100,
        );
    }
    let outcome = H1DispatchOutcome {
        handled:     handled,
        consumed:    consumed,
        ok:          ok,
        wants_close: wants_close,
        ws_handoff:  ws_handoff,
    };
    reactor_finish_h1_dispatch(
        wk, server, table, leftover_pool, slot_pool, ReactorConnRef { slot: slot, conn: conn },
        now_ns, raw, outcome, total_served, stage,
    );
}

inline fn reactor_handle_probe_prebody_expect(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    probe:         const server_internal::H1FramingProbe&,
    total_served:  i64&,
) -> bool {
    if probe.expect_invalid {
        var err_wire: u8[..256] = [];
        let _ = server_internal::try_serialize_empty_close_response(
            rfc::STATUS_EXPECTATION_FAILED, server.server_name[..], err_wire, 0,
            server_internal::resolve_server_header_policy(server),
        );
        if err_wire.len > 0 { let _ = reactor_send_slot_wire(wk, server, table, slot, conn, err_wire[..]); }
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    if probe.expect_100 {
        if !reactor_send_slot_wire(wk, server, table, slot, conn, "HTTP/1.1 100 Continue\r\n\r\n") {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return false;
        }
        if slot < table.sent_100_continue.len { table.sent_100_continue[slot] = true; }
        return true;
    }
    return true;
}

fn reactor_process_slot_plaintext<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    step:          ReactorSlotStep,
    chunk:         ReactorIngressBuf&,
    cork_wire:     u8[>..]&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = step.epfd;
    let slot = step.slot;
    let conn = step.conn;
    let now_ns = step.now_ns;
    guard slot >= 0 && slot < table.is_h2.len && chunk.len >= 0 && chunk.len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if slot < table.is_ws.len && table.is_ws[slot] {
        reactor_handle_ws_frames(
            wk, server, table, leftover_pool, slot_pool, step, chunk, cork_wire, total_served, stage,
        );
        return;
    }
    reactor_sync_leftover_telemetry(wk, server);
    let now_ms = (now_ns / 1000000) as i64;
    let is_tls_slot = (slot < table.has_tls.len && table.has_tls[slot]) || reactor_slot_is_tls(wk, table, slot);
    if server.accept_proxy_protocol && !is_tls_slot {
        guard reactor_ensure_slot_proxy_verified(
            wk, server, epfd, table, leftover_pool, slot, conn, slot_pool, now_ms, chunk, cork_wire, total_served,
        ) else {
            return;
        }
    }
    let chunk_len = chunk.len;
    guard chunk_len >= 0 && chunk_len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let raw = chunk.bytes[..chunk_len];
    if slot < table.tls_alpn_is_h1.len && table.tls_alpn_is_h1[slot] &&
        server::is_h2_client_preface(raw) {
        var err_alpn: u8[..256] = [];
        server::serialize_bad_request_error(server.server_name[..], err_alpn);
        let _ = reactor_send_slot_wire(wk, server, table, slot, conn, err_alpn[..]);
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if (slot >= 0 && slot < table.is_h2.len && table.is_h2[slot]) || server::is_h2_client_preface(raw) {
        clear_slot_phase_deadline(table, slot);
        if !reactor_handle_h2_ingress(wk, server, conn, table, leftover_pool, slot, now_ns, chunk, cork_wire, stage) {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        reactor_sync_leftover_telemetry(wk, server);
        return;
    }
    if server::is_partial_h2_client_preface(raw) {
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        if !reactor_save_leftover(wk, table, leftover_pool, slot, raw) {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        reactor_sync_leftover_telemetry(wk, server);
        return;
    }
    if server_internal::is_invalid_connection_preface(raw) {
        let _ = reactor_send_slot_wire(
            wk, server, table, slot, conn, server_internal::H2_GOAWAY_PROTOCOL_ERROR_FRAME[..],
        );
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let hdr_end = core::fast_find_crlfcrlf(raw);
    let sent_100 = slot < table.sent_100_continue.len && table.sent_100_continue[slot];
    let slot_sni = server::soa_table_get_tls_sni(table, slot);
    let skip_proxy = !server.accept_proxy_protocol || (slot < table.proxy_verified.len && table.proxy_verified[slot]);
    var raw_off: i64 = 0;
    var active_hdr_end = hdr_end;
    var active_sent_100 = sent_100;
    var skip_fast_l0 = false;
    if active_hdr_end >= 0 && skip_proxy && !is_tls_slot && !active_sent_100 && slot_sni.len == 0 &&
        server_internal::can_try_fast_l0_static(server, stage) {
        cork_wire.clear();
        var fast_handled:  i64 = 0;
        var fast_consumed: i64 = 0;
        var fast_close = false;
        let _, fast_done = server_internal::drain_fast_l0_static_stream(
            server, raw, now_ns, cork_wire, fast_handled, fast_consumed, fast_close, active_hdr_end,
        );
        if fast_done {
            let outcome = H1DispatchOutcome {
                handled:     fast_handled,
                consumed:    fast_consumed,
                ok:          true,
                wants_close: fast_close,
                ..
            };
            reactor_finish_h1_dispatch(
                wk, server, table, leftover_pool, slot_pool, ReactorConnRef { slot: slot, conn: conn },
                now_ns, raw, outcome, total_served, stage,
            );
            return;
        }
        if fast_handled > 0 || fast_consumed > 0 {
            if cork_wire.len > 0 && !reactor_send_slot_wire(wk, server, table, slot, conn, cork_wire[..]) {
                reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
                return;
            }
            cork_wire.clear();
            if slot < table.sent_100_continue.len { table.sent_100_continue[slot] = false; }
            if fast_handled > 0 { clear_slot_phase_deadline(table, slot); }
            if fast_close {
                reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
                return;
            }
            if fast_consumed > 0 && fast_consumed <= raw.len {
                raw_off = fast_consumed;
                active_sent_100 = false;
            }
        }
        skip_fast_l0 = true;
    }
    if raw_off > 0 {
        // Defense(WsUpgradeOrigin): Rebase `chunk` with `raw_off` so preliminary upgrade parsing
        // and WS/h2c promotion apply suffix-relative `consumed` counts past drained GET requests.
        shift_chunk_prefix(chunk, raw_off);
    }
    let active_len = chunk.len;
    guard active_len >= 0 && active_len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let active_raw = chunk.bytes[..active_len];
    if raw_off > 0 {
        active_hdr_end = core::fast_find_crlfcrlf(active_raw);
    }
    if active_hdr_end >= 0 {
        let probe = server_internal::scan_h1_framing_probe(active_raw, active_hdr_end, server.max_header_bytes);
        let check_te = probe.ok && !probe.has_cl && probe.has_te;
        let probe_bs = probe.body_start;
        let te_ready = if check_te && probe_bs >= 0 && probe_bs <= active_raw.len {
            server::is_chunked_body_ready(active_raw[probe_bs..])
        } else { true };
        let ready = !probe.ok ||
            (probe.has_te && probe.has_cl) ||
            (if probe.has_cl { active_raw.len >= core::add_sat_i64(probe_bs, probe.parsed_cl) }
             else { te_ready });
        let h1_step = ReactorH1DispatchMeta {
            epfd:          epfd,
            slot:          slot,
            conn:          conn,
            now_ns:        now_ns,
            raw:           active_raw,
            first_hdr_end: active_hdr_end,
            skip_fast_l0:  skip_fast_l0,
        };
        if !ready && !active_sent_100 {
            guard reactor_handle_probe_prebody_expect(
                wk, server, epfd, table, leftover_pool, slot, conn, slot_pool, probe, total_served,
            ) else {
                return;
            }
        } else if ready && probe.has_upgrade && reactor_try_upgrade_h1_slot(
            wk, server, table, leftover_pool, slot_pool, h1_step, chunk, cork_wire, total_served, stage,
        ) {
            return;
        }
    }
    let disp_step = ReactorH1DispatchMeta {
        epfd:          epfd,
        slot:          slot,
        conn:          conn,
        now_ns:        now_ns,
        raw:           active_raw,
        first_hdr_end: active_hdr_end,
        skip_fast_l0:  skip_fast_l0,
    };
    reactor_dispatch_plaintext_h1(
        wk, server, table, leftover_pool, slot_pool, disp_step, chunk, cork_wire, total_served, stage,
    );
}

fn reactor_handle_nonblocking_tls_ingress<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) {
    ensure_wk_tls_rx_buf(wk);
    let recvd: i64 = net::tcp_recv_nonblocking_slice(conn, wk.tls_rx_buf[..]);
    if recvd > 0 {
        let rx_n = min(recvd, wk.tls_rx_buf.len);
        reactor_unseal_completed_tls_rx(
            wk, server, table, leftover_pool, slot_pool, ReactorConnRef { slot: slot, conn: conn },
            wk.tls_rx_buf[..rx_n], now_ns, total_served, stage,
        );
        return;
    }
    if wk.chunk.len > 0 {
        let step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: now_ns };
        reactor_process_slot_plaintext(
            wk, server, table, leftover_pool, slot_pool, step, wk.chunk, wk.wire_cork, total_served, stage,
        );
    }
    if (recvd == 0 || recvd == -1) && is_active_slot(table, slot) {
        // Defense(tls-eof-drain-tx): Uses reactor_request_slot_close so queued response bytes drain before close.
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

fn calc_tls_hs_chunk_end(hs_state: i32, prev_ct: i64, start_off: i64, total_n: i64) -> i64, bool {
    let cap_lim = if hs_state == REACTOR_TLS_HS_WAIT_SNI || hs_state == REACTOR_TLS_HS_WAIT_PROXY {
        net::REACTOR_TLS_CT_CAP
    } else {
        32768
    };
    let step_cap = min(core::sub_sat_i64(cap_lim, prev_ct), 16384);
    guard step_cap > 0 else { return 0, false; }
    let take = min(core::sub_sat_i64(total_n, start_off), step_cap);
    let end_off = core::add_sat_i64(start_off, take);
    return end_off, take > 0 && end_off <= total_n;
}

inline fn is_slot_closing_after_tx(wk: const ReactorWorkerContext&, slot: i64) -> bool {
    return slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_close_after_tx[slot];
}

fn reactor_step_tls_hs_chunk<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    step:          const ReactorTlsHsStep&,
    off:           i64&,
    tls_config:    const tls::ServerHandshakeConfig&,
    total_served:  i64&,
    stage:         Stage&,
) -> bool {
    let epfd = step.epfd;
    let slot = step.slot;
    let conn = step.conn;
    let hs_stage = step.hs_stage;
    let rx_len = step.rx_len;
    let now_ns = step.now_ns;
    guard slot >= 0 && slot < table.fds.len && table.fds[slot] == conn &&
        !is_slot_closing_after_tx(wk, slot) && slot < table.tls_hs_map.len else {
        return false;
    }
    let start_off = off;
    let total_n = rx_len;
    guard start_off >= 0 && start_off < total_n && total_n <= hs_stage.len else { return false; }
    let hs_state = table.tls_hs_map[slot];
    if hs_state == -1 {
        if slot < table.has_tls.len && table.has_tls[slot] {
            wk.chunk.len = 0;
            reactor_load_leftover(wk, table, leftover_pool, slot, wk.chunk);
            reactor_unseal_completed_tls_rx(
                wk, server, table, leftover_pool, slot_pool, ReactorConnRef { slot: slot, conn: conn },
                hs_stage[start_off..total_n], now_ns, total_served, stage,
            );
        }
        return false;
    }
    let prev_ct = if slot < table.tls_ct_lens.len { table.tls_ct_lens[slot] as i64 } else { 0 };
    let end_off, ok_win = calc_tls_hs_chunk_end(hs_state, prev_ct, start_off, total_n);
    guard ok_win && end_off > start_off && end_off <= hs_stage.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    let slice = hs_stage[start_off..end_off];
    off = end_off;
    let target = ReactorConnRef { slot: slot, conn: conn };
    if hs_state == REACTOR_TLS_HS_WAIT_PROXY {
        reactor_step_tls_proxy_preface(
            wk, server, table, leftover_pool, slot_pool, target, slice, tls_config, now_ns, total_served, stage,
        );
    } else if hs_state == REACTOR_TLS_HS_WAIT_SNI {
        reactor_step_async_tls_sni_wait(
            wk, server, table, leftover_pool, slot_pool, target, slice, tls_config, now_ns, total_served, stage,
        );
    } else {
        reactor_step_async_tls_handshake(
            wk, server, table, leftover_pool, slot_pool, target, slice, tls_config, now_ns, total_served, stage,
        );
    }
    return true;
}

fn reactor_feed_tls_hs_staged<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    step:          ReactorSlotStep,
    tls_config:    const tls::ServerHandshakeConfig&,
    chunk:         ReactorIngressBuf&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = step.epfd;
    let slot = step.slot;
    let conn = step.conn;
    let now_ns = step.now_ns;
    let rx_len = chunk.len;
    guard rx_len > 0 && rx_len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    ensure_wk_tls_hs_stage_buf(wk);
    let hs_stage .= wk.tls_hs_stage_buf;
    guard rx_len > 0 && rx_len <= hs_stage.len && rx_len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    core::copy_bytes_fast(hs_stage[..], 0, chunk.bytes[..rx_len]);
    chunk.len = 0;

    let hs_step = ReactorTlsHsStep {
        epfd:     epfd,
        slot:     slot,
        conn:     conn,
        hs_stage: hs_stage[..],
        rx_len:   rx_len,
        now_ns:   now_ns,
    };
    var off: i64 = 0;
    while off < rx_len {
        guard reactor_step_tls_hs_chunk(
            wk, server, table, leftover_pool, slot_pool, hs_step, off, tls_config, total_served, stage,
        ) else {
            break;
        }
    }
}

// Processes non-blocking ingress traffic on a connection slot via bounded capacity-guarded read loop.
fn reactor_handle_ingress<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    step:          ReactorSlotStep,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = step.epfd;
    let slot = step.slot;
    let now_ns = step.now_ns;
    guard slot >= 0 && slot < table.fds.len && slot < table.leftover_lens.len else { return; }
    let conn = table.fds[slot];
    let conn_step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: now_ns };
    let prev_len = table.leftover_lens[slot] as i64;
    if server.pipeline.enable_slowloris_timer {
        let phase_sec = resolve_slot_phase_timeout_sec(server, table, slot);
        table.soa_table_touch(slot, core::tick_timer_arm(timer_wheel, phase_sec));
    }

    wk.chunk.len = 0;
    reactor_load_leftover(wk, table, leftover_pool, slot, wk.chunk);

    if !(slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_ktls_rx[slot]) &&
        ((slot < table.tls_ep_map.len && table.tls_ep_map[slot] >= 0) ||
         (slot < table.has_tls.len && slot < table.tls_slots.len &&
          table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF)) {
            reactor_handle_nonblocking_tls_ingress(
                wk, server, epfd, table, leftover_pool, slot, conn, slot_pool,
                now_ns, total_served, stage,
            );
            return;
        }

    let any_recvd, is_closed = reactor_read_slot_turns(wk, table, slot, conn, wk.chunk);
    if is_closed {
        if prev_len > 0 && wk.chunk.len > 0 &&
            !(slot < table.tls_hs_map.len && table.tls_hs_map[slot] != -1) {
            reactor_process_slot_plaintext(
                wk, server, table, leftover_pool, slot_pool, conn_step, wk.chunk, wk.wire_cork, total_served, stage,
            );
        }
        if is_active_slot(table, slot) {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        }
        return;
    }
    guard any_recvd || prev_len > 0 else { return; }
    if slot < table.tls_hs_map.len && table.tls_hs_map[slot] != -1 {
        reactor_feed_tls_hs_staged(
            wk, server, table, leftover_pool, slot_pool, conn_step, tls_config, wk.chunk, total_served, stage,
        );
        return;
    }
    reactor_process_slot_plaintext(
        wk, server, table, leftover_pool, slot_pool, conn_step, wk.chunk, wk.wire_cork, total_served, stage,
    );
    // Defense(reactor-full-leftover-close): Closes the slot when leftover hits
    // REACTOR_INGRESS_CAP with zero bytes consumed.
    if is_active_slot(table, slot) && !any_recvd && prev_len >= REACTOR_INGRESS_CAP &&
        slot < table.leftover_lens.len && (table.leftover_lens[slot] as i64) >= REACTOR_INGRESS_CAP {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

fn reactor_append_chunk_bytes(chunk: ReactorIngressBuf&, src: const u8[:]) -> bool {
    guard chunk.len >= 0 && src.len >= 0 && src.len <= REACTOR_INGRESS_CAP - chunk.len else {
        return false;
    }
    guard ensure_reactor_chunk_cap(chunk, chunk.len + src.len) else { return false; }
    core::copy_bytes_fast(chunk.bytes[..], chunk.len, src);
    chunk.len += src.len;
    return true;
}

inline fn reactor_slot_tls_ct_view(
    table:         const server::SoAConnTable&,
    leftover_pool: const slice_pool<u8>&,
    slot:          i64,
) -> const u8[:] {
    guard slot >= 0 && slot < table.tls_ct_offs.len && slot < table.tls_ct_lens.len else {
        return "";
    }
    let ct_off = table.tls_ct_offs[slot];
    let ct_len = table.tls_ct_lens[slot] as i64;
    let ct_end = ct_off + ct_len;
    guard ct_len > 0 && ct_off >= 0 && ct_off <= ct_end && ct_end <= leftover_pool.items.len else {
        return "";
    }
    return leftover_pool.items[ct_off..ct_end];
}

// Advances TLS 1.3 record decryption by one bounded `plain_buf` pass from `rx_raw[rx_off..]`
// and any buffered `table.tls_ct` bytes, returning `(status, ok, has_more)`.
// Advances `rx_off` only across consumed or buffered bytes; on error `ok` is `false`.
//
// Example:
//   rx_raw = <sealed record>, rx_off = 0, plain_buf = []
//   returns: status = Ok, ok = true, has_more = false, rx_off = rx_raw.len
fn reactor_unseal_tls_slot_step<B>(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    rx_raw:        const u8[:],
    rx_off:        i64&,
    plain_buf:     B&,
) -> tls::SliceUnsealStatus, bool, bool {
    guard slot >= 0 && slot < table.tls_ct_lens.len && slot < table.tls_slots.len else {
        return tls::SliceUnsealStatus.Error, false, false;
    }
    let tls_slot = table.tls_slots[slot];
    let cur_off = rx_off;
    guard cur_off >= 0 && cur_off <= rx_raw.len else {
        return tls::SliceUnsealStatus.Error, false, false;
    }
    if table.tls_ct_lens[slot] == 0 {
        guard cur_off < rx_raw.len else { return tls::SliceUnsealStatus.NeedMore, true, false; }
        let rem = rx_raw[cur_off..];
        let cons, st = tls::cipher_slot_unseal_records(tls_slot, rem, plain_buf);
        let step_c = min(max(cons, 0), rem.len);
        let next_off = cur_off + step_c;
        guard next_off >= cur_off && next_off <= rx_raw.len else {
            return tls::SliceUnsealStatus.Error, false, false;
        }
        rx_off = next_off;
        if st == tls::SliceUnsealStatus.Error || st == tls::SliceUnsealStatus.Closed {
            return st, true, false;
        }
        if next_off < rx_raw.len && step_c > 0 && plain_buf.len > 0 {
            return st, true, true;
        }
        if next_off < rx_raw.len {
            let tail = rx_raw[next_off..];
            rx_off = rx_raw.len;
            return st, reactor_append_slot_tls_ct(table, leftover_pool, slot, tail), false;
        }
        return st, true, false;
    }
    var fed_ct = false;
    if cur_off < rx_raw.len {
        let ct_cur = table.tls_ct_lens[slot] as i64;
        let space = core::sub_sat_i64(net::REACTOR_TLS_CT_CAP, ct_cur);
        if space > 0 {
            let take = min(rx_raw.len - cur_off, space);
            let end_off = cur_off + take;
            guard cur_off <= end_off && end_off <= rx_raw.len &&
                reactor_append_slot_tls_ct(table, leftover_pool, slot, rx_raw[cur_off..end_off]) else {
                return tls::SliceUnsealStatus.Error, false, false;
            }
            rx_off = end_off;
            fed_ct = take > 0;
        }
    }
    let cons, st = tls::cipher_slot_unseal_records(
        tls_slot, reactor_slot_tls_ct_view(table, leftover_pool, slot), plain_buf,
    );
    reactor_consume_slot_tls_ct(table, leftover_pool, slot, cons);
    if st == tls::SliceUnsealStatus.Error || st == tls::SliceUnsealStatus.Closed {
        return st, true, false;
    }
    let ct_rem = if slot < table.tls_ct_lens.len { table.tls_ct_lens[slot] as i64 } else { 0 };
    if cons == 0 && !fed_ct && ct_rem >= net::REACTOR_TLS_CT_CAP && rx_off < rx_raw.len {
        return tls::SliceUnsealStatus.Error, false, false;
    }
    let more_work = rx_off < rx_raw.len || (cons > 0 && ct_rem > 0);
    return st, true, more_work;
}

fn reactor_feed_tls_ep_into_chunk(
    ep:          tls::TlsEndpoint&,
    rx_raw:      const u8[:],
    chunk:       ReactorIngressBuf&,
    closed_peer: bool&,
) -> bool {
    let rx_len = rx_raw.len;
    var rem_off: i64 = 0;
    var st = tls::TlsBackendStatus.Ok;
    while rem_off >= 0 && rem_off < rx_len {
        guard rem_off <= rx_raw.len else { break; }
        let fed, fst = tls::tls_endpoint_feed_wire(ep, rx_raw[rem_off..]);
        if fst == tls::TlsBackendStatus.Closed {
            closed_peer = true;
            break;
        }
        guard fst == tls::TlsBackendStatus.Ok || fst == tls::TlsBackendStatus.WantRead ||
            fst == tls::TlsBackendStatus.WantWrite else {
            return false;
        }
        if fed > 0 && rem_off + fed <= rx_raw.len { rem_off += fed; } else { break; }
    }
    var rd_tmp: u8[8192] = [0; 8192];
    for _ in 16 {
        let n, rst = tls::tls_endpoint_read_app(ep, rd_tmp[..]);
        if rst == tls::TlsBackendStatus.Closed { closed_peer = true; break; }
        if n <= 0 {
            st = rst;
            break;
        }
        let take = min(n, rd_tmp.len);
        guard take > 0 && take <= rd_tmp.len && reactor_append_chunk_bytes(chunk, rd_tmp[..take]) else {
            return false;
        }
    }
    return st == tls::TlsBackendStatus.Ok || st == tls::TlsBackendStatus.WantRead ||
        st == tls::TlsBackendStatus.WantWrite || st == tls::TlsBackendStatus.Closed;
}

fn reactor_unseal_tls_ep_rx<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    rx_raw:        const u8[:],
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    let conn = target.conn;
    guard slot >= 0 && slot < table.tls_ep_map.len else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let ep_i = table.tls_ep_map[slot] as i64;
    guard ep_i >= 0 && ep_i < wk.tls_active_eps.len &&
        ep_i < wk.tls_ep_in_use.len && wk.tls_ep_in_use[ep_i] else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    var closed_peer = false;
    guard reactor_feed_tls_ep_into_chunk(wk.tls_active_eps[ep_i], rx_raw, wk.chunk, closed_peer) else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if wk.chunk.len > 0 {
        let step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: now_ns };
        reactor_process_slot_plaintext(
            wk, server, table, leftover_pool, slot_pool, step, wk.chunk, wk.wire_cork, total_served, stage,
        );
    }
    if closed_peer && is_active_slot(table, slot) {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

inline fn reactor_preserve_unsealed_tls_leftover(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    slot:          i64,
    now_ns:        u64,
    total_served:  i64&,
) -> bool {
    let epfd = wk.accel.epfd;
    if slot >= 0 && slot < table.tls_ct_lens.len && table.tls_ct_lens[slot] > 0 {
        let now_ms = (now_ns / 1000000) as i64;
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
    }
    let chunk_len = wk.chunk.len;
    guard chunk_len > 0 else { return true; }
    guard chunk_len <= wk.chunk.bytes.len &&
        reactor_save_leftover(wk, table, leftover_pool, slot, wk.chunk.bytes[..chunk_len]) else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return false;
    }
    return true;
}

fn reactor_drain_unsealed_tls_tail<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    rx_tail:       const u8[:],
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) -> tls::SliceUnsealStatus, bool {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    let conn = target.conn;
    var tail_off: i64                    = 0;
    var last_st:  tls::SliceUnsealStatus = tls::SliceUnsealStatus.NeedMore;
    for _ in 63 {
        guard is_active_slot(table, slot) && !is_slot_closing_after_tx(wk, slot) &&
            !(slot >= 0 && slot < table.close_after_tx.len && table.close_after_tx[slot]) else {
            return last_st, true;
        }
        wk.chunk.len = 0;
        reactor_load_leftover(wk, table, leftover_pool, slot, wk.chunk);
        guard ensure_wk_tls_bufs(wk) else {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return last_st, false;
        }
        guard wk.tls_bufs.len > 0 else { return last_st, false; }
        let tb .= wk.tls_bufs[0];
        let plain_buf .= tb.plain;
        plain_buf.clear();
        let st, ok, has_more = reactor_unseal_tls_slot_step(
            table, leftover_pool, slot, rx_tail, tail_off, plain_buf,
        );
        last_st = st;
        if !ok || st == tls::SliceUnsealStatus.Error {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return st, false;
        }
        if plain_buf.len > 0 {
            guard reactor_append_chunk_bytes(wk.chunk, plain_buf[..]) else {
                reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
                return tls::SliceUnsealStatus.Error, false;
            }
            let step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: now_ns };
            reactor_process_slot_plaintext(
                wk, server, table, leftover_pool, slot_pool, step, wk.chunk, wk.wire_cork, total_served, stage,
            );
        } else if !reactor_preserve_unsealed_tls_leftover(
            wk, server, table, leftover_pool, slot_pool, slot, now_ns, total_served,
        ) {
            return tls::SliceUnsealStatus.Error, false;
        }
        if !has_more || st == tls::SliceUnsealStatus.Closed { break; }
    }
    return last_st, true;
}

fn reactor_finish_unsealed_tls_burst<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    rx_rem:        const u8[:],
    init_st:       tls::SliceUnsealStatus,
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    let conn = target.conn;
    var rx_tail: u8[..32768] = [];
    if rx_rem.len > 0 {
        guard rx_tail.try_append(rx_rem) else {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
    }
    var last_st = init_st;
    let tb_ready = wk.tls_bufs.len > 0 && wk.tls_bufs[0].plain.len > 0;
    if tb_ready {
        guard wk.tls_bufs.len > 0 else { return; }
        let tb .= wk.tls_bufs[0];
        guard reactor_append_chunk_bytes(wk.chunk, tb.plain[..]) else {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        let step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: now_ns };
        reactor_process_slot_plaintext(
            wk, server, table, leftover_pool, slot_pool, step, wk.chunk, wk.wire_cork, total_served, stage,
        );
    } else if !reactor_preserve_unsealed_tls_leftover(
        wk, server, table, leftover_pool, slot_pool, slot, now_ns, total_served,
    ) {
        return;
    }
    if last_st != tls::SliceUnsealStatus.Closed {
        let tail_st, tail_ok = reactor_drain_unsealed_tls_tail(
            wk, server, table, leftover_pool, slot_pool, target, rx_tail[..], now_ns, total_served, stage,
        );
        guard tail_ok else { return; }
        last_st = tail_st;
    }
    if last_st == tls::SliceUnsealStatus.Closed && slot >= 0 && slot < table.fds.len && table.fds[slot] > 0 {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

fn reactor_unseal_completed_tls_rx<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    rx_raw:        const u8[:],
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    let conn = target.conn;
    guard ensure_wk_tls_bufs(wk) else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    guard wk.tls_bufs.len > 0 else { return; }
    let tb .= wk.tls_bufs[0];
    let plain_buf .= tb.plain;
    plain_buf.clear();
    if slot >= 0 && slot < table.tls_ep_map.len && table.tls_ep_map[slot] >= 0 {
        reactor_unseal_tls_ep_rx(
            wk, server, table, leftover_pool, slot_pool, target, rx_raw, now_ns, total_served, stage,
        );
        return;
    }

    var rx_off: i64 = 0;
    let st, ok, has_more = reactor_unseal_tls_slot_step(
        table, leftover_pool, slot, rx_raw, rx_off, plain_buf,
    );
    if !ok || st == tls::SliceUnsealStatus.Error {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    guard slot >= 0 else { return; }
    if has_more {
        let rem = if rx_off >= 0 && rx_off < rx_raw.len { rx_raw[rx_off..] } else { "" };
        reactor_finish_unsealed_tls_burst(
            wk, server, table, leftover_pool, slot_pool, target, rem, st, now_ns, total_served, stage,
        );
        return;
    }
    if plain_buf.len > 0 {
        guard reactor_append_chunk_bytes(wk.chunk, plain_buf[..]) else {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        let step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: now_ns };
        reactor_process_slot_plaintext(
            wk, server, table, leftover_pool, slot_pool, step, wk.chunk, wk.wire_cork, total_served, stage,
        );
    } else if !reactor_preserve_unsealed_tls_leftover(
        wk, server, table, leftover_pool, slot_pool, slot, now_ns, total_served,
    ) {
        return;
    }
    if st == tls::SliceUnsealStatus.Closed && slot < table.fds.len && table.fds[slot] > 0 {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
}

inline fn reactor_try_attach_ktls(
    wk:       ReactorWorkerContext&,
    server:   const server::HttpServer&,
    slot:     i64,
    fd:       i64,
    tls_slot: u16,
) {
    guard server.enable_ktls_offload && slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS &&
        !wk.accel.slot_rx_armed[slot] else {
        return;
    }
    if wk.state.ktls_probe_state == 0 {
        wk.state.ktls_probe_state = if net_internal::smartnic_probe_ktls() { 1 } else { -1 };
    }
    guard wk.state.ktls_probe_state > 0 else { return; }
    let sess, ok_ktls = tls::try_enable_ktls(tls_slot, fd);
    if ok_ktls && sess.rx_offloaded && sess.tx_offloaded {
        wk.accel.slot_ktls_rx[slot] = true;
    }
}

inline fn reactor_drain_tls_ep_tx(
    accel:    net::ReactorAccelRuntime&,
    tx_items: u8[>..]&,
    tx_free:  PooledBufSpan[>..<]&,
    table:    server::SoAConnTable&,
    slot:     i64,
    conn:     i64,
    ep:       tls::TlsEndpoint&,
) -> bool {
    var tx_all: u8[..16384] = [];
    var tx_buf: u8[8192]    = [0; 8192];
    // Defense(tls-ep-drain-all): Drains outbound BIO until n <= 0 (bounded to 1024 iterations = 8 MiB)
    // instead of stopping at 8 iterations (64 KiB) and stranding ciphertext.
    for _ in 1024 {
        let n, dst = tls::tls_endpoint_drain_wire(ep, tx_buf[..]);
        guard dst == tls::TlsBackendStatus.Ok else { return false; }
        if n <= 0 { break; }
        guard n <= tx_buf.len else { return false; }
        if tx_all.try_append(tx_buf[..n]) { continue; }
        guard reactor_send_slot_raw_wire(accel, tx_items, tx_free, table, slot, conn, tx_all[..]) else {
            return false;
        }
        tx_all.clear();
        guard tx_all.try_append(tx_buf[..n]) else { return false; }
    }
    let rem_n, rem_st = tls::tls_endpoint_drain_wire(ep, tx_buf[..]);
    guard rem_st == tls::TlsBackendStatus.Ok && rem_n == 0 else { return false; }
    if tx_all.len > 0 {
        return reactor_send_slot_raw_wire(accel, tx_items, tx_free, table, slot, conn, tx_all[..]);
    }
    return true;
}

inline fn reactor_alpn_wire_has(wire: const u8[:], target: const u8[:]) -> bool {
    let wire_len = wire.len;
    var pos: i64 = 0;
    while pos >= 0 && pos < wire_len {
        guard pos < wire.len else { break; }
        let p_len = wire[pos] as i64;
        pos += 1;
        let end_p = pos + p_len;
        guard p_len > 0 && end_p >= pos && end_p <= wire.len else { return false; }
        if wire[pos..end_p] == target { return true; }
        pos = end_p;
    }
    return false;
}

inline fn reactor_alpn_allowed(
    server:     const server::HttpServer&,
    tls_config: const tls::ServerHandshakeConfig&,
    neg_alpn:   const u8[:],
) -> bool {
    if server.tls_alpn_wire.len > 0 {
        return reactor_alpn_wire_has(server.tls_alpn_wire[..], neg_alpn);
    }
    let alpn = tls_config.alpn[..];
    guard alpn.len > 0 else { return true; }
    if alpn[0] < 32 {
        return reactor_alpn_wire_has(alpn, neg_alpn);
    }
    var tok = core::make_byte_tokenizer(alpn, ',');
    for _ in 32 {
        let item, ok_t = core::token_next(tok);
        guard ok_t else { break; }
        if item.trim_ascii_space() == neg_alpn { return true; }
    }
    return false;
}

inline fn reactor_alpn_wire_to_csv(alpn_wire: const u8[:], out_csv: u8[..255]&) {
    out_csv.clear();
    guard alpn_wire.len > 0 else { return; }
    if alpn_wire[0] >= 32 {
        let take = min(alpn_wire.len, out_csv.cap);
        if take > 0 && take <= alpn_wire.len {
            let _ = out_csv.try_set(alpn_wire[..take]);
        }
        return;
    }
    let alpn_len = alpn_wire.len;
    var pos: i64 = 0;
    while pos >= 0 && pos < alpn_len {
        guard pos < alpn_wire.len else { break; }
        let plen = alpn_wire[pos] as i64;
        pos += 1;
        let end_p = pos + plen;
        guard plen > 0 && end_p >= pos && end_p <= alpn_wire.len else { break; }
        if out_csv.len > 0 && !out_csv.try_push(',') { break; }
        guard out_csv.try_append(alpn_wire[pos..end_p]) else { break; }
        pos = end_p;
    }
}

inline fn reactor_csv_to_alpn_wire(alpn_csv: const u8[:], out_wire: u8[..64]&) {
    out_wire.clear();
    guard alpn_csv.len > 0 else { return; }
    if alpn_csv[0] < 32 {
        let take = min(alpn_csv.len, out_wire.cap);
        if take > 0 && take <= alpn_csv.len {
            let _ = out_wire.try_set(alpn_csv[..take]);
        }
        return;
    }
    var tok = core::make_byte_tokenizer(alpn_csv, ',');
    for _ in 16 {
        let item, ok_t = core::token_next(tok);
        guard ok_t else { break; }
        let trimmed = item.trim_ascii_space();
        guard trimmed.len > 0 && trimmed.len <= 255 else { continue; }
        guard out_wire.try_push(trimmed.len as u8) && out_wire.try_append(trimmed) else { break; }
    }
}

inline fn reactor_finish_async_tls_hs<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    meta:          const ReactorTlsFinishMeta&,
    ep:            tls::TlsEndpoint&,
    tls_config:    const tls::ServerHandshakeConfig&,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let target = meta.target;
    let slot = target.slot;
    let hs_i = meta.hs_i;
    let rem = meta.rem;
    let now_ns = meta.now_ns;
    let sni_host = tls::tls_endpoint_client_sni(ep);
    let neg_alpn = tls::tls_endpoint_selected_alpn(ep);
    let has_alpn_policy = server.tls_alpn_wire.len > 0 || tls_config.alpn.len > 0;
    let alpn_ok = !has_alpn_policy || reactor_alpn_allowed(server, tls_config, neg_alpn[..]);
    let sni_n = sni_host.len;
    if slot >= 0 && sni_n > 0 && sni_n <= 255 {
        let _ = server::soa_table_set_tls_sni(table, slot, sni_host[0..sni_n]);
    }
    if alpn_ok && ep.active_kind != tls::TlsBackendKind.PureGoose {
        let ep_slot = reactor_alloc_active_tls_ep(wk, ep);
        // Defense(tls-ep-overflow-close): Closes the native TLS endpoint when active slots overflow
        // before clearing tls_hs_eps so the OpenSSL/SChannel handle cannot leak.
        if ep_slot < 0 {
            tls::tls_endpoint_close(ep);
        }
        detach_reactor_tls_hs_slot(wk.state, hs_i, true);
        if slot >= 0 && slot < table.tls_hs_map.len { table.tls_hs_map[slot] = -1; }
        clear_slot_phase_deadline(table, slot);
        guard ep_slot >= 0 && slot >= 0 &&
            slot < table.has_tls.len && slot < table.tls_slots.len && slot < table.tls_ep_map.len else {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        table.has_tls[slot] = true;
        table.tls_slots[slot] = 0xFFFF;
        table.tls_ep_map[slot] = ep_slot;
        if neg_alpn[..] == "h2" && slot < table.is_h2.len { table.is_h2[slot] = true; }
        else if neg_alpn[..] == "http/1.1" && slot < table.tls_alpn_is_h1.len { table.tls_alpn_is_h1[slot] = true; }
        if rem.len > 0 {
            wk.chunk.len = 0;
            reactor_unseal_completed_tls_rx(
                wk, server, table, leftover_pool, slot_pool, target, rem, now_ns, total_served, stage,
            );
            return;
        }
        let now_ms = (now_ns / 1000000) as i64;
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        return;
    }

    guard ensure_wk_tls_bufs(wk) else {
        release_reactor_tls_hs_slot(wk.state, hs_i);
        if slot >= 0 && slot < table.tls_hs_map.len { table.tls_hs_map[slot] = -1; }
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    guard wk.tls_bufs.len > 0 else { return; }
    let tb .= wk.tls_bufs[0];
    let seal_buf .= tb.seal;
    seal_buf.resize(16648, 0);
    let tls_slot, trailing_len, ok_fin = tls::server_handshake_finish_slot(ep, seal_buf[..]);
    detach_reactor_tls_hs_slot(wk.state, hs_i, true);
    if slot >= 0 && slot < table.tls_hs_map.len {
        table.tls_hs_map[slot] = -1;
    }
    clear_slot_phase_deadline(table, slot);
    guard alpn_ok && ok_fin && slot >= 0 && slot < table.has_tls.len && slot < table.tls_slots.len else {
        if ok_fin && tls_slot != 0xFFFF {
            tls::free_cipher_slot(tls_slot);
        }
        seal_buf.clear();
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    table.has_tls[slot] = true;
    table.tls_slots[slot] = tls_slot;
    if neg_alpn[..] == "h2" && slot < table.is_h2.len { table.is_h2[slot] = true; }
    else if neg_alpn[..] == "http/1.1" && slot < table.tls_alpn_is_h1.len { table.tls_alpn_is_h1[slot] = true; }
    if trailing_len == 0 && rem.len == 0 {
        seal_buf.clear();
        let now_ms = (now_ns / 1000000) as i64;
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        reactor_try_attach_ktls(wk, server, slot, target.conn, tls_slot);
        return;
    }
    var app_ct: u8[..32768] = [];
    if trailing_len > 0 && (trailing_len > seal_buf.len || !app_ct.try_append(seal_buf[..trailing_len])) {
        seal_buf.clear();
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    seal_buf.clear();
    if rem.len > 0 && !app_ct.try_append(rem) {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    wk.chunk.len = 0;
    reactor_unseal_completed_tls_rx(
        wk, server, table, leftover_pool, slot_pool, target, app_ct[..], now_ns, total_served, stage,
    );
}

inline fn reactor_load_tls_hs_input(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    rx_raw:        const u8[:],
    hs_in:         u8[..32768]&,
) -> bool {
    if slot >= 0 && slot < table.tls_ct_lens.len && table.tls_ct_lens[slot] > 0 {
        let prev_ct = reactor_slot_tls_ct_view(table, leftover_pool, slot);
        let ok_prev = hs_in.try_append(prev_ct);
        reactor_free_slot_tls_ct(table, leftover_pool, slot);
        guard ok_prev else { return false; }
    }
    return hs_in.try_append(rx_raw);
}

fn reactor_step_async_tls_handshake<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    rx_raw:        const u8[:],
    tls_config:    const tls::ServerHandshakeConfig&,
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    let conn = target.conn;
    var close_on_exit = true;
    defer if close_on_exit {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    };
    guard slot >= 0 && slot < table.tls_hs_map.len else { return; }
    let hs_i = table.tls_hs_map[slot] as i64;
    guard hs_i >= 0 && hs_i < REACTOR_MAX_TLS_HANDSHAKES && wk.state.tls_hs_in_use[hs_i] else {
        return;
    }
    var hs_in: u8[..32768] = [];
    guard reactor_load_tls_hs_input(table, leftover_pool, slot, rx_raw, hs_in) else { return; }
    let ep .= wk.state.tls_hs_eps[hs_i];
    var rem: const u8[:] = hs_in[..];
    for _ in 8 {
        if rem.len > 0 {
            let fed, fst = tls::tls_endpoint_feed_wire(ep, rem);
            if fst == tls::TlsBackendStatus.Ok && fed >= 0 && fed <= rem.len {
                rem = rem[fed..];
            } else if fst != tls::TlsBackendStatus.WantWrite {
                return;
            }
        }
        let hst = tls::tls_endpoint_step_handshake(ep);
        guard reactor_drain_tls_ep_tx(wk.accel, wk.tx_items, wk.tx_free, table, slot, conn, ep) else { return; }
        if hst == tls::TlsBackendStatus.Ok || tls::tls_endpoint_is_established(ep) {
            close_on_exit = false;
            let fin_meta = ReactorTlsFinishMeta { target: target, hs_i: hs_i, rem: rem, now_ns: now_ns };
            reactor_finish_async_tls_hs(
                wk, server, table, leftover_pool, slot_pool, fin_meta, ep, tls_config, total_served, stage,
            );
            return;
        }
        if hst == tls::TlsBackendStatus.WantRead && rem.len == 0 { break; }
        guard hst == tls::TlsBackendStatus.WantRead || hst == tls::TlsBackendStatus.WantWrite else { return; }
    }
    close_on_exit = !reactor_append_slot_tls_ct(table, leftover_pool, slot, rem);
}

fn reactor_apply_server_tls_policy(
    server:  const server::HttpServer&,
    eff_cfg: tls::ServerHandshakeConfig&,
) -> bool, tls::TrustStoreHandle {
    var owned_ca = tls::TrustStoreHandle { .. };
    let srv_auth = tls::effective_client_auth_mode(server.tls_client_auth_mode, server.tls_require_client_cert);
    let eff_auth = if eff_cfg.client_auth_mode != tls::TlsClientAuthMode.None || eff_cfg.require_client_cert {
        tls::effective_client_auth_mode(eff_cfg.client_auth_mode, eff_cfg.require_client_cert)
    } else {
        srv_auth
    };
    if eff_auth != tls::TlsClientAuthMode.None {
        eff_cfg.client_auth_mode = eff_auth;
        eff_cfg.require_client_cert = eff_auth == tls::TlsClientAuthMode.Required;
        if tls::trust_store_len(eff_cfg.client_trust_store) == 0 && server.tls_ca_file.len > 0 {
            let ca_h, ok_alloc = tls::trust_store_alloc();
            guard ok_alloc else { return false, owned_ca; }
            let _, ok_ca = tls::trust_store_load_pem_file(ca_h, server.tls_ca_file[..]);
            guard ok_ca else {
                tls::trust_store_release(ca_h);
                return false, owned_ca;
            }
            eff_cfg.client_trust_store = ca_h;
            owned_ca = ca_h;
        }
    }
    if server.tls_alpn_wire.len > 0 {
        reactor_alpn_wire_to_csv(server.tls_alpn_wire[..], eff_cfg.alpn);
    }
    return true, owned_ca;
}

inline fn reactor_alloc_hs_from_cfg(
    wk:       ReactorWorkerContext&,
    cfg:      const tls::ServerHandshakeConfig&,
    rsa_slot: i32 = -1,
    rsa_gen:  u32 = 0,
) -> i32 {
    var ep, ok_start = tls::server_handshake_start(cfg);
    guard ok_start else { return -1; }
    let hs_idx = alloc_reactor_tls_hs_slot(wk.state, ep, rsa_slot, rsa_gen);
    guard hs_idx >= 0 else {
        tls::tls_endpoint_close(ep);
        return -1;
    }
    return hs_idx;
}

fn reactor_open_server_backend_hs(
    wk:         ReactorWorkerContext&,
    server:     const server::HttpServer&,
    tls_config: const tls::ServerHandshakeConfig&,
) -> i32 {
    var alpn_wire: u8[..64] = [];
    if server.tls_alpn_wire.len > 0 {
        let _ = alpn_wire.try_set(server.tls_alpn_wire[..]);
    } else if tls_config.alpn.len > 0 {
        reactor_csv_to_alpn_wire(tls_config.alpn[..], alpn_wire);
    }
    var bcfg = tls::TlsBackendConfig {
        kind:               server.tls_backend,
        min_version:        server.tls_min_version,
        is_server:          true,
        require_alpn_match: server.tls_alpn_wire.len > 0 || tls_config.alpn.len > 0,
        // RFC 7301 Section 3.2: Proceed when a TCP TLS client omits the ALPN extension.
        allow_missing_alpn:  true,
        require_client_cert: tls_config.require_client_cert,
        client_auth_mode:    tls_config.client_auth_mode,
        stapled_ocsp:        tls_config.stapled_ocsp,
        trust_store:         tls_config.client_trust_store,
        ..
    };
    let ok_cfg, _ = server_internal::populate_server_tls_backend_config(server, alpn_wire[..], bcfg);
    guard ok_cfg else { return -1; }
    if bcfg.cert_pem_file.len == 0 && tls_config.cert_der.len > 0 {
        let _ = bcfg.cert_der.try_set(tls_config.cert_der[..]);
        bcfg.priv_seed = tls_config.priv_seed;
    }
    let cfg_auth = tls::effective_client_auth_mode(tls_config.client_auth_mode, tls_config.require_client_cert);
    if cfg_auth != tls::TlsClientAuthMode.None {
        bcfg.client_auth_mode = cfg_auth;
        bcfg.require_client_cert = cfg_auth == tls::TlsClientAuthMode.Required;
    }
    var ep, st = tls::tls_endpoint_open(bcfg);
    guard st == tls::TlsBackendStatus.Ok else { return -1; }
    let hs_idx = alloc_reactor_tls_hs_slot(wk.state, ep, -1, 0);
    guard hs_idx >= 0 else {
        tls::tls_endpoint_close(ep);
        return -1;
    }
    return hs_idx;
}

fn reactor_alloc_server_tls_hs(
    wk:         ReactorWorkerContext&,
    server:     const server::HttpServer&,
    tls_config: const tls::ServerHandshakeConfig&,
) -> i32 {
    let use_backend = (server.tls_backend != tls::TlsBackendKind.PureGoose && server.tls_cert_pem_file.len > 0) ||
        tls_config.cert_der.len == 0;
    if use_backend {
        return reactor_open_server_backend_hs(wk, server, tls_config);
    }
    var eff_cfg = tls_config;
    let ok_pol, tmp_ca = reactor_apply_server_tls_policy(server, eff_cfg);
    defer tls::trust_store_release(tmp_ca);
    guard ok_pol else { return -1; }
    return reactor_alloc_hs_from_cfg(wk, eff_cfg, eff_cfg.rsa_key_slot, eff_cfg.rsa_key_gen);
}

fn reactor_open_sni_tls_hs_slot(
    wk:         ReactorWorkerContext&,
    server:     const server::HttpServer&,
    ch_payload: const u8[:],
    tls_config: const tls::ServerHandshakeConfig&,
) -> i32 {
    var sni_host: u8[..255] = [];
    var creds = server::SniCredentials { .. };
    var ok_sni = false;
    let has_sni = tls::extract_client_hello_sni(ch_payload, sni_host);
    if has_sni {
        creds, ok_sni = server::resolve_sni_credentials(server, sni_host[..]);
    }
    if ok_sni {
        var sni_cfg = build_sni_server_handshake_config(server, sni_host[..], tls_config);
        defer tls::release_server_credentials(sni_cfg);
        let ok_pol, tmp_ca = reactor_apply_server_tls_policy(server, sni_cfg);
        defer tls::trust_store_release(tmp_ca);
        guard ok_pol else { return -1; }
        guard tls::load_server_credentials_pem(creds.cert_pem, creds.key_pem, sni_cfg) else {
            return -1;
        }
        let hs_idx = reactor_alloc_hs_from_cfg(wk, sni_cfg, sni_cfg.rsa_key_slot, sni_cfg.rsa_key_gen);
        if hs_idx >= 0 {
            sni_cfg.rsa_key_slot = -1;
            sni_cfg.rsa_key_gen = 0;
        }
        return hs_idx;
    }
    // Defense(tls-sni-mtls-strict): Rejects unregistered non-empty SNI as well as absent SNI when mTLS overrides exist.
    if !ok_sni && server::sni_registry_has_mtls_override(server.sni_registry) {
        return -1;
    }
    return reactor_alloc_server_tls_hs(wk, server, tls_config);
}

// Reassembles fragmented TLS ClientHello handshake records without mutating `ct` (RFC 8446 Section 5.1).
// Returns 1 when a complete handshake message is assembled, 0 if more bytes are needed, or -1 on error.
//
// Example:
//   ct = "\x16\x03\x01\x00\x04\x01\x00\x00\x00", out_ch = []
//   returns: 1, out_ch = "\x01\x00\x00\x00"
fn reactor_reassemble_client_hello(ct: const u8[:], out_ch: u8[..16384]&) -> i32 {
    out_ch.clear();
    var rem = ct;
    for _ in ct.len {
        guard rem.len >= 5 else { break; }
        guard rem[0] == rfc::TLS_CONTENT_HANDSHAKE else { return -1; }
        let rec_len = core::read_be_u16(rem, 3) as i64;
        guard rec_len > 0 && rec_len <= 16384 else { return -1; }
        let next_off = 5 + rec_len;
        if next_off > rem.len { return 0; }
        guard out_ch.try_append(rem[5..next_off]) else { return -1; }
        rem = rem[next_off..];
        guard out_ch.len >= 4 else { continue; }
        guard out_ch[0] == 0x01 else { return -1; }
        let msg_len = core::read_be_u24(out_ch[..], 1) as i64;
        guard msg_len <= 16380 else { return -1; }
        if out_ch.len >= 4 + msg_len {
            out_ch.resize(4 + msg_len);
            return 1;
        }
    }
    return 0;
}

fn reactor_is_partial_proxy_prefix(ct: const u8[:]) -> bool {
    guard ct.len < 536 else { return false; }
    if ct.len == 0 { return true; }
    let v1_sig: const u8[:] = "PROXY ";
    if ct.len < 6 && ct.len <= v1_sig.len && ct[..] == v1_sig[..ct.len] { return true; }
    if ct.len >= 6 && ct[..6] == v1_sig && ct.len < 108 && core::find_crlf(ct) < 0 { return true; }
    let v2_sig: const u8[:] = "\r\n\r\n\x00\r\nQUIT\n";
    if ct.len < 12 && ct.len <= v2_sig.len && ct[..] == v2_sig[..ct.len] { return true; }
    if ct.len >= 12 && ct[..12] == v2_sig {
        if ct.len < 16 { return true; }
        let v2_len = core::read_be_u16(ct, 14) as i64;
        return 16 + v2_len > ct.len && 16 + v2_len <= 536;
    }
    return false;
}

fn reactor_step_tls_proxy_preface<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    rx_raw:        const u8[:],
    tls_config:    const tls::ServerHandshakeConfig&,
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    guard reactor_append_slot_tls_ct(table, leftover_pool, slot, rx_raw) else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let ct = reactor_slot_tls_ct_view(table, leftover_pool, slot);
    let hdr, consumed, ok_pp = net::parse_proxy_header(ct);
    if !ok_pp {
        if reactor_is_partial_proxy_prefix(ct) { return; }
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    guard consumed > 0 && consumed <= ct.len &&
        hdr.transport != net::ProxyTransportProtocol.Datagram &&
        slot >= 0 && slot < table.tls_hs_map.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    var rem_tls: u8[..32768] = [];
    guard rem_tls.try_append(ct[consumed..]) else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    reactor_free_slot_tls_ct(table, leftover_pool, slot);
    if hdr.src_ip_str.len > 0 && slot < table.peer_ips.len && slot < table.has_peer_ip.len &&
        slot < table.peer_ip_hashes.len {
        let _ = table.peer_ips[slot].try_set(hdr.src_ip_str[..]);
        table.peer_ip_hashes[slot] = core::fnv1a_64(hdr.src_ip_str[..]);
        table.has_peer_ip[slot] = true;
    }
    if slot < table.proxy_verified.len { table.proxy_verified[slot] = true; }
    if server::sni_registry_count(server.sni_registry) > 0 {
        guard slot >= 0 && slot < table.tls_hs_map.len else {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        table.tls_hs_map[slot] = REACTOR_TLS_HS_WAIT_SNI;
        if rem_tls.len > 0 {
            reactor_step_async_tls_sni_wait(
                wk, server, table, leftover_pool, slot_pool, target, rem_tls[..],
                tls_config, now_ns, total_served, stage,
            );
        }
        return;
    }
    let hs_idx = reactor_alloc_server_tls_hs(wk, server, tls_config);
    guard hs_idx >= 0 && slot >= 0 && slot < table.tls_hs_map.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    table.tls_hs_map[slot] = hs_idx;
    if rem_tls.len > 0 {
        reactor_step_async_tls_handshake(
            wk, server, table, leftover_pool, slot_pool, target, rem_tls[..],
            tls_config, now_ns, total_served, stage,
        );
    }
}

fn reactor_step_async_tls_sni_wait<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    target:        ReactorConnRef,
    rx_raw:        const u8[:],
    tls_config:    const tls::ServerHandshakeConfig&,
    now_ns:        u64,
    total_served:  i64&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    let slot = target.slot;
    guard reactor_append_slot_tls_ct(table, leftover_pool, slot, rx_raw) else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let ct = reactor_slot_tls_ct_view(table, leftover_pool, slot);
    var ch_buf: u8[..16384] = [];
    let ch_st = reactor_reassemble_client_hello(ct, ch_buf);
    if ch_st == 0 { return; }
    guard ch_st > 0 else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let hs_idx = reactor_open_sni_tls_hs_slot(wk, server, ch_buf[..], tls_config);
    guard hs_idx >= 0 && slot >= 0 && slot < table.tls_hs_map.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    table.tls_hs_map[slot] = hs_idx;
    reactor_step_async_tls_handshake(
        wk, server, table, leftover_pool, slot_pool, target, "", tls_config, now_ns, total_served, stage,
    );
}

fn reactor_handle_completed_rx<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    slot:          i64,
    rx_raw:        const u8[:],
    tls_config:    const tls::ServerHandshakeConfig&,
    turn:          ReactorTurnMeta&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    guard slot >= 0 && slot < table.fds.len else { return; }
    let conn = table.fds[slot];
    guard conn > 0 else { return; }
    if server.pipeline.enable_slowloris_timer {
        let phase_sec = resolve_slot_phase_timeout_sec(server, table, slot);
        table.soa_table_touch(slot, core::tick_timer_arm(turn.timer_wheel, phase_sec));
    }
    let target = ReactorConnRef { slot: slot, conn: conn };
    if slot < table.tls_hs_map.len && table.tls_hs_map[slot] == REACTOR_TLS_HS_WAIT_PROXY {
        reactor_step_tls_proxy_preface(
            wk, server, table, leftover_pool, slot_pool, target, rx_raw, tls_config,
            turn.cached_now_ns, turn.total_served, stage,
        );
        return;
    }
    if slot < table.tls_hs_map.len && table.tls_hs_map[slot] == REACTOR_TLS_HS_WAIT_SNI {
        reactor_step_async_tls_sni_wait(
            wk, server, table, leftover_pool, slot_pool, target, rx_raw, tls_config,
            turn.cached_now_ns, turn.total_served, stage,
        );
        return;
    }
    if slot < table.tls_hs_map.len && table.tls_hs_map[slot] >= 0 {
        reactor_step_async_tls_handshake(
            wk, server, table, leftover_pool, slot_pool, target, rx_raw, tls_config,
            turn.cached_now_ns, turn.total_served, stage,
        );
        return;
    }
    wk.chunk.len = 0;
    reactor_load_leftover(wk, table, leftover_pool, slot, wk.chunk);

    if (slot < table.tls_ep_map.len && table.tls_ep_map[slot] >= 0) ||
        (slot < table.has_tls.len && slot < table.tls_slots.len &&
         table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF) {
            reactor_unseal_completed_tls_rx(
                wk, server, table, leftover_pool, slot_pool, target, rx_raw,
                turn.cached_now_ns, turn.total_served, stage,
            );
            return;
        }

    guard reactor_append_chunk_bytes(wk.chunk, rx_raw) else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, turn.total_served);
        return;
    }
    if wk.chunk.len > 0 {
        let step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: turn.cached_now_ns };
        reactor_process_slot_plaintext(
            wk, server, table, leftover_pool, slot_pool, step, wk.chunk, wk.wire_cork, turn.total_served, stage,
        );
    }
}

// Dispatches ready epoll/kqueue events for plain or TLS reactor connection slots with `<Stage>`.
fn reactor_dispatch_events<Stage>(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    tls_config:    const tls::ServerHandshakeConfig&,
    ready_udata:   const u64[:],
    turn:          ReactorTurnMeta&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    for &udata in ready_udata {
        if udata == net::EPOLL_LISTENER_TAG && turn.is_tls {
            reactor_accept_tls_client(
                wk, server, turn.listener_fd, epfd, table, leftover_pool, slot_pool,
                turn.timer_wheel, tls_config, turn.total_served,
            );
            continue;
        }
        if udata == net::EPOLL_LISTENER_TAG {
            reactor_drain_listener(
                wk, server, turn.listener_fd, epfd, table, leftover_pool, slot_pool,
                turn.timer_wheel, turn.total_served,
            );
            continue;
        }
        // Defense(reactor-udata-gen-recheck): Revalidates the packed 16-bit accel slot generation
        // on dispatch so a slot closed and reused earlier in the same batch drops stale events.
        let validated_udata, ok_gen = net::filter_readiness_udata_gen(wk.accel, udata);
        guard ok_gen else { continue; }
        let slot = net::readiness_udata_slot(validated_udata);
        guard slot >= 0 && slot < table.generations.len && is_active_slot(table, slot) else { continue; }
        if slot < table.tx_lens.len && table.tx_lens[slot] > 0 {
            if !reactor_flush_slot_tx(wk, server, epfd, table, leftover_pool, slot, slot_pool, turn.total_served) {
                continue;
            }
        }
        if slot < table.close_after_tx.len && table.close_after_tx[slot] {
            continue;
        }
        let step = ReactorSlotStep { epfd: epfd, slot: slot, conn: -1, now_ns: turn.cached_now_ns };
        reactor_handle_ingress(
            wk, server, table, leftover_pool, slot_pool, step, turn.timer_wheel, tls_config, turn.total_served, stage,
        );
    }
}

inline fn reactor_init_accepted_tls_slot_state(
    wk:         ReactorWorkerContext&,
    server:     const server::HttpServer&,
    client_fd:  i64,
    table:      server::SoAConnTable&,
    slot:       i64,
    tls_config: const tls::ServerHandshakeConfig&,
) -> bool {
    guard slot >= 0 && slot < table.tls_hs_map.len else { return false; }
    if server.accept_proxy_protocol {
        let peer_ip = reactor_resolve_slot_peer_ip(table, slot, client_fd);
        guard server::is_trusted_proxy_protocol_peer(server, peer_ip) else {
            return false;
        }
        if slot < table.proxy_verified.len { table.proxy_verified[slot] = false; }
        guard slot >= 0 && slot < table.tls_hs_map.len else { return false; }
        table.tls_hs_map[slot] = REACTOR_TLS_HS_WAIT_PROXY;
        return true;
    }
    if slot < table.proxy_verified.len { table.proxy_verified[slot] = true; }
    var hs_idx: i32 = REACTOR_TLS_HS_WAIT_SNI;
    if server::sni_registry_count(server.sni_registry) == 0 {
        hs_idx = reactor_alloc_server_tls_hs(wk, server, tls_config);
        guard hs_idx >= 0 else { return false; }
    }
    guard slot >= 0 && slot < table.tls_hs_map.len else { return false; }
    table.tls_hs_map[slot] = hs_idx;
    return true;
}

inline fn reactor_try_start_async_tls_hs(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    client_fd:     i64,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    hdr_sec:       u8,
    total_served:  i64&,
) -> bool {
    let _ = net::tcp_set_nonblocking(client_fd, true);
    let slot = reactor_alloc_or_evict_slot(
        wk, server.pipeline, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served,
    );
    guard slot >= 0 else { return false; }
    let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
    reactor_init_slot_record(wk, table, leftover_pool, client_fd, slot, timer_wheel, hdr_sec);
    guard reactor_init_accepted_tls_slot_state(wk, server, client_fd, table, slot, tls_config) else {
        reactor_cleanup_slot(wk, epfd, table, leftover_pool, slot, slot_pool, server.pipeline);
        total_served += 1;
        return true;
    }
    arm_slot_phase_deadline(table, slot, now_ms, server.tls_handshake_timeout_ms);
    if !net::reactor_bind_slot_backend(wk.accel, slot, client_fd) {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
    }
    return true;
}

fn reactor_accept_single_tls_fd(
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
    let hdr_sec = resolve_reactor_header_sec(server);
    if reactor_try_start_async_tls_hs(
        wk, server, client_fd, epfd, table, leftover_pool, slot_pool,
        timer_wheel, tls_config, hdr_sec, total_served,
    ) {
        return;
    }
    net::tcp_close(client_fd);
    total_served += 1;
}

fn reactor_accept_tls_client(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    listener_fd:   i64,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    tls_config:    const tls::ServerHandshakeConfig&,
    total_served:  i64&,
) {
    loop {
        let client_fd = net::tcp_accept_nonblocking(listener_fd);
        if client_fd <= 0 { break; }
        reactor_accept_single_tls_fd(
            wk, server, client_fd, epfd, table, leftover_pool, slot_pool, timer_wheel, tls_config, total_served,
        );
    }
}

// Classifies a single kTLS `smartnic_recv_record` outcome into `(app_bytes, any_recvd, should_close)`.
// Defense(ktls-eagain-nonfatal): Treats recvd == -2 as non-fatal in classify_ktls_recv_turn;
// removing drops idle kTLS slots.
fn classify_ktls_recv_turn(
    recvd:        i32,
    rtype:        u8,
    rec_bytes:    const u8[:],
    buffered_len: i64,
) -> i64, bool, bool {
    if recvd == -2 {
        return 0, buffered_len > 0, false;
    }
    if recvd <= 0 || rtype == rfc::TLS_CONTENT_ALERT {
        // Defense(ktls-eof-alert-close): Always signals close on EOF/alert so level-triggered epoll cannot spin.
        return 0, buffered_len > 0, true;
    }
    if rtype == rfc::TLS_CONTENT_APPLICATION_DATA {
        return recvd, true, false;
    }
    if rtype == rfc::TLS_CONTENT_HANDSHAKE {
        let hs_len = min(recvd as i64, rec_bytes.len);
        let ctl = tls::inspect_unsealed_handshake_control(rec_bytes[..hs_len]);
        return 0, buffered_len > 0, ctl != tls::SliceUnsealStatus.ControlHandled;
    }
    return 0, buffered_len > 0, false;
}

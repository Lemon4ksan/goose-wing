// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Reactor TLS ingress, sealing/unsealing, ALPN, and async handshake helpers.
// ----------------------------------------------------------------------------
//   Split by protocol concern; shares the parent module namespace and imports.
//
// Usage:
//   Internal helpers are resolved through the parent package namespace.
// ============================================================================

namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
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
import .reactor_io_internal;
import .reactor_dispatch;
import .reactor_plaintext;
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
    guard slot >= 0 && slot < table.fds.len && slot < table.meta.len else { return; }
    let conn = table.fds[slot];
    let conn_step = ReactorSlotStep { epfd: epfd, slot: slot, conn: conn, now_ns: now_ns };
    let prev_len = table.meta[slot].leftover_len as i64;
    if server.pipeline.enable_slowloris_timer {
        let phase_sec = resolve_slot_phase_timeout_sec(server, table, slot);
        table.soa_table_touch(slot, core::tick_timer_arm(timer_wheel, phase_sec));
    }

    wk.chunk.len = 0;
    reactor_load_leftover(wk, table, leftover_pool, slot, wk.chunk);

    if !(slot < net::REACTOR_ACCEL_SLOTS && wk.accel.slot_ktls_rx[slot]) &&
        ((slot < table.meta.len && table.meta[slot].tls_ep >= 0) ||
         (slot < table.meta.len &&
          table.meta[slot].has_tls && table.meta[slot].tls_slot != 0xFFFF)) {
            reactor_handle_nonblocking_tls_ingress(
                wk, server, epfd, table, leftover_pool, slot, conn, slot_pool,
                now_ns, total_served, stage,
            );
            return;
        }

    let any_recvd, is_closed = reactor_read_slot_turns(wk, table, slot, conn, wk.chunk);
    if is_closed {
        if prev_len > 0 && wk.chunk.len > 0 &&
            !(slot < table.meta.len && table.meta[slot].tls_hs != -1) {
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
    if slot < table.meta.len && table.meta[slot].tls_hs != -1 {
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
        slot < table.meta.len && (table.meta[slot].leftover_len as i64) >= REACTOR_INGRESS_CAP {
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
    guard slot >= 0 && slot < table.meta.len else {
        return "";
    }
    let ct_off = table.meta[slot].tls_ct_off;
    let ct_len = table.meta[slot].tls_ct_len as i64;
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
    guard slot >= 0 && slot < table.meta.len else {
        return tls::SliceUnsealStatus.Error, false, false;
    }
    let tls_slot = table.meta[slot].tls_slot;
    let cur_off = rx_off;
    guard cur_off >= 0 && cur_off <= rx_raw.len else {
        return tls::SliceUnsealStatus.Error, false, false;
    }
    if table.meta[slot].tls_ct_len == 0 {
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
        let ct_cur = table.meta[slot].tls_ct_len as i64;
        let space = goose_core::sub_sat_i64(net::REACTOR_TLS_CT_CAP, ct_cur);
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
    let ct_rem = if slot < table.meta.len { table.meta[slot].tls_ct_len as i64 } else { 0 };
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
    guard slot >= 0 && slot < table.meta.len else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let ep_i = table.meta[slot].tls_ep as i64;
    guard ep_i >= 0 && ep_i < wk.tls_ep_slots.len && wk.tls_ep_slots[ep_i].in_use else {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    var closed_peer = false;
    guard reactor_feed_tls_ep_into_chunk(wk.tls_ep_slots[ep_i].ep, rx_raw, wk.chunk, closed_peer) else {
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
    if slot >= 0 && slot < table.meta.len && table.meta[slot].tls_ct_len > 0 {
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
            !(slot >= 0 && slot < table.meta.len && table.meta[slot].close_after_tx) else {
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
    if slot >= 0 && slot < table.meta.len && table.meta[slot].tls_ep >= 0 {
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
    // Defense(tls-ep-drain-all): Drains outbound BIO until n <= 0 (bounded to 4096 iterations = 32 MiB)
    // instead of stopping at 8 iterations (64 KiB) and stranding ciphertext.
    for _ in 4096 {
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
    var tok = goose_core::make_byte_tokenizer(alpn, ',');
    for _ in 32 {
        let item, ok_t = goose_core::token_next(tok);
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
    var tok = goose_core::make_byte_tokenizer(alpn_csv, ',');
    for _ in 16 {
        let item, ok_t = goose_core::token_next(tok);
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
        if slot >= 0 && slot < table.meta.len { table.meta[slot].tls_hs = -1; }
        clear_slot_phase_deadline(table, slot);
        guard ep_slot >= 0 && slot >= 0 &&
            slot < table.meta.len else {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        table.meta[slot].has_tls = true;
        table.meta[slot].tls_slot = 0xFFFF;
        table.meta[slot].tls_ep = ep_slot;
        if neg_alpn[..] == "h2" && slot < table.meta.len { table.meta[slot].is_h2 = true; }
        else if neg_alpn[..] == "http/1.1" && slot < table.meta.len { table.meta[slot].tls_alpn_is_h1 = true; }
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
        if slot >= 0 && slot < table.meta.len { table.meta[slot].tls_hs = -1; }
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    guard wk.tls_bufs.len > 0 else { return; }
    let tb .= wk.tls_bufs[0];
    let seal_buf .= tb.seal;
    seal_buf.resize(16648, 0);
    let tls_slot, trailing_len, ok_fin = tls::server_handshake_finish_slot(ep, seal_buf[..]);
    detach_reactor_tls_hs_slot(wk.state, hs_i, true);
    if slot >= 0 && slot < table.meta.len {
        table.meta[slot].tls_hs = -1;
    }
    clear_slot_phase_deadline(table, slot);
    guard alpn_ok && ok_fin && slot >= 0 && slot < table.meta.len else {
        if ok_fin && tls_slot != 0xFFFF {
            tls::free_cipher_slot(tls_slot);
        }
        seal_buf.clear();
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    table.meta[slot].has_tls = true;
    table.meta[slot].tls_slot = tls_slot;
    if neg_alpn[..] == "h2" && slot < table.meta.len { table.meta[slot].is_h2 = true; }
    else if neg_alpn[..] == "http/1.1" && slot < table.meta.len { table.meta[slot].tls_alpn_is_h1 = true; }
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
    if slot >= 0 && slot < table.meta.len && table.meta[slot].tls_ct_len > 0 {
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
    guard slot >= 0 && slot < table.meta.len else { return; }
    let hs_i = table.meta[slot].tls_hs as i64;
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
        let rec_len = goose_core::read_be_u16(rem, 3) as i64;
        guard rec_len > 0 && rec_len <= 16384 else { return -1; }
        let next_off = 5 + rec_len;
        if next_off > rem.len { return 0; }
        guard out_ch.try_append(rem[5..next_off]) else { return -1; }
        rem = rem[next_off..];
        guard out_ch.len >= 4 else { continue; }
        guard out_ch[0] == 0x01 else { return -1; }
        let msg_len = goose_core::read_be_u24(out_ch[..], 1) as i64;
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
    if ct.len >= 6 && ct[..6] == v1_sig && ct.len < 108 && goose_core::find_crlf(ct) < 0 { return true; }
    let v2_sig: const u8[:] = "\r\n\r\n\x00\r\nQUIT\n";
    if ct.len < 12 && ct.len <= v2_sig.len && ct[..] == v2_sig[..ct.len] { return true; }
    if ct.len >= 12 && ct[..12] == v2_sig {
        if ct.len < 16 { return true; }
        let v2_len = goose_core::read_be_u16(ct, 14) as i64;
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
        slot >= 0 && slot < table.meta.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    var rem_tls: u8[..32768] = [];
    guard rem_tls.try_append(ct[consumed..]) else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    reactor_free_slot_tls_ct(table, leftover_pool, slot);
    if hdr.src_ip_str.len > 0 && slot < table.peers.len {
        let _ = table.peers[slot].peer_ip.try_set(hdr.src_ip_str[..]);
        table.peers[slot].peer_ip_hash = core::fnv1a_64(hdr.src_ip_str[..]);
        table.peers[slot].has_peer_ip = true;
    }
    if slot < table.peers.len { table.peers[slot].proxy_verified = true; }
    if server::sni_registry_count(server.sni_registry) > 0 {
        guard slot >= 0 && slot < table.meta.len else {
            reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return;
        }
        table.meta[slot].tls_hs = REACTOR_TLS_HS_WAIT_SNI;
        if rem_tls.len > 0 {
            reactor_step_async_tls_sni_wait(
                wk, server, table, leftover_pool, slot_pool, target, rem_tls[..],
                tls_config, now_ns, total_served, stage,
            );
        }
        return;
    }
    let hs_idx = reactor_alloc_server_tls_hs(wk, server, tls_config);
    guard hs_idx >= 0 && slot >= 0 && slot < table.meta.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    table.meta[slot].tls_hs = hs_idx;
    if rem_tls.len > 0 {
        reactor_step_async_tls_handshake(
            wk, server, table, leftover_pool, slot_pool, target, rem_tls[..],
            tls_config, now_ns, total_served, stage,
        );
    }
}

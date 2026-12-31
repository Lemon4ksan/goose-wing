// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Reactor SNI wait, completed RX handling, event dispatch, and TLS accept helpers.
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
import .reactor_tls;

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
    guard hs_idx >= 0 && slot >= 0 && slot < table.meta.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    table.meta[slot].tls_hs = hs_idx;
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
    if slot < table.meta.len && table.meta[slot].tls_hs == REACTOR_TLS_HS_WAIT_PROXY {
        reactor_step_tls_proxy_preface(
            wk, server, table, leftover_pool, slot_pool, target, rx_raw, tls_config,
            turn.cached_now_ns, turn.total_served, stage,
        );
        return;
    }
    if slot < table.meta.len && table.meta[slot].tls_hs == REACTOR_TLS_HS_WAIT_SNI {
        reactor_step_async_tls_sni_wait(
            wk, server, table, leftover_pool, slot_pool, target, rx_raw, tls_config,
            turn.cached_now_ns, turn.total_served, stage,
        );
        return;
    }
    if slot < table.meta.len && table.meta[slot].tls_hs >= 0 {
        reactor_step_async_tls_handshake(
            wk, server, table, leftover_pool, slot_pool, target, rx_raw, tls_config,
            turn.cached_now_ns, turn.total_served, stage,
        );
        return;
    }
    wk.chunk.len = 0;
    reactor_load_leftover(wk, table, leftover_pool, slot, wk.chunk);

    if (slot < table.meta.len && table.meta[slot].tls_ep >= 0) ||
        (slot < table.meta.len &&
         table.meta[slot].has_tls && table.meta[slot].tls_slot != 0xFFFF) {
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
        guard slot >= 0 && slot < table.meta.len && is_active_slot(table, slot) else { continue; }
        if slot < table.meta.len && table.meta[slot].tx_len > 0 {
            if !reactor_flush_slot_tx(wk, server, epfd, table, leftover_pool, slot, slot_pool, turn.total_served) {
                continue;
            }
        }
        if slot < table.meta.len && table.meta[slot].close_after_tx {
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
    guard slot >= 0 && slot < table.meta.len else { return false; }
    if server.accept_proxy_protocol {
        let peer_ip = reactor_resolve_slot_peer_ip(table, slot, client_fd);
        guard server::is_trusted_proxy_protocol_peer(server, peer_ip) else {
            return false;
        }
        if slot < table.peers.len { table.peers[slot].proxy_verified = false; }
        guard slot >= 0 && slot < table.meta.len else { return false; }
        table.meta[slot].tls_hs = REACTOR_TLS_HS_WAIT_PROXY;
        return true;
    }
    if slot < table.peers.len { table.peers[slot].proxy_verified = true; }
    var hs_idx: i32 = REACTOR_TLS_HS_WAIT_SNI;
    if server::sni_registry_count(server.sni_registry) == 0 {
        hs_idx = reactor_alloc_server_tls_hs(wk, server, tls_config);
        guard hs_idx >= 0 else { return false; }
    }
    guard slot >= 0 && slot < table.meta.len else { return false; }
    table.meta[slot].tls_hs = hs_idx;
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

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Reactor WebSocket, H1, and H2 slot dispatch helpers.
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
    guard ws_idx >= 0 && ws_idx < wk.ws_slots.len else { return 0, 0; }
    let ws .= wk.ws_slots[ws_idx].session;
    cork_wire.clear();
    var reply: u8[..16384] = [];
    let c, handled, view = realtime_internal::consume_frame_view_into(
        ws, raw_unread, ws.frag_buffer, ws.frag_buffer.cap, reply,
    );
    let has_data = handled && realtime_internal::is_ws_data_message(view);
    if has_data {
        realtime_internal::on_ws_message(stage, ws, view, cork_wire);
    }
    if reply.len > 0 && !reactor_send_slot_wire(wk, server, table, step.slot, step.conn, reply[..]) {
        reactor_close_and_inc(wk, server, step.epfd, table, leftover_pool, step.slot, slot_pool, total_served);
        return -1, 0;
    }
    guard handled else { return 0, 0; }
    if has_data && cork_wire.len > 0 &&
        !reactor_send_slot_wire(wk, server, table, step.slot, step.conn, cork_wire[..]) {
        reactor_close_and_inc(wk, server, step.epfd, table, leftover_pool, step.slot, slot_pool, total_served);
        return -1, 0;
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
    guard slot >= 0 && slot < table.meta.len &&
        chunk.len >= 0 && chunk.len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let ws_i = table.meta[slot].ws_slot as i64;
    guard ws_i >= 0 && ws_i < wk.ws_slots.len && wk.ws_slots[ws_i].in_use else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    var consumed_total: i64 = 0;
    var frames_done:    i64 = 0;
    let ws_step = ReactorWsFrameStep { epfd: epfd, slot: slot, conn: conn, ws_idx: ws_i };
    for _ in 64 {
        let clen = chunk.len;
        let rem_len = clen - consumed_total;
        guard rem_len >= 2 && ws_i < wk.ws_slots.len && !wk.ws_slots[ws_i].session.is_closed else { break; }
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
    if ws_i < wk.ws_slots.len && wk.ws_slots[ws_i].session.is_closed {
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
    if has_next_frame && !(slot < table.meta.len && table.meta[slot].close_after_tx) {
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
        guard s >= 0 && s < table.meta.len && s < table.fds.len else { continue; }
        let is_ws_slot = table.meta[s].is_ws;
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

fn reactor_send_prebody_100_continue(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    conn:          i64,
    slot_pool:     ReactorSlotPool&,
    exp_rc:        i32,
    total_served:  i64&,
) -> bool {
    if exp_rc == 1 {
        if !reactor_send_slot_wire(wk, server, table, slot, conn, "HTTP/1.1 100 Continue\r\n\r\n") {
            reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
            return false;
        }
        if slot >= 0 && slot < table.meta.len {
            table.meta[slot].sent_100_continue = true;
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
    if slot >= 0 && slot < table.meta.len { table.meta[slot].ws_slot = ws_slot as i32; }
    if wk.wire_cork.len > 0 && !reactor_send_slot_wire(wk, server, table, slot, conn, wk.wire_cork[..]) {
        reactor_close_and_inc(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if slot >= 0 && slot < table.meta.len { table.meta[slot].is_ws = true; }
    if slot >= 0 && slot < table.meta.len { table.meta[slot].sent_100_continue = false; }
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
    if slot >= 0 && slot < table.meta.len { table.meta[slot].is_h2 = true; }
    if slot >= 0 && slot < table.meta.len { table.meta[slot].sent_100_continue = false; }
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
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

    let is_tls_slot = (slot < table.meta.len && table.meta[slot].has_tls) || reactor_slot_is_tls(wk, table, slot);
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
    if outcome.handled > 0 && slot >= 0 && slot < table.meta.len {
        table.meta[slot].sent_100_continue = false;
    }
    if outcome.ok && outcome.wants_close && outcome.handled > 0 && outcome.ws_handoff.upgraded {
        let ws_sess = server_internal::materialize_ws_session(outcome.ws_handoff);
        reactor_promote_ws_slot(
            wk, server, table, leftover_pool, slot_pool, target, outcome.consumed, ws_sess,
            now_ns, total_served, stage,
        );
        return;
    }
    var has_leftover = false;
    var leftover_ok = true;
    var rem_exp_rc: i32 = 0;
    let cons = outcome.consumed;
    if outcome.ok && !outcome.wants_close && cons >= 0 && cons < raw.len {
        has_leftover = true;
        let rem_raw = raw[cons..];
        let rem_hdr_end = goose_core::fast_find_crlfcrlf(rem_raw);
        if slot >= 0 && slot < table.meta.len && !table.meta[slot].sent_100_continue &&
            rem_hdr_end >= 0 && !server::is_http1_request_ready(rem_raw, rem_hdr_end) {
            rem_exp_rc = server_internal::inspect_h1_expect_100_prebody(
                rem_raw, rem_hdr_end, server.max_header_bytes,
            );
        }
        leftover_ok = reactor_save_leftover(wk, table, leftover_pool, slot, rem_raw);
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
    if has_leftover {
        if rem_exp_rc != 0 {
            guard reactor_send_prebody_100_continue(
                wk, server, epfd, table, leftover_pool, slot, conn, slot_pool, rem_exp_rc, total_served,
            ) else {
                return;
            }
        }
        arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
        if !leftover_ok {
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
    let sent_100 = slot < table.meta.len && table.meta[slot].sent_100_continue;
    let is_tls_slot = (slot < table.meta.len && table.meta[slot].has_tls) || reactor_slot_is_tls(wk, table, slot);
    let h1_sec = if is_tls_slot {
        server_internal::H1TransportSecurity.Tls
    } else {
        server_internal::H1TransportSecurity.Plaintext
    };
    let skip_proxy = !server.accept_proxy_protocol || (slot < table.peers.len && table.peers[slot].proxy_verified);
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
        handled, consumed, ok, wants_close = server::handle_connection_wire_pipelined_stream_append(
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
        if slot < table.meta.len { table.meta[slot].sent_100_continue = true; }
        return true;
    }
    return true;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Reactor plaintext ingress handling and TLS handshake stepping.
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
    guard slot >= 0 && slot < table.meta.len && chunk.len >= 0 && chunk.len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if slot < table.meta.len && table.meta[slot].is_ws {
        reactor_handle_ws_frames(
            wk, server, table, leftover_pool, slot_pool, step, chunk, cork_wire, total_served, stage,
        );
        return;
    }
    reactor_sync_leftover_telemetry(wk, server);
    let now_ms = (now_ns / 1000000) as i64;
    let is_tls_slot = (slot < table.meta.len && table.meta[slot].has_tls) || reactor_slot_is_tls(wk, table, slot);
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
    if slot < table.meta.len && table.meta[slot].tls_alpn_is_h1 &&
        server::is_h2_client_preface(raw) {
        var err_alpn: u8[..256] = [];
        server::serialize_bad_request_error(server.server_name[..], err_alpn);
        let _ = reactor_send_slot_wire(wk, server, table, slot, conn, err_alpn[..]);
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    if (slot >= 0 && slot < table.meta.len && table.meta[slot].is_h2) || server::is_h2_client_preface(raw) {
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
    let hdr_end = goose_core::fast_find_crlfcrlf(raw);
    let sent_100 = slot < table.meta.len && table.meta[slot].sent_100_continue;
    let slot_sni = server::soa_table_get_tls_sni(table, slot);
    let skip_proxy = !server.accept_proxy_protocol || (slot < table.peers.len && table.peers[slot].proxy_verified);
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
            if slot < table.meta.len { table.meta[slot].sent_100_continue = false; }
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
    cork_wire.clear();
    let active_len = chunk.len;
    guard active_len >= 0 && active_len <= chunk.bytes.len else {
        reactor_request_slot_close(wk, server, epfd, table, leftover_pool, slot, slot_pool, total_served);
        return;
    }
    let active_raw = chunk.bytes[..active_len];
    if raw_off > 0 {
        active_hdr_end = goose_core::fast_find_crlfcrlf(active_raw);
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
            (if probe.has_cl { active_raw.len >= goose_core::add_sat_i64(probe_bs, probe.parsed_cl) }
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
    let step_cap = min(goose_core::sub_sat_i64(cap_lim, prev_ct), 16384);
    guard step_cap > 0 else { return 0, false; }
    let take = min(goose_core::sub_sat_i64(total_n, start_off), step_cap);
    let end_off = goose_core::add_sat_i64(start_off, take);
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
        !is_slot_closing_after_tx(wk, slot) && slot < table.meta.len else {
        return false;
    }
    let start_off = off;
    let total_n = rx_len;
    guard start_off >= 0 && start_off < total_n && total_n <= hs_stage.len else { return false; }
    let hs_state = table.meta[slot].tls_hs;
    if hs_state == -1 {
        if slot < table.meta.len && table.meta[slot].has_tls {
            wk.chunk.len = 0;
            reactor_load_leftover(wk, table, leftover_pool, slot, wk.chunk);
            reactor_unseal_completed_tls_rx(
                wk, server, table, leftover_pool, slot_pool, ReactorConnRef { slot: slot, conn: conn },
                hs_stage[start_off..total_n], now_ns, total_served, stage,
            );
        }
        return false;
    }
    let prev_ct = if slot < table.meta.len { table.meta[slot].tls_ct_len as i64 } else { 0 };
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

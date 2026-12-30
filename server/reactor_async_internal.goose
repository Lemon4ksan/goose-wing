// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal AsyncServerReactor connection lifecycle, parked requests, and H1/H2/wake event dispatch.

// ============================================================================
// AsyncHttpConn / ParkedHttpRequest 4-Tuple Identity and Wake Ownership
//
//   Ev(link) -> link_to_conn[lslot] -> conn_idx
//                 verify: conns[conn_idx].in_use && conn.link.raw == link.raw
//
//   reserve_parked_http_slot(conn_idx, is_h2, stream_id)
//     |-- parked.gen = next_non_zero_gen_u16(parked.gen)   (never 0)
//     |-- parked stores 4-tuple: (conn_idx, link.raw, conn_seq, gen)
//     |-- conn.parked_count++
//     +-> returns WakeToken { owner=HTTP_SERVER, gen, slot, stream_id, req_seq }
//
//   handle_http_wake_event(token)
//     |-- check 1: parked.in_use && parked.gen == token.gen
//     |-- check 2: conn.in_use && conn.link.raw == parked.link.raw
//     |            && conn.req_seq == parked.conn_seq
//     |-- mismatch -> dispatch_stale_resume (ResumeHandler) [+ release slot]
//     +-- match    -> restore request -> resume H2 or H1 (unpause H1 RX)
//
//   Close gate (close_after_tx):
//     defers close_async_http_conn while tx_len > 0 || pending_h1_sync
//     || parked_count > 0. Teardown clears link_to_conn only if it matches.
//
// Usage:
//   server_internal::handle_async_reactor_event(host, srv, reactor, app, ev);
//   server_internal::sweep_async_reactor_timeouts(host, reactor, now_ns);
// ============================================================================

namespace wing_server_internal;

import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import http.headers;
import http.request;
import http.response;
import net.tcp;
import net.transport;
import net.io_host;
import net.io_host_internal;
import tls;
import realtime.websocket;
import realtime.ws_handshake;
import realtime.internal;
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
namespace wire = wing_wire;

const ASYNC_REACTOR_MAX_RX_CAP: i64 = 16777216;

const ASYNC_REACTOR_MAX_TX_CAP: i64 = 16777216;

const ASYNC_REACTOR_MIN_RX_CAP: i64 = 512;

const ASYNC_REACTOR_MIN_TX_CAP: i64 = 1024;

const ASYNC_TX_STALL_TIMEOUT_NS: u64 = 30000000000;

// Invariant(async-conn-close-gate): close_after_tx defers teardown while tx_len > 0,
// pending_h1_sync is true, or parked_count > 0. req_seq distinguishes recycled
// connection slots when matching delayed WakeToken deliveries.
struct AsyncHttpConn {
    link:                 core::IoLink = core::IoLink { .. },
    peer_ip:              u8[..46]     = "0.0.0.0",
    h2_session_idx:       i32          = -1,
    ws_session_idx:       i32          = -1,
    tls_session_idx:      i32          = -1,
    req_seq:              u32          = 1,
    rx_off:               i32          = -1,
    rx_cap:               i32          = 0,
    rx_len:               i32          = 0,
    tx_off:               i32          = -1,
    tx_cap:               i32          = 0,
    tx_len:               i32          = 0,
    last_active_ns:       u64          = 0,
    header_deadline_ns:   u64          = 0,
    body_deadline_ns:     u64          = 0,
    tx_stall_deadline_ns: u64          = 0,
    hdr_scan_cursor:      i64          = 0,
    parked_count:         u32          = 0,
    in_use:               bool         = false,
    is_h2:                bool         = false,
    h2_init:              bool         = false,
    is_ws:                bool         = false,
    is_tls:               bool         = false,
    sent_100_continue:    bool         = false,
    close_after_tx:       bool         = false,
    pending_h1_sync:      bool         = false,
}

inline fn read_host_tcp_peer_ip(host: const net::Host&, slot: i64, out_ip: u8[..46]&) -> bool {
    guard slot >= 0 && slot < host.links.len else { return false; }
    let lnk .= host.links[slot];
    guard lnk.kind == net_internal::LinkKind.Tcp && lnk.fd > 0 else { return false; }
    var tmp: u8[..64] = [];
    net::tcp_get_peer_ip(lnk.fd, tmp);
    return tmp.len > 0 && out_ip.try_set(tmp[..]);
}

inline fn resolve_host_link_peer_ip(host: const net::Host&, link: core::IoLink, out_ip: u8[..46]&) {
    let slot, ok = net_internal::host_match_link(host, link);
    if ok && read_host_tcp_peer_ip(host, slot, out_ip) {
        return;
    }
    let _ = out_ip.try_set("0.0.0.0");
}

inline fn resolve_host_link_peer_ip<H>(host: const H&, link: core::IoLink, out_ip: u8[..46]&) {
    let _ = host;
    let _ = link;
    let _ = out_ip.try_set("0.0.0.0");
}

// Defense(aba-wake-routing): Identifies parked async work with the 4-tuple
// (conn_idx, link.raw, conn_seq, gen) where gen is non-zero and advances on reserve
// and release. Dropping any component allows stale wakes to hit a recycled slot.
struct ParkedHttpRequest {
    in_use:        bool                   = false,
    gen:           u16                    = 1,
    conn_idx:      i32                    = -1,
    link:          core::IoLink           = core::IoLink { .. },
    conn_seq:      u32                    = 0,
    is_h2:         bool                   = false,
    stream_id:     u32                    = 0,
    method:        u8[..16]               = "GET",
    url:           u8[..2048]             = [],
    headers:       http::HeaderMap        = http::HeaderMap { .. },
    presence_mask: u32                    = 0,
    query_params:  http::QueryItem[..16]  = [],
    is_http10:     bool                   = false,
    is_https:      bool                   = false,
    req_body_off:  i32                    = -1,
    req_body_cap:  i32                    = 0,
    req_body_len:  i32                    = 0,
    sctx:          server::ServerStageCtx = server::ServerStageCtx { .. },
}

fn find_conn_idx_by_link(reactor: const server::AsyncServerReactor&, link: core::IoLink) -> i64 {
    guard core::io_link_is_valid(link) else { return -1; }
    let lslot = core::io_link_slot(link);
    guard lslot >= 0 && lslot < reactor.link_to_conn.len else { return -1; }
    let idx: i64 = reactor.link_to_conn[lslot];
    guard idx >= 0 && idx < reactor.conns.len else { return -1; }
    guard reactor.conns[idx].in_use && reactor.conns[idx].link.raw == link.raw else { return -1; }
    return idx;
}

fn alloc_async_h2_session(
    reactor:     server::AsyncServerReactor&,
    server_name: const u8[:],
    now_ms:      u64,
) -> i32 {
    while reactor.h2_free.len > 0 {
        let idx: i64 = reactor.h2_free.pop();
        guard idx >= 0 && idx < reactor.h2_in_use.len && idx < reactor.h2_sessions.len else {
            continue;
        }
        guard !reactor.h2_in_use[idx] else { continue; }
        reactor.h2_in_use[idx] = true;
        server_internal::reset_h2_server_session_inplace(reactor.h2_sessions[idx], server_name, now_ms);
        return idx as i32;
    }
    guard reactor.h2_in_use.len < server::ASYNC_REACTOR_MAX_H2 else { return -1; }
    let idx = reactor.h2_sessions.len;
    reactor.h2_sessions.push(server_internal::H2ServerSession { .. });
    reactor.h2_in_use.push(true);
    if idx < reactor.h2_sessions.len {
        server_internal::reset_h2_server_session_inplace(reactor.h2_sessions[idx], server_name, now_ms);
    }
    return idx as i32;
}

fn free_async_h2_session(reactor: server::AsyncServerReactor&, server: server::HttpServer&, h2_idx: i32) {
    let idx: i64 = h2_idx;
    guard idx >= 0 && idx < reactor.h2_in_use.len && idx < reactor.h2_sessions.len else { return; }
    if reactor.h2_in_use[idx] {
        reactor.h2_in_use[idx] = false;
        server_internal::cleanup_h2_server_session(reactor.h2_sessions[idx], server.pipeline);
        reactor.h2_free.push(h2_idx);
    }
}

// Invariant(parked-conn-identity): Requires in_use, conn_idx, link.raw, and conn_seq
// to match so link/stream reclamation cannot release a newer connection's slots.
inline fn parked_matches_conn(p: const ParkedHttpRequest&, conn_idx: i64, link_raw: u64, seq: u32) -> bool {
    return p.in_use && p.conn_idx == (conn_idx as i32) && p.link.raw == link_raw && p.conn_seq == seq;
}

fn reclaim_parked_slots_for_link(
    reactor:     server::AsyncServerReactor&,
    conn_idx:    i64,
    target_link: u64,
    target_seq:  u32,
    stream_id:   u32,
) {
    for i in reactor.parked.len {
        guard i < reactor.parked.len else { break; }
        let p .= reactor.parked[i];
        guard parked_matches_conn(p, conn_idx, target_link, target_seq) &&
            (stream_id == 0 || (p.is_h2 && p.stream_id == stream_id)) else { continue; }
        release_parked_http_slot(reactor, i);
    }
}

fn reclaim_conn_parked_slots(reactor: server::AsyncServerReactor&, conn_idx: i64, stream_id: u32 = 0) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return; }
    reclaim_parked_slots_for_link(
        reactor, conn_idx, reactor.conns[conn_idx].link.raw, reactor.conns[conn_idx].req_seq, stream_id);
}

fn reclaim_inactive_h2_parked_slots(reactor: server::AsyncServerReactor&, conn_idx: i64, h2_idx: i64) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].parked_count > 0 else { return; }
    guard h2_idx >= 0 && h2_idx < reactor.h2_sessions.len else { return; }
    let target_link = reactor.conns[conn_idx].link.raw;
    let target_seq = reactor.conns[conn_idx].req_seq;
    for i in reactor.parked.len {
        guard i < reactor.parked.len && h2_idx < reactor.h2_sessions.len else { break; }
        let p .= reactor.parked[i];
        guard parked_matches_conn(p, conn_idx, target_link, target_seq) && p.is_h2 else { continue; }
        if server_internal::find_active_h2_stream_by_id(reactor.h2_sessions[h2_idx], p.stream_id) < 0 {
            release_parked_http_slot(reactor, i);
        }
    }
}

// Invariant(async-conn-teardown): Clears link_to_conn[lslot] only if it still points
// to conn_idx, frees RX/TX pooled slices, resets the conn slot, reclaims matching
// parked slots, releases H2/WS sessions, pushes conn_idx to free_conns, and calls
// core::host_close last so no reverse-map entry or session slot leaks.
fn close_async_http_conn<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use else { return; }
    let conn .= reactor.conns[conn_idx];
    let link = conn.link;
    let req_seq = conn.req_seq;
    let h2_idx = conn.h2_session_idx;
    let ws_idx = conn.ws_session_idx as i64;
    let tls_idx = conn.tls_session_idx;
    let lslot = core::io_link_slot(link);
    if lslot >= 0 && lslot < reactor.link_to_conn.len && reactor.link_to_conn[lslot] == (conn_idx as i32) {
        reactor.link_to_conn[lslot] = -1;
    }
    if conn.tx_len > 0 && reactor.pending_tx_conns > 0 {
        reactor.pending_tx_conns -= 1;
    }
    pooled_buf_free(reactor.buf_items, reactor.buf_free, conn.rx_off, conn.rx_cap, conn.rx_len);
    pooled_buf_free(reactor.buf_items, reactor.buf_free, conn.tx_off, conn.tx_cap, conn.tx_len);
    conn = AsyncHttpConn { .. };
    reclaim_parked_slots_for_link(reactor, conn_idx, link.raw, req_seq, 0);
    if h2_idx >= 0 {
        free_async_h2_session(reactor, server, h2_idx);
    }
    if ws_idx >= 0 && ws_idx < reactor.ws_in_use.len && reactor.ws_in_use[ws_idx] {
        reactor.ws_in_use[ws_idx] = false;
        if ws_idx < reactor.ws_sessions.len {
            reactor.ws_sessions[ws_idx] = realtime::WebSocketSession { .. };
        }
        reactor.free_ws.push(ws_idx as i32);
    }
    free_async_tls_session(reactor, tls_idx);
    reactor.free_conns.push(conn_idx as i32);
    reactor.total_served = goose_core::add_sat_i64(reactor.total_served, 1);
    let _ = core::host_close(host, link);
}

fn acquire_parked_slot_idx(reactor: server::AsyncServerReactor&) -> i64 {
    if reactor.free_parked.len > 0 {
        return reactor.free_parked.pop();
    }
    guard reactor.parked.len < server::ASYNC_REACTOR_MAX_PARKED else { return -1; }
    let slot = reactor.parked.len;
    reactor.parked.push(ParkedHttpRequest { .. });
    return slot;
}

// Invariant(wake-token-gen): Advances parked.gen with next_non_zero_gen_u16 (never
// 0), binds the 4-tuple into parked and WakeToken, and increments conn.parked_count
// with saturating arithmetic so close teardown waits for the parked request.
fn reserve_parked_http_slot(
    reactor:   server::AsyncServerReactor&,
    conn_idx:  i64,
    is_h2:     bool,
    stream_id: u32,
) -> i64, core::WakeToken {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return -1, core::WakeToken { .. }; }
    let slot = acquire_parked_slot_idx(reactor);
    guard slot >= 0 && slot < reactor.parked.len else { return -1, core::WakeToken { .. }; }
    let parked .= reactor.parked[slot];
    let conn .= reactor.conns[conn_idx];
    // Defense(parked-count-u32): Rejects overflow above u32 max instead of wrapping u16 to 0 at 65,536.
    guard conn.parked_count < 0xFFFFFFFF else { return -1, core::WakeToken { .. }; }
    let gen = next_non_zero_gen_u16(parked.gen);
    let c_seq = conn.req_seq;
    // Only touch control/identity fields; stash_parked_request overwrites the large
    // URL/HeaderMap/query buffers on Pending, avoiding ~20 KB of memset per sync request.
    parked.in_use = true;
    parked.gen = gen;
    parked.conn_idx = conn_idx as i32;
    parked.link = conn.link;
    parked.conn_seq = c_seq;
    parked.is_h2 = is_h2;
    parked.stream_id = stream_id;
    parked.req_body_off = -1;
    parked.req_body_cap = 0;
    parked.req_body_len = 0;
    conn.parked_count = goose_core::add_sat_u64(conn.parked_count, 1) as u32;
    return slot, core::WakeToken {
        owner:     core::IO_OWNER_HTTP_SERVER,
        gen:       gen,
        slot:      slot as u32,
        stream_id: stream_id,
        req_seq:   c_seq,
    };
}

inline fn copy_parked_req_meta<Dst, Src>(dst: Dst&, src: const Src&) {
    let _ = dst.method.try_set(src.method[..]);
    let _ = dst.url.try_set(src.url[..]);
    dst.headers = src.headers;
    dst.presence_mask = src.presence_mask;
    dst.query_params.clear();
    for &q in src.query_params {
        let _ = dst.query_params.try_push(q);
    }
    dst.is_http10 = src.is_http10;
    dst.is_https = src.is_https;
}

fn stash_parked_request(
    reactor: server::AsyncServerReactor&,
    dst:     ParkedHttpRequest&,
    src:     const http::Request&,
) -> bool {
    copy_parked_req_meta(dst, src);
    guard src.body.len > 0 else { return true; }
    return pooled_buf_append(
        reactor.buf_items, reactor.buf_free, dst.req_body_off, dst.req_body_cap, dst.req_body_len,
        src.body[..], ASYNC_REACTOR_MIN_RX_CAP, ASYNC_REACTOR_MAX_RX_CAP,
    );
}

fn restore_parked_request(
    reactor: const server::AsyncServerReactor&,
    src:     const ParkedHttpRequest&,
    dst:     http::Request&,
) {
    server::reset_server_request_fast(dst);
    copy_parked_req_meta(dst, src);
    dst.body.clear();
    let body_slice = pooled_buf_slice(reactor.buf_items[..], src.req_body_off, src.req_body_len);
    if body_slice.len > 0 {
        dst.body.append(body_slice);
    }
}

// Invariant(parked-slot-release): Decrements conn.parked_count only when the owning
// connection still matches (link.raw, req_seq), then advances parked.gen via
// next_non_zero_gen_u16 before returning slot to free_parked so stale tokens fail.
fn release_parked_http_slot(reactor: server::AsyncServerReactor&, slot: i64) {
    guard slot >= 0 && slot < reactor.parked.len && reactor.parked[slot].in_use else { return; }
    let parked .= reactor.parked[slot];
    pooled_buf_free(
        reactor.buf_items, reactor.buf_free, parked.req_body_off, parked.req_body_cap, parked.req_body_len,
    );
    let c_idx: i64 = parked.conn_idx;
    if c_idx >= 0 && c_idx < reactor.conns.len {
        let conn .= reactor.conns[c_idx];
        if conn.in_use && conn.link.raw == parked.link.raw &&
            conn.req_seq == parked.conn_seq && conn.parked_count > 0 {
            conn.parked_count -= 1;
        }
    }
    let next_gen = next_non_zero_gen_u16(parked.gen);
    parked.in_use = false;
    parked.gen = next_gen;
    parked.conn_idx = -1;
    parked.link = core::IoLink { .. };
    parked.conn_seq = 0;
    parked.is_h2 = false;
    parked.stream_id = 0;
    parked.req_body_off = -1;
    parked.req_body_cap = 0;
    parked.req_body_len = 0;
    reactor.free_parked.push(slot as i32);
}

// Frees idle RX spans back to the pool so idle connections hold zero pooled buffer memory
// (while single-packet keep-alive fast paths bypass buf_items entirely via ev.data).
inline fn async_rx_consume(
    items:      u8[>..]&,
    free_spans: PooledBufSpan[>..<]&,
    off:        i32&,
    cap:        i32&,
    len:        i32&,
    consumed:   i64,
) {
    pooled_buf_consume(items, free_spans, off, cap, len, consumed);
}

fn alloc_async_tls_session(
    reactor: server::AsyncServerReactor&,
    ep:      const tls::TlsEndpoint&,
) -> i32 {
    while reactor.free_tls.len > 0 {
        let idx = reactor.free_tls.pop() as i64;
        if idx >= 0 && idx < reactor.tls_sessions.len &&
            idx < reactor.tls_in_use.len && !reactor.tls_in_use[idx] {
            reactor.tls_sessions[idx] = ep;
            reactor.tls_in_use[idx] = true;
            return idx as i32;
        }
    }
    guard reactor.tls_sessions.len < server::ASYNC_REACTOR_MAX_CONNS else { return -1; }
    let idx = reactor.tls_sessions.len;
    reactor.tls_sessions.push(ep);
    reactor.tls_in_use.push(true);
    return idx as i32;
}

fn free_async_tls_session(reactor: server::AsyncServerReactor&, tls_idx: i32) {
    let idx = tls_idx as i64;
    guard idx >= 0 && idx < reactor.tls_in_use.len && reactor.tls_in_use[idx] else { return; }
    reactor.tls_in_use[idx] = false;
    if idx < reactor.tls_sessions.len {
        tls::tls_endpoint_close(reactor.tls_sessions[idx]);
    }
    if idx < reactor.tls_sessions.len {
        reactor.tls_sessions[idx] = tls::TlsEndpoint { .. };
    }
    reactor.free_tls.push(tls_idx);
}

inline fn send_async_http_raw_bytes<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    bytes:    const u8[:],
) -> bool {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use else { return false; }
    guard bytes.len > 0 else { return true; }
    let conn .= reactor.conns[conn_idx];
    var pending = bytes;
    let was_empty = conn.tx_len == 0;
    if was_empty {
        let sent, err = core::host_send(host, conn.link, bytes);
        if err == core::IoError.None && (sent as i64) >= bytes.len {
            return true;
        }
        guard err == core::IoError.WouldBlock || err == core::IoError.ShortWrite else {
            close_async_http_conn(host, server, reactor, conn_idx);
            return false;
        }
        pending = bytes[clamp(sent as i64, 0, bytes.len)..];
    }
    guard pooled_buf_append(
        reactor.buf_items, reactor.buf_free, conn.tx_off, conn.tx_cap, conn.tx_len,
        pending, ASYNC_REACTOR_MIN_TX_CAP, ASYNC_REACTOR_MAX_TX_CAP) else {
        close_async_http_conn(host, server, reactor, conn_idx);
        return false;
    }
    if was_empty && conn.tx_len > 0 {
        reactor.pending_tx_conns = goose_core::add_sat_i64(reactor.pending_tx_conns, 1);
    }
    // Invariant(async-clock-consistency): Uses reactor.cur_now_ns (not monotonic_now) so
    // tx_stall_deadline_ns shares one clock with header/body/idle deadlines and sweep_async_reactor_timeouts.
    if conn.tx_stall_deadline_ns == 0 && reactor.cur_now_ns > 0 {
        conn.tx_stall_deadline_ns = goose_core::add_sat_u64(reactor.cur_now_ns, ASYNC_TX_STALL_TIMEOUT_NS);
    }
    return true;
}

fn drain_async_tls_wire<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    tls_idx:  i64,
) -> bool {
    while tls_idx >= 0 && tls_idx < reactor.tls_sessions.len {
        let n, st = tls::tls_endpoint_drain_wire(
            reactor.tls_sessions[tls_idx], reactor.tls_wire_scratch[..],
        );
        if n > 0 && n <= reactor.tls_wire_scratch.len {
            if !send_async_http_raw_bytes(host, server, reactor, conn_idx, reactor.tls_wire_scratch[..n]) {
                return false;
            }
            continue;
        }
        if st == tls::TlsBackendStatus.Ok || st == tls::TlsBackendStatus.WantRead ||
            st == tls::TlsBackendStatus.WantWrite {
            return true;
        }
        close_async_http_conn(host, server, reactor, conn_idx);
        return false;
    }
    return true;
}

fn send_async_tls_app_bytes<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    tls_idx:  i64,
    bytes:    const u8[:],
) -> bool {
    var off:                i64 = 0;
    var want_write_retries: i32 = 0;
    while off < bytes.len {
        guard off >= 0 && tls_idx >= 0 && tls_idx < reactor.tls_sessions.len else { return false; }
        let wrote, st = tls::tls_endpoint_write_app(reactor.tls_sessions[tls_idx], bytes[off..]);
        if !drain_async_tls_wire(host, server, reactor, conn_idx, tls_idx) {
            return false;
        }
        if wrote > 0 {
            off = goose_core::add_sat_i64(off, wrote);
            want_write_retries = 0;
            continue;
        }
        if st == tls::TlsBackendStatus.WantWrite && want_write_retries < 8 {
            want_write_retries += 1;
            continue;
        }
        close_async_http_conn(host, server, reactor, conn_idx);
        return false;
    }
    return drain_async_tls_wire(host, server, reactor, conn_idx, tls_idx);
}

inline fn send_async_http_bytes<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    bytes:    const u8[:],
) -> bool {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use else { return false; }
    guard bytes.len > 0 else { return true; }
    let conn .= reactor.conns[conn_idx];
    if conn.is_tls {
        let tls_idx = conn.tls_session_idx as i64;
        guard tls_idx >= 0 && tls_idx < reactor.tls_sessions.len &&
            tls_idx < reactor.tls_in_use.len && reactor.tls_in_use[tls_idx] else {
            close_async_http_conn(host, server, reactor, conn_idx);
            return false;
        }
        return send_async_tls_app_bytes(host, server, reactor, conn_idx, tls_idx, bytes);
    }
    return send_async_http_raw_bytes(host, server, reactor, conn_idx, bytes);
}

fn flush_async_http_tx<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use else { return; }
    let conn .= reactor.conns[conn_idx];
    if conn.tx_len <= 0 {
        if conn.close_after_tx && !conn.pending_h1_sync && conn.parked_count == 0 {
            close_async_http_conn(host, server, reactor, conn_idx);
        }
        return;
    }
    let sent, err = core::host_send(
        host, conn.link, pooled_buf_slice(reactor.buf_items[..], conn.tx_off, conn.tx_len));
    if sent > 0 {
        pooled_buf_consume(
            reactor.buf_items, reactor.buf_free, conn.tx_off, conn.tx_cap, conn.tx_len, sent);
        if conn.tx_len == 0 {
            if reactor.pending_tx_conns > 0 {
                reactor.pending_tx_conns -= 1;
            }
            conn.tx_stall_deadline_ns = 0;
        } else if reactor.cur_now_ns > 0 {
            conn.tx_stall_deadline_ns = goose_core::add_sat_u64(reactor.cur_now_ns, ASYNC_TX_STALL_TIMEOUT_NS);
        }
    } else if err != core::IoError.WouldBlock && err != core::IoError.ShortWrite && err != core::IoError.None {
        close_async_http_conn(host, server, reactor, conn_idx);
        return;
    }
    if conn.tx_len == 0 && conn.close_after_tx && !conn.pending_h1_sync && conn.parked_count == 0 {
        close_async_http_conn(host, server, reactor, conn_idx);
    }
}

inline fn emit_app_pump<H, App>(host: H&, app: App&) {
    let ev = core::LinkEvent { kind: core::LinkEventKind.Pump, .. };
    core::on_link_event(app, host, ev);
}

inline fn flush_async_tx_wire<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
) -> bool {
    guard reactor.tx_wire_buf.len > 0 else { return true; }
    return send_async_http_bytes(host, server, reactor, conn_idx, reactor.tx_wire_buf[..]);
}

fn abort_async_h2_park_overflow<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    h2_idx:   i64,
    st_idx:   i64,
    p_slot:   i64,
) -> bool {
    release_parked_http_slot(reactor, p_slot);
    guard h2_idx >= 0 && h2_idx < reactor.h2_sessions.len else { return false; }
    var err_res = http::Response { status_code: rfc::STATUS_CONTENT_TOO_LARGE, .. };
    let h2_sess .= reactor.h2_sessions[h2_idx];
    let p_idx = server_internal::h2_stream_pool_idx(h2_sess, st_idx);
    if p_idx >= 0 && p_idx < server_internal::g_h2_srv_streams.len {
        let st .= server_internal::g_h2_srv_streams[p_idx].value;
        st.pending_async = false;
        let _ = server_internal::emit_h2_stream_response(
            h2_sess, server.pipeline, st_idx, st, st.stream_id, err_res, reactor.tx_wire_buf,
        );
        let _ = flush_async_tx_wire(host, server, reactor, conn_idx);
    }
    return conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use;
}

fn dispatch_async_h2_ready_stream<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
    h2_idx:   i64,
    st_idx:   i64,
    p_slot:   i64,
    tok:      core::WakeToken,
    now_ms:   u64,
) -> bool {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && h2_idx >= 0 && h2_idx < reactor.h2_sessions.len &&
        p_slot >= 0 && p_slot < reactor.parked.len else { return false; }
    reactor.tx_wire_buf.clear();
    let conn .= reactor.conns[conn_idx];
    let parked .= reactor.parked[p_slot];
    let peer_ip = if conn.peer_ip.len > 0 { conn.peer_ip[..] } else { "0.0.0.0" };
    var res_scratch = http::Response { .. };
    guard h2_idx >= 0 && h2_idx < reactor.h2_sessions.len else { return false; }
    let outcome = server_internal::execute_h2_stream_async(
        reactor.h2_sessions[h2_idx], st_idx, server.pipeline, server.timer, peer_ip, now_ms, tok,
        reactor.req_scratch, res_scratch, parked.sctx, reactor.tx_wire_buf, app,
    );
    if outcome == server::PipelineOutcome.Pending {
        if !stash_parked_request(reactor, parked, reactor.req_scratch) {
            return abort_async_h2_park_overflow(host, server, reactor, conn_idx, h2_idx, st_idx, p_slot);
        }
        emit_app_pump(host, app);
        return true;
    }
    release_parked_http_slot(reactor, p_slot);
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    guard flush_async_tx_wire(host, server, reactor, conn_idx) else { return false; }
    return conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use;
}

fn step_async_h2_ready_stream<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
    h2_idx:   i64,
    now_ms:   u64,
) -> bool {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && h2_idx >= 0 && h2_idx < reactor.h2_sessions.len else {
        return false;
    }
    let st_idx = server_internal::next_ready_h2_stream(reactor.h2_sessions[h2_idx]);
    let p_idx = server_internal::h2_stream_pool_idx(reactor.h2_sessions[h2_idx], st_idx);
    guard p_idx >= 0 && p_idx < server_internal::g_h2_srv_streams.len else { return false; }
    let target_sid = server_internal::g_h2_srv_streams[p_idx].value.stream_id;
    let p_slot, tok = reserve_parked_http_slot(reactor, conn_idx, true, target_sid);
    return dispatch_async_h2_ready_stream(host, server, reactor, app, conn_idx, h2_idx, st_idx, p_slot, tok, now_ms);
}

fn ensure_async_h2_idx<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    now_ms:   u64,
) -> i64 {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return -1; }
    var h2_idx = reactor.conns[conn_idx].h2_session_idx as i64;
    if h2_idx < 0 {
        let allocated = alloc_async_h2_session(reactor, server.server_name[..], now_ms);
        guard allocated >= 0 && conn_idx < reactor.conns.len else {
            close_async_http_conn(host, server, reactor, conn_idx);
            return -1;
        }
        reactor.conns[conn_idx].h2_session_idx = allocated;
        h2_idx = allocated as i64;
    }
    return if h2_idx >= 0 && h2_idx < reactor.h2_sessions.len { h2_idx } else { -1 };
}

fn process_async_h2_conn<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
) {
    let now_ms, _ = goose_core::div_rem_u64(reactor.cur_now_ns, 1000000);
    let h2_idx = ensure_async_h2_idx(host, server, reactor, conn_idx, now_ms);
    guard h2_idx >= 0 && h2_idx < reactor.h2_sessions.len && conn_idx < reactor.conns.len else { return; }
    let conn .= reactor.conns[conn_idx];
    server.pipeline.trust_proxy_headers = server.pipeline.trust_proxy_headers || server.trust_proxy_headers;

    reactor.tx_wire_buf.clear();
    let consumed, ok_h2 = server_internal::ingest_h2_server_frames(
        reactor.h2_sessions[h2_idx], server.pipeline,
        pooled_buf_slice(reactor.buf_items[..], conn.rx_off, conn.rx_len), now_ms, reactor.tx_wire_buf);
    if consumed > 0 {
        async_rx_consume(
            reactor.buf_items, reactor.buf_free, conn.rx_off, conn.rx_cap, conn.rx_len, consumed);
    }
    guard flush_async_tx_wire(host, server, reactor, conn_idx) else { return; }
    guard ok_h2 else {
        close_async_http_conn(host, server, reactor, conn_idx);
        return;
    }
    reclaim_inactive_h2_parked_slots(reactor, conn_idx, h2_idx);
    guard h2_idx < reactor.h2_sessions.len else { return; }

    reactor.tx_wire_buf.clear();
    server_internal::flush_h2_stream_tails(reactor.h2_sessions[h2_idx], server.pipeline, reactor.tx_wire_buf);
    guard flush_async_tx_wire(host, server, reactor, conn_idx) else { return; }

    var dispatched: i64 = 0;
    for _ in 16 {
        if !step_async_h2_ready_stream(host, server, reactor, app, conn_idx, h2_idx, now_ms) {
            break;
        }
        dispatched += 1;
    }
    if dispatched == 16 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use &&
        !reactor.conns[conn_idx].close_after_tx && h2_idx < reactor.h2_sessions.len &&
        server_internal::next_ready_h2_stream(reactor.h2_sessions[h2_idx]) >= 0 {
        queue_async_http_continuation(reactor, conn_idx);
    }
}

// Invariant(async-conn-close-gate): Sets close_after_tx and calls
// close_async_http_conn immediately only when tx_len == 0 && !pending_h1_sync &&
// parked_count == 0, letting queued replies and parked handlers finish cleanly.
fn mark_async_conn_close_after_tx<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return; }
    let conn .= reactor.conns[conn_idx];
    guard conn.in_use else { return; }
    conn.close_after_tx = true;
    if conn.tx_len == 0 && !conn.pending_h1_sync && conn.parked_count == 0 {
        close_async_http_conn(host, server, reactor, conn_idx);
    }
}

fn send_async_h1_error<H>(
    host:        H&,
    server:      server::HttpServer&,
    reactor:     server::AsyncServerReactor&,
    conn_idx:    i64,
    status_code: i32,
) {
    reactor.tx_wire_buf.clear();
    reactor.res_scratch = http::Response { status_code: status_code, .. };
    if status_code == rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE {
        http::respond_problem(reactor.res_scratch, status_code, "Request Header Fields Too Large", "Headers too large");
    } else if status_code == rfc::STATUS_CONTENT_TOO_LARGE {
        http::respond_problem(reactor.res_scratch, status_code, "Content Too Large", "Request body too large");
    } else if status_code == rfc::STATUS_EXPECTATION_FAILED {
        http::respond_problem(reactor.res_scratch, status_code, "Expectation Failed", "Expectation failed");
    } else {
        http::respond_problem(reactor.res_scratch, rfc::STATUS_BAD_REQUEST, "Bad Request", "Malformed HTTP request");
    }
    server::serialize_http1_response(reactor.res_scratch, server.server_name[..], reactor.tx_wire_buf);
    let _ = send_async_http_bytes(host, server, reactor, conn_idx, reactor.tx_wire_buf[..]);
    mark_async_conn_close_after_tx(host, server, reactor, conn_idx);
}

fn alloc_async_ws_session(
    reactor: server::AsyncServerReactor&,
    sess:    const realtime::WebSocketSession&,
) -> i32 {
    while reactor.free_ws.len > 0 {
        let idx = reactor.free_ws.pop() as i64;
        if idx >= 0 && idx < reactor.ws_sessions.len && idx < reactor.ws_in_use.len && !reactor.ws_in_use[idx] {
            reactor.ws_sessions[idx] = sess;
            reactor.ws_in_use[idx] = true;
            return idx as i32;
        }
    }
    guard reactor.ws_sessions.len < server::ASYNC_REACTOR_MAX_CONNS else { return -1; }
    let idx = reactor.ws_sessions.len;
    reactor.ws_sessions.push(sess);
    reactor.ws_in_use.push(true);
    return idx as i32;
}

inline fn has_complete_ws_frame(rem: const u8[:]) -> bool {
    guard rem.len >= 2 else { return false; }
    let hdr, ok_hdr = realtime::parse_ws_frame_header(rem);
    guard ok_hdr else { return false; }
    let hdr_len = hdr.header_len as u64;
    let rem_len = rem.len as u64;
    return hdr_len <= rem_len && hdr.payload_len <= (rem_len - hdr_len);
}

inline fn queue_async_ws_continuation(reactor: server::AsyncServerReactor&, conn_idx: i64) {
    let target = conn_idx as i32;
    for &c in reactor.ws_pending_conns {
        if c == target { return; }
    }
    reactor.ws_pending_conns.push(target);
}

fn is_async_ws_oversize_frame(rx_slice: const u8[:], _rx_len: i64, cap: i64) -> bool {
    guard rx_slice.len >= 2 else { return false; }
    let ws_len_code = rx_slice[1] & 0x7F;
    let ws_masked = (rx_slice[1] & 0x80) != 0;
    var ws_hdr_len: i64 = 2;
    var ws_pay_len = ws_len_code as u64;
    if ws_len_code == 126 {
        ws_hdr_len = 4;
        guard rx_slice.len >= 4 else { return false; }
        ws_pay_len = goose_core::read_be_u16(rx_slice, 2);
    } else if ws_len_code == 127 {
        ws_hdr_len = 10;
        guard rx_slice.len >= 10 else { return false; }
        ws_pay_len = goose_core::read_be_u64(rx_slice, 2);
    }
    if ws_masked { ws_hdr_len += 4; }
    return ws_pay_len > (cap as u64) || ws_hdr_len + (ws_pay_len as i64) > cap;
}

fn finish_async_ws_turn<H>(
    host:        H&,
    server:      server::HttpServer&,
    reactor:     server::AsyncServerReactor&,
    conn_idx:    i64,
    ws_idx:      i64,
    frames_done: i64,
) {
    guard conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use &&
        ws_idx < reactor.ws_sessions.len else { return; }
    if reactor.ws_sessions[ws_idx].is_closed {
        mark_async_conn_close_after_tx(host, server, reactor, conn_idx);
        return;
    }
    if frames_done == 64 && !reactor.conns[conn_idx].close_after_tx {
        let rem_rx = pooled_buf_slice(
            reactor.buf_items[..], reactor.conns[conn_idx].rx_off, reactor.conns[conn_idx].rx_len,
        );
        if has_complete_ws_frame(rem_rx) {
            queue_async_ws_continuation(reactor, conn_idx);
        }
    }
}

// Defense(ws-callback-reentrancy): Copies up to 65600 RX bytes onto the stack before
// calling consume_frame_view_into and on_ws_message so pooled buffer growth or
// consumption inside callbacks cannot invalidate the active frame slice. Yields
// after 64 frames via ws_pending_conns when another complete frame stays buffered.
fn process_async_ws_conn<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return; }
    let ws_idx = reactor.conns[conn_idx].ws_session_idx as i64;
    guard ws_idx >= 0 && ws_idx < reactor.ws_sessions.len &&
        ws_idx < reactor.ws_in_use.len && reactor.ws_in_use[ws_idx] else {
        close_async_http_conn(host, server, reactor, conn_idx);
        return;
    }
    var frames_done: i64 = 0;
    for _ in 64 {
        guard conn_idx >= 0 && conn_idx < reactor.conns.len &&
            ws_idx >= 0 && ws_idx < reactor.ws_sessions.len else { break; }
        let rx_len = reactor.conns[conn_idx].rx_len as i64;
        guard rx_len >= 2 && !reactor.ws_sessions[ws_idx].is_closed &&
            !reactor.conns[conn_idx].close_after_tx else { break; }
        var rx_copy: u8[..65600] = [];
        let copy_n = min(rx_len, rx_copy.cap);
        let rx_slice = pooled_buf_slice(reactor.buf_items[..], reactor.conns[conn_idx].rx_off, copy_n as i32);
        // Defense(ws-async-oversize): Detects frames exceeding rx_copy.cap via header peek and
        // emits Close 1009, deferring teardown until queued close bytes drain.
        if is_async_ws_oversize_frame(rx_slice, rx_len, rx_copy.cap) {
            var close_rep: u8[..256] = [];
            let close_msg = "frame exceeds buffer";
            realtime::close(reactor.ws_sessions[ws_idx], rfc::WS_STATUS_MESSAGE_TOO_BIG, close_msg, close_rep);
            let _ = send_async_http_bytes(host, server, reactor, conn_idx, close_rep[..]);
            mark_async_conn_close_after_tx(host, server, reactor, conn_idx);
            return;
        }
        guard rx_copy.try_append(rx_slice) else { break; }
        var reply: u8[..16384] = [];
        let ws .= reactor.ws_sessions[ws_idx];
        let c, handled, view = realtime_internal::consume_frame_view_into(
            ws, rx_copy[..], ws.frag_buffer, ws.frag_buffer.cap, reply,
        );
        if reply.len > 0 && !send_async_http_bytes(host, server, reactor, conn_idx, reply[..]) {
            return;
        }
        guard handled else { break; }
        if realtime_internal::is_ws_data_message(view) {
            reactor.tx_wire_buf.clear();
            realtime_internal::on_ws_message(app, ws, view, reactor.tx_wire_buf);
            if reactor.tx_wire_buf.len > 0 && !flush_async_tx_wire(host, server, reactor, conn_idx) {
                return;
            }
        }
        guard c > 0 && c <= copy_n && conn_idx < reactor.conns.len else { break; }
        let conn .= reactor.conns[conn_idx];
        async_rx_consume(reactor.buf_items, reactor.buf_free, conn.rx_off, conn.rx_cap, conn.rx_len, c);
        frames_done += 1;
    }
    finish_async_ws_turn(host, server, reactor, conn_idx, ws_idx, frames_done);
}

fn drain_async_ws_continuations<H, App>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
) {
    guard reactor.ws_pending_conns.len > 0 else { return; }
    var batch: i32[>..] = [];
    for &c in reactor.ws_pending_conns {
        batch.push(c);
    }
    reactor.ws_pending_conns.clear();
    for &c in batch {
        let c_idx = c as i64;
        if c_idx >= 0 && c_idx < reactor.conns.len &&
            reactor.conns[c_idx].in_use && reactor.conns[c_idx].is_ws {
            process_async_ws_conn(host, server, reactor, app, c_idx);
        }
    }
}

fn emit_h1_response_and_check_close<H>(
    host:        H&,
    server:      server::HttpServer&,
    reactor:     server::AsyncServerReactor&,
    conn_idx:    i64,
    sctx:        const server::ServerStageCtx&,
    wants_close: bool,
) -> bool {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return false; }
    let already_sent_100 = reactor.conns[conn_idx].sent_100_continue;
    reactor.conns[conn_idx].sent_100_continue = false;
    reactor.tx_wire_buf.clear();
    let _ = server_internal::try_emit_100_continue_prefix(
        sctx, reactor.res_scratch, already_sent_100, reactor.tx_wire_buf,
    );
    server_internal::apply_shutdown_connection_close(server, reactor.res_scratch);
    server::serialize_http1_response(reactor.res_scratch, server.server_name[..], reactor.tx_wire_buf);
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    reactor.total_served = goose_core::add_sat_i64(reactor.total_served, 1);
    guard send_async_http_bytes(host, server, reactor, conn_idx, reactor.tx_wire_buf[..]) else {
        return false;
    }
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return false; }
    let conn .= reactor.conns[conn_idx];
    if wants_close || !server.is_running || conn.close_after_tx {
        mark_async_conn_close_after_tx(host, server, reactor, conn_idx);
        return false;
    }
    return conn.in_use && conn.rx_len > 0;
}

inline fn map_h1_parse_err_status(parse_st: server::H1WireParseStatus) -> i32 {
    return match parse_st {
        HeadersTooLarge => rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE,
        ContentTooLarge => rfc::STATUS_CONTENT_TOO_LARGE,
        _ => rfc::STATUS_BAD_REQUEST,
    };
}

inline fn probe_async_h1_readiness(
    items:       const u8[:],
    conn:        AsyncHttpConn&,
    eff_hdr:     i64,
    max_hdr_cfg: i64,
    out_ready:   bool&,
    out_exp_rc:  i64&,
) -> i64 {
    out_ready = false;
    out_exp_rc = 0;
    let rx = pooled_buf_slice(items, conn.rx_off, conn.rx_len);
    let hdr_end = server_internal::scan_crlfcrlf_incremental(rx, conn.hdr_scan_cursor);
    guard hdr_end >= 0 else { return -1; }
    conn.header_deadline_ns = 0;
    guard goose_core::add_sat_i64(hdr_end, 4) <= eff_hdr else { return hdr_end; }
    if server::is_http1_request_ready(rx, hdr_end) {
        out_ready = true;
        return hdr_end;
    }
    if !conn.sent_100_continue {
        out_exp_rc = server_internal::inspect_h1_expect_100_prebody(rx, hdr_end, max_hdr_cfg);
    }
    return hdr_end;
}

// Invariant(h1-deadline-split): Leaves header framing under header_deadline_ns
// until CRLFCRLF arrives (sending 431 on oversize headers), then switches to
// body_deadline_ns once headers complete while request body bytes are still missing.
// Invariant(expect-100-dedup): Sends HTTP/1.1 100 Continue at most once per request
// via sent_100_continue, skips emission if the full request is already buffered, and
// returns 417 Expectation Failed when inspect_h1_expect_100_prebody rejects headers.
fn acquire_ready_async_h1_slot<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
) -> i64, core::WakeToken {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return -1, core::WakeToken { .. }; }
    let conn .= reactor.conns[conn_idx];
    guard conn.in_use && conn.rx_len > 0 && !conn.pending_h1_sync && !conn.close_after_tx else {
        return -1, core::WakeToken { .. };
    }
    let eff_hdr = if server.max_header_bytes > 0 { server.max_header_bytes } else { 16384 };
    var is_ready = false;
    var exp_rc: i64 = 0;
    let hdr_end = probe_async_h1_readiness(
        reactor.buf_items[..], conn, eff_hdr, server.max_header_bytes, is_ready, exp_rc,
    );
    if hdr_end < 0 || goose_core::add_sat_i64(hdr_end, 4) > eff_hdr {
        if hdr_end >= 0 || conn.rx_len > eff_hdr {
            send_async_h1_error(host, server, reactor, conn_idx, rfc::STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
        } else {
            arm_deadline_ns(conn.header_deadline_ns, server.read_header_timeout_ms, reactor.cur_now_ns);
        }
        return -1, core::WakeToken { .. };
    }
    if !is_ready {
        if exp_rc == 1 {
            guard send_async_http_bytes(host, server, reactor, conn_idx, "HTTP/1.1 100 Continue\r\n\r\n") else {
                return -1, core::WakeToken { .. };
            }
            if conn_idx < reactor.conns.len {
                reactor.conns[conn_idx].sent_100_continue = true;
            }
        } else if exp_rc < 0 {
            send_async_h1_error(host, server, reactor, conn_idx, rfc::STATUS_EXPECTATION_FAILED);
            return -1, core::WakeToken { .. };
        }
        if conn_idx < reactor.conns.len {
            let b_ms = server.read_body_timeout_ms;
            arm_deadline_ns(reactor.conns[conn_idx].body_deadline_ns, b_ms, reactor.cur_now_ns);
        }
        return -1, core::WakeToken { .. };
    }
    return reserve_parked_http_slot(reactor, conn_idx, false, 0);
}

fn handle_async_h1_parse_fail<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    p_slot:   i64,
    parse_st: server::H1WireParseStatus,
) {
    release_parked_http_slot(reactor, p_slot);
    if parse_st == server::H1WireParseStatus.Incomplete {
        if conn_idx >= 0 && conn_idx < reactor.conns.len {
            let b_ms = server.read_body_timeout_ms;
            arm_deadline_ns(reactor.conns[conn_idx].body_deadline_ns, b_ms, reactor.cur_now_ns);
        }
    } else {
        send_async_h1_error(host, server, reactor, conn_idx, map_h1_parse_err_status(parse_st));
    }
}

// Defense(upgrade-smuggling): Blocks h2c upgrades on HTTP/1.0 and CONNECT, requires
// Upgrade: h2c, Connection: upgrade, and non-empty HTTP2-Settings, and releases the
// temporary H2 session slot if try_upgrade_h1_to_h2c fails before WS fallback.
fn try_upgrade_async_h1_conn<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
    p_slot:   i64,
) -> bool {
    guard (reactor.req_scratch.presence_mask & http::HDR_PRESENCE_UPGRADE) != 0 else { return false; }
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return false; }
    let peer_ip_buf .= reactor.conns[conn_idx].peer_ip;
    let peer_ip = if peer_ip_buf.len > 0 { peer_ip_buf[..] } else { "0.0.0.0" };
    let is_h2c_candidate = !reactor.req_scratch.is_http10 &&
        reactor.req_scratch.method[..] != "CONNECT" &&
        server_internal::h2c_csv_has_token(reactor.req_scratch.header("upgrade"), "h2c") &&
        server_internal::h2c_csv_has_token(reactor.req_scratch.header("connection"), "upgrade") &&
        reactor.req_scratch.header("http2-settings").trim_lws().len > 0;
    if is_h2c_candidate {
        let now_ms, _ = goose_core::div_rem_u64(reactor.cur_now_ns, 1000000);
        let h2_idx = ensure_async_h2_idx(host, server, reactor, conn_idx, now_ms);
        guard h2_idx >= 0 && h2_idx < reactor.h2_sessions.len else { return true; }
        reactor.tx_wire_buf.clear();
        if server_internal::try_upgrade_h1_to_h2c(
            reactor.h2_sessions[h2_idx], server.pipeline, server.timer, server.server_name[..],
            server.max_h2_concurrent_streams, server.max_header_bytes, server.omit_server_header,
            peer_ip, reactor.req_scratch, reactor.cur_now_ns, reactor.tx_wire_buf, app,
        ) {
            release_parked_http_slot(reactor, p_slot);
            guard flush_async_tx_wire(host, server, reactor, conn_idx) else { return true; }
            guard conn_idx < reactor.conns.len else { return true; }
            reactor.conns[conn_idx].is_h2 = true;
            reactor.conns[conn_idx].h2_init = true;
            reactor.conns[conn_idx].sent_100_continue = false;
            server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
            reactor.total_served = goose_core::add_sat_i64(reactor.total_served, 1);
            if reactor.conns[conn_idx].rx_len > 0 {
                process_async_h2_conn(host, server, reactor, app, conn_idx);
            }
            return true;
        }
        guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return true; }
        let alloc_idx = reactor.conns[conn_idx].h2_session_idx;
        reactor.conns[conn_idx].h2_session_idx = -1;
        if alloc_idx >= 0 { free_async_h2_session(reactor, server, alloc_idx); }
    }

    guard server.ws_route_count > 0 && realtime::is_websocket_upgrade_request(reactor.req_scratch) else {
        return false;
    }
    let ws_idx = server::find_ws_route(server, reactor.req_scratch.url[..]);
    guard ws_idx >= 0 && ws_idx < server.ws_routes.len else { return false; }
    http::reset_response(reactor.res_scratch);
    reactor.tx_wire_buf.clear();
    if !server_internal::authorize_ws_upgrade_stage(
        server, reactor.req_scratch, ws_idx, reactor.cur_now_ns, reactor.res_scratch, reactor.tx_wire_buf, app,
    ) {
        release_parked_http_slot(reactor, p_slot);
        let _ = flush_async_tx_wire(host, server, reactor, conn_idx);
        mark_async_conn_close_after_tx(host, server, reactor, conn_idx);
        return true;
    }
    let routes = server.ws_routes[..];
    guard ws_idx < routes.len else { return false; }
    let ws_sess, ok_ws = server::complete_ws_upgrade(server, reactor.req_scratch, routes[ws_idx], reactor.tx_wire_buf);
    guard ok_ws else { return false; }
    let ws_slot = alloc_async_ws_session(reactor, ws_sess);
    release_parked_http_slot(reactor, p_slot);
    guard ws_slot >= 0 else {
        close_async_http_conn(host, server, reactor, conn_idx);
        return true;
    }
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return true; }
    reactor.conns[conn_idx].ws_session_idx = ws_slot;
    guard flush_async_tx_wire(host, server, reactor, conn_idx) else { return true; }
    guard conn_idx < reactor.conns.len else { return true; }
    reactor.conns[conn_idx].is_ws = true;
    reactor.conns[conn_idx].sent_100_continue = false;
    reactor.total_served = goose_core::add_sat_i64(reactor.total_served, 1);
    if reactor.conns[conn_idx].rx_len > 0 {
        process_async_ws_conn(host, server, reactor, app, conn_idx);
    }
    return true;
}

// Invariant(h1-hol-rx-pause): Sets pending_h1_sync and pauses socket RX via
// host_set_rx_paused when an H1 request parks, preserving head-of-line order until
// run_h1_wake_egress clears pending_h1_sync and resumes RX.
inline fn try_step_async_h1_fast_slice<H, App>(
    host:      H&,
    server:    server::HttpServer&,
    reactor:   server::AsyncServerReactor&,
    app:       App&,
    conn_idx:  i64,
    rx:        const u8[:],
    out_cons:  i64&,
    out_close: bool&,
) -> bool {
    out_cons = 0;
    out_close = false;
    guard server_internal::try_fast_server_req_enabled(server, app) else { return false; }
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && rx.len > 0 else { return false; }
    let conn .= reactor.conns[conn_idx];
    guard !conn.sent_100_continue else { return false; }
    let hdr_end = goose_core::fast_find_crlfcrlf(rx);
    guard hdr_end >= 0 else { return false; }
    var consumed:    i64  = 0;
    var wants_close: bool = false;
    reactor.tx_wire_buf.clear();
    let st = server_internal::try_fast_server_req_turn(
        server,
        rx,
        hdr_end,
        reactor.cur_date_sec,
        reactor.tx_wire_buf,
        app,
        consumed,
        wants_close,
    );
    guard st != server_internal::FastTurnStatus.Fallback && consumed > 0 else { return false; }
    conn.header_deadline_ns = 0;
    conn.body_deadline_ns = 0;
    conn.hdr_scan_cursor = 0;
    conn.h2_init = true;
    reactor.total_served = goose_core::add_sat_i64(reactor.total_served, 1);
    out_cons = consumed;
    out_close = wants_close;
    if !flush_async_tx_wire(host, server, reactor, conn_idx) {
        out_close = true;
        return true;
    }
    if wants_close {
        mark_async_conn_close_after_tx(host, server, reactor, conn_idx);
    }
    return true;
}

fn try_step_async_h1_fast<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
) -> bool, bool {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return false, false; }
    let conn .= reactor.conns[conn_idx];
    guard conn.in_use && !conn.pending_h1_sync && !conn.close_after_tx && conn.rx_len > 0 else {
        return false, false;
    }
    let rx = pooled_buf_slice(reactor.buf_items[..], conn.rx_off, conn.rx_len);
    var consumed:    i64  = 0;
    var wants_close: bool = false;
    if !try_step_async_h1_fast_slice(host, server, reactor, app, conn_idx, rx, consumed, wants_close) {
        return false, false;
    }
    if conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use {
        let c .= reactor.conns[conn_idx];
        async_rx_consume(reactor.buf_items, reactor.buf_free, c.rx_off, c.rx_cap, c.rx_len, consumed);
    }
    if wants_close {
        return true, false;
    }
    return true, conn_idx < reactor.conns.len && reactor.conns[conn_idx].rx_len > 0;
}

fn step_async_h1_request<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
) -> bool {
    let fast_handled, fast_cont = try_step_async_h1_fast(host, server, reactor, app, conn_idx);
    if fast_handled {
        return fast_cont;
    }
    let p_slot, tok = acquire_ready_async_h1_slot(host, server, reactor, conn_idx);
    guard p_slot >= 0 && p_slot < reactor.parked.len &&
        conn_idx >= 0 && conn_idx < reactor.conns.len else { return false; }
    let eff_hdr = if server.max_header_bytes > 0 { server.max_header_bytes } else { 16384 };
    let conn .= reactor.conns[conn_idx];
    let parked .= reactor.parked[p_slot];
    server::reset_server_request_fast(reactor.req_scratch);
    let parse_st, consumed = server::parse_http1_wire_request_with_limits(
        pooled_buf_slice(reactor.buf_items[..], conn.rx_off, conn.rx_len),
        reactor.req_scratch, eff_hdr, server.max_body_bytes);
    if parse_st != server::H1WireParseStatus.Ok || consumed <= 0 {
        handle_async_h1_parse_fail(host, server, reactor, conn_idx, p_slot, parse_st);
        return false;
    }
    reactor.req_scratch.is_https = conn.is_tls;

    async_rx_consume(reactor.buf_items, reactor.buf_free, conn.rx_off, conn.rx_cap, conn.rx_len, consumed);
    conn.header_deadline_ns = 0;
    conn.body_deadline_ns = 0;
    conn.hdr_scan_cursor = 0;
    // Defense(expect-100-no-dup): Keep sent_100_continue latched until emit_h1_response_and_check_close
    // consumes it (or WS upgrade clears it) so split header/body requests never emit 100 Continue twice.
    if conn.rx_len > 0 &&
        server_internal::scan_crlfcrlf_incremental(
            pooled_buf_slice(reactor.buf_items[..], conn.rx_off, conn.rx_len), conn.hdr_scan_cursor,
        ) < 0 {
            arm_deadline_ns(conn.header_deadline_ns, server.read_header_timeout_ms, reactor.cur_now_ns);
        }
    if try_upgrade_async_h1_conn(host, server, reactor, app, conn_idx, p_slot) {
        if conn_idx < reactor.conns.len {
            reactor.conns[conn_idx].sent_100_continue = false;
        }
        return false;
    }
    http::reset_response(reactor.res_scratch);
    var future = server_internal::new_inline_handler_future(0);
    parked.sctx = server::ServerStageCtx { wake_token: tok, now_ns: reactor.cur_now_ns, .. };
    let peer_ip = if conn.peer_ip.len > 0 { conn.peer_ip[..] } else { "0.0.0.0" };
    let outcome = server::execute_server_pipeline_async(
        server.pipeline, server.timer, peer_ip, reactor.req_scratch, reactor.cur_now_ns,
        reactor.res_scratch, future, parked.sctx, app);
    if outcome == server::PipelineOutcome.Pending {
        if !stash_parked_request(reactor, parked, reactor.req_scratch) {
            release_parked_http_slot(reactor, p_slot);
            send_async_h1_error(host, server, reactor, conn_idx, rfc::STATUS_CONTENT_TOO_LARGE);
            return false;
        }
        conn.pending_h1_sync = true;
        let _ = core::host_set_rx_paused(host, conn.link, true);
        emit_app_pump(host, app);
        return false;
    }

    let wants_close = check_and_apply_connection_close(reactor.req_scratch, reactor.res_scratch);
    let saved_sctx = parked.sctx;
    release_parked_http_slot(reactor, p_slot);
    return emit_h1_response_and_check_close(host, server, reactor, conn_idx, saved_sctx, wants_close);
}

inline fn queue_async_http_continuation(reactor: server::AsyncServerReactor&, conn_idx: i64) {
    let target = conn_idx as i32;
    for &c in reactor.http_pending_conns {
        if c == target { return; }
    }
    reactor.http_pending_conns.push(target);
}

fn drain_async_http_continuations<H, App>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
) {
    guard reactor.http_pending_conns.len > 0 else { return; }
    var batch: i32[>..] = [];
    for &c in reactor.http_pending_conns {
        batch.push(c);
    }
    reactor.http_pending_conns.clear();
    for &c in batch {
        let c_idx = c as i64;
        guard c_idx >= 0 && c_idx < reactor.conns.len && reactor.conns[c_idx].in_use &&
            !reactor.conns[c_idx].close_after_tx && !reactor.conns[c_idx].is_ws else {
            continue;
        }
        if reactor.conns[c_idx].is_h2 {
            process_async_h2_conn(host, server, reactor, app, c_idx);
        } else if !reactor.conns[c_idx].pending_h1_sync && reactor.conns[c_idx].rx_len > 0 {
            drain_async_h1_requests(host, server, reactor, app, c_idx);
        }
    }
}

fn drain_async_h1_requests<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
) {
    var dispatched: i64 = 0;
    for _ in 16 {
        if !step_async_h1_request(host, server, reactor, app, conn_idx) {
            break;
        }
        dispatched += 1;
    }
    if dispatched == 16 && conn_idx >= 0 && conn_idx < reactor.conns.len &&
        reactor.conns[conn_idx].in_use && !reactor.conns[conn_idx].close_after_tx &&
        !reactor.conns[conn_idx].is_h2 && !reactor.conns[conn_idx].is_ws &&
        !reactor.conns[conn_idx].pending_h1_sync && reactor.conns[conn_idx].rx_len > 0 {
        queue_async_http_continuation(reactor, conn_idx);
    }
}

inline fn arm_deadline_ns(dl: u64&, timeout_ms: u32, now_ns: u64) {
    if dl == 0 && timeout_ms > 0 {
        dl = goose_core::add_sat_u64(now_ns, goose_core::mul_sat_u64(timeout_ms, 1000000));
    }
}

// Invariant(h2-preface-latch): Arms header_deadline_ns during a partial 24-byte H2
// client preface, promotes is_h2 and clears H1 deadlines on an exact match, and
// latches h2_init once CRLFCRLF confirms HTTP/1.1 traffic.
inline fn detect_h2_preface_pending(
    conn:   AsyncHttpConn&,
    server: const server::HttpServer&,
    rx:     const u8[:],
    now_ns: u64,
) -> bool {
    if rx.len < 24 && server::is_partial_h2_client_preface(rx) {
        arm_deadline_ns(conn.header_deadline_ns, server.read_header_timeout_ms, now_ns);
        return true;
    }
    if rx.len >= 24 && server::is_h2_client_preface(rx) {
        conn.is_h2 = true;
        conn.h2_init = true;
        conn.header_deadline_ns = 0;
        conn.body_deadline_ns = 0;
    } else if server_internal::scan_crlfcrlf_incremental(rx, conn.hdr_scan_cursor) >= 0 {
        conn.h2_init = true;
    }
    return false;
}

// Zero-copy std H1 path for complete single-packet requests on empty RX buffers:
// parses directly off `rx` (ev.data), avoiding pooled_buf_append/free on keep-alive.
inline fn stash_async_h1_rx_tail<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    p_slot:   i64,
    tail:     const u8[:],
) -> bool {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return false; }
    let conn .= reactor.conns[conn_idx];
    if pooled_buf_append(
        reactor.buf_items, reactor.buf_free, conn.rx_off, conn.rx_cap, conn.rx_len,
        tail, ASYNC_REACTOR_MIN_RX_CAP, ASYNC_REACTOR_MAX_RX_CAP,
    ) {
        return true;
    }
    release_parked_http_slot(reactor, p_slot);
    close_async_http_conn(host, server, reactor, conn_idx);
    return false;
}

fn try_step_async_h1_std_slice<H, App>(
    host:      H&,
    server:    server::HttpServer&,
    reactor:   server::AsyncServerReactor&,
    app:       App&,
    conn_idx:  i64,
    rx:        const u8[:],
    out_cons:  i64&,
    out_close: bool&,
) -> bool {
    out_cons = 0;
    out_close = false;
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && rx.len > 0 else { return false; }
    let eff_hdr = if server.max_header_bytes > 0 { server.max_header_bytes } else { 16384 };
    let hdr_end = goose_core::fast_find_crlfcrlf(rx);
    guard hdr_end >= 0 && goose_core::add_sat_i64(hdr_end, 4) <= eff_hdr else { return false; }
    guard server::is_http1_request_ready(rx, hdr_end) else { return false; }
    server::reset_server_request_fast(reactor.req_scratch);
    let parse_st, consumed = server::parse_http1_wire_request_with_limits(
        rx, reactor.req_scratch, eff_hdr, server.max_body_bytes,
    );
    guard parse_st == server::H1WireParseStatus.Ok && consumed > 0 else { return false; }
    let p_slot, tok = reserve_parked_http_slot(reactor, conn_idx, false, 0);
    guard p_slot >= 0 && p_slot < reactor.parked.len &&
          conn_idx >= 0 && conn_idx < reactor.conns.len else { return false; }
    let conn .= reactor.conns[conn_idx];
    let parked .= reactor.parked[p_slot];
    reactor.req_scratch.is_https = conn.is_tls;
    conn.header_deadline_ns = 0;
    conn.body_deadline_ns = 0;
    conn.hdr_scan_cursor = 0;
    let was_h2_init = conn.h2_init;
    conn.h2_init = true;
    out_cons = consumed;
    var stashed_tail = false;
    if consumed < rx.len && (server.ws_route_count > 0 || !was_h2_init) {
        guard stash_async_h1_rx_tail(host, server, reactor, conn_idx, p_slot, rx[consumed..]) else {
            out_close = true;
            return true;
        }
        stashed_tail = true;
    }
    if try_upgrade_async_h1_conn(host, server, reactor, app, conn_idx, p_slot) {
        if conn_idx < reactor.conns.len {
            reactor.conns[conn_idx].sent_100_continue = false;
        }
        out_close = true;
        return true;
    }
    http::reset_response(reactor.res_scratch);
    var future = server_internal::new_inline_handler_future(0);
    parked.sctx = server::ServerStageCtx { wake_token: tok, now_ns: reactor.cur_now_ns, .. };
    let peer_ip = if conn.peer_ip.len > 0 { conn.peer_ip[..] } else { "0.0.0.0" };
    let outcome = server::execute_server_pipeline_async(
        server.pipeline, server.timer, peer_ip, reactor.req_scratch, reactor.cur_now_ns,
        reactor.res_scratch, future, parked.sctx, app,
    );
    if outcome == server::PipelineOutcome.Pending {
        if !stashed_tail && consumed < rx.len {
            guard stash_async_h1_rx_tail(host, server, reactor, conn_idx, p_slot, rx[consumed..]) else {
                out_close = true;
                return true;
            }
        }
        if !stash_parked_request(reactor, parked, reactor.req_scratch) {
            release_parked_http_slot(reactor, p_slot);
            send_async_h1_error(host, server, reactor, conn_idx, rfc::STATUS_CONTENT_TOO_LARGE);
            out_close = true;
            return true;
        }
        conn.pending_h1_sync = true;
        let _ = core::host_set_rx_paused(host, conn.link, true);
        emit_app_pump(host, app);
        out_close = true;
        return true;
    }
    let wants_close = check_and_apply_connection_close(reactor.req_scratch, reactor.res_scratch);
    let saved_sctx = parked.sctx;
    release_parked_http_slot(reactor, p_slot);
    let _ = emit_h1_response_and_check_close(host, server, reactor, conn_idx, saved_sctx, wants_close);
    if stashed_tail {
        out_close = true;
        if !wants_close && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use {
            drain_async_h1_requests(host, server, reactor, app, conn_idx);
        }
        return true;
    }
    out_close = wants_close;
    return true;
}

fn handle_http_plain_data_event<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
    data:     const u8[:],
) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use else { return; }
    let conn .= reactor.conns[conn_idx];
    conn.last_active_ns = reactor.cur_now_ns;
    // Zero-copy fast path: serve complete single-packet keep-alive H1 requests
    // straight from host.rx_scratch without copying into reactor.buf_items.
    if conn.rx_len == 0 && !conn.is_ws && !conn.is_h2 &&
       !conn.pending_h1_sync && !conn.close_after_tx && !conn.sent_100_continue {
        if !conn.h2_init && detect_h2_preface_pending(conn, server, data, reactor.cur_now_ns) {
            let ok_pre = pooled_buf_append(
                reactor.buf_items, reactor.buf_free, conn.rx_off, conn.rx_cap, conn.rx_len,
                data, ASYNC_REACTOR_MIN_RX_CAP, ASYNC_REACTOR_MAX_RX_CAP);
            if !ok_pre {
                close_async_http_conn(host, server, reactor, conn_idx);
            }
            return;
        }
        var consumed_n:  i64  = 0;
        var wants_close: bool = false;
        let handled = if server_internal::try_fast_server_req_enabled(server, app) {
            try_step_async_h1_fast_slice(host, server, reactor, app, conn_idx, data, consumed_n, wants_close)
        } else {
            try_step_async_h1_std_slice(host, server, reactor, app, conn_idx, data, consumed_n, wants_close)
        };
        if handled {
            if wants_close || conn_idx >= reactor.conns.len ||
               !reactor.conns[conn_idx].in_use || consumed_n >= data.len {
                return;
            }
            let c .= reactor.conns[conn_idx];
            guard consumed_n >= 0 && consumed_n < data.len else { return; }
            guard pooled_buf_append(
                reactor.buf_items, reactor.buf_free, c.rx_off, c.rx_cap, c.rx_len,
                data[consumed_n..], ASYNC_REACTOR_MIN_RX_CAP, ASYNC_REACTOR_MAX_RX_CAP) else {
                close_async_http_conn(host, server, reactor, conn_idx);
                return;
            }
            drain_async_h1_requests(host, server, reactor, app, conn_idx);
            return;
        }
    }
    let ok_rx = pooled_buf_append(
        reactor.buf_items, reactor.buf_free, conn.rx_off, conn.rx_cap, conn.rx_len,
        data, ASYNC_REACTOR_MIN_RX_CAP, ASYNC_REACTOR_MAX_RX_CAP);
    guard ok_rx else {
        close_async_http_conn(host, server, reactor, conn_idx);
        return;
    }
    let rx = pooled_buf_slice(reactor.buf_items[..], conn.rx_off, conn.rx_len);
    if conn.is_ws {
        process_async_ws_conn(host, server, reactor, app, conn_idx);
        return;
    }
    if !conn.h2_init && detect_h2_preface_pending(conn, server, rx, reactor.cur_now_ns) {
        return;
    }
    if conn.is_h2 {
        process_async_h2_conn(host, server, reactor, app, conn_idx);
        return;
    }
    drain_async_h1_requests(host, server, reactor, app, conn_idx);
}

inline fn is_tls_fatal_or_closed(st: tls::TlsBackendStatus) -> bool {
    return st != tls::TlsBackendStatus.Ok &&
        st != tls::TlsBackendStatus.WantRead &&
        st != tls::TlsBackendStatus.WantWrite;
}

fn drain_tls_app_records<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
    tls_idx:  i64,
) {
    while conn_idx >= 0 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use &&
        reactor.conns[conn_idx].is_tls && tls_idx >= 0 && tls_idx < reactor.tls_sessions.len &&
        tls_idx < reactor.tls_in_use.len && reactor.tls_in_use[tls_idx] {
        let n, st = tls::tls_endpoint_read_app(
            reactor.tls_sessions[tls_idx], reactor.tls_plain_scratch[..],
        );
        if n > 0 && n <= reactor.tls_plain_scratch.len {
            handle_http_plain_data_event(
                host, server, reactor, app, conn_idx, reactor.tls_plain_scratch[..n],
            );
            continue;
        }
        if is_tls_fatal_or_closed(st) {
            let _ = drain_async_tls_wire(host, server, reactor, conn_idx, tls_idx);
            close_async_http_conn(host, server, reactor, conn_idx);
        }
        return;
    }
}

fn handle_tls_data_event<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    conn_idx: i64,
    data:     const u8[:],
) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use else { return; }
    let tls_idx = reactor.conns[conn_idx].tls_session_idx as i64;
    guard tls_idx >= 0 && tls_idx < reactor.tls_sessions.len &&
        tls_idx < reactor.tls_in_use.len && reactor.tls_in_use[tls_idx] else {
        close_async_http_conn(host, server, reactor, conn_idx);
        return;
    }
    reactor.conns[conn_idx].last_active_ns = reactor.cur_now_ns;
    var off: i64 = 0;
    while off < data.len {
        guard off >= 0 && tls_idx >= 0 && tls_idx < reactor.tls_sessions.len else { return; }
        let fed, fst = tls::tls_endpoint_feed_wire(reactor.tls_sessions[tls_idx], data[off..]);
        if fed > 0 {
            off = goose_core::add_sat_i64(off, fed);
        }
        guard tls_idx < reactor.tls_sessions.len else { return; }
        if !reactor.tls_sessions[tls_idx].established {
            let hs_st = tls::tls_endpoint_step_handshake(reactor.tls_sessions[tls_idx]);
            guard drain_async_tls_wire(host, server, reactor, conn_idx, tls_idx) else { return; }
            if is_tls_fatal_or_closed(hs_st) {
                close_async_http_conn(host, server, reactor, conn_idx);
                return;
            }
        }
        if is_tls_fatal_or_closed(fst) {
            let _ = drain_async_tls_wire(host, server, reactor, conn_idx, tls_idx);
            close_async_http_conn(host, server, reactor, conn_idx);
            return;
        }
        guard tls_idx < reactor.tls_sessions.len else { return; }
        if reactor.tls_sessions[tls_idx].established {
            drain_tls_app_records(host, server, reactor, app, conn_idx, tls_idx);
            guard conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use &&
                reactor.conns[conn_idx].is_tls else { return; }
        }
        if fed <= 0 {
            break;
        }
    }
}

fn handle_http_data_event<H, App>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    link:    core::IoLink,
    data:    const u8[:],
) {
    let conn_idx = find_conn_idx_by_link(reactor, link);
    guard conn_idx >= 0 && conn_idx < reactor.conns.len else { return; }
    if reactor.conns[conn_idx].is_tls {
        handle_tls_data_event(host, server, reactor, app, conn_idx, data);
        return;
    }
    handle_http_plain_data_event(host, server, reactor, app, conn_idx, data);
}

// Defense(slowloris-spill-slab): Emits RST_STREAM CANCEL (H2_ERR_CANCEL), reclaims
// parked slots for sid, and terminates streams whose spill slab exceeds
// slab_lease_deadline_ns so stalled peers cannot pin pooled spill slabs.
fn evict_expired_h2_slab_stream<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
    h2_idx:   i64,
    sid:      u32,
) -> bool {
    var rst_wire: u8[..16] = [];
    let _ = emit_rst_stream(sid, rfc::H2_ERR_CANCEL, rst_wire);
    let _ = send_async_http_bytes(host, server, reactor, conn_idx, rst_wire[..]);
    guard conn_idx < reactor.conns.len && reactor.conns[conn_idx].in_use else { return false; }
    reclaim_conn_parked_slots(reactor, conn_idx, sid);
    guard h2_idx < reactor.h2_sessions.len else { return false; }
    terminate_server_stream(reactor.h2_sessions[h2_idx], server.pipeline, sid);
    return true;
}

inline fn is_h2_stream_slab_expired(st: const H2ServerStream&, mono_now_ns: u64) -> bool {
    return st.active && st.spill_slab_idx >= 0 && st.slab_lease_deadline_ns > 0 &&
        mono_now_ns > st.slab_lease_deadline_ns;
}

fn sweep_async_h2_conn_slabs<H>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    conn_idx: i64,
) {
    guard conn_idx >= 0 && conn_idx < reactor.conns.len &&
        reactor.conns[conn_idx].in_use && reactor.conns[conn_idx].is_h2 else { return; }
    let h2_idx = reactor.conns[conn_idx].h2_session_idx as i64;
    guard h2_idx >= 0 && h2_idx < reactor.h2_sessions.len else { return; }
    let mono_now_ns = core::monotonic_now().as_nanos();
    for i in reactor.h2_sessions[h2_idx].stream_slots.len {
        guard h2_idx < reactor.h2_sessions.len else { break; }
        let p_idx = h2_stream_pool_idx(reactor.h2_sessions[h2_idx], i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        if is_h2_stream_slab_expired(st, mono_now_ns) &&
            !evict_expired_h2_slab_stream(host, server, reactor, conn_idx, h2_idx, st.stream_id) {
            break;
        }
    }
}

// Invariant(idle-skip-parked): Skips idle eviction while pending_h1_sync is true or
// parked_count > 0 so timeout sweeps do not close connections awaiting async wakes.
inline fn is_async_conn_idle_expired(conn: AsyncHttpConn&, now_ns: u64, idle_ns: u64) -> bool {
    if conn.last_active_ns == 0 {
        conn.last_active_ns = now_ns;
    }
    guard idle_ns > 0 && !conn.pending_h1_sync && conn.parked_count == 0 else { return false; }
    return now_ns >= conn.last_active_ns && (now_ns - conn.last_active_ns) >= idle_ns;
}

fn calc_async_tx_stall_wait_ms(
    reactor:    const server::AsyncServerReactor&,
    now_ns:     u64,
    timeout_ms: i64,
) -> i64 {
    guard reactor.pending_tx_conns > 0 else { return timeout_ms; }
    var earliest_idx: i64 = -1;
    for i in reactor.conns.len {
        let conn .= reactor.conns[i];
        guard conn.in_use && conn.tx_len > 0 && conn.tx_stall_deadline_ns > 0 else { continue; }
        if conn.tx_stall_deadline_ns <= now_ns { return 0; }
        if earliest_idx < 0 || conn.tx_stall_deadline_ns < reactor.conns[earliest_idx].tx_stall_deadline_ns {
            earliest_idx = i;
        }
    }
    guard earliest_idx >= 0 else { return timeout_ms; }
    let rem_ns = reactor.conns[earliest_idx].tx_stall_deadline_ns - now_ns;
    let rem_ms = (goose_core::add_sat_u64(rem_ns, 999999) / 1000000) as i64;
    return if timeout_ms < 0 || rem_ms < timeout_ms { rem_ms } else { timeout_ms };
}

fn sweep_async_reactor_timeouts<H>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    now_ns:  u64,
) {
    guard now_ns > 0 else { return; }
    // Throttle full connection-table sweeps to every 50 ms so high-RPS loops skip O(conns) scans per turn.
    if reactor.last_sweep_ns != 0 && now_ns >= reactor.last_sweep_ns &&
        (now_ns - reactor.last_sweep_ns) < 50000000 {
        return;
    }
    reactor.last_sweep_ns = now_ns;
    let idle_ns = goose_core::mul_sat_u64(server.idle_timeout_ms, 1000000);
    let default_tx_dl = goose_core::add_sat_u64(now_ns, ASYNC_TX_STALL_TIMEOUT_NS);
    for c_idx in reactor.conns.len {
        guard c_idx < reactor.conns.len && reactor.conns[c_idx].in_use else { continue; }
        sweep_async_h2_conn_slabs(host, server, reactor, c_idx);
        guard c_idx < reactor.conns.len && reactor.conns[c_idx].in_use else { continue; }
        let conn .= reactor.conns[c_idx];
        // Defense(async-tx-stall): Enforces TX-stall deadlines even when Slowloris phase limits are disabled.
        if conn.tx_len > 0 && conn.tx_stall_deadline_ns == 0 {
            conn.tx_stall_deadline_ns = default_tx_dl;
        }
        if conn.tx_len > 0 && conn.tx_stall_deadline_ns > 0 && now_ns >= conn.tx_stall_deadline_ns {
            close_async_http_conn(host, server, reactor, c_idx);
            continue;
        }
        guard server.pipeline.enable_slowloris_timer else { continue; }
        let half_close_expired = conn.close_after_tx && conn.last_active_ns > 0 &&
            now_ns >= conn.last_active_ns &&
            (now_ns - conn.last_active_ns) >= max(idle_ns, 5000000000 as u64);
        let dl_expired = !conn.pending_h1_sync &&
            ((conn.header_deadline_ns > 0 && now_ns >= conn.header_deadline_ns) ||
             (conn.body_deadline_ns > 0 && now_ns >= conn.body_deadline_ns));
        if half_close_expired || dl_expired || is_async_conn_idle_expired(conn, now_ns, idle_ns) {
            close_async_http_conn(host, server, reactor, c_idx);
        }
    }
}

inline fn dispatch_stale_resume<App>(
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    sctx:    server::ServerStageCtx&,
) {
    reactor.total_stale_wakes = goose_core::add_sat_i64(reactor.total_stale_wakes, 1);
    http::reset_response(reactor.res_scratch);
    let _ = server::on_server_stage(
        app, wire::ServerHookPhase.ResumeHandler, server.pipeline,
        reactor.req_scratch, sctx, reactor.res_scratch);
}

fn handle_stale_http_wake<App>(
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    p_slot:  i64,
) {
    guard p_slot >= 0 && p_slot < reactor.parked.len else { return; }
    let parked .= reactor.parked[p_slot];
    restore_parked_request(reactor, parked, reactor.req_scratch);
    dispatch_stale_resume(server, reactor, app, parked.sctx);
    release_parked_http_slot(reactor, p_slot);
}

fn complete_h2_wake_response<App>(
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    p_slot:  i64,
    c_idx:   i64,
    now_ns:  u64,
) -> bool {
    guard p_slot >= 0 && p_slot < reactor.parked.len && c_idx >= 0 && c_idx < reactor.conns.len else { return false; }
    let stream_id = reactor.parked[p_slot].stream_id;
    let h2_idx = reactor.conns[c_idx].h2_session_idx as i64;
    let now_ms, _ = goose_core::div_rem_u64(now_ns, 1000000);
    reactor.tx_wire_buf.clear();
    let ok_res = h2_idx >= 0 && h2_idx < reactor.h2_sessions.len &&
        server_internal::complete_pending_h2_stream_response(
            reactor.h2_sessions[h2_idx], stream_id, server.pipeline, now_ms,
            reactor.req_scratch, reactor.parked[p_slot].sctx, reactor.tx_wire_buf, app);
    release_parked_http_slot(reactor, p_slot);
    return ok_res && reactor.tx_wire_buf.len > 0;
}

fn resume_parked_h2_wake<H, App>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    p_slot:  i64,
    c_idx:   i64,
    now_ns:  u64,
) {
    if complete_h2_wake_response(server, reactor, app, p_slot, c_idx, now_ns) {
        let _ = send_async_http_bytes(host, server, reactor, c_idx, reactor.tx_wire_buf[..]);
        server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
        reactor.total_served = goose_core::add_sat_i64(reactor.total_served, 1);
    }
    guard c_idx >= 0 && c_idx < reactor.conns.len else { return; }
    let conn .= reactor.conns[c_idx];
    if conn.in_use && conn.close_after_tx && conn.tx_len == 0 && conn.parked_count == 0 {
        close_async_http_conn(host, server, reactor, c_idx);
    }
}

fn run_h1_wake_egress<H, App>(
    host:     H&,
    server:   server::HttpServer&,
    reactor:  server::AsyncServerReactor&,
    app:      App&,
    p_slot:   i64,
    c_idx:    i64,
    now_ns:   u64,
    out_sctx: server::ServerStageCtx&,
) -> bool {
    guard p_slot >= 0 && p_slot < reactor.parked.len && c_idx >= 0 && c_idx < reactor.conns.len else { return true; }
    let conn .= reactor.conns[c_idx];
    let parked .= reactor.parked[p_slot];
    conn.pending_h1_sync = false;
    let _ = core::host_set_rx_paused(host, conn.link, false);
    http::reset_response(reactor.res_scratch);
    let _ = server::resume_server_pipeline_egress(
        server.pipeline, reactor.req_scratch, now_ns, parked.sctx, reactor.res_scratch, app);
    let wants_close = check_and_apply_connection_close(reactor.req_scratch, reactor.res_scratch);
    out_sctx = parked.sctx;
    release_parked_http_slot(reactor, p_slot);
    return wants_close;
}

fn resume_parked_h1_wake<H, App>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    p_slot:  i64,
    c_idx:   i64,
    now_ns:  u64,
) {
    var sctx = server::ServerStageCtx { .. };
    let wants_close = run_h1_wake_egress(host, server, reactor, app, p_slot, c_idx, now_ns, sctx);
    if emit_h1_response_and_check_close(host, server, reactor, c_idx, sctx, wants_close) {
        drain_async_h1_requests(host, server, reactor, app, c_idx);
    }
}

// Defense(stale-wake-cleanup): Validates (parked.in_use, parked.gen == token.gen)
// and (conn.in_use, conn.link.raw == parked.link.raw, conn.req_seq == parked.conn_seq).
// Stale wakes still invoke ResumeHandler via dispatch_stale_resume so callers can
// release app handles instead of leaking them.
fn handle_http_wake_event<H, App>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    token:   core::WakeToken,
    now_ns:  u64,
) {
    let p_slot = token.slot as i64;
    guard p_slot >= 0 && p_slot < reactor.parked.len &&
        reactor.parked[p_slot].in_use && reactor.parked[p_slot].gen == token.gen else {
        server::reset_server_request_fast(reactor.req_scratch);
        var stale_sctx = server::ServerStageCtx { wake_token: token, now_ns: now_ns, .. };
        dispatch_stale_resume(server, reactor, app, stale_sctx);
        return;
    }
    let parked .= reactor.parked[p_slot];
    let c_idx = parked.conn_idx as i64;
    let is_live = c_idx >= 0 && c_idx < reactor.conns.len && reactor.conns[c_idx].in_use &&
        reactor.conns[c_idx].link.raw == parked.link.raw && reactor.conns[c_idx].req_seq == parked.conn_seq;
    guard is_live else {
        handle_stale_http_wake(server, reactor, app, p_slot);
        return;
    }

    reactor.total_wakes_delivered = goose_core::add_sat_i64(reactor.total_wakes_delivered, 1);
    let is_h2 = parked.is_h2;
    restore_parked_request(reactor, parked, reactor.req_scratch);
    if is_h2 {
        resume_parked_h2_wake(host, server, reactor, app, p_slot, c_idx, now_ns);
        return;
    }
    resume_parked_h1_wake(host, server, reactor, app, p_slot, c_idx, now_ns);
}

// Invariant(async-conn-close-gate): Sets close_after_tx on EOF while
// pending_h1_sync || tx_len > 0 || parked_count > 0, closing immediately only when
// no response bytes or parked async work remain.
fn handle_http_eof_event<H>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    link:    core::IoLink,
) {
    let idx = find_conn_idx_by_link(reactor, link);
    guard idx >= 0 && idx < reactor.conns.len else { return; }
    let conn .= reactor.conns[idx];
    if conn.pending_h1_sync || conn.tx_len > 0 || conn.parked_count > 0 {
        conn.close_after_tx = true;
    } else {
        close_async_http_conn(host, server, reactor, idx);
    }
}

fn accept_async_http_link<H>(
    host:         H&,
    server:       const server::HttpServer&,
    reactor:      server::AsyncServerReactor&,
    link:         core::IoLink,
    listener_tag: u64,
) {
    var tls_slot: i32  = -1;
    var is_tls:   bool = false;
    if listener_tag == server::ASYNC_LISTENER_TAG_TLS {
        var ep, tls_st = tls::tls_endpoint_open(reactor.tls_cfg);
        guard tls_st == tls::TlsBackendStatus.Ok else {
            let _ = core::host_close(host, link);
            return;
        }
        tls_slot = alloc_async_tls_session(reactor, ep);
        guard tls_slot >= 0 else {
            tls::tls_endpoint_close(ep);
            let _ = core::host_close(host, link);
            return;
        }
        is_tls = true;
    }
    let c_idx = server::async_reactor_register_client_link(reactor, link);
    guard c_idx >= 0 && c_idx < reactor.conns.len else {
        free_async_tls_session(reactor, tls_slot);
        let _ = core::host_close(host, link);
        return;
    }
    let conn .= reactor.conns[c_idx];
    conn.tls_session_idx = tls_slot;
    conn.is_tls = is_tls;
    resolve_host_link_peer_ip(host, link, conn.peer_ip);
    arm_deadline_ns(conn.header_deadline_ns, server.read_header_timeout_ms, reactor.cur_now_ns);
}

fn handle_http_owner_link_event<H, App>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    ev:      const core::LinkEvent&,
) {
    match ev.kind {
        Accepted => accept_async_http_link(host, server, reactor, ev.link, ev.tag),
        Data => handle_http_data_event(host, server, reactor, app, ev.link, ev.data),
        Writable => flush_async_http_tx(host, server, reactor, find_conn_idx_by_link(reactor, ev.link)),
        Closed => close_async_http_conn(host, server, reactor, find_conn_idx_by_link(reactor, ev.link)),
        Eof => handle_http_eof_event(host, server, reactor, ev.link),
        _ => {},
    };
}

fn handle_async_reactor_event<H, App>(
    host:    H&,
    server:  server::HttpServer&,
    reactor: server::AsyncServerReactor&,
    app:     App&,
    ev:      const core::LinkEvent&,
) {
    if ev.kind == core::LinkEventKind.Wake && ev.token.owner == core::IO_OWNER_HTTP_SERVER {
        handle_http_wake_event(host, server, reactor, app, ev.token, reactor.cur_now_ns);
        return;
    }
    if ev.kind == core::LinkEventKind.Wake || ev.kind == core::LinkEventKind.Pump ||
        core::io_link_owner(ev.link) != core::IO_OWNER_HTTP_SERVER {
        core::on_link_event(app, host, ev);
        return;
    }
    handle_http_owner_link_event(host, server, reactor, app, ev);
}

const REACTOR_LEFTOVER_CAP: i64 = 16777216;

const REACTOR_INGRESS_INIT_CAP: i64 = 65536;

const REACTOR_INGRESS_CAP: i64 = 16777216;

const REACTOR_MAX_DYNAMIC_SLOTS: i64 = 65536;

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal reactor state, pooled buffers, SoA slot lifecycle, TLS ciphertext ring, timeouts, and accept/drain.
// ============================================================================
// Internal Reactor State, Buffers & Slot Lifecycle (server/reactor_conn_internal.goose)
// ----------------------------------------------------------------------------
//   ReactorSlotPool + pooled_buf_* spans + TLS handshake/CT slots
//     -> reactor_drain_listener -> accept/init/evict slot -> phase deadlines
//     -> reactor_step_drain_gate -> reactor_cleanup_slot / reactor_cleanup_all
//
// Usage:
//   server_internal::free_reactor_conn_slot(slot_pool, slot);
//   let gen = server_internal::next_non_zero_gen_u16(cur_gen);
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
import net.io_host;
import net.driver;
import net.proxy_protocol;
import tls.session;
import tls.handshake;
import tls.backend;
import tls.server_handshake;
import realtime.websocket;
import realtime.ws_handshake;
import realtime.ws_pmd_internal;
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
import .reactor_io_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;

struct PooledBufSpan {
    off: i32 = 0,
    cap: i32 = 0,
}

inline fn next_non_zero_gen_u16(cur: u16) -> u16 {
    return max(cur + 1, 1);
}

inline fn next_non_zero_seq_u32(cur: u32) -> u32 {
    return max(cur + 1, 1);
}

inline fn pooled_buf_slice(items: const u8[:], off: i32, len: i32) -> const u8[:] {
    let base_off: i64 = off;
    let cur_len:  i64 = len;
    guard base_off >= 0 && cur_len > 0 else { return ""; }
    let end = base_off + cur_len;
    guard end <= items.len && base_off <= end else { return ""; }
    return items[base_off..end];
}

inline fn remove_buf_span_at(free_spans: PooledBufSpan[>..<]&, idx: i64) {
    guard idx >= 0 && idx < free_spans.len else { return; }
    for j in idx..(free_spans.len - 1) {
        free_spans[j] = free_spans[j + 1];
    }
    free_spans.pop();
}

inline fn try_merge_buf_span_pair(free_spans: PooledBufSpan[>..<]&, left: i64, right: i64) {
    guard left >= 0 && right >= 0 && left < free_spans.len && right < free_spans.len else { return; }
    if (free_spans[left].off as i64) + free_spans[left].cap == free_spans[right].off {
        free_spans[left].cap = ((free_spans[left].cap as i64) + free_spans[right].cap) as i32;
        remove_buf_span_at(free_spans, right);
    }
}

fn coalesce_and_trim_buf_pool(items: u8[>..]&, free_spans: PooledBufSpan[>..<]&, pos: i64) {
    guard pos >= 0 && pos < free_spans.len else { return; }
    try_merge_buf_span_pair(free_spans, pos, pos + 1);
    try_merge_buf_span_pair(free_spans, pos - 1, pos);
    if free_spans.len > 0 {
        let last_idx = free_spans.len - 1;
        let tail_off: i64 = free_spans[last_idx].off;
        if tail_off >= 0 && tail_off <= items.len && tail_off + free_spans[last_idx].cap == items.len {
            items.resize(tail_off);
            free_spans.resize(last_idx);
        }
    }
}

fn pooled_buf_free(
    items:      u8[>..]&,
    free_spans: PooledBufSpan[>..<]&,
    off:        i32&,
    cap:        i32&,
    len:        i32&,
) {
    let cur_off = off;
    let cur_cap = cap;
    off = -1;
    cap = 0;
    len = 0;
    guard cur_off >= 0 && cur_cap > 0 else { return; }
    var pos = free_spans.len;
    for &span, i in free_spans {
        if span.off >= cur_off {
            pos = i;
            break;
        }
    }
    guard pos >= 0 && pos <= free_spans.len else { return; }
    insert_at(free_spans, pos, PooledBufSpan { off: cur_off, cap: cur_cap });
    coalesce_and_trim_buf_pool(items, free_spans, pos);
}

fn alloc_from_buf_pool(
    items:      u8[>..]&,
    free_spans: PooledBufSpan[>..<]&,
    need_cap:   i64,
) -> i32 {
    guard need_cap > 0 && need_cap <= 0x7FFFFFFF else { return -1; }
    for i in free_spans.len {
        guard i < free_spans.len else { break; }
        let span_cap: i64 = free_spans[i].cap;
        if span_cap >= need_cap {
            let out_off = free_spans[i].off;
            let rem = span_cap - need_cap;
            if rem == 0 {
                remove_buf_span_at(free_spans, i);
            } else {
                free_spans[i].off = (out_off + need_cap) as i32;
                free_spans[i].cap = rem as i32;
            }
            return out_off;
        }
    }
    guard items.len + need_cap <= 0x7FFFFFFF else { return -1; }
    let out_off = items.len as i32;
    push_n(items, 0 as u8, need_cap);
    return out_off;
}

inline fn copy_items_span(items: u8[>..]&, dst: i64, src: i64, len: i64) {
    let s = items[..];
    let dst_end = dst + len;
    let src_end = src + len;
    guard dst >= 0 && src >= 0 && len > 0 && dst <= dst_end && dst_end <= s.len &&
        src <= src_end && src_end <= s.len else { return; }
    let d = s[dst..dst_end];
    let src_s = s[src..src_end];
    for i in d.len {
        if i < src_s.len {
            d[i] = src_s[i];
        }
    }
}

fn grow_pooled_buf_cap(
    items:      u8[>..]&,
    free_spans: PooledBufSpan[>..<]&,
    off:        i32&,
    cap:        i32&,
    used_len:   i64,
    new_cap:    i64,
) -> bool {
    guard new_cap > 0 && new_cap <= 0x7FFFFFFF else { return false; }
    let cur_cap: i64 = cap;
    let old_off: i64 = off;
    if cur_cap > 0 && old_off >= 0 && old_off + cur_cap == items.len {
        let delta = new_cap - cur_cap;
        guard delta > 0 && items.len + delta <= 0x7FFFFFFF else { return false; }
        push_n(items, 0 as u8, delta);
        cap = new_cap as i32;
        return true;
    }
    let new_off = alloc_from_buf_pool(items, free_spans, new_cap);
    guard new_off >= 0 else { return false; }
    if cur_cap > 0 && old_off >= 0 {
        copy_items_span(items, new_off, old_off, used_len);
        var unused_len: i32 = 0;
        pooled_buf_free(items, free_spans, off, cap, unused_len);
    }
    off = new_off;
    cap = new_cap as i32;
    return true;
}

fn pooled_buf_append(
    items:      u8[>..]&,
    free_spans: PooledBufSpan[>..<]&,
    off:        i32&,
    cap:        i32&,
    len:        i32&,
    data:       const u8[:],
    min_cap:    i64,
    max_cap:    i64,
) -> bool {
    guard data.len > 0 else { return true; }
    let cur_len: i64 = len;
    let needed = cur_len + data.len;
    guard cur_len >= 0 && needed <= max_cap else { return false; }
    if needed > cap {
        let new_cap = min(max(next_pow2(needed), min_cap), max_cap);
        guard grow_pooled_buf_cap(items, free_spans, off, cap, cur_len, new_cap) else { return false; }
    }
    let write_off = off + cur_len;
    guard off >= 0 && write_off >= 0 && write_off + data.len <= items.len else { return false; }
    core::copy_bytes_fast(items[..], write_off, data);
    len = needed as i32;
    return true;
}

fn pooled_buf_consume(
    items:      u8[>..]&,
    free_spans: PooledBufSpan[>..<]&,
    off:        i32&,
    cap:        i32&,
    len:        i32&,
    consumed:   i64,
) {
    guard consumed > 0 else { return; }
    if consumed >= len {
        pooled_buf_free(items, free_spans, off, cap, len);
        return;
    }
    let rem = len - consumed;
    copy_items_span(items, off, off + consumed, rem);
    len = rem as i32;
}

struct ReactorIngressBuf {
    len:   i64     = 0,
    bytes: u8[>..] = [],
}

struct ReactorSlotPool {
    next_slot:  i64       = 0,
    max_slots:  i64       = REACTOR_MAX_DYNAMIC_SLOTS,
    free_slots: i64[>..<] = [],
}

const REACTOR_MAX_TLS_HANDSHAKES: i64 = 512;

struct ReactorConnRef {
    slot: i64 = -1,
    conn: i64 = -1,
}

struct ReactorTurnMeta {
    epfd:              i64                  = -1,
    listener_fd:       i64                  = -1,
    is_tls:            bool                 = false,
    draining:          bool                 = false,
    drain_deadline_ns: u64                  = 0,
    timer_wheel:       core::TickTimerWheel = core::TickTimerWheel { .. },
    last_sweep_sec:    i64                  = 0,
    turn_counter:      i64                  = 0,
    cached_now_ns:     u64                  = 0,
    cached_now_sec:    i64                  = 0,
    prev_had_work:     bool                 = false,
    total_served:      i64                  = 0,
    wait_ms:           i32                  = 0,
}

struct H1DispatchOutcome {
    handled:     i64                = 0,
    consumed:    i64                = 0,
    ok:          bool               = false,
    wants_close: bool               = false,
    ws_handoff:  H1WsUpgradeHandoff = H1WsUpgradeHandoff { .. },
}

struct CqeRecvMeta {
    slot:    i64  = -1,
    has_buf: bool = false,
    bid:     u16  = 0,
    res:     i32  = 0,
}

// Ordinary struct (not `root struct`) so worker states stay off the thread-copy
// forbid list; fixed free stacks keep alloc/free O(1) while `h2_sessions` grows
// lazily from 0 bytes up to `max_h2_sessions` (<= 4096).
struct ReactorState {
    max_h2_sessions:       i64                                   = server::REACTOR_MAX_H2_SESSIONS,
    h2_in_use:             bool[4096]                            = [false; 4096],
    h2_free:               i32[4096]                             = [0; 4096],
    h2_free_len:           i32                                   = 0,
    h2_high:               i32                                   = 0,
    tls_hs_in_use:         bool[512]                             = [false; 512],
    tls_hs_free:           i32[512]                              = [0; 512],
    tls_hs_free_len:       i32                                   = 0,
    tls_hs_high:           i32                                   = 0,
    tls_hs_rsa_slots:      i32[512]                              = [-1; 512],
    tls_hs_rsa_gens:       u32[512]                              = [0; 512],
    ktls_probe_state:      i8                                    = 0,
    leftover_leased_bytes: i64                                   = 0,
    leftover_leased_slots: i64                                   = 0,
    leftover_pool_hwm:     i64                                   = 0,
    tls_hs_eps:            tls::TlsEndpoint[512]                 = [tls::TlsEndpoint { .. }; 512],
    h2_sessions:           server_internal::H2ServerSession[>..] = [],
}

struct ReactorTlsBufs {
    plain: u8[..65536] = [],
    seal:  u8[..65536] = [],
}

struct ReactorWsSlot {
    session: realtime::WebSocketSession = realtime::WebSocketSession { .. },
    in_use:  bool                       = false,
}

struct ReactorTlsEpSlot {
    ep:     tls::TlsEndpoint = tls::TlsEndpoint { .. },
    in_use: bool             = false,
}

root struct ReactorWorkerContext {
    state:            ReactorState             = ReactorState { .. },
    accel:            net::ReactorAccelRuntime = net::ReactorAccelRuntime { .. },
    chunk:            ReactorIngressBuf        = ReactorIngressBuf { .. },
    wire_cork:        u8[>..]                  = [],
    tls_bufs:         ReactorTlsBufs[>..]      = [],
    tls_hs_stage_buf: u8[>..]                  = [],
    tls_rx_buf:       u8[>..]                  = [],
    conn_pool:        ReactorConnectionPool    = ReactorConnectionPool { .. },
    tx_items:         u8[>..]                  = [],
    tx_free:          PooledBufSpan[>..<]      = [],
    ws_slots:         ReactorWsSlot[>..]       = [],
    ws_free:          i32[>..<]                = [],
    ws_pending_slots: i64[>..]                 = [],
    tls_ep_slots:     ReactorTlsEpSlot[>..]    = [],
    tls_ep_free:      i32[>..<]                = [],
    h1_parse_cache:   H1HeaderParseCache       = H1HeaderParseCache { .. },
    cached_date:      server::CachedHttpDate   = server::CachedHttpDate { .. },
}

// Demand-paged thread-local request/response scratch reused across dynamic H1 turns.
// Guarded by `g_wk_scratch_busy` (reset unconditionally via `defer`) so any re-entrant call
// falls back to stack locals; Goose gives each worker thread its own copy of globals.
var g_wk_req_scratch:  http::Request  = http::Request { .. };
var g_wk_res_scratch:  http::Response = http::Response { .. };
var g_wk_scratch_busy: bool           = false;

inline fn ensure_wk_tls_bufs(wk: ReactorWorkerContext&) -> bool {
    if wk.tls_bufs.len == 0 {
        wk.tls_bufs.push(ReactorTlsBufs { .. });
    }
    return wk.tls_bufs.len > 0;
}

inline fn ensure_wk_tls_hs_stage_buf(wk: ReactorWorkerContext&) {
    if wk.tls_hs_stage_buf.len < 65536 {
        wk.tls_hs_stage_buf.resize(65536, 0);
    }
}

inline fn ensure_wk_tls_rx_buf(wk: ReactorWorkerContext&) {
    if wk.tls_rx_buf.len < 32768 {
        wk.tls_rx_buf.resize(32768, 0);
    }
}

const REACTOR_MAX_SLOT_TX_CAP: i64 = 16777216;

fn alloc_reactor_tls_hs_slot(
    state:    ReactorState&,
    ep:       tls::TlsEndpoint,
    rsa_slot: i32 = -1,
    rsa_gen:  u32 = 0,
) -> i32 {
    var slot_idx: i64 = -1;
    while state.tls_hs_free_len > 0 {
        let top = (state.tls_hs_free_len - 1) as i64;
        state.tls_hs_free_len = top as i32;
        guard top >= 0 && top < state.tls_hs_free.len else { break; }
        let cand = state.tls_hs_free[top] as i64;
        if cand >= 0 && cand < REACTOR_MAX_TLS_HANDSHAKES && !state.tls_hs_in_use[cand] {
            slot_idx = cand;
            break;
        }
    }
    if slot_idx < 0 && state.tls_hs_high < REACTOR_MAX_TLS_HANDSHAKES {
        slot_idx = state.tls_hs_high;
        state.tls_hs_high += 1;
    }
    guard slot_idx >= 0 && slot_idx < REACTOR_MAX_TLS_HANDSHAKES else { return -1; }
    state.tls_hs_in_use[slot_idx] = true;
    state.tls_hs_eps[slot_idx] = ep;
    state.tls_hs_rsa_slots[slot_idx] = rsa_slot;
    state.tls_hs_rsa_gens[slot_idx] = rsa_gen;
    return slot_idx as i32;
}

inline fn reactor_release_tls_hs_rsa(state: ReactorState&, hs_i: i64) {
    guard hs_i >= 0 && hs_i < REACTOR_MAX_TLS_HANDSHAKES else { return; }
    let r_slot = state.tls_hs_rsa_slots[hs_i];
    let r_gen = state.tls_hs_rsa_gens[hs_i];
    state.tls_hs_rsa_slots[hs_i] = -1;
    state.tls_hs_rsa_gens[hs_i] = 0;
    if r_slot >= 0 {
        tls::release_rsa_key_slot(r_slot, r_gen);
    }
}

// Releases a handshake slot back to the O(1) free stack without closing the endpoint handle
// (used after ownership moves to `tls_active_eps` or `server_handshake_finish_slot` consumes it).
inline fn detach_reactor_tls_hs_slot(state: ReactorState&, hs_i: i64, clear_ep: bool = false) {
    guard hs_i >= 0 && hs_i < REACTOR_MAX_TLS_HANDSHAKES else { return; }
    reactor_release_tls_hs_rsa(state, hs_i);
    if clear_ep {
        state.tls_hs_eps[hs_i] = tls::TlsEndpoint { .. };
    }
    guard state.tls_hs_in_use[hs_i] else { return; }
    state.tls_hs_in_use[hs_i] = false;
    let free_top = state.tls_hs_free_len as i64;
    if free_top >= 0 && free_top < state.tls_hs_free.len {
        state.tls_hs_free[free_top] = hs_i as i32;
        state.tls_hs_free_len = (free_top + 1) as i32;
    }
}

// Closes an active handshake endpoint handle, releases its RSA key slot, and pushes `hs_i` onto `tls_hs_free`.
inline fn release_reactor_tls_hs_slot(state: ReactorState&, hs_i: i64) {
    guard hs_i >= 0 && hs_i < REACTOR_MAX_TLS_HANDSHAKES && state.tls_hs_in_use[hs_i] else { return; }
    tls::tls_endpoint_close(state.tls_hs_eps[hs_i]);
    detach_reactor_tls_hs_slot(state, hs_i, true);
}

inline fn reactor_release_slot_tls_hs(wk: ReactorWorkerContext&, table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.meta.len else { return; }
    let hs_i = table.meta[slot].tls_hs as i64;
    table.meta[slot].tls_hs = -1;
    release_reactor_tls_hs_slot(wk.state, hs_i);
}

inline fn reactor_release_slot_tls_ep(wk: ReactorWorkerContext&, table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.meta.len else { return; }
    let ep_i = table.meta[slot].tls_ep as i64;
    table.meta[slot].tls_ep = -1;
    guard ep_i >= 0 && ep_i < wk.tls_ep_slots.len else { return; }
    if wk.tls_ep_slots[ep_i].in_use {
        tls::tls_endpoint_close(wk.tls_ep_slots[ep_i].ep);
        if ep_i < wk.tls_ep_slots.len {
            wk.tls_ep_slots[ep_i].in_use = false;
            wk.tls_ep_free.push(ep_i as i32);
        }
    }
}

inline fn reactor_alloc_active_tls_ep(wk: ReactorWorkerContext&, ep: const tls::TlsEndpoint&) -> i32 {
    while wk.tls_ep_free.len > 0 {
        let cand = wk.tls_ep_free.pop() as i64;
        if cand >= 0 && cand < wk.tls_ep_slots.len && !wk.tls_ep_slots[cand].in_use {
            wk.tls_ep_slots[cand].ep = ep;
            wk.tls_ep_slots[cand].in_use = true;
            return cand as i32;
        }
    }
    guard wk.tls_ep_slots.len < 0x7FFFFFFF else { return -1; }
    let idx = wk.tls_ep_slots.len;
    wk.tls_ep_slots.push(ReactorTlsEpSlot { ep: ep, in_use: true });
    return idx as i32;
}

inline fn reactor_release_slot_ws(wk: ReactorWorkerContext&, table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.meta.len else { return; }
    let ws_i = table.meta[slot].ws_slot as i64;
    table.meta[slot].is_ws = false;
    table.meta[slot].ws_slot = -1;
    guard ws_i >= 0 && ws_i < wk.ws_slots.len && wk.ws_slots[ws_i].in_use else { return; }
    wk.ws_slots[ws_i].in_use = false;
    wk.ws_free.push(ws_i as i32);
}

inline fn reactor_alloc_ws_slot(
    wk:   ReactorWorkerContext&,
    sess: const realtime::WebSocketSession&,
) -> i64 {
    while wk.ws_free.len > 0 {
        let cand = wk.ws_free.pop() as i64;
        if cand >= 0 && cand < wk.ws_slots.len && !wk.ws_slots[cand].in_use {
            wk.ws_slots[cand].session = sess;
            wk.ws_slots[cand].in_use = true;
            return cand;
        }
    }
    guard wk.ws_slots.len < 0x7FFFFFFF else { return -1; }
    let idx = wk.ws_slots.len;
    wk.ws_slots.push(ReactorWsSlot { session: sess, in_use: true });
    return idx;
}

var g_reactor_wire_cork: u8[>..] = [];

const REACTOR_ZERO_4K: u8[4096] = [0; 4096];

fn grow_zero_bytes(buf: u8[>..]&, target: i64) {
    while buf.len < target {
        let rem = target - buf.len;
        let step = if rem < REACTOR_ZERO_4K.len { rem } else { REACTOR_ZERO_4K.len };
        guard step > 0 && step <= REACTOR_ZERO_4K.len else { break; }
        buf.append(REACTOR_ZERO_4K[..step]);
    }
}

inline fn ensure_reactor_ingress_buf(chunk: ReactorIngressBuf&) {
    if chunk.bytes.len < REACTOR_INGRESS_INIT_CAP {
        grow_zero_bytes(chunk.bytes, REACTOR_INGRESS_INIT_CAP);
    }
}

inline fn ensure_reactor_chunk_cap(chunk: ReactorIngressBuf&, need_cap: i64) -> bool {
    guard need_cap >= 0 && need_cap <= REACTOR_INGRESS_CAP else { return false; }
    let target = max(need_cap, REACTOR_INGRESS_INIT_CAP);
    if chunk.bytes.len < target {
        var new_cap = max(chunk.bytes.len, REACTOR_INGRESS_INIT_CAP);
        while new_cap < target && new_cap < REACTOR_INGRESS_CAP {
            new_cap = min(new_cap * 2, REACTOR_INGRESS_CAP);
        }
        grow_zero_bytes(chunk.bytes, new_cap);
    }
    return chunk.bytes.len >= need_cap;
}

fn alloc_reactor_conn_slot(pool: ReactorSlotPool&, table: server::SoAConnTable&) -> i64 {
    if pool.free_slots.len > 0 {
        let reused = pool.free_slots.pop();
        if server::soa_table_ensure_slot(table, reused) { return reused; }
    }
    guard pool.next_slot < pool.max_slots && server::soa_table_ensure_slot(table, pool.next_slot) else {
        return -1;
    }
    pool.next_slot += 1;
    return pool.next_slot - 1;
}

inline fn free_reactor_conn_slot(pool: ReactorSlotPool&, slot: i64) {
    if slot >= 0 && slot < pool.next_slot {
        pool.free_slots.push(slot);
    }
}

fn reactor_free_pooled_slice(
    len_ref:       u32&,
    off_ref:       i64&,
    leftover_pool: slice_pool<u8>&,
) -> i64 {
    let prev_len = len_ref as i64;
    let prev_off = off_ref;
    len_ref = 0;
    off_ref = -1;
    let end_off = prev_off + prev_len;
    guard prev_len > 0 && prev_off >= 0 && end_off >= prev_off && end_off <= leftover_pool.items.len else {
        return 0;
    }
    leftover_pool.free_slice(leftover_pool.items[prev_off..end_off]);
    return prev_len;
}

fn reactor_free_slot_leftover(
    wk:            ReactorWorkerContext&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
) {
    guard slot >= 0 && slot < table.meta.len else { return; }
    let prev_len = reactor_free_pooled_slice(
        table.meta[slot].leftover_len, table.meta[slot].leftover_off, leftover_pool,
    );
    guard prev_len > 0 else { return; }
    wk.state.leftover_leased_bytes = max(wk.state.leftover_leased_bytes - prev_len, 0);
    wk.state.leftover_leased_slots = max(wk.state.leftover_leased_slots - 1, 0);
}

fn reactor_free_slot_tls_ct(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
) {
    guard slot >= 0 && slot < table.meta.len else { return; }
    let _ = reactor_free_pooled_slice(
        table.meta[slot].tls_ct_len, table.meta[slot].tls_ct_off, leftover_pool,
    );
}

inline fn reactor_store_tls_ct_slice(
    table:         server::SoAConnTable&,
    leftover_pool: const slice_pool<u8>&,
    slot:          i64,
    slice:         const u8[:],
    new_len:       i64,
) {
    guard slot >= 0 && slot < table.meta.len else { return; }
    table.meta[slot].tls_ct_off = leftover_pool.items.range_index(slice, "reactor_store_tls_ct_slice: invalid pool slice");
    table.meta[slot].tls_ct_len = new_len as u32;
}

fn reactor_append_slot_tls_ct(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    rx_raw:        const u8[:],
) -> bool {
    guard slot >= 0 && slot < table.meta.len else { return false; }
    guard rx_raw.len > 0 else { return true; }
    let old_len = table.meta[slot].tls_ct_len as i64;
    let new_len = old_len + rx_raw.len;
    guard new_len <= net::REACTOR_TLS_CT_CAP else { return false; }
    let old_off = table.meta[slot].tls_ct_off;
    let old_end = old_off + old_len;
    var base_len:  i64         = 0;
    var src_slice: const u8[:] = leftover_pool.items[0..0];
    if old_len > 0 && old_off >= 0 && old_end >= old_off && old_end <= leftover_pool.items.len {
        base_len = old_len;
        src_slice = leftover_pool.items[old_off..old_end];
    }
    let target_len = base_len + rx_raw.len;
    let grown = leftover_pool.realloc_slice(src_slice, target_len);
    if grown.len >= target_len {
        core::copy_bytes_fast(grown, base_len, rx_raw);
    }
    reactor_store_tls_ct_slice(table, leftover_pool, slot, grown, target_len);
    return true;
}

fn reactor_consume_slot_tls_ct(
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot:          i64,
    consumed:      i64,
) {
    guard slot >= 0 && slot < table.meta.len && consumed > 0 else {
        return;
    }
    let old_len = table.meta[slot].tls_ct_len as i64;
    let old_off = table.meta[slot].tls_ct_off;
    let old_end = old_off + old_len;
    guard old_len > 0 && old_off >= 0 && old_end >= old_off && old_end <= leftover_pool.items.len else {
        return;
    }
    if consumed >= old_len {
        reactor_free_slot_tls_ct(table, leftover_pool, slot);
        return;
    }
    let rem_len = old_len - consumed;
    let src_base = old_off + consumed;
    copy_items_span(leftover_pool.items, old_off, src_base, rem_len);
    let shrunk = leftover_pool.realloc_slice(leftover_pool.items[old_off..old_end], rem_len);
    reactor_store_tls_ct_slice(table, leftover_pool, slot, shrunk, rem_len);
}

inline fn reactor_free_slot_tx_buf(wk: ReactorWorkerContext&, table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.meta.len else {
        return;
    }
    pooled_buf_free(wk.tx_items, wk.tx_free, table.meta[slot].tx_off, table.meta[slot].tx_cap, table.meta[slot].tx_len);
}

inline fn reactor_disarm_kq_write(accel: net::ReactorAccelRuntime&, fd: i64) {
    guard accel.mode == net::ReactorAccelMode.Kqueue && accel.kq_fd >= 0 && fd > 0 else { return; }
    let ev = net_internal::Kevent {
        ident:  fd as u64,
        filter: net_internal::EVFILT_WRITE,
        flags:  net_internal::EV_DELETE,
        fflags: 0,
        data:   0,
        udata:  0,
    };
    let _ = accel.kq_changes.try_push(ev);
}

inline fn reactor_cleanup_slot_tail(
    wk:            ReactorWorkerContext&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_idx:      i64,
    slot_pool:     ReactorSlotPool&,
    pipeline:      server::ServerPipelineConfig&,
) {
    guard slot_idx >= 0 && slot_idx < table.fds.len && slot_idx < table.meta.len else { return; }
    let fd = table.fds[slot_idx];
    let conn_slot = table.meta[slot_idx].conn_slot;
    if wk.accel.kq_fd >= 0 {
        net::reactor_queue_kq_change(wk.accel, fd, net_internal::EV_DELETE, slot_idx as u64);
        if slot_idx < table.meta.len && table.meta[slot_idx].tx_write_armed {
            reactor_disarm_kq_write(wk.accel, fd);
        }
    }
    if epfd >= 0 && net::epoll_del(epfd, fd) {
        wk.accel.epfd_registered_count = max(0, wk.accel.epfd_registered_count - 1);
    }
    // Defense(reactor-quarantine-order): Cancels/quarantines async ops before closing FD and only
    // frees SoA slot when retired.
    let accel_freed = net::reactor_quarantine_or_reset_slot(wk.accel, slot_idx);
    var tr = table.slot_transport(slot_idx);
    tr.close();
    server::release_worker_h2_session(wk.state, table, slot_idx, pipeline);
    server_internal::free_connection_slot(wk.conn_pool, conn_slot);
    if accel_freed {
        table.soa_table_free(slot_idx);
        free_reactor_conn_slot(slot_pool, slot_idx);
    }
}

// Unified slot reclamation on socket close, timeout eviction, or reactor teardown.
// Reclaims leftover/TX/TLS buffers, releases H2 slabs, unregisters epoll/kqueue, and resets SoA state.
fn reactor_cleanup_slot(
    wk:            ReactorWorkerContext&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_idx:      i64,
    slot_pool:     ReactorSlotPool&,
    pipeline:      server::ServerPipelineConfig&,
) {
    guard is_valid_slot(table, slot_idx) else { return; }
    reactor_free_slot_leftover(wk, table, leftover_pool, slot_idx);
    reactor_free_slot_tls_ct(table, leftover_pool, slot_idx);
    reactor_free_slot_tx_buf(wk, table, slot_idx);
    reactor_release_slot_tls_hs(wk, table, slot_idx);
    reactor_release_slot_tls_ep(wk, table, slot_idx);
    reactor_release_slot_ws(wk, table, slot_idx);
    guard slot_idx >= 0 && slot_idx < table.fds.len && table.fds[slot_idx] > 0 else { return; }
    reactor_cleanup_slot_tail(wk, epfd, table, leftover_pool, slot_idx, slot_pool, pipeline);
}

inline fn arm_slot_phase_deadline(
    table:      server::SoAConnTable&,
    slot:       i64,
    now_ms:     i64,
    timeout_ms: u32,
) {
    guard slot >= 0 && slot < table.meta.len && timeout_ms > 0 else { return; }
    if table.meta[slot].phase_deadline_ms == 0 {
        table.meta[slot].phase_deadline_ms = goose_core::add_sat_i64(now_ms, timeout_ms);
    }
}

inline fn clear_slot_phase_deadline(table: server::SoAConnTable&, slot: i64) {
    guard slot >= 0 && slot < table.meta.len else { return; }
    table.meta[slot].phase_deadline_ms = 0;
}

inline fn sweep_expired_h2_slot_slabs(
    wk:       ReactorWorkerContext&,
    server:   server::HttpServer&,
    table:    server::SoAConnTable&,
    slot:     i64,
    pipeline: server::ServerPipelineConfig&,
    now_ns:   u64,
) {
    guard slot >= 0 && slot < table.meta.len && slot < table.fds.len else { return; }
    guard table.meta[slot].is_h2 else { return; }
    let h2_idx = table.meta[slot].h2_slot as i64;
    guard h2_idx >= 0 && h2_idx < wk.state.h2_sessions.len else { return; }
    let sess .= wk.state.h2_sessions[h2_idx];
    let fd = table.fds[slot];
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        if st.active && st.spill_slab_idx >= 0 && st.slab_lease_deadline_ns > 0 && now_ns > st.slab_lease_deadline_ns {
            let sid = st.stream_id;
            var rst_wire: u8[..16] = [];
            emit_rst_stream(sid, rfc::H2_ERR_CANCEL, rst_wire);
            let _ = reactor_send_slot_wire(wk, server, table, slot, fd, rst_wire[..]);
            terminate_server_stream(sess, pipeline, sid);
        }
    }
}

inline fn sweep_slot_deadlines(
    wk:                 ReactorWorkerContext&,
    server:             server::HttpServer&,
    epfd:               i64,
    table:              server::SoAConnTable&,
    leftover_pool:      slice_pool<u8>&,
    slot_pool:          ReactorSlotPool&,
    pipeline:           server::ServerPipelineConfig&,
    now_ms:             i64,
    total_served:       i64&,
    check_phase_limits: bool = true,
) {
    guard now_ms > 0 else { return; }
    let now_ns = goose_core::mul_sat_u64(now_ms as u64, 1000000);
    let limit = min(max(table.count, 0), table.fds.len);
    for s in limit {
        guard s < table.fds.len && table.fds[s] > 0 && s < table.meta.len &&
            s < table.tx_stall_deadlines_ms.len && s < table.meta.len else { continue; }
        let expired = (table.meta[s].half_close_deadline_ms > 0 && now_ms >= table.meta[s].half_close_deadline_ms) ||
            (table.tx_stall_deadlines_ms[s] > 0 && now_ms >= table.tx_stall_deadlines_ms[s]) ||
            (check_phase_limits && table.meta[s].phase_deadline_ms > 0 && now_ms >= table.meta[s].phase_deadline_ms);
        if expired {
            reactor_cleanup_slot(wk, epfd, table, leftover_pool, s, slot_pool, pipeline);
            total_served += 1;
            continue;
        }
        sweep_expired_h2_slot_slabs(wk, server, table, s, pipeline, now_ns);
    }
}

// 1-second Tick Wheel Connection Timeout Sweeper (Slowloris defense & slot reclamation).
// Sweeps contiguous 1-byte timeout ticks entirely in L1D cache via SoAConnTable.
fn reactor_sweep_timeouts(
    wk:             ReactorWorkerContext&,
    server:         server::HttpServer&,
    epfd:           i64,
    table:          server::SoAConnTable&,
    leftover_pool:  slice_pool<u8>&,
    slot_pool:      ReactorSlotPool&,
    pipeline:       server::ServerPipelineConfig&,
    timer_wheel:    core::TickTimerWheel&,
    now_sec:        i64,
    now_ms:         i64,
    last_sweep_sec: i64&,
    total_served:   i64&,
) {
    sweep_slot_deadlines(wk, server, epfd, table, leftover_pool, slot_pool, pipeline, now_ms, total_served, true);
    guard now_sec > last_sweep_sec else { return; }
    let elapsed = if last_sweep_sec == 0 { 1 } else { goose_core::sub_sat_i64(now_sec, last_sweep_sec) as u32 };
    last_sweep_sec = now_sec;
    core::tick_timer_advance(timer_wheel, elapsed);

    var expired: i64[256] = [0; 256];
    var swept:   i64      = 0;
    loop {
        let n_expired = table.soa_table_sweep_expired(timer_wheel, expired[..]);
        guard n_expired > 0 else { break; }
        let exp_n = min(n_expired, expired.len);
        for i in exp_n {
            reactor_cleanup_slot(wk, epfd, table, leftover_pool, expired[i], slot_pool, pipeline);
        }
        swept += exp_n;
        guard n_expired >= expired.len else { break; }
    }
    total_served = goose_core::add_sat_i64(total_served, swept);
}

// Reclaims one expired connection slot during emergency saturation via fast SoA sweep.
fn reactor_evict_stale_slot(
    wk:            ReactorWorkerContext&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    pipeline:      server::ServerPipelineConfig&,
    timer_wheel:   core::TickTimerWheel&,
    total_served:  i64&,
) -> i64 {
    var expired: i64[1] = [0];
    guard table.soa_table_sweep_expired(timer_wheel, expired[..]) > 0 else { return -1; }
    reactor_cleanup_slot(wk, epfd, table, leftover_pool, expired[0], slot_pool, pipeline);
    total_served = goose_core::add_sat_i64(total_served, 1);
    return alloc_reactor_conn_slot(slot_pool, table);
}

inline fn reactor_init_slot_record(
    wk:            ReactorWorkerContext&,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    client_fd:     i64,
    slot:          i64,
    timer_wheel:   core::TickTimerWheel&,
    timeout_sec:   u8 = 15,
) {
    net::reactor_reset_accel_slot(wk.accel, slot);
    reactor_free_slot_leftover(wk, table, leftover_pool, slot);
    reactor_free_slot_tls_ct(table, leftover_pool, slot);
    reactor_free_slot_tx_buf(wk, table, slot);
    reactor_release_slot_tls_hs(wk, table, slot);
    reactor_release_slot_tls_ep(wk, table, slot);
    reactor_release_slot_ws(wk, table, slot);
    server_internal::reset_soa_slot_fields(
        table, slot, client_fd, core::tick_timer_arm(timer_wheel, timeout_sec),
    );
    table.count = advance_high_water_mark(table.count, slot);
    guard slot >= 0 && slot < table.meta.len else { return; }
    table.meta[slot].conn_slot = server_internal::alloc_connection_slot(
        wk.conn_pool, client_fd, 0,
    );
}

// Lazily resolves and caches the peer IP for a connection slot in SoAConnTable.
inline fn reactor_resolve_slot_peer_ip(table: server::SoAConnTable&, slot: i64, conn: i64) -> const u8[:] {
    guard slot >= 0 && slot < table.peers.len else { return ""; }
    if !table.peers[slot].has_peer_ip {
        var resolved_ip: u8[..64] = [];
        net::tcp_get_peer_ip(conn, resolved_ip);
        table.soa_table_set_peer_ip(slot, resolved_ip[..]);
    }
    return table.soa_table_get_peer_ip(slot);
}

inline fn reactor_alloc_or_evict_slot(
    wk:            ReactorWorkerContext&,
    pipeline:      server::ServerPipelineConfig&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    total_served:  i64&,
) -> i64 {
    let slot = alloc_reactor_conn_slot(slot_pool, table);
    return if slot >= 0 {
        slot
    } else {
        reactor_evict_stale_slot(wk, epfd, table, leftover_pool, slot_pool, pipeline, timer_wheel, total_served)
    };
}

fn reactor_accept_plain_fd(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    client_fd:     i64,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    total_served:  i64&,
) {
    if server.tcp_user_timeout_ms > 0 {
        let _ = net::tcp_set_user_timeout(client_fd, server.tcp_user_timeout_ms);
    }
    let _ = net::tcp_set_nonblocking(client_fd, true);
    let slot = reactor_alloc_or_evict_slot(
        wk, server.pipeline, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served,
    );
    guard slot >= 0 else {
        net::tcp_close(client_fd);
        return;
    }
    reactor_init_slot_record(
        wk, table, leftover_pool, client_fd, slot, timer_wheel, resolve_reactor_header_sec(server),
    );
    if slot < table.peers.len {
        table.peers[slot].proxy_verified = !server.accept_proxy_protocol;
    }
    guard net::reactor_bind_slot_backend(wk.accel, slot, client_fd) else {
        reactor_cleanup_slot(wk, epfd, table, leftover_pool, slot, slot_pool, server.pipeline);
        total_served = goose_core::add_sat_i64(total_served, 1);
        return;
    }
    let now_ms = (core::monotonic_now().as_nanos() / 1000000) as i64;
    arm_slot_phase_deadline(table, slot, now_ms, server.read_header_timeout_ms);
}

// Drains non-blocking listener queue and accepts ready incoming connections into free slots.
fn reactor_drain_listener(
    wk:            ReactorWorkerContext&,
    server:        server::HttpServer&,
    listener_fd:   i64,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    timer_wheel:   core::TickTimerWheel&,
    total_served:  i64&,
) {
    loop {
        let client_fd = net::tcp_accept_nonblocking(listener_fd);
        if client_fd <= 0 { break; }
        reactor_accept_plain_fd(
            wk, server, client_fd, epfd, table, leftover_pool, slot_pool, timer_wheel, total_served,
        );
    }
}

inline fn reactor_emit_slot_goaway(
    wk:        ReactorWorkerContext&,
    server:    server::HttpServer&,
    table:     server::SoAConnTable&,
    slot:      i64,
    cork_wire: u8[>..]&,
) {
    guard slot >= 0 && slot < table.fds.len && table.fds[slot] > 0
        && slot < table.meta.len && table.meta[slot].is_h2 else { return; }
    let fd = table.fds[slot];
    let h2_idx = table.meta[slot].h2_slot as i64;
    guard h2_idx >= 0 && h2_idx < wk.state.h2_sessions.len else { return; }
    cork_wire.clear();
    server_internal::initiate_graceful_shutdown(wk.state.h2_sessions[h2_idx], cork_wire);
    guard cork_wire.len > 0 else { return; }
    let _ = reactor_send_slot_wire(wk, server, table, slot, fd, cork_wire[..]);
}

fn reactor_step_drain_gate(
    wk:                ReactorWorkerContext&,
    server:            server::HttpServer&,
    epfd:              i64,
    listener_fd:       i64,
    table:             server::SoAConnTable&,
    cork_wire:         u8[>..]&,
    draining:          bool&,
    drain_deadline_ns: u64&,
) -> bool {
    let _ = epfd;
    if !draining && server::should_stop(server) {
        draining = true;
        server.is_running = false;
        net::reactor_detach_listener(wk.accel, listener_fd);
        let limit = min(max(table.count, 0), table.fds.len);
        for s in limit {
            reactor_emit_slot_goaway(wk, server, table, s, cork_wire);
        }
        drain_deadline_ns = goose_core::add_sat_u64(core::monotonic_now().as_nanos(), server.shutdown_grace_ns);
    }
    guard draining else { return false; }
    return table.count <= 0 || core::monotonic_now().as_nanos() >= drain_deadline_ns;
}

// Cleans up all active connection slots when shutting down reactor loop.
fn reactor_cleanup_all(
    wk:            ReactorWorkerContext&,
    epfd:          i64,
    table:         server::SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     ReactorSlotPool&,
    pipeline:      server::ServerPipelineConfig&,
) {
    for s in table.fds.len {
        guard s < table.fds.len else { break; }
        if table.fds[s] > 0 {
            reactor_cleanup_slot(wk, epfd, table, leftover_pool, s, slot_pool, pipeline);
        }
    }
}

inline fn reactor_poll_sweep(
    wk:             ReactorWorkerContext&,
    server:         server::HttpServer&,
    epfd:           i64,
    table:          server::SoAConnTable&,
    leftover_pool:  slice_pool<u8>&,
    slot_pool:      ReactorSlotPool&,
    pipeline:       server::ServerPipelineConfig&,
    timer_wheel:    core::TickTimerWheel&,
    n:              i32,
    turn:           i64,
    last_sweep_sec: i64&,
    total_served:   i64&,
    cached_ns:      u64&,
    cached_sec:     i64&,
    enable_timer:   bool,
) {
    if n > 0 && (turn & 511) != 0 && cached_sec > 0 { return; }
    let now_mono = core::monotonic_now();
    cached_ns = now_mono.as_nanos();
    cached_sec = nanos_to_http_date_sec(cached_ns);
    let now_ms = (cached_ns / 1000000) as i64;
    if enable_timer {
        reactor_sweep_timeouts(
            wk, server, epfd, table, leftover_pool, slot_pool, pipeline, timer_wheel,
            cached_sec, now_ms, last_sweep_sec, total_served,
        );
    } else {
        sweep_slot_deadlines(
            wk, server, epfd, table, leftover_pool, slot_pool, pipeline, now_ms, total_served, false,
        );
    }
}

inline fn reset_reactor_worker(wk: ReactorWorkerContext&, enable_memo: bool) {
    let h2_used = min(max(wk.state.h2_high as i64, 0), wk.state.h2_in_use.len);
    for i in h2_used {
        wk.state.h2_in_use[i] = false;
    }
    wk.state.h2_free_len = 0;
    wk.state.h2_high = 0;
    wk.ws_pending_slots.clear();
    wk.ws_free.clear();
    let hs_used = min(max(wk.state.tls_hs_high as i64, 0), REACTOR_MAX_TLS_HANDSHAKES);
    for i in hs_used {
        release_reactor_tls_hs_slot(wk.state, i);
    }
    wk.state.tls_hs_free_len = 0;
    wk.state.tls_hs_high = 0;
    for i in wk.tls_ep_slots.len {
        if i < wk.tls_ep_slots.len && wk.tls_ep_slots[i].in_use {
            tls::tls_endpoint_close(wk.tls_ep_slots[i].ep);
            if i < wk.tls_ep_slots.len {
                wk.tls_ep_slots[i].in_use = false;
            }
        }
    }
    wk.tls_ep_free.clear();
    wk.state.ktls_probe_state = 0;
    wk.state.leftover_leased_bytes = 0;
    wk.state.leftover_leased_slots = 0;
    wk.state.leftover_pool_hwm = 0;
    server_internal::reset_connection_pool_inplace(wk.conn_pool);
    ensure_reactor_ingress_buf(wk.chunk);
    wk.chunk.len = 0;
    wk.wire_cork.clear();
    wk.tx_items.clear();
    wk.tx_free.clear();
    wk.h1_parse_cache = H1HeaderParseCache { enabled: enable_memo, .. };
}

inline fn reactor_prepare_loop(wk: ReactorWorkerContext&, server: server::HttpServer&, listener_fd: i64) -> bool {
    reset_reactor_worker(wk, server.enable_header_memoization);
    guard net::reactor_init_accel(wk.accel, server.accel_mode, listener_fd) else {
        return false;
    }
    server::init_run_state(server);
    return true;
}

inline fn resolve_reactor_slot_cap(server: const server::HttpServer&) -> i64 {
    return if server.max_connections > 0 {
        min(server.max_connections as i64, REACTOR_MAX_DYNAMIC_SLOTS)
    } else {
        REACTOR_MAX_DYNAMIC_SLOTS
    };
}

inline fn clamp_reactor_timeout_sec(ms: u64, fallback: u8) -> u8 {
    guard ms > 0 else { return fallback; }
    let sec = max(div_euclid(goose_core::add_sat_u64(ms, 999), 1000), 1);
    return min(sec, core::TICK_TIMER_MAX_DELTA) as u8;
}

inline fn resolve_reactor_idle_sec(server: const server::HttpServer&) -> u8 {
    return clamp_reactor_timeout_sec(server.idle_timeout_ms, 15);
}

inline fn resolve_reactor_header_sec(server: const server::HttpServer&) -> u8 {
    return clamp_reactor_timeout_sec(server.read_header_timeout_ms, 15);
}

inline fn resolve_slot_phase_timeout_sec(
    server: const server::HttpServer&,
    table:  const server::SoAConnTable&,
    slot:   i64,
) -> u8 {
    let is_hdr = (slot < table.meta.len && table.meta[slot].tls_hs != -1) ||
        (slot < table.meta.len && table.meta[slot].leftover_len > 0) ||
        (slot < table.meta.len && table.meta[slot].tls_ct_len > 0);
    return if is_hdr { resolve_reactor_header_sec(server) } else { resolve_reactor_idle_sec(server) };
}

inline fn reactor_sync_leftover_telemetry(wk: const ReactorWorkerContext&, server: server::HttpServer&) {
    guard !server.so_reuseport else { return; }
    server.pipeline.reactor_leftover_leased_bytes = wk.state.leftover_leased_bytes;
    server.pipeline.reactor_leftover_leased_slots = wk.state.leftover_leased_slots;
    server.pipeline.reactor_leftover_pool_hwm = wk.state.leftover_pool_hwm;
}

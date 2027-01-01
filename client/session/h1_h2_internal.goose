// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal pooled HTTP/1.1 and HTTP/2 hop dispatch, H2 request encoding, and H2 response frame loops.
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h2;
import http.request;
import http.response;
import http.headers;
import net.pool;
import net.proxy;
import net.http_connect;
import net.transport;
import fingerprint.types;
import fingerprint.profile;
import http2.framing;
import http2.hpack;
import wire.types;
import wire.pipeline;
import wire.h1;
import wire.h1_exchange;
import wire.hpack;
import wire.h2;
import client.client;
import .dns_dial_internal;
import .hop_context_internal;
import .hop_dispatch_internal;
import .stage_bricks_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

// =========================================================================
// client/session/h1_h2_internal.goose - Pooled H1/H2 Hop & Batch Mux Engine
// -------------------------------------------------------------------------
//
//   dispatch_pooled_h1_hop              dispatch_pooled_h2_hop
//     |                                   |  (hpack_idx < MAX_POOLED_HPACK_SLOTS)
//     +-> keep-alive/101/rx_buf=0         +-> encode_h2_headers_block
//           |                                   | (RFC 7541 size handshake)
//           v                                   v
//     pool.release / defer close          recv_h2_response_loop_with_state
//                                               |
//   execute_h2_batch -> H2MuxBatchState         +-> g_h2_mux_*[>..] sidecars
//     |                                         |   - local/peer max frame
//     +-> mux_drain_rx_frames                   |   - pending_conn_wu batch
//     |     +-> cont_stream_id lock (64 KiB)    |   - residual frame queue
//     |     +-> conn WU credited first          |     (5 MiB/slot, 32 MiB)
//     |     +-> GOAWAY -> Retryable             |
//     |     +-> discard HPACK on closed sid     +-> rx_accum > rx_buf.cap
//     +-> mux_queue_sending_bodies (<=65520 B)      -> demux to sidecar
//     +-> next_h2_stream_id -> 0x80000001
//
// Usage:
//   let ok = client_internal::ensure_h2_mux_slot(hpack_idx);
// =========================================================================

const MAX_H2_MUX_QUEUE_BYTES:      i64 = 33554432;
const MAX_H2_MUX_SLOT_QUEUE_BYTES: i64 = 5242880;

// RFC 9113 Section 6.5.2 & Section 6.9: Default HTTP/2 client flow-control window,
// maximum frame size, and batched WINDOW_UPDATE threshold when no custom profile overrides them.
const H2_DEFAULT_CLIENT_INITIAL_WINDOW_SIZE: u32 = 4194304;
const H2_DEFAULT_CLIENT_MAX_FRAME_SIZE:      u32 = 32768;
const H2_DEFAULT_CLIENT_CONN_WINDOW_UPDATE:  u32 = 15663105;
const H2_DEFAULT_CLIENT_CONN_WINDOW_TOTAL:   u32 = rfc::H2_DEFAULT_WINDOW_SIZE + H2_DEFAULT_CLIENT_CONN_WINDOW_UPDATE;
const H2_WU_BATCH_THRESHOLD_MAX:             u32 = 524288;
const H2_RECV_SCRATCH_BYTES:                 i64 = 32768;
const H2_MAX_GOAWAY_RETRY_ROUNDS:            i64 = 2;

struct H2MuxWinEntry {
    slot:  i16 = -1,
    sid:   u32 = 0,
    delta: i64 = 0,
}

struct H2MuxFrameEntry {
    slot: i16 = -1,
    sid:  u32 = 0,
    off:  i64 = 0,
    len:  i64 = 0,
}

struct H2MuxRawSlot {
    slot: i16 = -1,
    off:  i64 = 0,
    len:  i64 = 0,
}

var g_h2_mux_peer_max_frame:  u32[>..]             = [];
var g_h2_mux_local_max_frame: u32[>..]             = [];
var g_h2_mux_local_init_win:  u32[>..]             = [];
var g_h2_mux_local_conn_win:  u32[>..]             = [];
var g_h2_mux_pending_conn_wu: u32[>..]             = [];
var g_h2_mux_wins:            H2MuxWinEntry[>..]   = [];
var g_h2_mux_frames:          H2MuxFrameEntry[>..] = [];
var g_h2_mux_frame_bytes:     u8[>..]              = [];
var g_h2_mux_raw_slots:       H2MuxRawSlot[>..]    = [];
var g_h2_mux_raw_bytes:       u8[>..]              = [];

inline fn calc_h2_wu_threshold(window_size: u32) -> u32 {
    let half = window_size >> 1;
    if half == 0 { return 1; }
    return min(half, H2_WU_BATCH_THRESHOLD_MAX);
}

// Invariant(h2-mux-slot-cap): Sidecar vectors g_h2_mux_* grow lazily up to
// http2::MAX_POOLED_HPACK_SLOTS (4096) so slots 64+ stay tracked without silent bypass.
// Note: net/pool.goose currently caps acquire_hpack_slot_id at 64; bumping it unlocks all 4096.
fn ensure_h2_mux_slot(hpack_idx: i32) -> bool {
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS else {
        return false;
    }
    let idx = hpack_idx as i64;
    while g_h2_mux_peer_max_frame.len <= idx {
        g_h2_mux_peer_max_frame.push(rfc::H2_DEFAULT_MAX_FRAME_SIZE);
    }
    while g_h2_mux_local_max_frame.len <= idx {
        g_h2_mux_local_max_frame.push(H2_DEFAULT_CLIENT_MAX_FRAME_SIZE);
    }
    while g_h2_mux_local_init_win.len <= idx {
        g_h2_mux_local_init_win.push(H2_DEFAULT_CLIENT_INITIAL_WINDOW_SIZE);
    }
    while g_h2_mux_local_conn_win.len <= idx {
        g_h2_mux_local_conn_win.push(H2_DEFAULT_CLIENT_CONN_WINDOW_TOTAL);
    }
    while g_h2_mux_pending_conn_wu.len <= idx {
        g_h2_mux_pending_conn_wu.push(0);
    }
    return true;
}

inline fn get_h2_local_max_frame(hpack_idx: i32) -> u32 {
    if hpack_idx >= 0 && hpack_idx < g_h2_mux_local_max_frame.len {
        return g_h2_mux_local_max_frame[hpack_idx];
    }
    return H2_DEFAULT_CLIENT_MAX_FRAME_SIZE;
}

fn compact_h2_mux_wins() {
    var w_idx: i64 = 0;
    for i in g_h2_mux_wins.len {
        guard i < g_h2_mux_wins.len && w_idx <= i else { break; }
        let entry = g_h2_mux_wins[i];
        if entry.slot >= 0 && entry.delta > 0 {
            if w_idx != i {
                g_h2_mux_wins[w_idx] = entry;
            }
            w_idx += 1;
        }
    }
    if w_idx == 0 {
        g_h2_mux_wins.clear();
    } else if w_idx < g_h2_mux_wins.len {
        g_h2_mux_wins.resize(w_idx);
    }
}

fn h2_mux_highest_live_slot() -> i64 {
    var max_slot: i64 = -1;
    for &w in g_h2_mux_wins {
        if w.slot >= 0 && w.slot > max_slot { max_slot = w.slot; }
    }
    for &f in g_h2_mux_frames {
        if f.slot >= 0 && f.slot > max_slot { max_slot = f.slot; }
    }
    for &r in g_h2_mux_raw_slots {
        if r.slot >= 0 && r.len > 0 && r.slot > max_slot { max_slot = r.slot; }
    }
    return max_slot;
}

// Reclaims dead entries from g_h2_mux_* queues and shrinks trailing default per-slot vectors.
fn trim_h2_mux_sidecars() {
    compact_h2_mux_wins();
    mux_compact_frame_storage();
    mux_compact_raw_storage();
    let min_keep = h2_mux_highest_live_slot() + 1;
    var keep = max(
        max(g_h2_mux_peer_max_frame.len, g_h2_mux_local_max_frame.len),
        max(
            max(g_h2_mux_local_init_win.len, g_h2_mux_local_conn_win.len),
            g_h2_mux_pending_conn_wu.len,
        ),
    );
    while keep > min_keep {
        let i = keep - 1;
        guard i >= 0 else { break; }
        let def_peer = i >= g_h2_mux_peer_max_frame.len ||
            g_h2_mux_peer_max_frame[i] == rfc::H2_DEFAULT_MAX_FRAME_SIZE;
        let def_lmf = i >= g_h2_mux_local_max_frame.len ||
            g_h2_mux_local_max_frame[i] == H2_DEFAULT_CLIENT_MAX_FRAME_SIZE;
        let def_iw = i >= g_h2_mux_local_init_win.len ||
            g_h2_mux_local_init_win[i] == H2_DEFAULT_CLIENT_INITIAL_WINDOW_SIZE;
        let def_cw = i >= g_h2_mux_local_conn_win.len ||
            g_h2_mux_local_conn_win[i] == H2_DEFAULT_CLIENT_CONN_WINDOW_TOTAL;
        let def_wu = i >= g_h2_mux_pending_conn_wu.len || g_h2_mux_pending_conn_wu[i] == 0;
        if !(def_peer && def_lmf && def_iw && def_cw && def_wu) { break; }
        keep -= 1;
    }
    if keep == 0 {
        g_h2_mux_peer_max_frame.clear();
        g_h2_mux_local_max_frame.clear();
        g_h2_mux_local_init_win.clear();
        g_h2_mux_local_conn_win.clear();
        g_h2_mux_pending_conn_wu.clear();
        return;
    }
    if keep < g_h2_mux_peer_max_frame.len { g_h2_mux_peer_max_frame.resize(keep); }
    if keep < g_h2_mux_local_max_frame.len { g_h2_mux_local_max_frame.resize(keep); }
    if keep < g_h2_mux_local_init_win.len { g_h2_mux_local_init_win.resize(keep); }
    if keep < g_h2_mux_local_conn_win.len { g_h2_mux_local_conn_win.resize(keep); }
    if keep < g_h2_mux_pending_conn_wu.len { g_h2_mux_pending_conn_wu.resize(keep); }
}

// Invariant(h2-mux-queue-cap): Queued cross-stream frames live in g_h2_mux_frame_bytes under
// MAX_H2_MUX_QUEUE_BYTES (32 MiB global) and MAX_H2_MUX_SLOT_QUEUE_BYTES (5 MiB per slot).
// Compaction rebuilds dense slices and clears both vectors once active_cnt reaches 0.
fn mux_compact_frame_storage() {
    var active_cnt: i64 = 0;
    for &f in g_h2_mux_frames {
        if f.slot >= 0 && f.len > 0 { active_cnt += 1; }
    }
    if active_cnt == 0 {
        g_h2_mux_frames.clear();
        g_h2_mux_frame_bytes.clear();
        return;
    }
    var next_frames: H2MuxFrameEntry[>..] = [];
    var next_bytes:  u8[>..]              = [];
    for &f in g_h2_mux_frames {
        guard f.slot >= 0 && f.len > 0 else { continue; }
        let start = f.off;
        guard start >= 0 && start <= g_h2_mux_frame_bytes.len && f.len <= g_h2_mux_frame_bytes.len - start else {
            continue;
        }
        let end = start + f.len;
        guard end >= start && end <= g_h2_mux_frame_bytes.len else { continue; }
        let new_off = next_bytes.len;
        next_bytes.append(g_h2_mux_frame_bytes[start..end]);
        next_frames.push(H2MuxFrameEntry { slot: f.slot, sid: f.sid, off: new_off, len: f.len });
    }
    g_h2_mux_frames = copy(next_frames);
    g_h2_mux_frame_bytes = copy(next_bytes);
}

fn mux_slot_queued_bytes(hpack_idx: i32) -> i64 {
    let slot16 = hpack_idx as i16;
    var total: i64 = 0;
    for &f in g_h2_mux_frames {
        if f.slot == slot16 && f.len > 0 {
            total = if total <= goose_core::I64_MAX - f.len { total + f.len } else { goose_core::I64_MAX };
        }
    }
    return total;
}

fn mux_reset_slot(hpack_idx: i32) {
    guard ensure_h2_mux_slot(hpack_idx) else { return; }
    guard hpack_idx >= 0 &&
        hpack_idx < g_h2_mux_peer_max_frame.len &&
        hpack_idx < g_h2_mux_local_max_frame.len &&
        hpack_idx < g_h2_mux_local_init_win.len &&
        hpack_idx < g_h2_mux_local_conn_win.len &&
        hpack_idx < g_h2_mux_pending_conn_wu.len else {
        return;
    }
    g_h2_mux_peer_max_frame[hpack_idx] = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    g_h2_mux_local_max_frame[hpack_idx] = H2_DEFAULT_CLIENT_MAX_FRAME_SIZE;
    g_h2_mux_local_init_win[hpack_idx] = H2_DEFAULT_CLIENT_INITIAL_WINDOW_SIZE;
    g_h2_mux_local_conn_win[hpack_idx] = rfc::H2_DEFAULT_WINDOW_SIZE + H2_DEFAULT_CLIENT_CONN_WINDOW_UPDATE;
    g_h2_mux_pending_conn_wu[hpack_idx] = 0;
    let slot16 = hpack_idx as i16;
    for &w in g_h2_mux_wins {
        if w.slot == slot16 {
            w.slot = -1;
            w.sid = 0;
            w.delta = 0;
        }
    }
    compact_h2_mux_wins();
    var any_frame_left = false;
    var freed_any = false;
    for &f in g_h2_mux_frames {
        if f.slot == slot16 {
            if f.len > 0 {
                freed_any = true;
            }
            f.slot = -1;
            f.sid = 0;
            f.len = 0;
        } else if f.slot >= 0 {
            any_frame_left = true;
        }
    }
    if !any_frame_left {
        g_h2_mux_frames.clear();
        g_h2_mux_frame_bytes.clear();
    } else if freed_any {
        mux_compact_frame_storage();
    }
    var any_raw_left = false;
    for &r in g_h2_mux_raw_slots {
        if r.slot == slot16 {
            r.slot = -1;
            r.off = 0;
            r.len = 0;
        } else if r.slot >= 0 && r.len > 0 {
            any_raw_left = true;
        }
    }
    if !any_raw_left {
        g_h2_mux_raw_slots.clear();
        g_h2_mux_raw_bytes.clear();
    }
}

fn mux_compact_raw_storage() {
    var active_cnt: i64 = 0;
    for &r in g_h2_mux_raw_slots {
        if r.slot >= 0 && r.len > 0 { active_cnt += 1; }
    }
    if active_cnt == 0 {
        g_h2_mux_raw_slots.clear();
        g_h2_mux_raw_bytes.clear();
        return;
    }
    var next_slots: H2MuxRawSlot[>..] = [];
    var next_bytes: u8[>..]           = [];
    for &r in g_h2_mux_raw_slots {
        guard r.slot >= 0 && r.len > 0 else { continue; }
        let start = r.off;
        guard start >= 0 && start <= g_h2_mux_raw_bytes.len && r.len <= g_h2_mux_raw_bytes.len - start else {
            continue;
        }
        let end = start + r.len;
        guard end >= start && end <= g_h2_mux_raw_bytes.len else { continue; }
        let new_off = next_bytes.len;
        next_bytes.append(g_h2_mux_raw_bytes[start..end]);
        next_slots.push(H2MuxRawSlot { slot: r.slot, off: new_off, len: r.len });
    }
    g_h2_mux_raw_slots = copy(next_slots);
    g_h2_mux_raw_bytes = copy(next_bytes);
}

fn mux_clear_raw_if_empty() {
    for &r in g_h2_mux_raw_slots {
        if r.slot >= 0 && r.len > 0 { return; }
    }
    g_h2_mux_raw_slots.clear();
    g_h2_mux_raw_bytes.clear();
}

fn mux_extract_raw_slot_prefix(slot16: i16, out_prefix: u8[>..]&) -> bool {
    for &r in g_h2_mux_raw_slots {
        guard r.slot == slot16 && r.len > 0 else { continue; }
        let start = r.off;
        guard start >= 0 && start <= g_h2_mux_raw_bytes.len && r.len <= g_h2_mux_raw_bytes.len - start else {
            return false;
        }
        let r_end = start + r.len;
        guard r_end >= start && r_end <= g_h2_mux_raw_bytes.len else { return false; }
        out_prefix.append(g_h2_mux_raw_bytes[start..r_end]);
        r.slot = -1;
        r.off = 0;
        r.len = 0;
        return true;
    }
    return true;
}

fn mux_try_append_raw_tail(slot16: i16, data: const u8[:]) -> bool, bool {
    for &r in g_h2_mux_raw_slots {
        guard r.slot == slot16 && r.len > 0 else { continue; }
        guard data.len >= 0 && r.len <= MAX_H2_MUX_SLOT_QUEUE_BYTES - data.len else {
            return true, false;
        }
        guard r.off >= 0 && r.off <= g_h2_mux_raw_bytes.len && r.len <= g_h2_mux_raw_bytes.len - r.off else {
            return true, false;
        }
        let r_end = r.off + r.len;
        if r_end == g_h2_mux_raw_bytes.len &&
            g_h2_mux_raw_bytes.len <= MAX_H2_MUX_QUEUE_BYTES &&
            data.len <= MAX_H2_MUX_QUEUE_BYTES - g_h2_mux_raw_bytes.len {
            g_h2_mux_raw_bytes.append(data);
            r.len += data.len;
            return true, true;
        }
        return false, true;
    }
    return false, true;
}

fn mux_raw_rx_append(hpack_idx: i32, data: const u8[:]) -> bool {
    guard data.len > 0 else { return true; }
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS else { return false; }
    let slot16 = hpack_idx as i16;
    if g_h2_mux_raw_bytes.len > MAX_H2_MUX_SLOT_QUEUE_BYTES {
        mux_compact_raw_storage();
    }
    let handled, ok_tail = mux_try_append_raw_tail(slot16, data);
    if handled { return ok_tail; }
    var prefix: u8[>..] = [];
    guard mux_extract_raw_slot_prefix(slot16, prefix) else { return false; }
    let need = goose_core::add_sat_i64(prefix.len, data.len);
    guard need <= MAX_H2_MUX_SLOT_QUEUE_BYTES else { return false; }
    if goose_core::add_sat_i64(g_h2_mux_raw_bytes.len, need) > MAX_H2_MUX_QUEUE_BYTES {
        mux_compact_raw_storage();
    }
    guard goose_core::add_sat_i64(g_h2_mux_raw_bytes.len, need) <= MAX_H2_MUX_QUEUE_BYTES else { return false; }
    let new_off = g_h2_mux_raw_bytes.len;
    g_h2_mux_raw_bytes.append(prefix[..]);
    g_h2_mux_raw_bytes.append(data);
    g_h2_mux_raw_slots.push(H2MuxRawSlot { slot: slot16, off: new_off, len: need });
    return true;
}

fn mux_try_pop_raw_slot_frame<B>(
    hpack_idx: i32,
    r:         H2MuxRawSlot&,
    out_hdr:   http2::FrameHeader&,
    out_pay:   B&,
) -> bool, bool {
    let start = r.off;
    guard start >= 0 && r.len > 0 && start <= g_h2_mux_raw_bytes.len && r.len <= g_h2_mux_raw_bytes.len - start else {
        return false, false;
    }
    let end = start + r.len;
    guard end >= start && end <= g_h2_mux_raw_bytes.len else { return false, false; }
    guard r.len >= rfc::H2_FRAME_HEADER_LEN else { return false, true; }
    let eff_max = min(get_h2_local_max_frame(hpack_idx), out_pay.cap as u32);
    let hdr, h_err = http2::parse_frame_header(g_h2_mux_raw_bytes[start..end], eff_max);
    guard h_err == rfc::H2_ERR_NO_ERROR else { return false, false; }
    let total = rfc::H2_FRAME_HEADER_LEN + (hdr.length as i64);
    guard total >= rfc::H2_FRAME_HEADER_LEN && total <= r.len else { return false, true; }
    let pay_start = start + rfc::H2_FRAME_HEADER_LEN;
    let pay_end = start + total;
    guard pay_start >= start && pay_end >= pay_start && pay_end <= end else {
        return false, false;
    }
    guard out_pay.try_set(g_h2_mux_raw_bytes[pay_start..pay_end]) else { return false, false; }
    out_hdr = hdr;
    r.off = pay_end;
    r.len -= total;
    if r.len <= 0 {
        r.slot = -1;
        r.off = 0;
        r.len = 0;
    }
    return true, true;
}

fn mux_raw_rx_pop_frame<B>(
    hpack_idx: i32,
    out_hdr:   http2::FrameHeader&,
    out_pay:   B&,
) -> bool, bool {
    guard hpack_idx >= 0 && (hpack_idx as i64) < http2::MAX_POOLED_HPACK_SLOTS else { return false, true; }
    let slot16 = hpack_idx as i16;
    var did_pop = false;
    var ok_slot = true;
    for &r in g_h2_mux_raw_slots {
        guard r.slot == slot16 && r.len > 0 else { continue; }
        did_pop, ok_slot = mux_try_pop_raw_slot_frame(hpack_idx, r, out_hdr, out_pay);
        break;
    }
    if did_pop {
        mux_clear_raw_if_empty();
    }
    return did_pop, ok_slot;
}

fn mux_raw_rx_take_all<B>(hpack_idx: i32, dst: B&) -> bool {
    guard hpack_idx >= 0 && (hpack_idx as i64) < http2::MAX_POOLED_HPACK_SLOTS else { return true; }
    let slot16 = hpack_idx as i16;
    for &r in g_h2_mux_raw_slots {
        guard r.slot == slot16 && r.len > 0 else { continue; }
        let start = r.off;
        guard start >= 0 && start <= g_h2_mux_raw_bytes.len && r.len <= g_h2_mux_raw_bytes.len - start else {
            return false;
        }
        let end = start + r.len;
        guard end >= start && end <= g_h2_mux_raw_bytes.len else { return false; }
        guard dst.try_append(g_h2_mux_raw_bytes[start..end]) else { return false; }
        r.slot = -1;
        r.off = 0;
        r.len = 0;
    }
    mux_clear_raw_if_empty();
    return true;
}

fn mux_cleanup_frames_after_pop() {
    var any_left = false;
    for &f in g_h2_mux_frames {
        if f.slot >= 0 {
            any_left = true;
            break;
        }
    }
    if !any_left {
        g_h2_mux_frames.clear();
        g_h2_mux_frame_bytes.clear();
    } else if g_h2_mux_frame_bytes.len > MAX_H2_MUX_SLOT_QUEUE_BYTES {
        mux_compact_frame_storage();
    }
}

fn mux_pop_single_frame_entry<B>(
    hpack_idx: i32,
    f:         H2MuxFrameEntry&,
    out_hdr:   http2::FrameHeader&,
    out_pay:   B&,
) -> bool {
    let start = f.off;
    let flen = f.len;
    let pay_start = goose_core::add_sat_i64(start, rfc::H2_FRAME_HEADER_LEN);
    let pay_end = goose_core::add_sat_i64(start, flen);
    guard start >= 0 && flen >= rfc::H2_FRAME_HEADER_LEN &&
        pay_start >= start && pay_end >= pay_start &&
        pay_end <= g_h2_mux_frame_bytes.len else {
        return false;
    }
    let eff_max = min(get_h2_local_max_frame(hpack_idx), out_pay.cap as u32);
    let hdr, h_err = http2::parse_frame_header(g_h2_mux_frame_bytes[start..pay_start], eff_max);
    guard h_err == rfc::H2_ERR_NO_ERROR &&
        out_pay.try_set(g_h2_mux_frame_bytes[pay_start..pay_end]) else {
        return false;
    }
    out_hdr = hdr;
    f.slot = -1;
    f.sid = 0;
    f.len = 0;
    return true;
}

fn mux_pop_next_frame_for_stream<B>(
    hpack_idx: i32,
    stream_id: u32,
    out_hdr:   http2::FrameHeader&,
    out_pay:   B&,
) -> bool, bool {
    guard hpack_idx >= 0 && (hpack_idx as i64) < http2::MAX_POOLED_HPACK_SLOTS && stream_id > 0 else {
        return false, true;
    }
    let slot16 = hpack_idx as i16;
    var found = false;
    var ok_pop = true;
    for &f in g_h2_mux_frames {
        guard f.slot == slot16 && f.sid == stream_id else { continue; }
        ok_pop = mux_pop_single_frame_entry(hpack_idx, f, out_hdr, out_pay);
        found = ok_pop;
        break;
    }
    if found {
        mux_cleanup_frames_after_pop();
    }
    return found, ok_pop;
}

// Defense(h2-mux-win-cap): Bounds retained per-slot WINDOW_UPDATE entries so a peer cycling
// stream IDs cannot grow g_h2_mux_wins without bound while existing entries still update in place.
const H2_MUX_MAX_WIN_ENTRIES_PER_SLOT: i64 = 1024;

fn mux_add_stream_window(hpack_idx: i32, stream_id: u32, delta: i64) {
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS && stream_id > 0 && delta > 0 else {
        return;
    }
    let slot16 = hpack_idx as i16;
    var slot_entries: i64 = 0;
    for &w in g_h2_mux_wins {
        if w.slot == slot16 {
            if w.sid == stream_id {
                w.delta = if w.delta <= goose_core::I64_MAX - delta { w.delta + delta } else { goose_core::I64_MAX };
                return;
            }
            slot_entries += 1;
        }
    }
    guard slot_entries < H2_MUX_MAX_WIN_ENTRIES_PER_SLOT else { return; }
    g_h2_mux_wins.push(H2MuxWinEntry { slot: slot16, sid: stream_id, delta: delta });
}

fn mux_take_stream_window(hpack_idx: i32, stream_id: u32) -> i64 {
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS && stream_id > 0 else { return 0; }
    let slot16 = hpack_idx as i16;
    for &w in g_h2_mux_wins {
        if w.slot == slot16 && w.sid == stream_id {
            let d = w.delta;
            w.delta = 0;
            return d;
        }
    }
    return 0;
}

fn mux_queue_other_stream_frame(
    hpack_idx: i32,
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
) -> bool {
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS && hdr.stream_id > 0 else {
        return false;
    }
    let frame_len = goose_core::add_sat_i64(9, payload.len);
    guard goose_core::add_sat_i64(mux_slot_queued_bytes(hpack_idx), frame_len) <= MAX_H2_MUX_SLOT_QUEUE_BYTES else {
        return false;
    }
    if goose_core::add_sat_i64(g_h2_mux_frame_bytes.len, frame_len) > MAX_H2_MUX_QUEUE_BYTES {
        mux_compact_frame_storage();
    }
    let total_need = goose_core::add_sat_i64(g_h2_mux_frame_bytes.len, frame_len);
    guard total_need <= MAX_H2_MUX_QUEUE_BYTES else { return false; }
    let off = g_h2_mux_frame_bytes.len;
    let wf = wire::WireFrameHeader {
        length:     hdr.length,
        frame_type: hdr.frame_type,
        flags:      hdr.flags,
        stream_id:  hdr.stream_id,
    };
    var fh: u8[..9] = [];
    guard wire::encode_frame_header(wf, fh) else { return false; }
    g_h2_mux_frame_bytes.append(fh[..]);
    g_h2_mux_frame_bytes.append(payload);
    g_h2_mux_frames.push(H2MuxFrameEntry {
        slot: hpack_idx as i16,
        sid:  hdr.stream_id,
        off:  off,
        len:  9 + payload.len,
    });
    return true;
}

fn mux_pop_frames_for_stream<B>(hpack_idx: i32, stream_id: u32, dst: B&) -> bool {
    guard hpack_idx >= 0 && (hpack_idx as i64) < http2::MAX_POOLED_HPACK_SLOTS && stream_id > 0 else { return true; }
    let slot16 = hpack_idx as i16;
    var any_left = false;
    for &f in g_h2_mux_frames {
        guard f.slot >= 0 else { continue; }
        if f.slot == slot16 && f.sid == stream_id {
            let start = f.off;
            let flen = f.len;
            if start >= 0 && flen > 0 && start <= g_h2_mux_frame_bytes.len && flen <= g_h2_mux_frame_bytes.len - start {
                let end = start + flen;
                guard end >= start && end <= g_h2_mux_frame_bytes.len else { return false; }
                guard dst.try_append(g_h2_mux_frame_bytes[start..end]) else { return false; }
            }
            f.slot = -1;
            f.sid = 0;
            f.len = 0;
        } else {
            any_left = true;
        }
    }
    if !any_left {
        g_h2_mux_frames.clear();
        g_h2_mux_frame_bytes.clear();
    } else if g_h2_mux_frame_bytes.len > MAX_H2_MUX_SLOT_QUEUE_BYTES {
        mux_compact_frame_storage();
    }
    return true;
}

fn send_all_deadline(trans: net::Transport&, buf: const u8[:], deadline_ns: i64) -> bool {
    let buf_n = buf.len;
    var sent_total: i64 = 0;
    while sent_total < buf_n {
        if deadline_ns > 0 && core::sim_now_ns() >= deadline_ns {
            return false;
        }
        let sent = trans.send(buf[sent_total..]);
        guard sent > 0 else { return false; }
        sent_total += sent;
    }
    return true;
}

fn record_session_transport_meta(
    session: client::Session&,
    conn:    const net::PooledConnection&,
) {
    let _ = session.last_remote_ip.try_set(conn.resolved_ip[..]);
    let is_tls = match conn.transport { Tls _ => true, TlsBackend _ => true, _ => false };
    session.last_tls_used = is_tls;
    let alpn: const u8[:] = if conn.protocol == net::NegotiatedProtocol.Http2 {
        "h2"
    } else if is_tls {
        "http/1.1"
    } else {
        ""
    };
    let _ = session.last_tls_alpn.try_set(alpn);
}

fn execute_http10_exchange_spill(
    conn:           net::PooledConnection&,
    curr_method:    const u8[:],
    headers:        const http::HeaderMap&,
    body:           const u8[:],
    url_val:        const url::Url&,
    resp:           http::Response&,
    arena:          http::OverflowArena&,
    eff_timeout:    u32,
    write_tmo_ms:   i64,
    max_body_bytes: u64,
) -> bool, bool {
    http::reset_response(resp);
    http::reset_overflow_arena(arena);
    var req_target: u8[..2048] = [];
    guard format_h2_request_target_path(url_val, req_target) else { return false, false; }
    var host_buf: u8[..300] = [];
    url::format_outgoing_host(url_val, host_buf);

    var req_wire: u8[..65536] = [];
    guard wire::encode_h1_request(
        curr_method, req_target[..], host_buf[..], headers, body,
        wire::H1HeaderFilterMode.PreserveAll, req_wire, "HTTP/1.0",
    ) else {
        return false, false;
    }
    let wr_deadline = if write_tmo_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(write_tmo_ms, 1000000))
    } else {
        0
    };
    guard send_all_deadline(conn.transport, req_wire[..], wr_deadline) else { return false, false; }

    var hdr_buf: u8[>..] = [];
    if conn.rx_buf.len > 0 {
        hdr_buf.append(conn.rx_buf[..]);
        conn.rx_buf.clear();
    }
    let hdr_end_idx, ok_hdr = wing::read_response_headers_into(conn, hdr_buf, eff_timeout);
    guard ok_hdr && hdr_end_idx >= 0 && hdr_end_idx <= hdr_buf.len else { return false, false; }
    guard wing::parse_response_headers_spill(hdr_buf[..hdr_end_idx], resp, arena) else { return false, false; }
    let leftover_start = hdr_end_idx + 4;
    guard leftover_start >= 0 && leftover_start <= hdr_buf.len else { return false, false; }
    let leftover = hdr_buf[leftover_start..hdr_buf.len];

    var hop_req = http::Request { method: [], .. };
    let _ = hop_req.method.try_set(curr_method);
    http::copy_headers(headers, hop_req.headers);
    let ok_b, _ = wing::pump_response_body_spill(
        conn, hop_req, resp, leftover, eff_timeout, max_body_bytes, arena,
    );
    return ok_b, false;
}

// Defense(pool-poisoning): Returns an HTTP/1.x socket to the pool only when keep_alive holds,
// http1_0 is off, the response is HTTP/1.x and not 101 Switching Protocols, rx_buf is empty, and
// source_exhausted is false. Otherwise defer closes the socket so leftover bytes cannot bleed.
fn dispatch_pooled_h1_hop(
    session:     client::Session&,
    conn_id:     i32,
    curr_method: const u8[:],
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    is_https:    bool,
    origin_buf:  const u8[:],
    curr_path:   const u8[:],
    now_sec:     i64,
    now_ns:      i64,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
) -> bool {
    let c_idx: i64 = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }

    var released = false;
    defer if !released { session.pool.close_pooled_connection(conn_id); };
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    record_session_transport_meta(session, session.pool.conns[c_idx]);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }

    let eff_timeout = calc_effective_timeout_ms(session.timeout_ms, ctx.timeout_ms);
    let max_body_bytes: u64 = if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else {
        wing::DEFAULT_MAX_RESPONSE_BODY_BYTES
    };
    let send_t0 = core::sim_now_ns();
    var ok_ex = false;
    var keep_alive = false;
    if session.http1_0 {
        guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
        ok_ex, keep_alive = execute_http10_exchange_spill(
            session.pool.conns[c_idx], curr_method, ctx.headers, ctx.body[..],
            current_url, resp, out_arena, eff_timeout, session.write_timeout_ms, max_body_bytes,
        );
    } else {
        var hop_req = http::Request { .. };
        let _ = hop_req.method.try_set(curr_method);
        http::copy_headers(ctx.headers, hop_req.headers);
        hop_req.body_prechunked = ctx.body_prechunked;
        hop_req.body.append(ctx.body[..]);
        guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
        ok_ex, keep_alive = wing::execute_h1_exchange_spill(
            session.pool.conns[c_idx], hop_req, current_url, resp, out_arena, eff_timeout, max_body_bytes,
        );
    }
    ctx.timings.wait_us = goose_core::add_sat_i64(
        ctx.timings.wait_us,
        div_euclid(goose_core::sub_sat_i64(core::sim_now_ns(), send_t0), 1000),
    );
    guard ok_ex else { return false; }

    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let h1_conn .= session.pool.conns[c_idx];
    let can_pool_h1 = keep_alive
        && !session.http1_0
        && resp.is_http1()
        && resp.status_code != rfc::STATUS_SWITCHING_PROTOCOLS
        && h1_conn.rx_buf.len == 0
        && !h1_conn.source_exhausted;
    resp.effective_url = copy(current_url.href);
    http::copy_headers(ctx.headers, resp.sent_headers);
    if can_pool_h1 {
        session.pool.release_connection(conn_id, now_ns);
        released = true;
    }
    return true;
}

// H2RecvStatus reports the per-frame result of the single-request HTTP/2 response
// receive state machine in `client/session/h1_h2_internal.goose`.
enum H2RecvStatus {
    // Frame was valid and non-terminal; continue reading frames for this stream.
    Continue,
    // Response completed (normally `END_STREAM` with Content-Length verified; HEAD, empty-body,
    // and extended CONNECT responses can also finish without `END_STREAM` and mark the
    // connection for retirement, so do not assume reuse from `Complete` alone).
    Complete,
    // Protocol, HPACK, flow-control, or framing error; abort this stream/exchange.
    Error,
    // `Content-Length` or received body bytes exceeded `state.max_body_bytes`.
    BodyTooLarge,
}

struct H2RecvState {
    got_hdrs:             bool               = false,
    saw_goaway:           bool               = false,
    retire_conn:          bool               = false,
    resp_complete:        bool               = false,
    await_cont:           bool               = false,
    defer_window_updates: bool               = false,
    body_limit_exceeded:  bool               = false,
    is_extended_connect:  bool               = false,
    interim_count:        i32                = 0,
    hpack_idx:            i32                = -1,
    peer_stream_wu_inc:   i64                = 0,
    pending_conn_wu:      u32                = 0,
    pending_stream_wu:    u32                = 0,
    max_body_bytes:       u64                = wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
    cont_hdr:             http2::FrameHeader = http2::FrameHeader { .. },
    cont_buf:             u8[..65536]        = [],
}

fn build_h2_request_pseudo_headers(
    curr_method: const u8[:],
    current_url: const url::Url&,
    is_https:    bool,
    headers:     const http::HeaderMap&,
) -> http2::PseudoHeaders, bool {
    var pseudo = http2::PseudoHeaders { .. };
    var auth_buf: u8[..300] = [];
    url::format_outgoing_host(current_url, auth_buf);
    let auth_str = auth_buf[..];
    let proto_hdr = http::find_header(headers, ":protocol");
    if curr_method.eq_ascii_fold("CONNECT") && proto_hdr.len == 0 {
        pseudo.has_method = true;
        pseudo.has_authority = true;
        let ok_c = pseudo.method.try_set("CONNECT") && pseudo.authority.try_set(auth_str);
        return pseudo, ok_c;
    }
    let scheme_str: const u8[:] = if is_https { "https" } else { "http" };
    var path_buf: u8[..2048] = [];
    guard format_h2_request_target_path(current_url, path_buf) else { return pseudo, false; }

    pseudo.has_method = true;
    pseudo.has_scheme = true;
    pseudo.has_authority = true;
    pseudo.has_path = true;
    guard pseudo.method.try_set(curr_method) &&
        pseudo.scheme.try_set(scheme_str) &&
        pseudo.authority.try_set(auth_str) &&
        pseudo.path.try_set(path_buf[..]) else {
        return pseudo, false;
    }
    if proto_hdr.len > 0 {
        pseudo.has_protocol = true;
        guard pseudo.protocol.try_set(proto_hdr) else { return pseudo, false; }
    }
    return pseudo, true;
}

fn encode_hpack_table_size_update<B>(new_size: u64, out: B&) -> bool {
    if new_size < 31 {
        return out.try_push((0x20 | new_size) as u8);
    }
    guard out.try_push(0x3F) else { return false; }
    var rem = new_size - 31;
    while rem >= 128 {
        guard out.try_push(((rem & 0x7F) | 0x80) as u8) else { return false; }
        rem = rem >> 7;
    }
    return out.try_push(rem as u8);
}

// Invariant(hpack-size-handshake): When SETTINGS_HEADER_TABLE_SIZE shrinks below
// current_max_size, the next HEADERS block emits pending_min_table_size first (if lower) and then
// current_max_size before clearing pending_size_update_req (RFC 7541 Section 4.2).
fn emit_pending_hpack_table_updates<B>(enc_dt: http2::DynamicTable&, out: B&) -> bool {
    guard enc_dt.pending_size_update_req else { return true; }
    if enc_dt.pending_min_table_size < enc_dt.current_max_size {
        guard encode_hpack_table_size_update(enc_dt.pending_min_table_size, out) else { return false; }
    }
    guard encode_hpack_table_size_update(enc_dt.current_max_size, out) else { return false; }
    enc_dt.pending_size_update_req = false;
    enc_dt.pending_min_table_size = enc_dt.current_max_size;
    return true;
}

fn encode_hpack_custom_pseudo_order<B>(
    enc_dt:       http2::DynamicTable&,
    pseudo:       const http2::PseudoHeaders&,
    headers:      const http::HeaderMap&,
    pseudo_order: const u8[:],
    out:          B&,
) -> bool {
    // Defense(h2-pseudo-validate): Enforce RFC 9113 Section 8.3.1 / RFC 8441 Section 4
    // validation on custom pseudo_header_order presets matching wire::encode_hpack_pseudo_fields.
    guard wire::is_valid_h2_request_pseudo_fields(pseudo) else { return false; }
    let inc = http2::HpackIndexing.Incremental;
    for ch in pseudo_order {
        if ch == 'm' && pseudo.has_method {
            guard http2::encode_hpack_field(enc_dt, out, ":method", pseudo.method[..], inc, true) else {
                return false;
            }
        } else if ch == 's' && pseudo.has_scheme {
            guard http2::encode_hpack_field(enc_dt, out, ":scheme", pseudo.scheme[..], inc, true) else {
                return false;
            }
        } else if ch == 'a' && pseudo.has_authority {
            guard http2::encode_hpack_field(enc_dt, out, ":authority", pseudo.authority[..], inc, true) else {
                return false;
            }
        } else if ch == 'p' && pseudo.has_path {
            guard http2::encode_hpack_field(enc_dt, out, ":path", pseudo.path[..], inc, true) else {
                return false;
            }
        }
    }
    if pseudo.has_protocol {
        guard http2::encode_hpack_field(enc_dt, out, ":protocol", pseudo.protocol[..], inc, true) else {
            return false;
        }
    }
    var lower_name: u8[>..] = [];
    for &e in headers.entries {
        guard wire::encode_single_hpack_map_entry(
            enc_dt, headers, e, wire::WireHeaderSectionKind.Request, lower_name, out, true,
        ) else {
            return false;
        }
    }
    return true;
}

fn encode_h2_preface_shaping<B>(
    h2_cfg: const fingerprint::H2WireConfig&,
    out:    B&,
) -> bool {
    guard out.try_append(rfc::H2_CLIENT_PREFACE) else { return false; }
    var settings: wire::WireSetting[..16] = [];
    for &s in h2_cfg.settings {
        guard settings.try_push(wire::WireSetting { id: s.id, val: s.val }) else { break; }
    }
    let use_defaults = settings.len == 0;
    if use_defaults {
        let _ = settings.try_push(wire::WireSetting { id: rfc::H2_SETTING_ENABLE_PUSH, val: 0 });
        let _ = settings.try_push(wire::WireSetting {
            id:  rfc::H2_SETTING_INITIAL_WINDOW_SIZE,
            val: H2_DEFAULT_CLIENT_INITIAL_WINDOW_SIZE,
        });
        let _ = settings.try_push(wire::WireSetting {
            id:  rfc::H2_SETTING_MAX_FRAME_SIZE,
            val: H2_DEFAULT_CLIENT_MAX_FRAME_SIZE,
        });
    }
    guard wire::encode_settings_frame(settings[..], out) else { return false; }
    let conn_wu: u32 = if h2_cfg.window_update > 0 {
        h2_cfg.window_update
    } else if use_defaults {
        H2_DEFAULT_CLIENT_CONN_WINDOW_UPDATE
    } else {
        0
    };
    if conn_wu > 0 {
        guard wire::encode_window_update_frame(0, conn_wu, out) else { return false; }
    }
    for &pf in h2_cfg.priority_frames {
        let hdr = wire::WireFrameHeader {
            length:     5,
            frame_type: rfc::H2_FRAME_PRIORITY,
            flags:      rfc::H2_FLAG_NONE,
            stream_id:  pf.stream_id,
        };
        guard wire::encode_frame_header(hdr, out) else { return false; }
        let excl: u32 = if pf.exclusive != 0 { 0x80000000 } else { 0 };
        var prio_bytes: u8[..5] = [];
        prio_bytes.append_u32_be(excl | (pf.dep_stream_id & 0x7FFFFFFF));
        let w_u8 = (max(1, min(pf.weight as i64, 256)) - 1) as u8;
        guard prio_bytes.try_push(w_u8) && out.try_append(prio_bytes[..]) else { return false; }
    }
    return true;
}

fn encode_h2_headers_block<B>(
    curr_method:    const u8[:],
    current_url:    const url::Url&,
    is_https:       bool,
    headers:        const http::HeaderMap&,
    enc_dt:         http2::DynamicTable&,
    stream_id:      u32,
    end_stream:     bool,
    send_preface:   bool,
    out:            B&,
    max_frame_size: u32                       = rfc::H2_DEFAULT_MAX_FRAME_SIZE,
    h2_shaping:     fingerprint::H2WireConfig = fingerprint::H2WireConfig { .. },
) -> bool {
    let pseudo, ok_pseudo = build_h2_request_pseudo_headers(curr_method, current_url, is_https, headers);
    guard ok_pseudo else { return false; }

    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    };

    if send_preface {
        guard encode_h2_preface_shaping(h2_shaping, out) else { return false; }
    }
    var hpack_buf: u8[..65536] = [];
    guard emit_pending_hpack_table_updates(enc_dt, hpack_buf) else { return false; }
    if h2_shaping.pseudo_header_order.len > 0 {
        guard encode_hpack_custom_pseudo_order(
            enc_dt, pseudo, headers, h2_shaping.pseudo_header_order[..], hpack_buf,
        ) else {
            return false;
        }
    } else {
        guard wire::encode_hpack_from_map(enc_dt, pseudo, headers, hpack_buf, true) else { return false; }
    }
    let eff_max_f = min(max(max_frame_size, rfc::H2_DEFAULT_MAX_FRAME_SIZE), rfc::H2_MAX_FRAME_SIZE_LIMIT);
    guard wire::emit_h2_headers_chunks(stream_id, hpack_buf[..], end_stream, out, eff_max_f) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn apply_h2_local_header_table_setting(hpack_dec: http2::DynamicTable&, val: u32) {
    let allowed = min(val as u64, http2::HPACK_MAX_ARENA_BYTES);
    hpack_dec.max_allowed_size = allowed;
    if allowed < hpack_dec.current_max_size {
        let _ = http2::update_dynamic_table_max_size(hpack_dec, allowed);
        hpack_dec.pending_min_table_size = min(hpack_dec.pending_min_table_size, allowed);
        hpack_dec.pending_size_update_req = true;
    }
}

inline fn mark_client_h2_preface_sent(
    conn:      net::PooledConnection&,
    hpack_idx: i32,
    h2_cfg:    const fingerprint::H2WireConfig&,
) {
    guard !conn.h2_preface_sent else { return; }
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    var local_mf: u32 = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    var local_iw: u32 = rfc::H2_DEFAULT_WINDOW_SIZE;
    var conn_wu:  u32 = h2_cfg.window_update;
    if h2_cfg.settings.len == 0 {
        local_mf = H2_DEFAULT_CLIENT_MAX_FRAME_SIZE;
        local_iw = H2_DEFAULT_CLIENT_INITIAL_WINDOW_SIZE;
        if conn_wu == 0 {
            conn_wu = H2_DEFAULT_CLIENT_CONN_WINDOW_UPDATE;
        }
    }
    for &s in h2_cfg.settings {
        if s.id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
            apply_h2_local_header_table_setting(hpack_dec, s.val);
        } else if s.id == rfc::H2_SETTING_MAX_FRAME_SIZE {
            local_mf = min(max(s.val, rfc::H2_DEFAULT_MAX_FRAME_SIZE), rfc::H2_MAX_FRAME_SIZE_LIMIT);
        } else if s.id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
            local_iw = min(s.val, rfc::H2_MAX_WINDOW_SIZE);
        }
    }
    if ensure_h2_mux_slot(hpack_idx) {
        guard hpack_idx >= 0 &&
            hpack_idx < g_h2_mux_local_max_frame.len &&
            hpack_idx < g_h2_mux_local_init_win.len &&
            hpack_idx < g_h2_mux_local_conn_win.len else {
            conn.h2_preface_sent = true;
            return;
        }
        g_h2_mux_local_max_frame[hpack_idx] = local_mf;
        g_h2_mux_local_init_win[hpack_idx] = local_iw;
        let total_cw = goose_core::add_sat_u64(rfc::H2_DEFAULT_WINDOW_SIZE, conn_wu);
        g_h2_mux_local_conn_win[hpack_idx] = min(total_cw, rfc::H2_MAX_WINDOW_SIZE) as u32;
    }
    conn.h2_preface_sent = true;
}

fn send_h2_trailers_block<B>(
    enc_dt:         http2::DynamicTable&,
    stream_id:      u32,
    trailers:       const http::HeaderMap&,
    max_frame_size: u32,
    out:            B&,
) -> bool {
    var tr_pseudo = http2::PseudoHeaders { is_trailer: true, .. };
    var tr_hpack: u8[..65536] = [];
    guard wire::encode_hpack_from_map(enc_dt, tr_pseudo, trailers, tr_hpack, true) else {
        return false;
    }
    let eff_max_f = min(max(max_frame_size, rfc::H2_DEFAULT_MAX_FRAME_SIZE), rfc::H2_MAX_FRAME_SIZE_LIMIT);
    return wire::emit_h2_headers_chunks(stream_id, tr_hpack[..], true, out, eff_max_f);
}

// Quirk(h2-outbound-frame-cap): Ignores max_send_window and splits outbound DATA and trailers at
// rfc::H2_DEFAULT_MAX_FRAME_SIZE (16384 B) instead of the peer SETTINGS_MAX_FRAME_SIZE.
// On any error, defer clears out and restores saved_dt.
fn encode_h2_request<B>(
    curr_method:     const u8[:],
    current_url:     const url::Url&,
    is_https:        bool,
    ctx:             const RequestExecutionContext&,
    enc_dt:          http2::DynamicTable&,
    stream_id:       u32,
    send_preface:    bool,
    out:             B&,
    max_send_window: i64 = rfc::H2_DEFAULT_WINDOW_SIZE,
) -> bool {
    let _ = max_send_window;
    let saved_dt = copy(enc_dt);
    var committed = false;
    defer if !committed { out.clear(); enc_dt = copy(saved_dt); };
    out.clear();

    var hop_hdrs = http::HeaderMap { .. };
    var unframed_body: u8[>..] = [];
    var req_trailers = http::HeaderMap { .. };
    if ctx.body_prechunked {
        guard prepare_unframed_h2_h3_request(
            ctx.headers, ctx.body[..], true, hop_hdrs, unframed_body, req_trailers,
        ) else {
            return false;
        }
    }
    let has_trailers = ctx.body_prechunked && req_trailers.entries.len > 0;
    let eff_body = if ctx.body_prechunked { unframed_body[..] } else { ctx.body[..] };
    let end_at_headers = eff_body.len == 0 && !has_trailers;

    let ok_hdrs = if ctx.body_prechunked {
        encode_h2_headers_block(
            curr_method, current_url, is_https, hop_hdrs, enc_dt,
            stream_id, end_at_headers, send_preface, out,
        )
    } else {
        encode_h2_headers_block(
            curr_method, current_url, is_https, ctx.headers, enc_dt,
            stream_id, end_at_headers, send_preface, out,
        )
    };
    guard ok_hdrs else { return false; }
    var rem = eff_body;
    while rem.len > 0 {
        let chunk_len = min(rem.len, rfc::H2_DEFAULT_MAX_FRAME_SIZE as i64);
        guard chunk_len > 0 && chunk_len <= rem.len else { return false; }
        let is_last_data = chunk_len >= rem.len;
        guard wire::encode_data_frame(stream_id, rem[..chunk_len], is_last_data && !has_trailers, out) else {
            return false;
        }
        rem = rem[chunk_len..];
    }
    if has_trailers {
        guard send_h2_trailers_block(enc_dt, stream_id, req_trailers, rfc::H2_DEFAULT_MAX_FRAME_SIZE, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Defense(h2-server-push-reject): Rejects ENABLE_PUSH != 0 (client disables push in preface),
// bounds INITIAL_WINDOW_SIZE <= H2_MAX_WINDOW_SIZE and MAX_FRAME_SIZE to [16384, 16777215],
// clamps MAX_CONCURRENT_STREAMS to 100 (retiring on 0), and records shrunk HEADER_TABLE_SIZE.
inline fn apply_h2_server_setting(
    id:     u16,
    val:    u32,
    conn:   net::PooledConnection&,
    enc_dt: http2::DynamicTable&,
    state:  H2RecvState&,
) -> bool {
    if id == rfc::H2_SETTING_ENABLE_PUSH {
        return val == 0;
    }
    if id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
        guard val <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
        conn.h2_peer_initial_window_size = val;
        return true;
    }
    if id == rfc::H2_SETTING_MAX_FRAME_SIZE {
        guard val >= rfc::H2_DEFAULT_MAX_FRAME_SIZE && val <= rfc::H2_MAX_FRAME_SIZE_LIMIT else {
            return false;
        }
        let hslot = conn.hpack_slot as i32;
        guard hslot >= 0 && ensure_h2_mux_slot(hslot) else { return true; }
        guard hslot >= 0 && hslot < g_h2_mux_peer_max_frame.len else { return true; }
        g_h2_mux_peer_max_frame[hslot] = val;
        return true;
    }
    if id == rfc::H2_SETTING_MAX_CONCURRENT_STREAMS {
        if val == 0 {
            state.retire_conn = true;
        } else {
            conn.max_concurrent_streams = min(val as i64, 100) as i32;
        }
        return true;
    }
    if id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
        let clamped = min(val as u64, http2::HPACK_MAX_ARENA_BYTES);
        enc_dt.max_allowed_size = clamped;
        if clamped != enc_dt.current_max_size {
            let _ = http2::update_dynamic_table_max_size(enc_dt, clamped);
            enc_dt.pending_min_table_size = min(enc_dt.pending_min_table_size, clamped);
            enc_dt.pending_size_update_req = true;
        }
        return true;
    }
    return true;
}

fn process_h2_control_frame<B>(
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    state:   H2RecvState&,
    out:     B&,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS {
        if (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
            return payload.len == 0;
        }
        guard (payload.len % 6) == 0 else { return false; }
        var off: i64 = 0;
        loop {
            guard off >= 0 && off < payload.len else { break; }
            let sid = goose_core::read_be_u16(payload, off);
            let sval = goose_core::read_be_u32(payload, off + 2);
            guard apply_h2_server_setting(sid, sval, conn, enc_dt, state) else { return false; }
            off += 6;
        }
        let ack_hdr = wire::WireFrameHeader {
            length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
        };
        return wire::encode_frame_header(ack_hdr, out);
    }
    if hdr.frame_type == rfc::H2_FRAME_PING {
        guard payload.len == 8 else { return false; }
        if (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ping_data: u8[8] = [0; 8];
            for i in 8 { ping_data[i] = payload[i]; }
            return wire::encode_ping_frame(ping_data, true, out);
        }
        return true;
    }
    return true;
}

inline fn record_h2_rst_stream_error(payload: const u8[:], resp: http::Response&) {
    guard payload.len >= 4 else { return; }
    let rst_code = goose_core::read_be_u32(payload, 0);
    var rst_buf: u8[..16] = [];
    rst_code.format_u64_dec(rst_buf);
    let _ = http::append_header(resp.trailers, "x-wing-h2-rst-code", rst_buf[..]);
}

inline fn verify_h2_response_content_length(
    resp:      const http::Response&,
    is_head:   bool,
    out_arena: const http::OverflowArena&,
) -> bool {
    if is_head || rfc::is_empty_body_status(resp.status_code) {
        return true;
    }
    let cl_hdr = http::header_spill(resp, out_arena, "Content-Length").trim_lws();
    if cl_hdr.len == 0 {
        return true;
    }
    let cl_val, ok_cl = cl_hdr.parse_u64_dec();
    return ok_cl && (resp.body.len as u64) == cl_val;
}

inline fn update_response_presence_spill(resp: http::Response&, out_arena: const http::OverflowArena&) {
    for &e in resp.headers.entries {
        http::update_response_presence(resp, http::entry_name_spill(resp.headers, out_arena, e));
    }
    for &e in out_arena.spill_entries {
        http::update_response_presence(resp, http::entry_name_spill(resp.headers, out_arena, e));
    }
}

// Invariant(h2-response-head): Rejects 101 Switching Protocols, rejects 1xx with END_STREAM, and
// checks Content-Length against state.max_body_bytes before setting got_hdrs = true.
// Defense(h2-1xx-cap): Bounds consecutive interim 1xx responses to 5 via
// http::validate_informational_response_count; without it a peer can stream unlimited
// 1xx header blocks until the read deadline expires (RFC 9110 Section 15.2, Go #65035).
inline fn apply_initial_h2_response_headers(
    hdr:       const http2::FrameHeader&,
    frag:      const u8[:],
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    var pseudo = http2::PseudoHeaders { .. };
    let d_err = wire::decode_hpack_to_map_spill(dec_dt, frag, pseudo, resp.headers, out_arena, 65535, true);
    guard d_err == rfc::H2_ERR_NO_ERROR && pseudo.has_status &&
        pseudo.status != rfc::STATUS_SWITCHING_PROTOCOLS else {
        return H2RecvStatus.Error;
    }
    resp.status_code = pseudo.status;
    update_response_presence_spill(resp, out_arena);
    if pseudo.status >= 100 && pseudo.status < 200 {
        guard (hdr.flags & rfc::H2_FLAG_END_STREAM) == 0 else { return H2RecvStatus.Error; }
        state.interim_count += 1;
        guard http::validate_informational_response_count(state.interim_count) else {
            return H2RecvStatus.Error;
        }
        resp.headers.clear();
        http::reset_overflow_arena(out_arena);
        resp.presence_mask = 0;
        return H2RecvStatus.Continue;
    }
    if !is_head && !rfc::is_empty_body_status(resp.status_code) {
        let cl_hdr = http::header_spill(resp, out_arena, "Content-Length").trim_lws();
        if cl_hdr.len > 0 {
            let cl_val, ok_cl = cl_hdr.parse_u64_dec();
            guard ok_cl else { return H2RecvStatus.Error; }
            guard cl_val <= state.max_body_bytes else { return H2RecvStatus.BodyTooLarge; }
        }
    }
    state.got_hdrs = true;
    return H2RecvStatus.Continue;
}

// Invariant(h2-trailers-and-retire): Trailing HEADERS require END_STREAM and forbid :status.
// When completion is inferred without END_STREAM (HEAD, empty-body status, or extended CONNECT
// 2xx), state.retire_conn = true prevents pooling the socket with unread stream state.
fn finish_h2_response_header_block(
    hdr:       const http2::FrameHeader&,
    frag:      const u8[:],
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    if !state.got_hdrs {
        let init_st = apply_initial_h2_response_headers(hdr, frag, is_head, dec_dt, resp, out_arena, state);
        guard init_st == H2RecvStatus.Continue else { return init_st; }
    } else {
        guard (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 else { return H2RecvStatus.Error; }
        var pseudo = http2::PseudoHeaders { is_trailer: true, .. };
        let d_err = wire::decode_hpack_to_map(dec_dt, frag, pseudo, resp.trailers, 8192, true);
        guard d_err == rfc::H2_ERR_NO_ERROR && !pseudo.has_status else { return H2RecvStatus.Error; }
    }
    let saw_end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    let end_s = saw_end_stream ||
        (state.got_hdrs && (is_head || rfc::is_empty_body_status(resp.status_code))) ||
        (state.is_extended_connect && state.got_hdrs && resp.status_code >= 200 && resp.status_code < 300);
    if end_s {
        guard verify_h2_response_content_length(resp, is_head, out_arena) else { return H2RecvStatus.Error; }
        if !saw_end_stream {
            state.retire_conn = true;
        }
        return H2RecvStatus.Complete;
    }
    return H2RecvStatus.Continue;
}

fn process_h2_response_headers_frame(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    let frag, f_err = http2::extract_headers_frame_payload(hdr, payload);
    guard f_err == rfc::H2_ERR_NO_ERROR else { return H2RecvStatus.Error; }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        state.cont_buf.clear();
        guard state.cont_buf.try_append(frag) else { return H2RecvStatus.Error; }
        state.cont_hdr = hdr;
        state.await_cont = true;
        return H2RecvStatus.Continue;
    }
    return finish_h2_response_header_block(hdr, frag, is_head, dec_dt, resp, out_arena, state);
}

// Defense(continuation-flood): While state.await_cont is set, accepts only CONTINUATION frames
// for the matching stream_id and bounds accumulated bytes to state.cont_buf (64 KiB).
fn process_h2_continuation_frame(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    guard state.await_cont && hdr.frame_type == rfc::H2_FRAME_CONTINUATION && hdr.stream_id == stream_id else {
        return H2RecvStatus.Error;
    }
    guard state.cont_buf.try_append(payload) else { return H2RecvStatus.Error; }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        return H2RecvStatus.Continue;
    }
    state.await_cont = false;
    return finish_h2_response_header_block(
        state.cont_hdr, state.cont_buf[..], is_head, dec_dt, resp, out_arena, state,
    );
}

inline fn flush_h2_pending_window_updates<B>(
    stream_id: u32,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> bool {
    if state.pending_conn_wu > 0 {
        guard wire::encode_window_update_frame(0, state.pending_conn_wu, out_ctrl) else {
            return false;
        }
        state.pending_conn_wu = 0;
    }
    if state.pending_stream_wu > 0 {
        guard wire::encode_window_update_frame(stream_id, state.pending_stream_wu, out_ctrl) else {
            return false;
        }
        state.pending_stream_wu = 0;
    }
    return true;
}

inline fn credit_h2_slot_conn_window<B>(
    hpack_idx: i32,
    frame_len: u32,
    out_ctrl:  B&,
) -> bool {
    guard hpack_idx >= 0 && hpack_idx < http2::MAX_POOLED_HPACK_SLOTS && frame_len > 0 else { return true; }
    guard ensure_h2_mux_slot(hpack_idx) else { return false; }
    guard hpack_idx >= 0 &&
        hpack_idx < g_h2_mux_local_conn_win.len &&
        hpack_idx < g_h2_mux_pending_conn_wu.len else {
        return false;
    }
    let conn_thr = calc_h2_wu_threshold(g_h2_mux_local_conn_win[hpack_idx]);
    var cur = g_h2_mux_pending_conn_wu[hpack_idx];
    let next = goose_core::add_sat_u64(cur as u64, frame_len as u64);
    if next > (rfc::H2_MAX_WINDOW_SIZE as u64) && cur > 0 {
        guard wire::encode_window_update_frame(0, cur, out_ctrl) else { return false; }
        cur = 0;
    }
    var updated = goose_core::add_sat_u64(cur as u64, frame_len as u64) as u32;
    if updated >= conn_thr {
        guard wire::encode_window_update_frame(0, updated, out_ctrl) else { return false; }
        updated = 0;
    }
    guard hpack_idx >= 0 && hpack_idx < g_h2_mux_pending_conn_wu.len else { return false; }
    g_h2_mux_pending_conn_wu[hpack_idx] = updated;
    return true;
}

// Invariant(h2-flow-control): Batches connection and stream WINDOW_UPDATE credits up to half the
// window (capped at H2_WU_BATCH_THRESHOLD_MAX, 512 KiB) and flushes early before exceeding the
// 31-bit H2_MAX_WINDOW_SIZE ceiling (RFC 9113 Section 6.9).
inline fn credit_h2_data_window<B>(
    stream_id: u32,
    frame_len: u32,
    end_d:     bool,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> bool {
    guard frame_len > 0 else { return true; }
    guard frame_len <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
    let hidx = state.hpack_idx;
    if hidx >= 0 && hidx < http2::MAX_POOLED_HPACK_SLOTS {
        guard ensure_h2_mux_slot(hidx) else { return false; }
        guard credit_h2_slot_conn_window(hidx, frame_len, out_ctrl) else { return false; }
        if end_d {
            state.pending_stream_wu = 0;
            return true;
        }
        guard hidx >= 0 && hidx < g_h2_mux_local_init_win.len else { return false; }
        let strm_thr = calc_h2_wu_threshold(g_h2_mux_local_init_win[hidx]);
        let next_s = goose_core::add_sat_u64(state.pending_stream_wu as u64, frame_len as u64);
        if next_s > (rfc::H2_MAX_WINDOW_SIZE as u64) && state.pending_stream_wu > 0 {
            guard wire::encode_window_update_frame(stream_id, state.pending_stream_wu, out_ctrl) else {
                return false;
            }
            state.pending_stream_wu = 0;
        }
        state.pending_stream_wu = goose_core::add_sat_u64(state.pending_stream_wu as u64, frame_len as u64) as u32;
        if state.pending_stream_wu >= strm_thr {
            guard wire::encode_window_update_frame(stream_id, state.pending_stream_wu, out_ctrl) else {
                return false;
            }
            state.pending_stream_wu = 0;
        }
        return true;
    }
    if !state.defer_window_updates {
        guard wire::encode_window_update_frame(0, frame_len, out_ctrl) else { return false; }
        if !end_d {
            guard wire::encode_window_update_frame(stream_id, frame_len, out_ctrl) else { return false; }
        }
        return true;
    }
    if end_d {
        state.pending_stream_wu = 0;
    }
    let next_conn = goose_core::add_sat_u64(state.pending_conn_wu as u64, frame_len as u64);
    let next_stream = if end_d { 0 } else { goose_core::add_sat_u64(state.pending_stream_wu as u64, frame_len as u64) };
    if next_conn > (rfc::H2_MAX_WINDOW_SIZE as u64) || next_stream > (rfc::H2_MAX_WINDOW_SIZE as u64) {
        guard flush_h2_pending_window_updates(stream_id, state, out_ctrl) else { return false; }
    }
    state.pending_conn_wu = goose_core::add_sat_u64(state.pending_conn_wu as u64, frame_len as u64) as u32;
    state.pending_stream_wu = if end_d {
        0
    } else {
        goose_core::add_sat_u64(state.pending_stream_wu as u64, frame_len as u64) as u32
    };
    return true;
}

fn process_h2_data_frame<B>(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    is_head:   bool,
    resp:      http::Response&,
    out_arena: const http::OverflowArena&,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> H2RecvStatus {
    guard state.got_hdrs else { return H2RecvStatus.Error; }
    let d_slice, d_err = http2::extract_padded_frame_payload(hdr, payload);
    guard d_err == rfc::H2_ERR_NO_ERROR else { return H2RecvStatus.Error; }
    let next_len = goose_core::add_sat_u64(resp.body.len as u64, d_slice.len as u64);
    guard next_len <= state.max_body_bytes else {
        resp.body.clear();
        return H2RecvStatus.BodyTooLarge;
    }
    resp.body.append(d_slice);
    let end_d = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    guard credit_h2_data_window(stream_id, hdr.length, end_d, state, out_ctrl) else {
        return H2RecvStatus.Error;
    }
    if end_d {
        guard verify_h2_response_content_length(resp, is_head, out_arena) else { return H2RecvStatus.Error; }
    }
    return if end_d { H2RecvStatus.Complete } else { H2RecvStatus.Continue };
}

// Defense(h2-frame-validation): Rejects PUSH_PROMISE, validates stream-ID frame association,
// checks GOAWAY last_stream_id >= stream_id on the active stream, guards WINDOW_UPDATE against
// zero and 31-bit overflow, and queues frames only for odd stream IDs < conn.next_h2_stream_id.
fn process_h2_non_stream_frame<B>(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    conn:      net::PooledConnection&,
    enc_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> H2RecvStatus, bool {
    guard rfc::validate_stream_id_association(hdr.stream_id, hdr.frame_type) == rfc::H2_ERR_NO_ERROR else {
        return H2RecvStatus.Error, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_PUSH_PROMISE {
        return H2RecvStatus.Error, true;
    }
    if hdr.stream_id == 0 && (hdr.frame_type == rfc::H2_FRAME_SETTINGS || hdr.frame_type == rfc::H2_FRAME_PING) {
        guard process_h2_control_frame(hdr, payload, conn, enc_dt, state, out_ctrl) else {
            return H2RecvStatus.Error, true;
        }
        return H2RecvStatus.Continue, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM && hdr.stream_id == stream_id {
        record_h2_rst_stream_error(payload, resp);
        return H2RecvStatus.Error, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        guard hdr.stream_id == 0 && payload.len >= 8
            && (goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF) >= stream_id else {
            return H2RecvStatus.Error, true;
        }
        state.saw_goaway = true;
        return H2RecvStatus.Continue, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return H2RecvStatus.Error, true; }
        let inc = (goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF) as i64;
        guard inc > 0 else { return H2RecvStatus.Error, true; }
        if hdr.stream_id == 0 {
            let next_win = goose_core::add_sat_i64(conn.h2_peer_conn_send_window, inc);
            guard next_win <= rfc::H2_MAX_WINDOW_SIZE else {
                return H2RecvStatus.Error, true;
            }
            conn.h2_peer_conn_send_window = next_win;
        } else if hdr.stream_id == stream_id {
            let next_sw = goose_core::add_sat_i64(state.peer_stream_wu_inc, inc);
            guard next_sw <= rfc::H2_MAX_WINDOW_SIZE else { return H2RecvStatus.Error, true; }
            state.peer_stream_wu_inc = next_sw;
        } else {
            mux_add_stream_window(state.hpack_idx, hdr.stream_id, inc);
        }
        return H2RecvStatus.Continue, true;
    }
    if hdr.stream_id != stream_id {
        let is_valid_other = (hdr.stream_id & 1) == 1 && hdr.stream_id < conn.next_h2_stream_id;
        let is_stateful_frame = hdr.frame_type == rfc::H2_FRAME_HEADERS ||
            hdr.frame_type == rfc::H2_FRAME_PUSH_PROMISE ||
            hdr.frame_type == rfc::H2_FRAME_CONTINUATION ||
            hdr.frame_type == rfc::H2_FRAME_DATA ||
            hdr.frame_type == rfc::H2_FRAME_RST_STREAM;
        if is_stateful_frame {
            guard is_valid_other && state.hpack_idx >= 0 else { return H2RecvStatus.Error, true; }
            guard mux_queue_other_stream_frame(state.hpack_idx, hdr, payload) else {
                return H2RecvStatus.Error, true;
            }
        }
        return H2RecvStatus.Continue, true;
    }
    return H2RecvStatus.Continue, false;
}

// Invariant(h2-data-tx-rollback): Snapshots resp.body.len, state.pending_conn_wu,
// state.pending_stream_wu, out_ctrl.len, and g_h2_mux_pending_conn_wu[hidx] so Error or
// BodyTooLarge restores body and flow-control state unchanged.
fn process_h2_data_frame_tx<B>(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    is_head:   bool,
    resp:      http::Response&,
    out_arena: const http::OverflowArena&,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> H2RecvStatus {
    let saved_body_len = resp.body.len;
    let saved_conn_wu = state.pending_conn_wu;
    let saved_stream_wu = state.pending_stream_wu;
    let saved_ctrl_len = out_ctrl.len;
    let hidx = state.hpack_idx;
    let has_slot = hidx >= 0 && ensure_h2_mux_slot(hidx);
    let saved_slot_wu = if has_slot && hidx >= 0 && hidx < g_h2_mux_pending_conn_wu.len {
        g_h2_mux_pending_conn_wu[hidx]
    } else {
        0
    };
    var committed = false;
    defer if !committed {
        resp.body.resize(saved_body_len);
        state.pending_conn_wu = saved_conn_wu;
        state.pending_stream_wu = saved_stream_wu;
        out_ctrl.resize(saved_ctrl_len);
        if has_slot && hidx >= 0 && hidx < g_h2_mux_pending_conn_wu.len {
            g_h2_mux_pending_conn_wu[hidx] = saved_slot_wu;
        }
    };
    let st = process_h2_data_frame(hdr, payload, stream_id, is_head, resp, out_arena, state, out_ctrl);
    guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return st; }
    committed = true;
    return st;
}

fn process_h2_response_frame<B>(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    is_head:   bool,
    conn:      net::PooledConnection&,
    enc_dt:    http2::DynamicTable&,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> H2RecvStatus {
    if state.await_cont {
        return process_h2_continuation_frame(hdr, payload, stream_id, is_head, dec_dt, resp, out_arena, state);
    }
    let ctrl_st, handled = process_h2_non_stream_frame(
        hdr, payload, stream_id, conn, enc_dt, resp, state, out_ctrl,
    );
    if handled {
        return ctrl_st;
    }
    guard hdr.frame_type != rfc::H2_FRAME_CONTINUATION else { return H2RecvStatus.Error; }
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        return process_h2_data_frame_tx(hdr, payload, stream_id, is_head, resp, out_arena, state, out_ctrl);
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        return process_h2_response_headers_frame(hdr, payload, is_head, dec_dt, resp, out_arena, state);
    }
    return H2RecvStatus.Continue;
}

fn drain_h2_response_frames<B1, B2>(
    rx_accum:  B1&,
    stream_id: u32,
    is_head:   bool,
    conn:      net::PooledConnection&,
    enc_dt:    http2::DynamicTable&,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
    out_ctrl:  B2&,
) -> H2RecvStatus {
    var consumed: i64 = 0;
    defer rx_accum.compact_wire_buffer(consumed);
    let prev_defer = state.defer_window_updates;
    state.defer_window_updates = true;
    defer state.defer_window_updates = prev_defer;
    let local_mf = get_h2_local_max_frame(state.hpack_idx);
    while consumed >= 0 && consumed <= rx_accum.len && rx_accum.len - consumed >= 9 {
        let hdr, h_err = http2::parse_frame_header(rx_accum[consumed..], local_mf);
        guard h_err == rfc::H2_ERR_NO_ERROR else { return H2RecvStatus.Error; }
        let frame_total = 9 + (hdr.length as i64);
        guard rx_accum.len - consumed >= frame_total else { break; }
        let pay_start = consumed + 9;
        let pay_end = consumed + frame_total;
        guard pay_start >= 0 && pay_start <= pay_end && pay_end <= rx_accum.len else {
            return H2RecvStatus.Error;
        }
        let payload = rx_accum[pay_start..pay_end];
        consumed = pay_end;
        let st = process_h2_response_frame(
            hdr, payload, stream_id, is_head, conn, enc_dt, dec_dt, resp, out_arena, state, out_ctrl,
        );
        guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return st; }
        if st == H2RecvStatus.Complete {
            guard state.hpack_idx >= 0 || flush_h2_pending_window_updates(stream_id, state, out_ctrl) else {
                return H2RecvStatus.Error;
            }
            return H2RecvStatus.Complete;
        }
    }
    guard state.hpack_idx >= 0 || flush_h2_pending_window_updates(stream_id, state, out_ctrl) else {
        return H2RecvStatus.Error;
    }
    return H2RecvStatus.Continue;
}

// Quirk(h2-rst-trailer-channel): Preserves the peer RST_STREAM error code across
// http::reset_response by copying synthetic trailer x-wing-h2-rst-code back into resp.trailers.
inline fn reset_h2_response_preserving_rst(
    resp:                http::Response&,
    body_limit_exceeded: bool = false,
) {
    let rst_val = http::trailer(resp, "x-wing-h2-rst-code");
    var rst_copy: u8[..16] = [];
    let has_rst = rst_val.len > 0 && rst_copy.try_set(rst_val);
    http::reset_response(resp);
    resp.status_code = 0;
    resp.body_limit_exceeded = body_limit_exceeded;
    if has_rst {
        let _ = http::append_header(resp.trailers, "x-wing-h2-rst-code", rst_copy[..]);
    }
}

fn pump_h2_response_frames<B>(
    conn:      net::PooledConnection&,
    rx_accum:  B&,
    stream_id: u32,
    is_head:   bool,
    hpack_enc: http2::DynamicTable&,
    hpack_dec: http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
    ctrl_out:  u8[..4096]&,
) -> H2RecvStatus {
    ctrl_out.clear();
    let st = drain_h2_response_frames(
        rx_accum, stream_id, is_head, conn, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
    );
    guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return st; }
    if ctrl_out.len > 0 {
        if !send_all_deadline(conn.transport, ctrl_out[..], 0) {
            guard st == H2RecvStatus.Complete else {
                return H2RecvStatus.Error;
            }
            state.retire_conn = true;
        }
    }
    return st;
}

fn run_h2_recv_frame_loop(
    conn:        net::PooledConnection&,
    rx_accum:    u8[>..]&,
    stream_id:   u32,
    is_head:     bool,
    eff_timeout: u32,
    hpack_enc:   http2::DynamicTable&,
    hpack_dec:   http2::DynamicTable&,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
    state:       H2RecvState&,
) -> bool {
    if state.resp_complete { return true; }
    let deadline_ns = wing::calc_body_deadline_ns(eff_timeout);
    var chunk:    u8[32768]  = [0; 32768];
    var ctrl_out: u8[..4096] = [];
    if rx_accum.len >= 9 {
        let st_pre = pump_h2_response_frames(
            conn, rx_accum, stream_id, is_head, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
        );
        if st_pre == H2RecvStatus.BodyTooLarge {
            state.body_limit_exceeded = true;
            return false;
        }
        guard st_pre != H2RecvStatus.Error else { return false; }
        if st_pre == H2RecvStatus.Complete { return true; }
    }
    loop {
        let step_tmo, ok_tmo = wing::next_body_step_timeout_ms(deadline_ns, eff_timeout);
        guard ok_tmo else { return false; }
        let n = conn.transport.recv_slice(chunk[..], step_tmo);
        if n > 0 {
            guard n <= chunk.len else { return false; }
            rx_accum.append(chunk[..n]);
        }
        let st = pump_h2_response_frames(
            conn, rx_accum, stream_id, is_head, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
        );
        if st == H2RecvStatus.BodyTooLarge {
            state.body_limit_exceeded = true;
            return false;
        }
        guard st != H2RecvStatus.Error else { return false; }
        if st == H2RecvStatus.Complete { return true; }
        if n <= 0 { return false; }
    }
    return false;
}

// Defense(h2-rx-prepend): Prepends earlier queued/raw/residual bytes ahead of newly read
// socket bytes so frame order stays intact across flow-control waits and recv entry.
fn prepend_h2_buffered_rx(
    conn:      net::PooledConnection&,
    hpack_idx: i32,
    stream_id: u32,
    rx_accum:  u8[>..]&,
) -> bool {
    if rx_accum.len == 0 {
        guard mux_pop_frames_for_stream(hpack_idx, stream_id, rx_accum) else { return false; }
        guard mux_raw_rx_take_all(hpack_idx, rx_accum) else { return false; }
        if conn.rx_buf.len > 0 {
            rx_accum.append(conn.rx_buf[..]);
            conn.rx_buf.clear();
        }
        return true;
    }
    var prefix: u8[>..] = [];
    guard mux_pop_frames_for_stream(hpack_idx, stream_id, prefix) else { return false; }
    guard mux_raw_rx_take_all(hpack_idx, prefix) else { return false; }
    if conn.rx_buf.len > 0 {
        prefix.append(conn.rx_buf[..]);
        conn.rx_buf.clear();
    }
    if prefix.len > 0 {
        prefix.append(rx_accum[..]);
        rx_accum.clear();
        rx_accum.append(prefix[..]);
    }
    return true;
}

// Invariant(h2-residual-demux): When trailing rx_accum exceeds conn.rx_buf.cap after a stream
// finishes, parses complete frames with local_max_frame_size and demuxes them into
// g_h2_mux_frames; any tail exceeding conn.rx_buf.cap (e.g. starting at a stream-0 frame) is
// routed to mux_raw_rx_append so a completed response is never rolled back.
fn recv_h2_response_loop_with_state(
    conn:        net::PooledConnection&,
    stream_id:   u32,
    is_head:     bool,
    eff_timeout: u32,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
    state:       H2RecvState&,
    rx_accum:    u8[>..]&,
) -> bool {
    let hpack_idx, is_new_hpack = net::acquire_hpack_slot_id(conn);
    guard hpack_idx >= 0 else { return false; }
    if is_new_hpack {
        http2::reset_hpack_slot(hpack_idx);
        mux_reset_slot(hpack_idx);
    }
    state.hpack_idx = hpack_idx;
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    var committed = false;
    defer if !committed {
        reset_h2_response_preserving_rst(resp, state.body_limit_exceeded);
        http::reset_overflow_arena(out_arena);
        conn.no_new_exchanges = true;
    };
    guard prepend_h2_buffered_rx(conn, hpack_idx, stream_id, rx_accum) else { return false; }
    let is_done = run_h2_recv_frame_loop(
        conn, rx_accum, stream_id, is_head, eff_timeout, hpack_enc, hpack_dec, resp, out_arena, state,
    );
    guard state.got_hdrs && is_done && !state.await_cont else { return false; }
    let local_mf = get_h2_local_max_frame(hpack_idx);
    if rx_accum.len <= conn.rx_buf.cap {
        guard conn.rx_buf.try_set(rx_accum[..]) else { return false; }
    } else {
        var r_off: i64 = 0;
        while r_off >= 0 && r_off <= rx_accum.len && rx_accum.len - r_off >= 9 {
            let f_hdr, fh_err = http2::parse_frame_header(rx_accum[r_off..], local_mf);
            guard fh_err == rfc::H2_ERR_NO_ERROR else { break; }
            let pay_off = r_off + 9;
            let pay_len = f_hdr.length as i64;
            let pay_end = pay_off + pay_len;
            guard pay_end >= pay_off && pay_end <= rx_accum.len && f_hdr.stream_id > 0 else {
                break;
            }
            let frame_pay = rx_accum[pay_off..pay_end];
            guard mux_queue_other_stream_frame(hpack_idx, f_hdr, frame_pay) else {
                return false;
            }
            r_off = pay_end;
        }
        guard r_off >= 0 && r_off <= rx_accum.len else { return false; }
        let tail = rx_accum[r_off..];
        if tail.len <= conn.rx_buf.cap {
            guard conn.rx_buf.try_set(tail) else { return false; }
        } else {
            guard mux_raw_rx_append(hpack_idx, tail) else { return false; }
        }
    }
    if state.saw_goaway || state.retire_conn {
        conn.no_new_exchanges = true;
    }
    committed = true;
    return true;
}

fn recv_h2_response_loop(
    conn:           net::PooledConnection&,
    stream_id:      u32,
    is_head:        bool,
    eff_timeout:    u32,
    resp:           http::Response&,
    out_arena:      http::OverflowArena&,
    max_body_bytes: u64 = wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
) -> bool {
    var state = H2RecvState { max_body_bytes: wing::resolve_max_body_bytes(max_body_bytes), .. };
    var rx_accum: u8[>..] = [];
    return recv_h2_response_loop_with_state(
        conn, stream_id, is_head, eff_timeout, resp, out_arena, state, rx_accum,
    );
}

struct H2StreamTxCtx {
    hpack_idx:         i32  = -1,
    stream_id:         u32  = 0,
    is_head:           bool = false,
    eff_timeout:       u32  = 0,
    wr_tmo_ms:         i64  = 0,
    deadline_ns:       i64  = 0,
    end_stream_at_eof: bool = true,
}

inline fn apply_h2_fc_window_inc(
    tx:         const H2StreamTxCtx&,
    state:      const H2RecvState&,
    stream_win: i64&,
) -> bool {
    let q_wu = mux_take_stream_window(tx.hpack_idx, tx.stream_id);
    let inc_a = state.peer_stream_wu_inc;
    let inc_total = if q_wu > 0 && inc_a > goose_core::I64_MAX - q_wu { goose_core::I64_MAX } else { inc_a + q_wu };
    if inc_total > 0 {
        guard stream_win <= rfc::H2_MAX_WINDOW_SIZE - inc_total else { return false; }
        stream_win += inc_total;
    }
    return true;
}

fn pump_h2_flow_control_wait(
    conn:       net::PooledConnection&,
    tx:         const H2StreamTxCtx&,
    rx_accum:   u8[>..]&,
    hpack_enc:  http2::DynamicTable&,
    hpack_dec:  http2::DynamicTable&,
    resp:       http::Response&,
    out_arena:  http::OverflowArena&,
    state:      H2RecvState&,
    stream_win: i64&,
) -> bool {
    var chunk:    u8[32768]  = [0; 32768];
    var ctrl_out: u8[..4096] = [];
    // Defense(h2-fc-buffered-first): Drain already-buffered frames in rx_accum before blocking
    // on recv_slice so an early END_STREAM or WINDOW_UPDATE already read cannot stall until timeout.
    if rx_accum.len > 0 {
        state.peer_stream_wu_inc = 0;
        let st_pre = pump_h2_response_frames(
            conn, rx_accum, tx.stream_id, tx.is_head, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
        );
        guard st_pre != H2RecvStatus.Error && st_pre != H2RecvStatus.BodyTooLarge else { return false; }
        if st_pre == H2RecvStatus.Complete {
            state.resp_complete = true;
            return true;
        }
        guard apply_h2_fc_window_inc(tx, state, stream_win) else { return false; }
        if conn.h2_peer_conn_send_window > 0 && stream_win > 0 {
            return true;
        }
    }
    loop {
        let step_tmo, ok_tmo = wing::next_body_step_timeout_ms(tx.deadline_ns, tx.eff_timeout);
        guard ok_tmo else { return false; }
        let n = conn.transport.recv_slice(chunk[..], step_tmo);
        guard n > 0 && n <= chunk.len else { return false; }
        rx_accum.append(chunk[..n]);
        state.peer_stream_wu_inc = 0;
        let st = pump_h2_response_frames(
            conn, rx_accum, tx.stream_id, tx.is_head, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
        );
        guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return false; }
        if st == H2RecvStatus.Complete {
            state.resp_complete = true;
            return true;
        }
        guard apply_h2_fc_window_inc(tx, state, stream_win) else { return false; }
        if conn.h2_peer_conn_send_window > 0 && stream_win > 0 {
            return true;
        }
    }
    return false;
}

// Quirk(h2-data-frame-65520): Caps outbound DATA payload at 65520 B (below H2_MAX_FRAME_SIZE_LIMIT)
// to leave 16 B headroom in data_frame: u8[..65536] for the 9-byte H2 frame header.
// mux_queue_sending_bodies applies the same 65520 B cap.
fn send_h2_chunked_request_body(
    conn:      net::PooledConnection&,
    tx:        H2StreamTxCtx&,
    body:      const u8[:],
    rx_accum:  u8[>..]&,
    hpack_enc: http2::DynamicTable&,
    hpack_dec: http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> bool {
    var stream_win: i64 = conn.h2_peer_initial_window_size;
    stream_win = goose_core::add_sat_i64(stream_win, mux_take_stream_window(tx.hpack_idx, tx.stream_id));
    let body_dl = wing::calc_body_deadline_ns(tx.eff_timeout);
    tx.deadline_ns = if tx.wr_tmo_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(tx.wr_tmo_ms, 1000000))
    } else {
        body_dl
    };
    guard ensure_h2_mux_slot(tx.hpack_idx) else { return false; }
    let body_n = body.len;
    var data_frame: u8[..65536] = [];
    var sent_off:   i64         = 0;
    while sent_off >= 0 && sent_off < body_n {
        if conn.h2_peer_conn_send_window <= 0 || stream_win <= 0 {
            guard pump_h2_flow_control_wait(
                conn, tx, rx_accum, hpack_enc, hpack_dec, resp, out_arena, state, stream_win,
            ) else {
                return false;
            }
            if state.resp_complete {
                state.retire_conn = true;
                return true;
            }
        }
        let hidx = tx.hpack_idx;
        guard hidx >= 0 && hidx < g_h2_mux_peer_max_frame.len else { return false; }
        let max_f = g_h2_mux_peer_max_frame[hidx] as i64;
        let avail_win = min(conn.h2_peer_conn_send_window, stream_win);
        let max_frame_capped = min(max(max_f, rfc::H2_DEFAULT_MAX_FRAME_SIZE), 65520);
        let chunk_len = min(body_n - sent_off, min(avail_win, max_frame_capped));
        guard chunk_len > 0 && chunk_len <= body_n - sent_off else { return false; }
        let sent_end = sent_off + chunk_len;
        guard sent_end >= sent_off && sent_end <= body.len else { return false; }
        let end_s = tx.end_stream_at_eof && sent_end >= body_n;
        data_frame.clear();
        let data_chunk = body[sent_off..sent_end];
        guard wire::encode_data_frame(tx.stream_id, data_chunk, end_s, data_frame) else {
            return false;
        }
        guard send_all_deadline(conn.transport, data_frame[..], tx.deadline_ns) else { return false; }
        conn.h2_peer_conn_send_window = if chunk_len < conn.h2_peer_conn_send_window {
            conn.h2_peer_conn_send_window - chunk_len
        } else {
            0
        };
        stream_win = if chunk_len < stream_win { stream_win - chunk_len } else { 0 };
        sent_off += chunk_len;
    }
    return true;
}

struct PooledH2HopTarget {
    method:   const u8[:] = "",
    is_https: bool        = false,
    now_sec:  i64         = 0,
    now_ns:   i64         = 0,
}

// Invariant(h2-stream-id-sentinel): Advances next_h2_stream_id by 2; past H2_MAX_STREAM_ID
// (0x7FFFFFFF), writes sentinel 0x80000001 and sets no_new_exchanges = true so stream IDs are
// never reused (same sentinel in mux_open_pending_streams).
fn dispatch_pooled_h2_hop(
    session:     client::Session&,
    conn_id:     i32,
    target:      const PooledH2HopTarget&,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
) -> bool {
    let c_idx: i64 = session.pool.find_connection_index(conn_id);
    var released = false;
    defer if !released { session.pool.close_pooled_connection(conn_id); };
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }

    let conn .= session.pool.conns[c_idx];
    record_session_transport_meta(session, conn);
    let stream_id = conn.next_h2_stream_id;
    guard stream_id > 0 && stream_id <= rfc::H2_MAX_STREAM_ID && (stream_id & 1) == 1 else {
        conn.no_new_exchanges = true;
        return false;
    }
    let hpack_idx, is_new_hpack = net::acquire_hpack_slot_id(conn);
    guard ensure_h2_mux_slot(hpack_idx) else { return false; }
    if is_new_hpack {
        http2::reset_hpack_slot(hpack_idx);
        mux_reset_slot(hpack_idx);
    }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);
    let send_preface = !conn.h2_preface_sent;

    var hop_hdrs = http::HeaderMap { .. };
    var unframed_body: u8[>..] = [];
    var req_trailers = http::HeaderMap { .. };
    if ctx.body_prechunked {
        guard prepare_unframed_h2_h3_request(
            ctx.headers, ctx.body[..], true, hop_hdrs, unframed_body, req_trailers,
        ) else {
            return false;
        }
    }
    let eff_body = if ctx.body_prechunked { unframed_body[..] } else { ctx.body[..] };
    let has_trailers = ctx.body_prechunked && req_trailers.entries.len > 0;
    let end_at_headers = eff_body.len == 0 && !has_trailers;

    var hdr_wire: u8[..65536] = [];
    guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else { return false; }
    let peer_mf = g_h2_mux_peer_max_frame[hpack_idx];
    let ok_hdrs = if ctx.body_prechunked {
        encode_h2_headers_block(
            target.method, current_url, target.is_https, hop_hdrs, hpack_enc, stream_id,
            end_at_headers, send_preface, hdr_wire, peer_mf, shaping.h2,
        )
    } else {
        encode_h2_headers_block(
            target.method, current_url, target.is_https, ctx.headers, hpack_enc, stream_id,
            end_at_headers, send_preface, hdr_wire, peer_mf, shaping.h2,
        )
    };
    guard ok_hdrs else { return false; }
    let send_t0 = core::sim_now_ns();
    let eff_timeout = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, ctx.timeout_ms);
    let wr_dl = if session.write_timeout_ms > 0 {
        goose_core::add_sat_i64(send_t0, goose_core::mul_sat_i64(session.write_timeout_ms, 1000000))
    } else {
        0
    };
    guard send_all_deadline(conn.transport, hdr_wire[..], wr_dl) else { return false; }
    mark_client_h2_preface_sent(conn, hpack_idx, shaping.h2);

    let max_body_bytes: u64 = if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else {
        wing::DEFAULT_MAX_RESPONSE_BODY_BYTES
    };
    http::reset_response(resp);
    http::reset_overflow_arena(out_arena);
    let _ = resp.protocol.try_set("HTTP/2");
    var state = H2RecvState {
        hpack_idx:      hpack_idx,
        max_body_bytes: wing::resolve_max_body_bytes(max_body_bytes),
        ..
    };
    var rx_accum: u8[>..] = [];
    let is_head = target.method == "HEAD";
    if eff_body.len > 0 {
        guard prepend_h2_buffered_rx(conn, hpack_idx, stream_id, rx_accum) else {
            return false;
        }
        var tx_ctx = H2StreamTxCtx {
            hpack_idx:         hpack_idx,
            stream_id:         stream_id,
            is_head:           is_head,
            eff_timeout:       eff_timeout,
            wr_tmo_ms:         session.write_timeout_ms,
            end_stream_at_eof: !has_trailers,
            ..
        };
        guard send_h2_chunked_request_body(
            conn, tx_ctx, eff_body, rx_accum, hpack_enc, hpack_dec, resp, out_arena, state,
        ) else {
            return false;
        }
    }
    if has_trailers && !state.resp_complete {
        var tr_wire: u8[..65536] = [];
        guard hpack_idx < g_h2_mux_peer_max_frame.len && send_h2_trailers_block(
            hpack_enc, stream_id, req_trailers, g_h2_mux_peer_max_frame[hpack_idx], tr_wire,
        ) && send_all_deadline(conn.transport, tr_wire[..], wr_dl) else {
            return false;
        }
    }
    let next_sid = goose_core::add_sat_u64(stream_id, 2);
    if next_sid > rfc::H2_MAX_STREAM_ID {
        conn.next_h2_stream_id = 0x80000001;
        conn.no_new_exchanges = true;
    } else {
        conn.next_h2_stream_id = next_sid as u32;
    }
    let send_done_ns = core::sim_now_ns();
    ctx.timings.send_us = goose_core::add_sat_i64(
        ctx.timings.send_us, div_euclid(goose_core::sub_sat_i64(send_done_ns, send_t0), 1000),
    );
    guard recv_h2_response_loop_with_state(
        conn, stream_id, is_head, eff_timeout, resp, out_arena, state, rx_accum,
    ) else {
        return false;
    }
    ctx.timings.wait_us = goose_core::add_sat_i64(
        ctx.timings.wait_us,
        div_euclid(goose_core::sub_sat_i64(core::sim_now_ns(), send_done_ns), 1000),
    );
    resp.effective_url = copy(current_url.href);
    http::copy_headers(ctx.headers, resp.sent_headers);
    if !conn.no_new_exchanges {
        session.pool.release_connection(conn_id, target.now_ns);
        released = true;
    }
    return true;
}

// ---- Concurrent HTTP/2 Batch Multiplexing Engine ---------------------------

// H2MuxStreamPhase tracks the lifecycle of one request slot inside `H2MuxBatchState`
// for concurrent HTTP/2 batch multiplexing. Default phase is `Pending`.
enum H2MuxStreamPhase {
    // Queued to send request headers; not yet assigned an active stream on the wire.
    Pending,
    // Request headers have been queued into `mux.tx_wire`; body DATA frames remain (not yet
    // guaranteed transmitted to the transport).
    Sending,
    // Request headers and body have been queued into `mux.tx_wire`; awaiting response frames.
    // Neither `Sending` nor `Open` proves bytes reached the transport (the later write can fail).
    Open,
    // Response completed (normally `END_STREAM`; HEAD and empty-body responses can finish without
    // `END_STREAM` and mark the connection for retirement, so do not infer reuse from `Done` alone).
    Done,
    // Server sent `RST_STREAM` for this stream; `mux_mark_slot_error` recorded the error.
    Reset,
    // Unprocessed because of `GOAWAY` (either `Pending` or `stream_id > last_id`).
    // Callers collect these `req_idx` values into `out_retries` for safe replay.
    Retryable,
    // Terminal stream failure (e.g., response size limit or decode error); not retried.
    Failed,
}

struct H2MuxStreamSlot {
    req_idx:           i64              = 0,
    stream_id:         u32              = 0,
    phase:             H2MuxStreamPhase = H2MuxStreamPhase.Pending,
    is_head:           bool             = false,
    got_hdrs:          bool             = false,
    interim_count:     i32              = 0,
    body_sent_off:     i64              = 0,
    peer_send_win:     i64              = rfc::H2_DEFAULT_WINDOW_SIZE,
    pending_stream_wu: u32              = 0,
    body_total_len:    u64              = 0,
    expected_cl:       i64              = -1,
    head_chunk:        i32              = -1,
    tail_chunk:        i32              = -1,
    rst_code:          u32              = 0,
}

struct H2MuxBodyChunk {
    next: i32 = -1,
    off:  i64 = 0,
    len:  i64 = 0,
}

struct BatchParsedReq {
    url:          url::Url        = url::Url { .. },
    origin:       u8[..280]       = [],
    proxy_url:    u8[..256]       = [],
    proxy_chain:  net::ProxyChain = net::ProxyChain { .. },
    auth_binding: u64             = 0,
    valid:        bool            = false,
}

root struct H2MuxBatchState {
    slots:          H2MuxStreamSlot[>..] = [],
    chunks:         H2MuxBodyChunk[>..]  = [],
    chunk_bytes:    u8[>..]              = [],
    rx_accum:       u8[>..]              = [],
    tx_wire:        u8[>..]              = [],
    ctrl_out:       u8[..4096]           = [],
    cont_buf:       u8[..65536]          = [],
    cont_hdr:       http2::FrameHeader   = http2::FrameHeader { .. },
    cont_stream_id: u32                  = 0,
    active_count:   i64                  = 0,
    finished_count: i64                  = 0,
    saw_goaway:     bool                 = false,
    goaway_last_id: u32                  = rfc::H2_MAX_STREAM_ID,
    retire_conn:    bool                 = false,
    conn_failed:    bool                 = false,
}

inline fn mux_find_stream_slot(mux: const H2MuxBatchState&, stream_id: u32) -> i64 {
    for &s, i in mux.slots {
        if s.stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

inline fn mux_record_rst_trailer(item: client::BatchResponse&, rst_code: u32) {
    var rst_buf: u8[..16] = [];
    rst_code.format_u64_dec(rst_buf);
    let _ = http::append_header(item.trailers, "x-wing-h2-rst-code", rst_buf[..]);
}

inline fn mux_mark_slot_error(
    mux:      H2MuxBatchState&,
    slot_idx: i64,
    item:     client::BatchResponse&,
    phase:    H2MuxStreamPhase,
    err:      http::Error,
) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    let was_active = slot.phase == H2MuxStreamPhase.Open || slot.phase == H2MuxStreamPhase.Sending;
    slot.phase = phase;
    if was_active && mux.active_count > 0 {
        mux.active_count -= 1;
    }
    mux.finished_count += 1;
    item.err = err;
}

fn mux_append_body_chunk(mux: H2MuxBatchState&, slot_idx: i64, data: const u8[:]) -> bool {
    guard data.len > 0 else { return true; }
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let off = mux.chunk_bytes.len;
    mux.chunk_bytes.append(data);
    let c_idx = mux.chunks.len as i32;
    mux.chunks.push(H2MuxBodyChunk { next: -1, off: off, len: data.len });
    let slot .= mux.slots[slot_idx];
    let prev_tail = slot.tail_chunk as i64;
    if prev_tail >= 0 && prev_tail < mux.chunks.len {
        mux.chunks[prev_tail].next = c_idx;
    } else {
        slot.head_chunk = c_idx;
    }
    slot.tail_chunk = c_idx;
    return true;
}

fn mux_apply_peer_initial_window_delta(mux: H2MuxBatchState&, delta: i64) -> bool {
    guard delta != 0 else { return true; }
    for &s in mux.slots {
        let is_live = s.phase == H2MuxStreamPhase.Sending || s.phase == H2MuxStreamPhase.Open;
        guard is_live else { continue; }
        guard delta <= 0 || s.peer_send_win <= rfc::H2_MAX_WINDOW_SIZE - delta else { return false; }
        let next_w = if delta < 0 && s.peer_send_win < goose_core::I64_MIN - delta {
            goose_core::I64_MIN
        } else {
            s.peer_send_win + delta
        };
        guard next_w <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
        s.peer_send_win = next_w;
    }
    return true;
}

fn mux_apply_settings_frame(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    conn:      net::PooledConnection&,
    hpack_enc: http2::DynamicTable&,
    mux:       H2MuxBatchState&,
) -> bool {
    let old_init = conn.h2_peer_initial_window_size;
    var tmp_state = H2RecvState { .. };
    guard process_h2_control_frame(hdr, payload, conn, hpack_enc, tmp_state, mux.ctrl_out) else {
        return false;
    }
    if tmp_state.retire_conn {
        mux.retire_conn = true;
    }
    if (hdr.flags & rfc::H2_FLAG_ACK) == 0 && conn.h2_peer_initial_window_size != old_init {
        let delta = (conn.h2_peer_initial_window_size as i64) - old_init;
        guard mux_apply_peer_initial_window_delta(mux, delta) else { return false; }
    }
    return true;
}

// Invariant(h2-goaway-retry): Latches goaway_last_id = min(goaway_last_id, last_sid), marks
// conn.no_new_exchanges = true, and transitions Pending or stream_id > goaway_last_id live slots
// to Retryable so they replay on a new connection.
fn mux_apply_goaway_frame(
    payload: const u8[:],
    conn:    net::PooledConnection&,
    mux:     H2MuxBatchState&,
) -> bool {
    guard payload.len >= 8 else { return false; }
    let last_sid = goose_core::read_be_u32(payload, 0) & rfc::H2_MAX_STREAM_ID;
    mux.saw_goaway = true;
    mux.goaway_last_id = min(mux.goaway_last_id, last_sid);
    conn.no_new_exchanges = true;
    for &s in mux.slots {
        if s.phase == H2MuxStreamPhase.Pending {
            s.phase = H2MuxStreamPhase.Retryable;
            mux.finished_count += 1;
        } else if (s.phase == H2MuxStreamPhase.Sending || s.phase == H2MuxStreamPhase.Open) &&
            s.stream_id > mux.goaway_last_id {
            s.phase = H2MuxStreamPhase.Retryable;
            if mux.active_count > 0 { mux.active_count -= 1; }
            mux.finished_count += 1;
        }
    }
    return true;
}

fn mux_handle_stream_zero_frame(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    conn:      net::PooledConnection&,
    hpack_enc: http2::DynamicTable&,
    mux:       H2MuxBatchState&,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS {
        return mux_apply_settings_frame(hdr, payload, conn, hpack_enc, mux);
    }
    if hdr.frame_type == rfc::H2_FRAME_PING {
        var tmp_state = H2RecvState { .. };
        return process_h2_control_frame(hdr, payload, conn, hpack_enc, tmp_state, mux.ctrl_out);
    }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        return mux_apply_goaway_frame(payload, conn, mux);
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return false; }
        let inc = (goose_core::read_be_u32(payload, 0) & rfc::H2_MAX_STREAM_ID) as i64;
        let next_w = goose_core::add_sat_i64(conn.h2_peer_conn_send_window, inc);
        guard inc > 0 && next_w <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
        conn.h2_peer_conn_send_window = next_w;
        return true;
    }
    return true;
}

fn mux_apply_decoded_initial_headers(
    slot:           H2MuxStreamSlot&,
    hdr_flags:      u8,
    pseudo:         const http2::PseudoHeaders&,
    max_body_bytes: u64,
    item:           client::BatchResponse&,
    mux:            H2MuxBatchState&,
    slot_idx:       i64,
) -> bool {
    guard pseudo.has_status && pseudo.status != rfc::STATUS_SWITCHING_PROTOCOLS else {
        return false;
    }
    if pseudo.status >= 100 && pseudo.status < 200 {
        guard (hdr_flags & rfc::H2_FLAG_END_STREAM) == 0 else { return false; }
        slot.interim_count += 1;
        guard http::validate_informational_response_count(slot.interim_count) else {
            return false;
        }
        item.headers.clear();
        return true;
    }
    item.status_code = pseudo.status;
    let empty_body = slot.is_head || rfc::is_empty_body_status(item.status_code);
    let cl_hdr = if empty_body { "" } else { http::find_header(item.headers, "Content-Length").trim_lws() };
    if cl_hdr.len > 0 {
        let cl_val, ok_cl = cl_hdr.parse_u64_dec();
        guard ok_cl else { return false; }
        if cl_val > max_body_bytes {
            let _ = wire::encode_rst_stream_frame(slot.stream_id, rfc::H2_ERR_CANCEL, mux.ctrl_out);
            let lim_err = http::make_error(
                rfc::STATUS_CONTENT_TOO_LARGE, "protocol", "response body exceeds limit",
            );
            mux_mark_slot_error(mux, slot_idx, item, H2MuxStreamPhase.Failed, lim_err);
            return true;
        }
        slot.expected_cl = cl_val as! i64;
    }
    slot.got_hdrs = true;
    let end_s = (hdr_flags & rfc::H2_FLAG_END_STREAM) != 0;
    if end_s || empty_body {
        guard empty_body || slot.expected_cl <= 0 else { return false; }
        if !end_s { mux.retire_conn = true; }
        slot.phase = H2MuxStreamPhase.Done;
        if mux.active_count > 0 { mux.active_count -= 1; }
        mux.finished_count += 1;
    }
    return true;
}

// Invariant(h2-hpack-sync-discard): Decodes HEADERS blocks targeting unknown or non-live slots
// into temporary maps through hpack_dec so the connection-level HPACK dynamic table stays in sync.
fn mux_finish_header_block(
    stream_id:      u32,
    hdr_flags:      u8,
    frag:           const u8[:],
    hpack_dec:      http2::DynamicTable&,
    max_body_bytes: u64,
    mux:            H2MuxBatchState&,
    out_result:     client::BatchResult&,
) -> bool {
    let slot_idx = mux_find_stream_slot(mux, stream_id);
    if slot_idx < 0 || slot_idx >= mux.slots.len {
        var discard_p = http2::PseudoHeaders { .. };
        var discard_h = http::HeaderMap { .. };
        return wire::decode_hpack_to_map(hpack_dec, frag, discard_p, discard_h, 65535, true) == rfc::H2_ERR_NO_ERROR;
    }
    let slot .= mux.slots[slot_idx];
    let r_idx = slot.req_idx;
    let is_live = slot.phase == H2MuxStreamPhase.Open || slot.phase == H2MuxStreamPhase.Sending;
    guard is_live && r_idx >= 0 && r_idx < out_result.items.len else {
        var discard_p = http2::PseudoHeaders { .. };
        var discard_h = http::HeaderMap { .. };
        return wire::decode_hpack_to_map(hpack_dec, frag, discard_p, discard_h, 65535, true) == rfc::H2_ERR_NO_ERROR;
    }
    let item .= out_result.items[r_idx];
    if !slot.got_hdrs {
        var pseudo = http2::PseudoHeaders { .. };
        let derr = wire::decode_hpack_to_map(hpack_dec, frag, pseudo, item.headers, 65535, true);
        guard derr == rfc::H2_ERR_NO_ERROR else { return false; }
        return mux_apply_decoded_initial_headers(slot, hdr_flags, pseudo, max_body_bytes, item, mux, slot_idx);
    }
    guard (hdr_flags & rfc::H2_FLAG_END_STREAM) != 0 else { return false; }
    var tr_pseudo = http2::PseudoHeaders { is_trailer: true, .. };
    let tderr = wire::decode_hpack_to_map(hpack_dec, frag, tr_pseudo, item.trailers, 8192, true);
    guard tderr == rfc::H2_ERR_NO_ERROR && !tr_pseudo.has_status else { return false; }
    guard slot.expected_cl < 0 || slot.body_total_len == (slot.expected_cl as! u64) else { return false; }
    slot.phase = H2MuxStreamPhase.Done;
    if mux.active_count > 0 { mux.active_count -= 1; }
    mux.finished_count += 1;
    return true;
}

fn mux_handle_headers_frame(
    hdr:            const http2::FrameHeader&,
    payload:        const u8[:],
    hpack_dec:      http2::DynamicTable&,
    max_body_bytes: u64,
    mux:            H2MuxBatchState&,
    out_result:     client::BatchResult&,
) -> bool {
    let frag, ferr = http2::extract_headers_frame_payload(hdr, payload);
    guard ferr == rfc::H2_ERR_NO_ERROR else { return false; }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        guard mux.cont_buf.try_set(frag) else { return false; }
        mux.cont_hdr = hdr;
        mux.cont_stream_id = hdr.stream_id;
        return true;
    }
    return mux_finish_header_block(hdr.stream_id, hdr.flags, frag, hpack_dec, max_body_bytes, mux, out_result);
}

fn mux_handle_continuation_frame(
    hdr:            const http2::FrameHeader&,
    payload:        const u8[:],
    hpack_dec:      http2::DynamicTable&,
    max_body_bytes: u64,
    mux:            H2MuxBatchState&,
    out_result:     client::BatchResult&,
) -> bool {
    guard hdr.frame_type == rfc::H2_FRAME_CONTINUATION && hdr.stream_id == mux.cont_stream_id else {
        return false;
    }
    guard mux.cont_buf.try_append(payload) else { return false; }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        return true;
    }
    let sid = mux.cont_stream_id;
    let flags = mux.cont_hdr.flags;
    mux.cont_stream_id = 0;
    return mux_finish_header_block(sid, flags, mux.cont_buf[..], hpack_dec, max_body_bytes, mux, out_result);
}

fn mux_credit_stream_data_window(
    hpack_idx: i32,
    slot:      H2MuxStreamSlot&,
    frame_len: u32,
    end_d:     bool,
    mux:       H2MuxBatchState&,
) -> bool {
    if end_d || frame_len == 0 {
        slot.pending_stream_wu = 0;
        return true;
    }
    let strm_win = if hpack_idx >= 0 && hpack_idx < g_h2_mux_local_init_win.len {
        g_h2_mux_local_init_win[hpack_idx]
    } else {
        H2_DEFAULT_CLIENT_INITIAL_WINDOW_SIZE
    };
    let strm_thr = calc_h2_wu_threshold(strm_win);
    let next_s = goose_core::add_sat_u64(slot.pending_stream_wu, frame_len);
    if next_s > rfc::H2_MAX_WINDOW_SIZE && slot.pending_stream_wu > 0 {
        guard wire::encode_window_update_frame(slot.stream_id, slot.pending_stream_wu, mux.ctrl_out) else {
            return false;
        }
        slot.pending_stream_wu = 0;
    }
    slot.pending_stream_wu = goose_core::add_sat_u64(slot.pending_stream_wu, frame_len) as u32;
    if slot.pending_stream_wu >= strm_thr {
        guard wire::encode_window_update_frame(slot.stream_id, slot.pending_stream_wu, mux.ctrl_out) else {
            return false;
        }
        slot.pending_stream_wu = 0;
    }
    return true;
}

// Invariant(h2-mux-conn-wu-first): Credits g_h2_mux_pending_conn_wu via
// credit_h2_slot_conn_window before checking whether the target stream slot exists or is live,
// preventing closed or unknown streams from stalling the connection receive window.
fn mux_handle_data_frame(
    hdr:            const http2::FrameHeader&,
    payload:        const u8[:],
    hpack_idx:      i32,
    max_body_bytes: u64,
    mux:            H2MuxBatchState&,
    out_result:     client::BatchResult&,
) -> bool {
    guard credit_h2_slot_conn_window(hpack_idx, hdr.length, mux.ctrl_out) else { return false; }
    let slot_idx = mux_find_stream_slot(mux, hdr.stream_id);
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return true; }
    let slot .= mux.slots[slot_idx];
    let r_idx = slot.req_idx;
    let is_live = slot.phase == H2MuxStreamPhase.Open || slot.phase == H2MuxStreamPhase.Sending;
    guard is_live else { return true; }
    guard slot.got_hdrs && r_idx >= 0 && r_idx < out_result.items.len else { return false; }

    let d_slice, derr = http2::extract_padded_frame_payload(hdr, payload);
    guard derr == rfc::H2_ERR_NO_ERROR else { return false; }
    let next_len = goose_core::add_sat_u64(slot.body_total_len, d_slice.len as u64);
    if next_len > max_body_bytes {
        let _ = wire::encode_rst_stream_frame(slot.stream_id, rfc::H2_ERR_CANCEL, mux.ctrl_out);
        guard r_idx >= 0 && r_idx < out_result.items.len else { return false; }
        mux_mark_slot_error(
            mux, slot_idx, out_result.items[r_idx], H2MuxStreamPhase.Failed,
            http::make_error(rfc::STATUS_CONTENT_TOO_LARGE, "protocol", "response body exceeds limit"),
        );
        return true;
    }
    guard mux_append_body_chunk(mux, slot_idx, d_slice) else { return false; }
    let end_d = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    let live_slot .= mux.slots[slot_idx];
    live_slot.body_total_len = next_len;
    guard mux_credit_stream_data_window(hpack_idx, live_slot, hdr.length, end_d, mux) else { return false; }
    if end_d {
        let cl_ok = live_slot.is_head || live_slot.expected_cl < 0 ||
            live_slot.body_total_len == (live_slot.expected_cl as! u64);
        guard cl_ok else { return false; }
        live_slot.phase = H2MuxStreamPhase.Done;
        if mux.active_count > 0 { mux.active_count -= 1; }
        mux.finished_count += 1;
    }
    return true;
}

fn mux_handle_stream_frame(
    hdr:            const http2::FrameHeader&,
    payload:        const u8[:],
    hpack_idx:      i32,
    hpack_dec:      http2::DynamicTable&,
    max_body_bytes: u64,
    mux:            H2MuxBatchState&,
    out_result:     client::BatchResult&,
) -> bool {
    guard hdr.frame_type != rfc::H2_FRAME_PUSH_PROMISE else { return false; }
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        return mux_handle_data_frame(hdr, payload, hpack_idx, max_body_bytes, mux, out_result);
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        return mux_handle_headers_frame(hdr, payload, hpack_dec, max_body_bytes, mux, out_result);
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        guard payload.len == 4 else { return false; }
        let rst_code = goose_core::read_be_u32(payload, 0);
        let slot_idx = mux_find_stream_slot(mux, hdr.stream_id);
        guard slot_idx >= 0 && slot_idx < mux.slots.len else { return true; }
        let slot .= mux.slots[slot_idx];
        let r_idx = slot.req_idx;
        let is_live = slot.phase == H2MuxStreamPhase.Open || slot.phase == H2MuxStreamPhase.Sending;
        guard is_live && r_idx >= 0 && r_idx < out_result.items.len else { return true; }
        slot.rst_code = rst_code;
        let item .= out_result.items[r_idx];
        mux_record_rst_trailer(item, rst_code);
        mux_mark_slot_error(
            mux, slot_idx, item, H2MuxStreamPhase.Reset,
            http::make_error(rfc::STATUS_BAD_GATEWAY, "h2_rst_stream", "HTTP/2 stream reset by peer"),
        );
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return false; }
        let inc = (goose_core::read_be_u32(payload, 0) & rfc::H2_MAX_STREAM_ID) as i64;
        guard inc > 0 else { return false; }
        let slot_idx = mux_find_stream_slot(mux, hdr.stream_id);
        guard slot_idx >= 0 && slot_idx < mux.slots.len else { return true; }
        let next_w = goose_core::add_sat_i64(mux.slots[slot_idx].peer_send_win, inc);
        guard next_w <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
        mux.slots[slot_idx].peer_send_win = next_w;
        return true;
    }
    return true;
}

fn mux_drain_rx_frames(
    conn:           net::PooledConnection&,
    hpack_idx:      i32,
    hpack_enc:      http2::DynamicTable&,
    hpack_dec:      http2::DynamicTable&,
    max_body_bytes: u64,
    wr_dl:          i64,
    mux:            H2MuxBatchState&,
    out_result:     client::BatchResult&,
) -> bool {
    var consumed: i64 = 0;
    defer mux.rx_accum.compact_wire_buffer(consumed);
    mux.ctrl_out.clear();
    let local_mf = get_h2_local_max_frame(hpack_idx);
    while consumed >= 0 && consumed <= mux.rx_accum.len && mux.rx_accum.len - consumed >= 9 {
        let hdr, h_err = http2::parse_frame_header(mux.rx_accum[consumed..], local_mf);
        guard h_err == rfc::H2_ERR_NO_ERROR else { return false; }
        let frame_total = 9 + (hdr.length as i64);
        guard mux.rx_accum.len - consumed >= frame_total else { break; }
        let pay_start = consumed + 9;
        let pay_end = consumed + frame_total;
        guard pay_start >= 0 && pay_start <= pay_end && pay_end <= mux.rx_accum.len else { return false; }
        let payload = mux.rx_accum[pay_start..pay_end];
        consumed = pay_end;
        guard rfc::validate_stream_id_association(hdr.stream_id, hdr.frame_type) == rfc::H2_ERR_NO_ERROR else {
            return false;
        }
        var ok_f = true;
        if mux.cont_stream_id != 0 {
            ok_f = mux_handle_continuation_frame(hdr, payload, hpack_dec, max_body_bytes, mux, out_result);
        } else if hdr.frame_type == rfc::H2_FRAME_CONTINUATION {
            ok_f = false;
        } else if hdr.stream_id == 0 {
            ok_f = mux_handle_stream_zero_frame(hdr, payload, conn, hpack_enc, mux);
        } else {
            ok_f = mux_handle_stream_frame(hdr, payload, hpack_idx, hpack_dec, max_body_bytes, mux, out_result);
        }
        guard ok_f else { return false; }
    }
    if mux.ctrl_out.len > 0 {
        if !send_all_deadline(conn.transport, mux.ctrl_out[..], wr_dl) {
            guard mux.finished_count >= mux.slots.len else { return false; }
            mux.retire_conn = true;
        }
        mux.ctrl_out.clear();
    }
    return true;
}

// Defense(tunnel-cred-strip): Strips Proxy-Authorization and hop-by-hop headers on tunneled
// batch HTTP/2 requests before encoding HEADERS frames (RFC 9110 Section 7.6.1).
fn mux_open_pending_streams(
    session:     const client::Session&,
    conn:        net::PooledConnection&,
    hpack_idx:   i32,
    hpack_enc:   http2::DynamicTable&,
    shaping:     const fingerprint::H2WireConfig&,
    reqs:        const client::BatchRequest[:],
    parsed_reqs: const BatchParsedReq[:],
    mux:         H2MuxBatchState&,
    out_result:  client::BatchResult&,
) -> bool {
    guard !mux.saw_goaway && !conn.no_new_exchanges else { return true; }
    guard ensure_h2_mux_slot(hpack_idx) else { return false; }
    let max_conc = max(conn.max_concurrent_streams, 1) as i64;
    var req_hdrs = http::HeaderMap { .. };
    var hdr_buf: u8[..65536] = [];
    for &slot in mux.slots {
        if mux.active_count >= max_conc { break; }
        guard slot.phase == H2MuxStreamPhase.Pending else { continue; }
        let stream_id = conn.next_h2_stream_id;
        if stream_id == 0 || stream_id > rfc::H2_MAX_STREAM_ID || (stream_id & 1) == 0 {
            conn.no_new_exchanges = true;
            break;
        }
        let r_idx = slot.req_idx;
        guard r_idx >= 0 && r_idx < reqs.len && r_idx < parsed_reqs.len && r_idx < out_result.items.len else {
            return false;
        }
        let req .= reqs[r_idx];
        let parsed .= parsed_reqs[r_idx];
        let res_item .= out_result.items[r_idx];
        req_hdrs.clear();
        merge_session_and_request_headers(
            req_hdrs, session.default_headers, req.headers, session.profile, session.disable_accept_encoding,
        );
        if !parsed.proxy_chain.is_direct { net::sanitize_tunnel_headers_for_origin(req_hdrs); }
        let send_preface = !conn.h2_preface_sent;
        let end_at_headers = req.body.len == 0;
        hdr_buf.clear();
        guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else { return false; }
        let peer_mf = g_h2_mux_peer_max_frame[hpack_idx];
        guard encode_h2_headers_block(
            req.method[..], parsed.url, parsed.url.is_secure_scheme(), req_hdrs, hpack_enc, stream_id,
            end_at_headers, send_preface, hdr_buf, peer_mf, shaping,
        ) else { return false; }
        mux.tx_wire.append(hdr_buf[..]);
        mark_client_h2_preface_sent(conn, hpack_idx, shaping);
        let next_sid = (stream_id as u64) + 2;
        if next_sid > rfc::H2_MAX_STREAM_ID {
            conn.next_h2_stream_id = 0x80000001;
            conn.no_new_exchanges = true;
        } else {
            conn.next_h2_stream_id = next_sid as u32;
        }
        slot.stream_id = stream_id;
        slot.is_head = req.method[..].eq_ascii_fold(rfc::METHOD_HEAD);
        slot.peer_send_win = conn.h2_peer_initial_window_size;
        slot.phase = if end_at_headers { H2MuxStreamPhase.Open } else { H2MuxStreamPhase.Sending };
        mux.active_count += 1;
        out_result.stream_count += 1;
        let _ = res_item.protocol.try_set("HTTP/2");
        let _ = res_item.effective_url.try_set(parsed.url.href[..]);
    }
    return true;
}

fn mux_queue_sending_bodies(
    conn:      net::PooledConnection&,
    hpack_idx: i32,
    reqs:      const client::BatchRequest[:],
    mux:       H2MuxBatchState&,
) -> bool {
    guard ensure_h2_mux_slot(hpack_idx) else { return false; }
    guard hpack_idx >= 0 && hpack_idx < g_h2_mux_peer_max_frame.len else { return false; }
    let max_f = g_h2_mux_peer_max_frame[hpack_idx] as i64;
    let max_frame_cap = min(max(max_f, rfc::H2_DEFAULT_MAX_FRAME_SIZE), 65520);
    var data_buf: u8[..65536] = [];
    for &slot in mux.slots {
        guard slot.phase == H2MuxStreamPhase.Sending else { continue; }
        let r_idx = slot.req_idx;
        guard r_idx >= 0 && r_idx < reqs.len else { return false; }
        let body = reqs[r_idx].body;
        let body_n = body.len;
        while conn.h2_peer_conn_send_window > 0 && slot.peer_send_win > 0 && slot.body_sent_off < body_n {
            let sent_off = slot.body_sent_off;
            guard sent_off >= 0 && sent_off < body_n else { return false; }
            let rem = body_n - sent_off;
            let avail_win = min(conn.h2_peer_conn_send_window, slot.peer_send_win);
            let chunk_len = min(rem, min(avail_win, max_frame_cap));
            guard chunk_len > 0 && chunk_len <= rem else { return false; }
            let send_end = sent_off + chunk_len;
            guard send_end >= sent_off && send_end <= body.len else { return false; }
            let is_fin = send_end >= body_n;
            data_buf.clear();
            let piece = body[sent_off..send_end];
            guard wire::encode_data_frame(slot.stream_id, piece, is_fin, data_buf) else {
                return false;
            }
            mux.tx_wire.append(data_buf[..]);
            conn.h2_peer_conn_send_window -= chunk_len;
            slot.peer_send_win -= chunk_len;
            slot.body_sent_off = send_end;
            if is_fin {
                slot.phase = H2MuxStreamPhase.Open;
            }
        }
    }
    return true;
}

fn mux_linearize_bodies(mux: const H2MuxBatchState&, out_result: client::BatchResult&) {
    for &slot in mux.slots {
        let r_idx = slot.req_idx;
        guard slot.phase == H2MuxStreamPhase.Done && r_idx >= 0 && r_idx < out_result.items.len else {
            continue;
        }
        let b_off = out_result.body_arena.len;
        let chunks_n = mux.chunks.len;
        var c_idx = slot.head_chunk as i64;
        while c_idx >= 0 && c_idx < chunks_n {
            guard c_idx < mux.chunks.len else { break; }
            let c = mux.chunks[c_idx];
            let c_off = c.off;
            let bytes_n = mux.chunk_bytes.len;
            guard c_off >= 0 && c.len >= 0 && c_off <= bytes_n && c.len <= bytes_n - c_off else {
                break;
            }
            let c_end = c_off + c.len;
            guard c_off >= 0 && c_end >= c_off && c_end <= mux.chunk_bytes.len else { break; }
            out_result.body_arena.append(mux.chunk_bytes[c_off..c_end]);
            c_idx = c.next;
        }
        guard r_idx >= 0 && r_idx < out_result.items.len else { continue; }
        let item .= out_result.items[r_idx];
        item.body_off = b_off;
        item.body_len = if out_result.body_arena.len > b_off { out_result.body_arena.len - b_off } else { 0 };
    }
}

fn mux_finalize_unfinished_slots(
    mux:         H2MuxBatchState&,
    out_result:  client::BatchResult&,
    out_retries: i64[>..]&,
) {
    for &slot in mux.slots {
        if slot.phase == H2MuxStreamPhase.Retryable {
            out_retries.push(slot.req_idx);
            continue;
        }
        if slot.phase == H2MuxStreamPhase.Pending && (mux.saw_goaway || mux.retire_conn) {
            out_retries.push(slot.req_idx);
            continue;
        }
        let is_unfinished = slot.phase == H2MuxStreamPhase.Pending ||
            slot.phase == H2MuxStreamPhase.Sending ||
            slot.phase == H2MuxStreamPhase.Open;
        let r_idx = slot.req_idx;
        if is_unfinished && r_idx >= 0 && r_idx < out_result.items.len {
            out_result.items[r_idx].err = http::make_error(
                rfc::STATUS_BAD_GATEWAY, "transport", "HTTP/2 multiplexed stream interrupted",
            );
        }
    }
}

struct H2MuxRunConfig {
    hpack_idx:      i32                       = -1,
    shaping:        fingerprint::H2WireConfig = fingerprint::H2WireConfig { .. },
    eff_timeout:    u32                       = 0,
    wr_dl:          i64                       = 0,
    max_body_bytes: u64                       = wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
}

inline fn mux_step_tx_and_pre_drain(
    session:     const client::Session&,
    conn:        net::PooledConnection&,
    cfg:         const H2MuxRunConfig&,
    hpack_enc:   http2::DynamicTable&,
    hpack_dec:   http2::DynamicTable&,
    reqs:        const client::BatchRequest[:],
    parsed_reqs: const BatchParsedReq[:],
    mux:         H2MuxBatchState&,
    out_result:  client::BatchResult&,
) -> bool {
    mux.tx_wire.clear();
    let ok_open = mux_open_pending_streams(
        session, conn, cfg.hpack_idx, hpack_enc, cfg.shaping, reqs, parsed_reqs, mux, out_result,
    );
    guard ok_open && mux_queue_sending_bodies(conn, cfg.hpack_idx, reqs, mux) else { return false; }
    if mux.tx_wire.len > 0 {
        guard send_all_deadline(conn.transport, mux.tx_wire[..], cfg.wr_dl) else { return false; }
        mux.tx_wire.clear();
    }
    if mux.active_count > 0 && mux.rx_accum.len >= 9 {
        return mux_drain_rx_frames(
            conn, cfg.hpack_idx, hpack_enc, hpack_dec, cfg.max_body_bytes, cfg.wr_dl, mux, out_result,
        );
    }
    return true;
}

fn run_h2_mux_io_loop(
    session:     const client::Session&,
    conn:        net::PooledConnection&,
    cfg:         const H2MuxRunConfig&,
    hpack_enc:   http2::DynamicTable&,
    hpack_dec:   http2::DynamicTable&,
    reqs:        const client::BatchRequest[:],
    parsed_reqs: const BatchParsedReq[:],
    mux:         H2MuxBatchState&,
    out_result:  client::BatchResult&,
) {
    let deadline_ns = wing::calc_body_deadline_ns(cfg.eff_timeout);
    let slots_n = mux.slots.len;
    var chunk: u8[32768] = [0; 32768];
    while mux.finished_count < slots_n {
        let ok_tx = mux_step_tx_and_pre_drain(
            session, conn, cfg, hpack_enc, hpack_dec, reqs, parsed_reqs, mux, out_result,
        );
        guard ok_tx else { mux.conn_failed = true; return; }
        if mux.finished_count >= mux.slots.len || mux.active_count == 0 { break; }
        let step_tmo, ok_tmo = wing::next_body_step_timeout_ms(deadline_ns, cfg.eff_timeout);
        guard ok_tmo else { mux.conn_failed = true; return; }
        let n = conn.transport.recv_slice(chunk[..], step_tmo);
        if n > 0 {
            guard n <= chunk.len else { mux.conn_failed = true; return; }
            mux.rx_accum.append(chunk[..n]);
        }
        let ok_rx = mux_drain_rx_frames(
            conn, cfg.hpack_idx, hpack_enc, hpack_dec, cfg.max_body_bytes, cfg.wr_dl, mux, out_result,
        );
        guard ok_rx else { mux.conn_failed = true; return; }
        if n <= 0 && mux.active_count > 0 { mux.conn_failed = true; return; }
    }
}

fn run_h2_mux_attempt(
    session:       client::Session&,
    conn_id:       i32,
    reqs:          const client::BatchRequest[:],
    parsed_reqs:   const BatchParsedReq[:],
    group_indices: const i64[:],
    now_ns:        i64,
    out_result:    client::BatchResult&,
    out_retries:   i64[>..]&,
) {
    var released = false;
    defer if !released { session.pool.close_pooled_connection(conn_id); };
    let c_idx = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return; }
    let conn .= session.pool.conns[c_idx];
    record_session_transport_meta(session, conn);
    let hpack_idx, is_new = net::acquire_hpack_slot_id(conn);
    guard ensure_h2_mux_slot(hpack_idx) else { return; }
    if is_new {
        http2::reset_hpack_slot(hpack_idx);
        mux_reset_slot(hpack_idx);
    }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    let shaping = fingerprint::to_wire_shaping_config(session.profile_spec);

    var mux = H2MuxBatchState { .. };
    for r_idx in group_indices {
        mux.slots.push(H2MuxStreamSlot { req_idx: r_idx, .. });
    }
    guard mux_raw_rx_take_all(hpack_idx, mux.rx_accum) else { return; }
    if conn.rx_buf.len > 0 {
        mux.rx_accum.append(conn.rx_buf[..]);
        conn.rx_buf.clear();
    }
    let max_body_bytes: u64 = if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else { wing::DEFAULT_MAX_RESPONSE_BODY_BYTES };
    let eff_timeout = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, 0);
    let wr_dl = if session.write_timeout_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(session.write_timeout_ms, 1000000))
    } else { 0 };
    let run_cfg = H2MuxRunConfig {
        hpack_idx:      hpack_idx, shaping: shaping.h2, eff_timeout: eff_timeout, wr_dl: wr_dl,
        max_body_bytes: wing::resolve_max_body_bytes(max_body_bytes),
    };
    run_h2_mux_io_loop(session, conn, run_cfg, hpack_enc, hpack_dec, reqs, parsed_reqs, mux, out_result);
    mux_linearize_bodies(mux, out_result);
    mux_finalize_unfinished_slots(mux, out_result, out_retries);

    let can_reuse = !mux.conn_failed && !mux.saw_goaway && !mux.retire_conn &&
        !conn.no_new_exchanges && mux.cont_stream_id == 0 && conn.rx_buf.try_set(mux.rx_accum[..]);
    if can_reuse {
        session.pool.release_connection(conn_id, now_ns);
        released = true;
    }
}

fn acquire_batch_origin_conn(
    session:       client::Session&,
    sample_req:    const client::BatchRequest&,
    sample_parsed: const BatchParsedReq&,
    now_sec:       i64,
    now_ms:        i64,
    now_ns:        i64,
) -> i32, http::Error {
    let host_str = sample_parsed.url.hostname();
    let port_num, port_err = validate_live_hop_target(session, sample_parsed.url, host_str);
    guard http::ok(port_err) else { return -1, port_err; }
    let is_https = sample_parsed.url.is_secure_scheme();
    var dns_candidates: net::DnsCandidate[..32] = [];
    var ech_list:       u8[..512]               = [];
    let needs_dns = sample_parsed.proxy_chain.is_direct ||
        (sample_parsed.proxy_chain.servers.len > 0 &&
            sample_parsed.proxy_chain.servers[0].scheme == net::ProxyScheme.Socks5);
    if needs_dns {
        let dns_err = resolve_and_validate_live_host(session, host_str, port_num, now_sec, dns_candidates, ech_list);
        guard http::ok(dns_err) else { return -1, dns_err; }
    }
    var dummy_req = http::new_request(sample_req.method[..], sample_parsed.url.href[..]);
    http::copy_headers(sample_req.headers, dummy_req.headers);
    let ctx = init_execution_context(session, dummy_req, sample_parsed.url);
    let pool_key = build_live_hop_pool_key(
        session, ctx, host_str, port_num, is_https, sample_parsed.proxy_chain, now_sec,
    );
    let conn_id, has_pooled = acquire_primary_pooled_connection(session, pool_key, dns_candidates[..], now_ns);
    if has_pooled {
        return conn_id, http::Error { .. };
    }
    let dial_spec = PooledDialSpec {
        proxy_url:          sample_parsed.proxy_url[..],
        host_str:           host_str,
        ech_list:           ech_list[..],
        port_num:           port_num,
        is_https:           is_https,
        connect_timeout_ms: calc_phase_timeout_ms(session.connect_timeout_ms, session.timeout_ms, 0),
        tls_timeout_ms:     calc_phase_timeout_ms(session.tls_handshake_timeout_ms, session.timeout_ms, 0),
        now_sec:            now_sec,
        now_ms:             now_ms,
        now_ns:             now_ns,
    };
    return establish_pooled_connection(session, pool_key, sample_parsed.proxy_chain, dns_candidates[..], dial_spec);
}

inline fn set_batch_item_error(out_result: client::BatchResult&, r_idx: i64, err: const http::Error&) {
    guard r_idx >= 0 && r_idx < out_result.items.len else { return; }
    out_result.items[r_idx].err = err;
}

fn execute_h1_batch_fallback(
    session:       client::Session&,
    first_conn_id: i32,
    reqs:          const client::BatchRequest[:],
    parsed_reqs:   const BatchParsedReq[:],
    group_indices: const i64[:],
    now_sec:       i64,
    now_ms:        i64,
    now_ns:        i64,
    out_result:    client::BatchResult&,
) {
    var cur_conn_id = first_conn_id;
    var tmp_resp = http::Response { .. };
    var tmp_arena = http::OverflowArena { .. };
    for r_idx, pos in group_indices {
        guard r_idx >= 0 && r_idx < reqs.len && r_idx < parsed_reqs.len && r_idx < out_result.items.len else {
            continue;
        }
        let req .= reqs[r_idx];
        let parsed .= parsed_reqs[r_idx];
        var cid = cur_conn_id;
        if pos > 0 {
            let next_cid, dial_err = acquire_batch_origin_conn(session, req, parsed, now_sec, now_ms, now_ns);
            if !http::ok(dial_err) {
                set_batch_item_error(out_result, r_idx, dial_err);
                continue;
            }
            if next_cid != cur_conn_id {
                out_result.conn_count += 1;
            }
            cid = next_cid;
            cur_conn_id = next_cid;
        }
        var hop_req = http::new_request(req.method[..], parsed.url.href[..]);
        http::copy_headers(req.headers, hop_req.headers);
        if req.body.len > 0 { hop_req.body.append(req.body); }
        hop_req.timeout = req.timeout_ms;
        var ctx = init_execution_context(session, hop_req, parsed.url);
        // Defense(tunnel-cred-strip): Strip Proxy-Authorization and hop-by-hop headers (RFC 9110 Section 7.6.1).
        if !parsed.proxy_chain.is_direct { net::sanitize_tunnel_headers_for_origin(ctx.headers); }
        http::reset_response(tmp_resp);
        http::reset_overflow_arena(tmp_arena);
        let ok_h1 = dispatch_pooled_h1_hop(
            session, cid, ctx.current_method[..], ctx, parsed.url, parsed.url.is_secure_scheme(),
            parsed.origin[..], parsed.url.pathname(), now_sec, now_ns, tmp_resp, tmp_arena,
        );
        guard r_idx >= 0 && r_idx < out_result.items.len else { continue; }
        let item .= out_result.items[r_idx];
        if !ok_h1 {
            item.err = make_pooled_exchange_error(tmp_resp, "HTTP/1.1 exchange failed");
            continue;
        }
        item.status_code = tmp_resp.status_code;
        let _ = item.protocol.try_set(tmp_resp.protocol[..]);
        let _ = item.effective_url.try_set(tmp_resp.effective_url[..]);
        http::copy_headers(tmp_resp.headers, item.headers);
        http::copy_headers(tmp_resp.trailers, item.trailers);
        item.body_off = out_result.body_arena.len;
        out_result.body_arena.append(tmp_resp.body[..]);
        item.body_len = tmp_resp.body.len;
        out_result.stream_count += 1;
    }
}

inline fn assign_batch_indices_error(
    indices:    const i64[:],
    err:        const http::Error&,
    out_result: client::BatchResult&,
) {
    for r_idx in indices {
        if r_idx >= 0 && r_idx < out_result.items.len {
            out_result.items[r_idx].err = err;
        }
    }
}

fn execute_origin_batch_group(
    session:       client::Session&,
    reqs:          const client::BatchRequest[:],
    parsed_reqs:   const BatchParsedReq[:],
    group_indices: const i64[:],
    now_sec:       i64,
    now_ms:        i64,
    now_ns:        i64,
    out_result:    client::BatchResult&,
) {
    guard group_indices.len > 0 else { return; }
    var active_indices: i64[>..] = [];
    for r_idx in group_indices { active_indices.push(r_idx); }
    var next_retries: i64[>..] = [];

    for round in H2_MAX_GOAWAY_RETRY_ROUNDS + 1 {
        guard active_indices.len > 0 else { return; }
        let sample_idx = active_indices[0];
        guard sample_idx >= 0 && sample_idx < reqs.len && sample_idx < parsed_reqs.len else { return; }
        let conn_id, dial_err = acquire_batch_origin_conn(
            session, reqs[sample_idx], parsed_reqs[sample_idx], now_sec, now_ms, now_ns,
        );
        if !http::ok(dial_err) {
            assign_batch_indices_error(active_indices[..], dial_err, out_result);
            return;
        }
        out_result.conn_count += 1;
        let c_idx = session.pool.find_connection_index(conn_id);
        let is_h2 = c_idx >= 0 && c_idx < session.pool.conns.len &&
            session.pool.conns[c_idx].protocol == net::NegotiatedProtocol.Http2;
        if !is_h2 {
            execute_h1_batch_fallback(
                session, conn_id, reqs, parsed_reqs, active_indices[..], now_sec, now_ms, now_ns, out_result,
            );
            return;
        }
        next_retries.clear();
        run_h2_mux_attempt(
            session, conn_id, reqs, parsed_reqs, active_indices[..], now_ns, out_result, next_retries,
        );
        guard next_retries.len > 0 else { return; }
        if round >= H2_MAX_GOAWAY_RETRY_ROUNDS {
            let ga_err = http::make_error(
                rfc::STATUS_BAD_GATEWAY, "transport", "HTTP/2 GOAWAY retry limit exceeded",
            );
            assign_batch_indices_error(next_retries[..], ga_err, out_result);
            return;
        }
        out_result.goaway_retries += next_retries.len as i32;
        active_indices.clear();
        for r_idx in next_retries { active_indices.push(r_idx); }
    }
}

fn prepare_batch_requests(
    session:     client::Session&,
    reqs:        const client::BatchRequest[:],
    now_sec:     i64,
    parsed_reqs: BatchParsedReq[>..]&,
    out_result:  client::BatchResult&,
) {
    let empty_q: http::QueryItem[..1] = [];
    var eff_url_buf: u8[..2048] = [];
    var merged_hdrs = http::HeaderMap { .. };
    for &req in reqs {
        let item .= out_result.items.push(client::BatchResponse { .. });
        let parsed_slot .= parsed_reqs.push(BatchParsedReq { .. });

        build_effective_url(session.base_url[..], req.url[..], empty_q[..], eff_url_buf);
        var u, u_err = url::parse(eff_url_buf[..]);
        if u_err != url::ParseError.None || !u.valid || !u.is_http_or_https() {
            item.err = http::make_error(rfc::STATUS_BAD_REQUEST, "url_parse", "invalid request url");
            continue;
        }
        if session.enable_hsts && u.scheme() == "http" && session.hsts.is_hsts_host(u.hostname(), now_sec) {
            let v_hsts = stage_client_url_hsts(u, session.hsts, true, now_sec);
            var hp = wire::begin_pipeline();
            if !hp.step(v_hsts) {
                item.err = http::make_error(rfc::STATUS_BAD_REQUEST, "hsts", "HSTS upgrade failed");
                continue;
            }
        }
        let pre_err = validate_hop_prerequisites(session, u);
        if !http::ok(pre_err) {
            item.err = pre_err;
            continue;
        }
        let chain, ok_p = resolve_effective_hop_proxy(
            session, u.hostname(), u.is_secure_scheme(), parsed_slot.proxy_url,
        );
        if !ok_p || !format_url_origin(u, parsed_slot.origin) {
            item.err = http::make_error(rfc::STATUS_BAD_REQUEST, "proxy", "invalid origin or proxy configuration");
            continue;
        }
        merged_hdrs.clear();
        merge_session_and_request_headers(
            merged_hdrs, session.default_headers, req.headers, session.profile, session.disable_accept_encoding,
        );
        parsed_slot.url = copy(u);
        parsed_slot.proxy_chain = chain;
        // Defense(h2-batch-auth-iso): Partition batch multiplexing by socket_auth_binding
        // so differing Authorization/Proxy-Authorization headers never share one H2 socket.
        parsed_slot.auth_binding = hash_socket_auth_binding(session, merged_hdrs);
        parsed_slot.valid = true;
    }
}

// Executes a batch of HTTP requests concurrently by grouping same-origin requests onto
// shared pooled HTTP/2 sockets (with per-stream RST_STREAM isolation, GOAWAY retry for
// unprocessed stream IDs, and HTTP/1.1 fallback).
fn execute_h2_batch(
    session:    client::Session&,
    reqs:       const client::BatchRequest[:],
    out_result: client::BatchResult&,
) -> bool {
    out_result.items.clear();
    out_result.body_arena.clear();
    out_result.conn_count = 0;
    out_result.stream_count = 0;
    out_result.goaway_retries = 0;
    guard reqs.len > 0 else { return true; }

    let now_us = client::effective_clock_us(session);
    let now_sec = div_euclid(now_us, 1000000);
    let now_ms = div_euclid(now_us, 1000);
    let now_ns = goose_core::mul_sat_i64(now_us, 1000);

    var parsed_reqs: BatchParsedReq[>..] = [];
    prepare_batch_requests(session, reqs, now_sec, parsed_reqs, out_result);
    let parsed_slice = parsed_reqs[..];

    var processed: bool[>..] = [];
    for &p in parsed_slice { processed.push(!p.valid); }
    var group_indices: i64[>..] = [];
    for first_idx in reqs.len {
        guard first_idx >= 0 && first_idx < processed.len && first_idx < parsed_slice.len else { continue; }
        guard !processed[first_idx] else { continue; }
        let ref_item .= parsed_slice[first_idx];
        let ref_origin = ref_item.origin[..];
        let ref_proxy = ref_item.proxy_url[..];
        let ref_auth = ref_item.auth_binding;
        group_indices.clear();
        for j in first_idx..reqs.len {
            guard j >= 0 && j < processed.len && j < parsed_slice.len else { continue; }
            guard !processed[j] else { continue; }
            let cur_item .= parsed_slice[j];
            if cur_item.origin[..] == ref_origin &&
                cur_item.proxy_url[..] == ref_proxy &&
                cur_item.auth_binding == ref_auth {
                processed[j] = true;
                group_indices.push(j);
            }
        }
        execute_origin_batch_group(
            session, reqs, parsed_slice, group_indices[..], now_sec, now_ms, now_ns, out_result,
        );
    }
    for &item in out_result.items {
        if !http::ok(item.err) { return false; }
    }
    return true;
}

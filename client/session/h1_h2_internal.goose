// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal pooled HTTP/1.1 and HTTP/2 hop dispatch, H2 request encoding, and H2 response frame loops.
namespace wing_client_internal;

import std;
import core;
import rfc.http;
import rfc.h2;
import http.request;
import http.response;
import http.headers;
import net.pool;
import net.transport;
import fingerprint.types;
import fingerprint.profile;
import http2.framing;
import http2.hpack;
import wire.types;
import wire.h1;
import wire.h1_exchange;
import wire.hpack;
import wire.h2;
import client.client;
import .dns_dial_internal;
import .hop_context_internal;
import .stage_bricks_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

const MAX_H2_MUX_QUEUE_BYTES:                i64 = 16777216;
const MAX_H2_MUX_SLOT_QUEUE_BYTES:           i64 = 4718592;
const H2_CLIENT_DEFAULT_INITIAL_WINDOW_SIZE: u32 = 4194304;
const H2_RECV_WU_THRESHOLD:                  u32 = 32768;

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

var g_h2_mux_peer_max_frame:    u32[64]              = [rfc::H2_DEFAULT_MAX_FRAME_SIZE; 64];
var g_h2_mux_recv_wu_threshold: u32[64]              = [H2_RECV_WU_THRESHOLD; 64];
var g_h2_mux_pending_conn_wu:   u32[64]              = [0; 64];
var g_h2_mux_slot_head:         i64[64]              = [0; 64];
var g_h2_mux_slot_live:         i64[64]              = [0; 64];
var g_h2_mux_total_live:        i64                  = 0;
var g_h2_mux_wins:              H2MuxWinEntry[>..]   = [];
var g_h2_mux_frames:            H2MuxFrameEntry[>..] = [];
var g_h2_mux_frame_bytes:       u8[>..]              = [];
var g_h2_mux_raw_slots:         H2MuxRawSlot[>..]    = [];
var g_h2_mux_raw_bytes:         u8[>..]              = [];

fn mux_clear_all_frame_queues() {
    g_h2_mux_frames.clear();
    g_h2_mux_frame_bytes.clear();
    g_h2_mux_total_live = 0;
    for i in 64 {
        g_h2_mux_slot_head[i] = 0;
        g_h2_mux_slot_live[i] = 0;
    }
}

fn mux_rebuild_frame_live_counts() {
    g_h2_mux_total_live = g_h2_mux_frames.len;
    for i in 64 {
        g_h2_mux_slot_head[i] = 0;
        g_h2_mux_slot_live[i] = 0;
    }
    for &f in g_h2_mux_frames {
        let s = f.slot as i32;
        if s >= 0 && s < 64 {
            g_h2_mux_slot_live[s] += 1;
        }
    }
}

fn mux_compact_frame_storage() {
    var active_cnt: i64 = 0;
    for &f in g_h2_mux_frames {
        if f.slot >= 0 && f.len > 0 { active_cnt += 1; }
    }
    if active_cnt == 0 {
        mux_clear_all_frame_queues();
        return;
    }
    var next_frames: H2MuxFrameEntry[>..] = [];
    var next_bytes:  u8[>..]              = [];
    for &f in g_h2_mux_frames {
        guard f.slot >= 0 && f.len > 0 else { continue; }
        let start = f.off;
        let end = core::add_sat_i64(start, f.len);
        guard start >= 0 && end >= start && end <= g_h2_mux_frame_bytes.len else { continue; }
        let new_off = next_bytes.len;
        next_bytes.append(g_h2_mux_frame_bytes[start..end]);
        next_frames.push(H2MuxFrameEntry { slot: f.slot, sid: f.sid, off: new_off, len: f.len });
    }
    g_h2_mux_frames = copy(next_frames);
    g_h2_mux_frame_bytes = copy(next_bytes);
    mux_rebuild_frame_live_counts();
}

fn mux_slot_queued_bytes(hpack_idx: i32) -> i64 {
    let slot16 = hpack_idx as i16;
    var total: i64 = 0;
    for &f in g_h2_mux_frames {
        if f.slot == slot16 && f.len > 0 {
            total = core::add_sat_i64(total, f.len);
        }
    }
    return total;
}

fn mux_reset_raw_slot(slot16: i16) {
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

fn mux_reset_slot(hpack_idx: i32) {
    guard hpack_idx >= 0 && hpack_idx < 64 else { return; }
    g_h2_mux_peer_max_frame[hpack_idx] = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    g_h2_mux_recv_wu_threshold[hpack_idx] = H2_RECV_WU_THRESHOLD;
    g_h2_mux_pending_conn_wu[hpack_idx] = 0;
    g_h2_mux_slot_live[hpack_idx] = 0;
    g_h2_mux_slot_head[hpack_idx] = g_h2_mux_frames.len;
    let slot16 = hpack_idx as i16;
    for &w in g_h2_mux_wins {
        if w.slot == slot16 {
            w.slot = -1;
            w.sid = 0;
            w.delta = 0;
        }
    }
    var any_frame_left = false;
    var freed_bytes: i64 = 0;
    for &f in g_h2_mux_frames {
        if f.slot == slot16 {
            freed_bytes = core::add_sat_i64(freed_bytes, f.len);
            f.slot = -1;
            f.sid = 0;
            f.len = 0;
        } else if f.slot >= 0 {
            any_frame_left = true;
        }
    }
    if !any_frame_left {
        g_h2_mux_wins.clear();
        mux_clear_all_frame_queues();
    } else if freed_bytes > 0 {
        mux_compact_frame_storage();
    }
    mux_reset_raw_slot(slot16);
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
        let end = start + r.len;
        guard start >= 0 && start <= end && end <= g_h2_mux_raw_bytes.len else { continue; }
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
        let r_end = start + r.len;
        guard start >= 0 && start <= r_end && r_end <= g_h2_mux_raw_bytes.len else {
            return false;
        }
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
    guard hpack_idx >= 0 && hpack_idx < 64 else { return false; }
    let slot16 = hpack_idx as i16;
    if g_h2_mux_raw_bytes.len > MAX_H2_MUX_SLOT_QUEUE_BYTES {
        mux_compact_raw_storage();
    }
    let handled, ok_tail = mux_try_append_raw_tail(slot16, data);
    if handled { return ok_tail; }
    var prefix: u8[>..] = [];
    guard mux_extract_raw_slot_prefix(slot16, prefix) else { return false; }
    let need = core::add_sat_i64(prefix.len, data.len);
    guard need <= MAX_H2_MUX_SLOT_QUEUE_BYTES else { return false; }
    if core::add_sat_i64(g_h2_mux_raw_bytes.len, need) > MAX_H2_MUX_QUEUE_BYTES {
        mux_compact_raw_storage();
    }
    guard core::add_sat_i64(g_h2_mux_raw_bytes.len, need) <= MAX_H2_MUX_QUEUE_BYTES else { return false; }
    let new_off = g_h2_mux_raw_bytes.len;
    g_h2_mux_raw_bytes.append(prefix[..]);
    g_h2_mux_raw_bytes.append(data);
    g_h2_mux_raw_slots.push(H2MuxRawSlot { slot: slot16, off: new_off, len: need });
    return true;
}

fn mux_try_pop_raw_slot_frame(
    r:       H2MuxRawSlot&,
    out_hdr: http2::FrameHeader&,
    out_pay: u8[..16384]&,
) -> bool, bool {
    let start = r.off;
    let end = start + r.len;
    guard start >= 0 && r.len > 0 && start <= end && end <= g_h2_mux_raw_bytes.len else {
        return false, false;
    }
    guard r.len >= rfc::H2_FRAME_HEADER_LEN else { return false, true; }
    let hdr, h_err = http2::parse_frame_header(g_h2_mux_raw_bytes[start..end], 16384);
    guard h_err == rfc::H2_ERR_NO_ERROR else { return false, false; }
    let total = rfc::H2_FRAME_HEADER_LEN + hdr.length;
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

fn mux_raw_rx_pop_frame(
    hpack_idx: i32,
    out_hdr:   http2::FrameHeader&,
    out_pay:   u8[..16384]&,
) -> bool, bool {
    guard hpack_idx >= 0 && hpack_idx < 64 else { return false, true; }
    let slot16 = hpack_idx as i16;
    var did_pop = false;
    var ok_slot = true;
    for &r in g_h2_mux_raw_slots {
        guard r.slot == slot16 && r.len > 0 else { continue; }
        did_pop, ok_slot = mux_try_pop_raw_slot_frame(r, out_hdr, out_pay);
        break;
    }
    if did_pop {
        mux_clear_raw_if_empty();
    }
    return did_pop, ok_slot;
}

fn mux_raw_rx_take_all<B>(hpack_idx: i32, dst: B&) -> bool {
    guard hpack_idx >= 0 && hpack_idx < 64 else { return true; }
    let slot16 = hpack_idx as i16;
    for &r in g_h2_mux_raw_slots {
        guard r.slot == slot16 && r.len > 0 else { continue; }
        let start = r.off;
        let end = start + r.len;
        guard start >= 0 && start <= end && end <= g_h2_mux_raw_bytes.len else { return false; }
        guard dst.try_append(g_h2_mux_raw_bytes[start..end]) else { return false; }
        r.slot = -1;
        r.off = 0;
        r.len = 0;
    }
    mux_clear_raw_if_empty();
    return true;
}

fn mux_cleanup_frames_after_pop() {
    if g_h2_mux_total_live <= 0 {
        mux_clear_all_frame_queues();
        return;
    }
    let tomb_cap = core::add_sat_i64(core::mul_sat_i64(g_h2_mux_total_live, 2), 64);
    if g_h2_mux_frame_bytes.len > MAX_H2_MUX_SLOT_QUEUE_BYTES || g_h2_mux_frames.len > tomb_cap {
        mux_compact_frame_storage();
    }
}

fn mux_pop_single_frame_entry(
    f:       H2MuxFrameEntry&,
    out_hdr: http2::FrameHeader&,
    out_pay: u8[..16384]&,
) -> bool {
    let start = f.off;
    let flen = f.len;
    let pay_start = core::add_sat_i64(start, rfc::H2_FRAME_HEADER_LEN);
    let pay_end = core::add_sat_i64(start, flen);
    guard start >= 0 && flen >= rfc::H2_FRAME_HEADER_LEN &&
        pay_start >= start && pay_end >= pay_start &&
        pay_end <= g_h2_mux_frame_bytes.len else {
        return false;
    }
    let hdr, h_err = http2::parse_frame_header(g_h2_mux_frame_bytes[start..pay_start], 16384);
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

fn mux_find_next_stream_frame_idx(hpack_idx: i32, stream_id: u32) -> i64 {
    let slot16 = hpack_idx as i16;
    let total = g_h2_mux_frames.len;
    var idx = max(0, g_h2_mux_slot_head[hpack_idx]);
    var saw_in_slot = false;
    while idx < total {
        guard idx >= 0 && idx < g_h2_mux_frames.len else { break; }
        let f .= g_h2_mux_frames[idx];
        if f.slot == slot16 {
            if !saw_in_slot {
                g_h2_mux_slot_head[hpack_idx] = idx;
                saw_in_slot = true;
            }
            if f.sid == stream_id { return idx; }
        }
        idx += 1;
    }
    return -1;
}

fn mux_pop_next_frame_for_stream(
    hpack_idx: i32,
    stream_id: u32,
    out_hdr:   http2::FrameHeader&,
    out_pay:   u8[..16384]&,
) -> bool, bool {
    guard hpack_idx >= 0 && hpack_idx < 64 && stream_id > 0 else { return false, true; }
    guard g_h2_mux_slot_live[hpack_idx] > 0 else { return false, true; }
    let idx = mux_find_next_stream_frame_idx(hpack_idx, stream_id);
    guard idx >= 0 && idx < g_h2_mux_frames.len else { return false, true; }
    let ok_pop = mux_pop_single_frame_entry(g_h2_mux_frames[idx], out_hdr, out_pay);
    guard ok_pop else { return false, false; }
    if g_h2_mux_slot_head[hpack_idx] == idx {
        g_h2_mux_slot_head[hpack_idx] = idx + 1;
    }
    g_h2_mux_slot_live[hpack_idx] -= 1;
    g_h2_mux_total_live -= 1;
    mux_cleanup_frames_after_pop();
    return true, true;
}

fn mux_add_stream_window(hpack_idx: i32, stream_id: u32, delta: i64) {
    guard hpack_idx >= 0 && hpack_idx < 64 && stream_id > 0 && delta > 0 else { return; }
    let slot16 = hpack_idx as i16;
    for &w in g_h2_mux_wins {
        if w.slot == slot16 && w.sid == stream_id {
            w.delta = core::add_sat_i64(w.delta, delta);
            return;
        }
    }
    g_h2_mux_wins.push(H2MuxWinEntry { slot: slot16, sid: stream_id, delta: delta });
}

fn mux_take_stream_window(hpack_idx: i32, stream_id: u32) -> i64 {
    guard hpack_idx >= 0 && hpack_idx < 64 && stream_id > 0 else { return 0; }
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
    guard hpack_idx >= 0 && hpack_idx < 64 && hdr.stream_id > 0 else { return false; }
    let frame_len = core::add_sat_i64(9, payload.len);
    guard core::add_sat_i64(mux_slot_queued_bytes(hpack_idx), frame_len) <= MAX_H2_MUX_SLOT_QUEUE_BYTES else {
        return false;
    }
    if core::add_sat_i64(g_h2_mux_frame_bytes.len, frame_len) > MAX_H2_MUX_QUEUE_BYTES {
        mux_compact_frame_storage();
    }
    let total_need = core::add_sat_i64(g_h2_mux_frame_bytes.len, frame_len);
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
    g_h2_mux_slot_live[hpack_idx] += 1;
    g_h2_mux_total_live += 1;
    return true;
}

fn mux_pop_frames_for_stream<B>(hpack_idx: i32, stream_id: u32, dst: B&) -> bool {
    guard hpack_idx >= 0 && hpack_idx < 64 && stream_id > 0 else { return true; }
    guard g_h2_mux_slot_live[hpack_idx] > 0 else { return true; }
    let slot16 = hpack_idx as i16;
    for &f in g_h2_mux_frames {
        guard f.slot == slot16 && f.sid == stream_id else { continue; }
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
        g_h2_mux_slot_live[hpack_idx] -= 1;
        g_h2_mux_total_live -= 1;
    }
    mux_cleanup_frames_after_pop();
    return true;
}

fn send_all_deadline(trans: net::Transport&, buf: const u8[:], deadline_ns: i64) -> bool {
    var sent_total: i64 = 0;
    while sent_total < buf.len {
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
    url_val:        const core::Url&,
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
    core::format_outgoing_host(url_val, host_buf);

    var req_wire: u8[..65536] = [];
    guard wire::encode_h1_request(
        curr_method, req_target[..], host_buf[..], headers, body,
        wire::H1HeaderFilterMode.PreserveAll, req_wire, "HTTP/1.0",
    ) else {
        return false, false;
    }
    let wr_deadline = if write_tmo_ms > 0 {
        core::add_sat_i64(core::sim_now_ns(), core::mul_sat_i64(write_tmo_ms, 1000000))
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

fn dispatch_pooled_h1_hop(
    session:     client::Session&,
    conn_id:     i32,
    curr_method: const u8[:],
    ctx:         RequestExecutionContext&,
    current_url: const core::Url&,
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
    ctx.timings.wait_us = core::add_sat_i64(
        ctx.timings.wait_us,
        div_euclid(core::sub_sat_i64(core::sim_now_ns(), send_t0), 1000),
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

enum H2RecvStatus {
    Continue,
    Complete,
    Error,
    BodyTooLarge,
}

struct H2RecvState {
    got_hdrs:             bool               = false,
    saw_goaway:           bool               = false,
    retire_conn:          bool               = false,
    await_cont:           bool               = false,
    defer_window_updates: bool               = false,
    body_limit_exceeded:  bool               = false,
    is_extended_connect:  bool               = false,
    hpack_idx:            i32                = -1,
    recv_wu_threshold:    u32                = 0,
    peer_stream_wu_inc:   i64                = 0,
    pending_conn_wu:      u32                = 0,
    pending_stream_wu:    u32                = 0,
    max_body_bytes:       u64                = wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
    cont_hdr:             http2::FrameHeader = http2::FrameHeader { .. },
    cont_buf:             u8[..65536]        = [],
}

fn build_h2_request_pseudo_headers(
    curr_method: const u8[:],
    current_url: const core::Url&,
    is_https:    bool,
    headers:     const http::HeaderMap&,
) -> http2::PseudoHeaders, bool {
    var pseudo = http2::PseudoHeaders { .. };
    var auth_buf: u8[..300] = [];
    core::format_outgoing_host(current_url, auth_buf);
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

fn encode_h2_initial_settings_and_wu<B>(
    h2_cfg: const fingerprint::H2WireConfig&,
    out:    B&,
) -> bool {
    var settings: wire::WireSetting[..16] = [];
    for &s in h2_cfg.settings {
        guard settings.try_push(wire::WireSetting { id: s.id, val: s.val }) else { break; }
    }
    let used_default_settings = settings.len == 0;
    if used_default_settings {
        let _ = settings.try_push(wire::WireSetting { id: rfc::H2_SETTING_ENABLE_PUSH, val: 0 });
        let _ = settings.try_push(wire::WireSetting {
            id:  rfc::H2_SETTING_INITIAL_WINDOW_SIZE,
            val: H2_CLIENT_DEFAULT_INITIAL_WINDOW_SIZE,
        });
    }
    guard wire::encode_settings_frame(settings[..], out) else { return false; }
    let conn_wu = if h2_cfg.window_update > 0 {
        h2_cfg.window_update
    } else if used_default_settings {
        H2_CLIENT_DEFAULT_INITIAL_WINDOW_SIZE - rfc::H2_DEFAULT_WINDOW_SIZE
    } else {
        0 as u32
    };
    if conn_wu > 0 {
        guard wire::encode_window_update_frame(0, conn_wu, out) else { return false; }
    }
    return true;
}

fn encode_h2_preface_shaping<B>(
    h2_cfg: const fingerprint::H2WireConfig&,
    out:    B&,
) -> bool {
    guard out.try_append(rfc::H2_CLIENT_PREFACE) else { return false; }
    guard encode_h2_initial_settings_and_wu(h2_cfg, out) else { return false; }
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
    current_url:    const core::Url&,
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

    let saved_dt = copy(enc_dt);
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
        enc_dt = copy(saved_dt);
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

fn calc_h2_recv_wu_threshold(h2_cfg: const fingerprint::H2WireConfig&) -> u32 {
    let used_default = h2_cfg.settings.len == 0;
    var stream_win: i64 = if used_default {
        H2_CLIENT_DEFAULT_INITIAL_WINDOW_SIZE
    } else {
        rfc::H2_DEFAULT_WINDOW_SIZE
    };
    for &s in h2_cfg.settings {
        if s.id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
            stream_win = s.val;
        }
    }
    let conn_wu: i64 = if h2_cfg.window_update > 0 {
        h2_cfg.window_update
    } else if used_default {
        H2_CLIENT_DEFAULT_INITIAL_WINDOW_SIZE - rfc::H2_DEFAULT_WINDOW_SIZE
    } else {
        0
    };
    let conn_win = min(conn_wu + rfc::H2_DEFAULT_WINDOW_SIZE, rfc::H2_MAX_WINDOW_SIZE);
    let eff_win = min(stream_win, conn_win);
    let half_win = div_euclid(eff_win, 2);
    guard half_win > 0 else { return 1; }
    return min(half_win, H2_RECV_WU_THRESHOLD) as u32;
}

inline fn mux_recv_wu_threshold(hpack_idx: i32) -> u32 {
    guard hpack_idx >= 0 && hpack_idx < 64 else { return H2_RECV_WU_THRESHOLD; }
    return g_h2_mux_recv_wu_threshold[hpack_idx];
}

inline fn record_h2_mux_recv_wu_threshold(
    hpack_idx: i32,
    h2_cfg:    const fingerprint::H2WireConfig&,
) {
    guard hpack_idx >= 0 && hpack_idx < 64 else { return; }
    g_h2_mux_recv_wu_threshold[hpack_idx] = calc_h2_recv_wu_threshold(h2_cfg);
}

inline fn mark_client_h2_preface_sent(
    conn:      net::PooledConnection&,
    hpack_idx: i32,
    h2_cfg:    const fingerprint::H2WireConfig&,
) {
    guard !conn.h2_preface_sent else { return; }
    record_h2_mux_recv_wu_threshold(hpack_idx, h2_cfg);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    for &s in h2_cfg.settings {
        if s.id != rfc::H2_SETTING_HEADER_TABLE_SIZE { continue; }
        let allowed = min(s.val as u64, http2::HPACK_MAX_ARENA_BYTES);
        hpack_dec.max_allowed_size = allowed;
        if allowed < hpack_dec.current_max_size {
            let _ = http2::update_dynamic_table_max_size(hpack_dec, allowed);
            hpack_dec.pending_min_table_size = min(hpack_dec.pending_min_table_size, allowed);
            hpack_dec.pending_size_update_req = true;
        }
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

fn encode_h2_request<B>(
    curr_method:     const u8[:],
    current_url:     const core::Url&,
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
        let hslot = conn.hpack_slot as i64;
        if hslot >= 0 && hslot < 64 {
            g_h2_mux_peer_max_frame[hslot] = val;
        }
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
            let sid = core::read_be_u16(payload, off);
            let sval = core::read_be_u32(payload, off + 2);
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
    let rst_code = core::read_be_u32(payload, 0);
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

fn h2_conn_wu_get(state: const H2RecvState&) -> u32 {
    let idx = state.hpack_idx;
    if idx >= 0 && idx < 64 {
        return g_h2_mux_pending_conn_wu[idx];
    }
    return state.pending_conn_wu;
}

fn h2_conn_wu_set(state: H2RecvState&, val: u32) {
    let idx = state.hpack_idx;
    if idx >= 0 && idx < 64 {
        g_h2_mux_pending_conn_wu[idx] = val;
    } else {
        state.pending_conn_wu = val;
    }
}

fn mux_add_realtime_conn_wu(hpack_slot: i32, pending_conn: u32&, delta: u32) {
    guard delta > 0 else { return; }
    if hpack_slot >= 0 && hpack_slot < 64 {
        g_h2_mux_pending_conn_wu[hpack_slot] = core::add_sat_u32(
            g_h2_mux_pending_conn_wu[hpack_slot], delta,
        );
    } else {
        pending_conn = core::add_sat_u32(pending_conn, delta);
    }
}

fn mux_take_realtime_conn_wu(hpack_slot: i32, pending_conn: u32&) -> u32 {
    if hpack_slot >= 0 && hpack_slot < 64 {
        return g_h2_mux_pending_conn_wu[hpack_slot];
    }
    return pending_conn;
}

fn mux_clear_realtime_conn_wu(hpack_slot: i32, pending_conn: u32&) {
    if hpack_slot >= 0 && hpack_slot < 64 {
        g_h2_mux_pending_conn_wu[hpack_slot] = 0;
    } else {
        pending_conn = 0;
    }
}

inline fn flush_h2_pending_window_updates<B>(
    stream_id: u32,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> bool {
    let conn_wu = h2_conn_wu_get(state);
    if conn_wu > 0 {
        guard wire::encode_window_update_frame(0, conn_wu, out_ctrl) else {
            return false;
        }
        h2_conn_wu_set(state, 0);
    }
    if state.pending_stream_wu > 0 {
        guard wire::encode_window_update_frame(stream_id, state.pending_stream_wu, out_ctrl) else {
            return false;
        }
        state.pending_stream_wu = 0;
    }
    return true;
}

fn credit_h2_deferred_window<B>(
    stream_id: u32,
    frame_len: u32,
    end_d:     bool,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> bool {
    if end_d {
        state.pending_stream_wu = 0;
    }
    let cur_conn = h2_conn_wu_get(state);
    let next_conn = core::add_sat_u64(cur_conn as u64, frame_len as u64);
    let next_stream = if end_d { 0 } else { core::add_sat_u64(state.pending_stream_wu as u64, frame_len as u64) };
    if next_conn > (rfc::H2_MAX_WINDOW_SIZE as u64) || next_stream > (rfc::H2_MAX_WINDOW_SIZE as u64) {
        guard flush_h2_pending_window_updates(stream_id, state, out_ctrl) else { return false; }
    }
    let base_conn = h2_conn_wu_get(state);
    h2_conn_wu_set(state, core::add_sat_u64(base_conn as u64, frame_len as u64) as u32);
    state.pending_stream_wu = if end_d {
        0
    } else {
        core::add_sat_u64(state.pending_stream_wu as u64, frame_len as u64) as u32
    };
    return true;
}

inline fn credit_h2_data_window<B>(
    stream_id: u32,
    frame_len: u32,
    end_d:     bool,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> bool {
    guard frame_len > 0 else { return true; }
    guard frame_len <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
    if !state.defer_window_updates {
        guard wire::encode_window_update_frame(0, frame_len, out_ctrl) else { return false; }
        if !end_d {
            guard wire::encode_window_update_frame(stream_id, frame_len, out_ctrl) else { return false; }
        }
        return true;
    }
    return credit_h2_deferred_window(stream_id, frame_len, end_d, state, out_ctrl);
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
    let next_len = core::add_sat_u64(resp.body.len as u64, d_slice.len as u64);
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
        guard hdr.stream_id == 0 && payload.len >= 8 && (core::read_be_u32(payload, 0) & 0x7FFFFFFF) >= stream_id else {
            return H2RecvStatus.Error, true;
        }
        state.saw_goaway = true;
        return H2RecvStatus.Continue, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return H2RecvStatus.Error, true; }
        let inc = (core::read_be_u32(payload, 0) & 0x7FFFFFFF) as i64;
        guard inc > 0 else { return H2RecvStatus.Error, true; }
        if hdr.stream_id == 0 {
            let next_win = core::add_sat_i64(conn.h2_peer_conn_send_window, inc);
            guard next_win <= rfc::H2_MAX_WINDOW_SIZE else {
                return H2RecvStatus.Error, true;
            }
            conn.h2_peer_conn_send_window = next_win;
        } else if hdr.stream_id == stream_id {
            let next_sw = core::add_sat_i64(state.peer_stream_wu_inc, inc);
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
    let saved_conn_wu = h2_conn_wu_get(state);
    let saved_stream_wu = state.pending_stream_wu;
    var committed = false;
    defer if !committed {
        resp.body.resize(saved_body_len);
        h2_conn_wu_set(state, saved_conn_wu);
        state.pending_stream_wu = saved_stream_wu;
    };
    let st = process_h2_data_frame(hdr, payload, stream_id, is_head, resp, out_arena, state, out_ctrl);
    guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return st; }
    committed = true;
    return st;
}

fn process_h2_headers_frame_tx(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    let saved_resp = copy(resp);
    let saved_dt = copy(dec_dt);
    let saved_got_hdrs = state.got_hdrs;
    let saved_retire_conn = state.retire_conn;
    let saved_await_cont = state.await_cont;
    let saved_cont_hdr = state.cont_hdr;
    var committed = false;
    defer if !committed {
        resp = copy(saved_resp);
        dec_dt = copy(saved_dt);
        state.got_hdrs = saved_got_hdrs;
        state.retire_conn = saved_retire_conn;
        state.await_cont = saved_await_cont;
        state.cont_hdr = saved_cont_hdr;
        state.cont_buf.clear();
        http::reset_overflow_arena(out_arena);
    };
    let st = process_h2_response_headers_frame(hdr, payload, is_head, dec_dt, resp, out_arena, state);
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
    guard hdr.frame_type != rfc::H2_FRAME_CONTINUATION else { return H2RecvStatus.Error; }
    let ctrl_st, handled = process_h2_non_stream_frame(
        hdr, payload, stream_id, conn, enc_dt, resp, state, out_ctrl,
    );
    if handled {
        return ctrl_st;
    }
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        return process_h2_data_frame_tx(hdr, payload, stream_id, is_head, resp, out_arena, state, out_ctrl);
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        return process_h2_headers_frame_tx(hdr, payload, is_head, dec_dt, resp, out_arena, state);
    }
    return H2RecvStatus.Continue;
}

inline fn effective_recv_wu_threshold(state: const H2RecvState&) -> u32 {
    return if state.recv_wu_threshold > 0 {
        state.recv_wu_threshold
    } else {
        mux_recv_wu_threshold(state.hpack_idx)
    };
}

fn maybe_flush_batched_wu<B>(
    stream_id: u32,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> bool {
    let wu_thresh = effective_recv_wu_threshold(state);
    if h2_conn_wu_get(state) >= wu_thresh || state.pending_stream_wu >= wu_thresh {
        return flush_h2_pending_window_updates(stream_id, state, out_ctrl);
    }
    return true;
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
    while consumed >= 0 && consumed <= rx_accum.len && rx_accum.len - consumed >= 9 {
        let hdr, h_err = http2::parse_frame_header(rx_accum[consumed..], 16384);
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
            guard flush_h2_pending_window_updates(stream_id, state, out_ctrl) else {
                return H2RecvStatus.Error;
            }
            return H2RecvStatus.Complete;
        }
    }
    guard maybe_flush_batched_wu(stream_id, state, out_ctrl) else { return H2RecvStatus.Error; }
    return H2RecvStatus.Continue;
}

inline fn rollback_h2_response_preserving_rst(
    resp:                http::Response&,
    saved_resp:          const http::Response&,
    body_limit_exceeded: bool = false,
) {
    let rst_val = http::trailer(resp, "x-wing-h2-rst-code");
    var rst_copy: u8[..16] = [];
    let has_rst = rst_val.len > 0 && rst_copy.try_set(rst_val);
    resp = copy(saved_resp);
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

fn seed_h2_recv_rx_accum(
    hpack_idx: i32,
    stream_id: u32,
    conn:      net::PooledConnection&,
    rx_accum:  u8[>..]&,
) -> bool {
    guard mux_pop_frames_for_stream(hpack_idx, stream_id, rx_accum) else { return false; }
    guard mux_raw_rx_take_all(hpack_idx, rx_accum) else { return false; }
    if conn.rx_buf.len > 0 {
        rx_accum.append(conn.rx_buf[..]);
        conn.rx_buf.clear();
    }
    return true;
}

fn stash_h2_trailing_rx(
    hpack_idx: i32,
    conn:      net::PooledConnection&,
    rx_accum:  const u8[:],
) -> bool {
    guard rx_accum.len > 0 else { return true; }
    if hpack_idx >= 0 && hpack_idx < 64 {
        return mux_raw_rx_append(hpack_idx, rx_accum);
    }
    return conn.rx_buf.try_set(rx_accum);
}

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
    let saved_resp = copy(resp);
    let saved_dt = copy(hpack_dec);
    var committed = false;
    defer if !committed {
        rollback_h2_response_preserving_rst(resp, saved_resp, state.body_limit_exceeded);
        hpack_dec = copy(saved_dt);
        http::reset_overflow_arena(out_arena);
    };
    guard seed_h2_recv_rx_accum(hpack_idx, stream_id, conn, rx_accum) else { return false; }
    let is_done = run_h2_recv_frame_loop(
        conn, rx_accum, stream_id, is_head, eff_timeout, hpack_enc, hpack_dec, resp, out_arena, state,
    );
    guard state.got_hdrs && is_done && !state.await_cont else { return false; }
    guard stash_h2_trailing_rx(hpack_idx, conn, rx_accum[..]) else { return false; }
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

fn pump_h2_flow_control_wait(
    conn:        net::PooledConnection&,
    hpack_idx:   i32,
    rx_accum:    u8[>..]&,
    stream_id:   u32,
    is_head:     bool,
    eff_timeout: u32,
    hpack_enc:   http2::DynamicTable&,
    hpack_dec:   http2::DynamicTable&,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
    state:       H2RecvState&,
    stream_win:  i64&,
    deadline_ns: i64,
) -> bool {
    var chunk:    u8[32768]  = [0; 32768];
    var ctrl_out: u8[..4096] = [];
    loop {
        let step_tmo, ok_tmo = wing::next_body_step_timeout_ms(deadline_ns, eff_timeout);
        guard ok_tmo else { return false; }
        let n = conn.transport.recv_slice(chunk[..], step_tmo);
        guard n > 0 && n <= chunk.len else { return false; }
        rx_accum.append(chunk[..n]);
        state.peer_stream_wu_inc = 0;
        let st = pump_h2_response_frames(
            conn, rx_accum, stream_id, is_head, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
        );
        guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return false; }
        let q_wu = mux_take_stream_window(hpack_idx, stream_id);
        let inc_total = core::add_sat_i64(state.peer_stream_wu_inc, q_wu);
        if inc_total > 0 {
            let next_sw = core::add_sat_i64(stream_win, inc_total);
            guard next_sw <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
            stream_win = next_sw;
        }
        if conn.h2_peer_conn_send_window > 0 && stream_win > 0 {
            return true;
        }
    }
    return false;
}

fn send_h2_chunked_request_body(
    conn:              net::PooledConnection&,
    hpack_idx:         i32,
    stream_id:         u32,
    is_head:           bool,
    body:              const u8[:],
    eff_timeout:       u32,
    wr_tmo_ms:         i64,
    rx_accum:          u8[>..]&,
    hpack_enc:         http2::DynamicTable&,
    hpack_dec:         http2::DynamicTable&,
    resp:              http::Response&,
    out_arena:         http::OverflowArena&,
    state:             H2RecvState&,
    end_stream_at_eof: bool = true,
) -> bool {
    var stream_win: i64 = conn.h2_peer_initial_window_size;
    stream_win = core::add_sat_i64(stream_win, mux_take_stream_window(hpack_idx, stream_id));
    let body_dl = wing::calc_body_deadline_ns(eff_timeout);
    let wr_dl = if wr_tmo_ms > 0 {
        core::add_sat_i64(core::sim_now_ns(), core::mul_sat_i64(wr_tmo_ms, 1000000))
    } else {
        body_dl
    };
    guard hpack_idx >= 0 && hpack_idx < 64 else { return false; }
    var data_frame: u8[..65536] = [];
    var sent_off:   i64         = 0;
    while sent_off >= 0 && sent_off < body.len {
        if conn.h2_peer_conn_send_window <= 0 || stream_win <= 0 {
            guard pump_h2_flow_control_wait(
                conn, hpack_idx, rx_accum, stream_id, is_head, eff_timeout,
                hpack_enc, hpack_dec, resp, out_arena, state, stream_win, wr_dl,
            ) else {
                return false;
            }
        }
        let max_f = g_h2_mux_peer_max_frame[hpack_idx] as i64;
        let avail_win = min(conn.h2_peer_conn_send_window, stream_win);
        let max_frame_capped = min(max(max_f, rfc::H2_DEFAULT_MAX_FRAME_SIZE), 65520);
        let chunk_len = min(body.len - sent_off, min(avail_win, max_frame_capped));
        guard chunk_len > 0 && chunk_len <= body.len - sent_off else { return false; }
        let sent_end = sent_off + chunk_len;
        guard sent_end >= sent_off && sent_end <= body.len else { return false; }
        let end_s = end_stream_at_eof && sent_end >= body.len;
        data_frame.clear();
        let data_chunk = body[sent_off..sent_end];
        guard wire::encode_data_frame(stream_id, data_chunk, end_s, data_frame) else {
            return false;
        }
        guard send_all_deadline(conn.transport, data_frame[..], wr_dl) else { return false; }
        conn.h2_peer_conn_send_window = core::sub_sat_i64(conn.h2_peer_conn_send_window, chunk_len);
        stream_win = core::sub_sat_i64(stream_win, chunk_len);
        sent_off += chunk_len;
    }
    return true;
}

fn dispatch_pooled_h2_hop(
    session:     client::Session&,
    conn_id:     i32,
    curr_method: const u8[:],
    ctx:         RequestExecutionContext&,
    current_url: const core::Url&,
    is_https:    bool,
    origin_buf:  const u8[:],
    curr_path:   const u8[:],
    now_sec:     i64,
    now_ns:      i64,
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
    guard hpack_idx >= 0 && hpack_idx < 64 else { return false; }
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
    let ok_hdrs = if ctx.body_prechunked {
        encode_h2_headers_block(
            curr_method, current_url, is_https, hop_hdrs, hpack_enc, stream_id,
            end_at_headers, send_preface, hdr_wire, g_h2_mux_peer_max_frame[hpack_idx], shaping.h2,
        )
    } else {
        encode_h2_headers_block(
            curr_method, current_url, is_https, ctx.headers, hpack_enc, stream_id,
            end_at_headers, send_preface, hdr_wire, g_h2_mux_peer_max_frame[hpack_idx], shaping.h2,
        )
    };
    guard ok_hdrs else { return false; }
    let send_t0 = core::sim_now_ns();
    let eff_timeout = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, ctx.timeout_ms);
    let wr_dl = if session.write_timeout_ms > 0 {
        core::add_sat_i64(send_t0, core::mul_sat_i64(session.write_timeout_ms, 1000000))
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
        hpack_idx:         hpack_idx,
        recv_wu_threshold: mux_recv_wu_threshold(hpack_idx),
        max_body_bytes:    wing::resolve_max_body_bytes(max_body_bytes),
        ..
    };
    var rx_accum: u8[>..] = [];
    let is_head = curr_method == "HEAD";
    if eff_body.len > 0 {
        guard send_h2_chunked_request_body(
            conn, hpack_idx, stream_id, is_head, eff_body, eff_timeout, session.write_timeout_ms,
            rx_accum, hpack_enc, hpack_dec, resp, out_arena, state, !has_trailers,
        ) else {
            return false;
        }
    }
    if has_trailers {
        var tr_wire: u8[..65536] = [];
        guard send_h2_trailers_block(
            hpack_enc, stream_id, req_trailers, g_h2_mux_peer_max_frame[hpack_idx], tr_wire,
        ) && send_all_deadline(conn.transport, tr_wire[..], wr_dl) else {
            return false;
        }
    }
    let next_sid = core::add_sat_u64(stream_id, 2);
    if next_sid > rfc::H2_MAX_STREAM_ID {
        conn.next_h2_stream_id = 0x80000001;
        conn.no_new_exchanges = true;
    } else {
        conn.next_h2_stream_id = next_sid as u32;
    }
    let send_done_ns = core::sim_now_ns();
    ctx.timings.send_us = core::add_sat_i64(
        ctx.timings.send_us, div_euclid(core::sub_sat_i64(send_done_ns, send_t0), 1000),
    );
    guard recv_h2_response_loop_with_state(
        conn, stream_id, is_head, eff_timeout, resp, out_arena, state, rx_accum,
    ) else {
        return false;
    }
    ctx.timings.wait_us = core::add_sat_i64(
        ctx.timings.wait_us,
        div_euclid(core::sub_sat_i64(core::sim_now_ns(), send_done_ns), 1000),
    );
    resp.effective_url = copy(current_url.href);
    http::copy_headers(ctx.headers, resp.sent_headers);
    if !conn.no_new_exchanges {
        session.pool.release_connection(conn_id, now_ns);
        released = true;
    }
    return true;
}

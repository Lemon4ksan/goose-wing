// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// HTTP/2 edge outbound HPACK response helpers and data transmission scheduling.
// ----------------------------------------------------------------------------
//   Split by protocol concern; shares the parent module namespace and imports.
//
// Usage:
//   Internal helpers are resolved through the parent package namespace.
// ============================================================================

namespace wing_http2;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.math;
import core.io.nest;
import core.io.molt;
import core.time.duration;
import core.time.sim;
import core.time.token_bucket;
import core.crypto.ct;
import core.ufcs_base;
import rfc.h2;
import http.headers;
import .internal;
import .framing;
import .hpack;
import .connection;
import .server_session;
import .edge_session_state;
import .edge_session_frames;
import .edge_session_ingress;

namespace core = wing_core;
namespace h2_internal = wing_h2_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Outbound HPACK Response & Header Fragmentation Helpers --------------

checkfree inline fn has_ascii_upper_h2(s: const u8[:]) -> bool {
    for c in s {
        if c >= 'A' && c <= 'Z' { return true; }
    }
    return false;
}

fn encode_h2_resp_name_val_logged(
    dt:         DynamicTable&,
    undo:       HpackUndoLog&,
    eff_name:   const u8[:],
    val:        const u8[:],
    is_sens:    bool,
    out:        u8[>..]&,
    is_trailer: bool,
) -> bool, bool {
    guard validate_field_syntax(eff_name, val) else { return true, false; }
    if is_trailer && h2_internal::is_forbidden_h2_trailer(eff_name) {
        return true, false;
    }
    let idx_mode = if is_sens {
        HpackIndexing.NeverIndexed
    } else {
        select_hpack_indexing(eff_name, val, dt.current_max_size as i64)
    };
    return encode_hpack_field_logged(dt, undo, out, eff_name, val, idx_mode, true);
}

fn encode_single_edge_resp_header_logged(
    dt:            DynamicTable&,
    undo:          HpackUndoLog&,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    e:             const http::HeaderEntry&,
    lower_name:    u8[..256]&,
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool, bool {
    let raw_name = http::resolve_entry_name_buf(headers.raw_buf[..], spill_raw, e);
    let val = http::resolve_entry_value_buf(headers.raw_buf[..], spill_raw, e);
    let in_conn = http::entries_have_connection_token(headers.entries[..], headers.raw_buf[..], spill_raw, raw_name) ||
        http::entries_have_connection_token(spill_entries, headers.raw_buf[..], spill_raw, raw_name);
    if (raw_name.len > 0 && raw_name[0] == ':') || is_forbidden_h2_field(raw_name) || in_conn {
        return true, !is_trailer;
    }
    guard raw_name.len > 0 && raw_name.len <= 65535 else { return true, false; }
    let is_sens = http::is_sensitive(e);
    if has_ascii_upper_h2(raw_name) {
        if raw_name.len > 256 {
            return false, false;
        }
        lower_name.clear();
        raw_name.to_lower_ascii(lower_name);
        return encode_h2_resp_name_val_logged(
            dt, undo, lower_name[..], val, is_sens, out, is_trailer,
        );
    }
    return encode_h2_resp_name_val_logged(dt, undo, raw_name, val, is_sens, out, is_trailer);
}

fn encode_edge_resp_entries_logged(
    dt:            DynamicTable&,
    undo:          HpackUndoLog&,
    entries:       const http::HeaderEntry[:],
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    lower_name:    u8[..256]&,
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool, bool {
    for &e in entries {
        let fast_ok, ok = encode_single_edge_resp_header_logged(
            dt, undo, headers, spill_entries, spill_raw, e, lower_name, out, is_trailer,
        );
        if !fast_ok || !ok {
            return fast_ok, ok;
        }
    }
    return true, true;
}

// Fast-path response HPACK encoder using 352 B `HpackUndoLog` instead of 230 KiB `DynamicTable` copies.
fn encode_edge_response_hpack_logged(
    dt:            DynamicTable&,
    undo:          HpackUndoLog&,
    status_code:   i32,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool, bool {
    let mark = out.len;
    if !is_trailer {
        var st_buf: u8[..8] = [];
        let st_val: i64 = status_code;
        st_val.format_i64_dec(st_buf);
        let fast_st, ok_st = encode_hpack_field_logged(
            dt, undo, out, ":status", st_buf[..], HpackIndexing.Incremental, true,
        );
        if !fast_st || !ok_st {
            out.resize(mark);
            return fast_st, ok_st;
        }
    }
    var lower_name: u8[..256] = [];
    let fast1, ok1 = encode_edge_resp_entries_logged(
        dt, undo, headers.entries[..], headers, spill_entries, spill_raw, lower_name, out, is_trailer,
    );
    if !fast1 || !ok1 {
        out.resize(mark);
        return fast1, ok1;
    }
    if spill_entries.len > 0 {
        let fast2, ok2 = encode_edge_resp_entries_logged(
            dt, undo, spill_entries, headers, spill_entries, spill_raw, lower_name, out, is_trailer,
        );
        if !fast2 || !ok2 {
            out.resize(mark);
            return fast2, ok2;
        }
    }
    return true, true;
}

fn encode_single_edge_resp_header_slices(
    dt:            DynamicTable&,
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    e:             const http::HeaderEntry&,
    lower_name:    u8[>..]&,
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool {
    let raw_name = http::resolve_entry_name_buf(headers.raw_buf[..], spill_raw, e);
    let val = http::resolve_entry_value_buf(headers.raw_buf[..], spill_raw, e);
    let in_conn = http::entries_have_connection_token(headers.entries[..], headers.raw_buf[..], spill_raw, raw_name) ||
        http::entries_have_connection_token(spill_entries, headers.raw_buf[..], spill_raw, raw_name);
    if (raw_name.len > 0 && raw_name[0] == ':') || is_forbidden_h2_field(raw_name) || in_conn {
        return !is_trailer;
    }
    guard raw_name.len > 0 && raw_name.len <= 65535 else { return false; }
    lower_name.clear();
    raw_name.to_lower_ascii(lower_name);
    guard validate_field_syntax(lower_name[..], val) else { return false; }
    if is_trailer && h2_internal::is_forbidden_h2_trailer(lower_name[..]) {
        return false;
    }
    let idx_mode = if http::is_sensitive(e) {
        HpackIndexing.NeverIndexed
    } else {
        select_hpack_indexing(lower_name[..], val, dt.current_max_size as i64)
    };
    return encode_hpack_field(dt, out, lower_name[..], val, idx_mode, true);
}

fn encode_edge_resp_entries_slices(
    dt:            DynamicTable&,
    entries:       const http::HeaderEntry[:],
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    lower_name:    u8[>..]&,
    out:           u8[>..]&,
    is_trailer:    bool = false,
) -> bool {
    for &e in entries {
        guard encode_single_edge_resp_header_slices(
            dt, headers, spill_entries, spill_raw, e, lower_name, out, is_trailer,
        ) else {
            return false;
        }
    }
    return true;
}

// Encodes HTTP/2 response `:status` (or trailers when `is_trailer`) and headers into `out`.
//
// Example:
//   status_code = 200, headers = {"content-type": "text/plain"}
//   returns: out holds HPACK bytes with ":status: 200", ok = true
fn encode_edge_response_hpack_slices(
    dt:                DynamicTable&,
    pending_sz_update: bool&,
    pending_min_sz:    u64&,
    status_code:       i32,
    headers:           const http::HeaderMap&,
    spill_entries:     const http::HeaderEntry[:],
    spill_raw:         const u8[:],
    out:               u8[>..]&,
    is_trailer:        bool = false,
) -> bool {
    let saved_dt = dt;
    let saved_pending = pending_sz_update;
    let saved_min = pending_min_sz;
    let mark = out.len;
    var committed = false;
    defer if !committed {
        dt = saved_dt;
        pending_sz_update = saved_pending;
        pending_min_sz = saved_min;
        out.resize(mark);
    };

    if pending_sz_update {
        if pending_min_sz < dt.current_max_size {
            guard rfc::hpack_encode_int(out, pending_min_sz, 5, 0x20) else { return false; }
        }
        guard rfc::hpack_encode_int(out, dt.current_max_size, 5, 0x20) else { return false; }
        pending_sz_update = false;
        pending_min_sz = dt.current_max_size;
    }

    if !is_trailer {
        var st_buf: u8[..8] = [];
        let st_val: i64 = status_code;
        st_val.format_i64_dec(st_buf);
        guard encode_hpack_field(dt, out, ":status", st_buf[..], HpackIndexing.Incremental, true) else {
            return false;
        }
    }

    var lower_name: u8[>..] = [];
    guard encode_edge_resp_entries_slices(
        dt, headers.entries[..], headers, spill_entries, spill_raw, lower_name, out, is_trailer,
    ) else {
        return false;
    }
    if spill_entries.len > 0 {
        guard encode_edge_resp_entries_slices(
            dt, spill_entries, headers, spill_entries, spill_raw, lower_name, out, is_trailer,
        ) else {
            return false;
        }
    }
    committed = true;
    return true;
}

inline fn calc_edge_hdr_flags(off: i64, next_off: i64, total_len: i64, end_stream: bool) -> u8 {
    var flags: u8 = 0;
    if off == 0 && end_stream {
        flags |= rfc::H2_FLAG_END_STREAM;
    }
    if next_off == total_len {
        flags |= rfc::H2_FLAG_END_HEADERS;
    }
    return flags;
}

fn emit_edge_header_fragments(
    slot:        H2EdgeSlot&,
    stream_id:   u32,
    hpack_bytes: const u8[:],
    end_stream:  bool,
) -> bool {
    let mark = edge_wire_out_len(slot);
    var committed = false;
    defer if !committed {
        let wo_idx = core::nest_lookup(g_h2_edge_wire_outs[..], slot.wire_out_h);
        if wo_idx >= 0 && wo_idx < g_h2_edge_wire_outs.len {
            g_h2_edge_wire_outs[wo_idx].value.buf.resize(mark);
        }
        if mark == 0 {
            release_edge_wire_out(slot);
        }
    };
    let def_mf:  i64 = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    let peer_mf: i64 = slot.conn.peer_max_frame_size;
    let max_frame = max(def_mf, peer_mf);

    let total = hpack_bytes.len;
    if total == 0 {
        let flags = calc_edge_hdr_flags(0, 0, 0, end_stream);
        guard append_edge_frame(slot, rfc::H2_FRAME_HEADERS, flags, stream_id, "") else {
            return false;
        }
        committed = true;
        return true;
    }
    var off: i64 = 0;
    while off < total {
        let cur_off = off;
        guard cur_off >= 0 && cur_off < hpack_bytes.len else { return false; }
        let take = min(total - cur_off, max_frame);
        let next_off = cur_off + take;
        guard next_off >= cur_off && next_off <= hpack_bytes.len else { return false; }
        let ftype = if cur_off == 0 { rfc::H2_FRAME_HEADERS } else { rfc::H2_FRAME_CONTINUATION };
        let flags = calc_edge_hdr_flags(cur_off, next_off, total, end_stream);
        let frag = hpack_bytes[cur_off..next_off];
        guard append_edge_frame(slot, ftype, flags, stream_id, frag) else {
            return false;
        }
        off = next_off;
    }
    committed = true;
    return true;
}

const H2_EDGE_CTRL_HEADROOM: i64 = 4096;

fn send_edge_zero_data(slot: H2EdgeSlot&, stream_id: u32, end_stream: bool) -> i64, bool {
    guard end_stream else { return 0, true; }
    let min_needed = goose_core::add_sat_i64(H2_EDGE_CTRL_HEADROOM, rfc::H2_FRAME_HEADER_LEN);
    guard goose_core::sub_sat_i64(H2_EDGE_WIRE_OUT_CAP, edge_wire_out_len(slot)) >= min_needed else {
        return 0, false;
    }
    guard append_edge_frame(slot, rfc::H2_FRAME_DATA, rfc::H2_FLAG_END_STREAM, stream_id, "") else {
        return 0, false;
    }
    close_local_stream(slot.conn, stream_id);
    return 0, true;
}

fn send_edge_data_loop(
    slot:       H2EdgeSlot&,
    s_idx:      i32,
    stream_id:  u32,
    data:       const u8[:],
    quota:      i64,
    end_stream: bool,
) -> i64 {
    guard s_idx >= 0 && s_idx < slot.conn.streams.len else { return 0; }
    let def_mf:  i64 = rfc::H2_DEFAULT_MAX_FRAME_SIZE;
    let peer_mf: i64 = slot.conn.peer_max_frame_size;
    let max_frame = max(def_mf, peer_mf);
    let min_needed = H2_EDGE_CTRL_HEADROOM + rfc::H2_FRAME_HEADER_LEN;
    let limit = min(data.len, quota);
    var sent: i64 = 0;
    while sent < limit {
        let cur_sent = sent;
        guard cur_sent >= 0 && cur_sent < data.len else { break; }
        let avail_wire = H2_EDGE_WIRE_OUT_CAP - edge_wire_out_len(slot);
        guard avail_wire > min_needed else { break; }
        let chunk = min(limit - cur_sent, min(max_frame, avail_wire - min_needed));
        guard chunk > 0 else { break; }
        let next_sent = min(max(cur_sent + chunk, cur_sent), data.len);
        guard next_sent >= cur_sent && next_sent <= data.len else { break; }
        let flags: u8 = if end_stream && next_sent == data.len { rfc::H2_FLAG_END_STREAM } else { 0 };
        let frame_data = data[cur_sent..next_sent];
        guard append_edge_frame(slot, rfc::H2_FRAME_DATA, flags, stream_id, frame_data) else {
            break;
        }
        sent = next_sent;
        slot.conn.conn_send_window -= chunk;
        guard s_idx >= 0 && s_idx < slot.conn.streams.len else { break; }
        slot.conn.streams[s_idx].send_window -= chunk;
    }
    return sent;
}

inline fn finalize_tx_chunk_advance(slot: H2EdgeSlot&, s_idx: i32, next_off: i64, buf_len: i64) {
    if next_off >= buf_len {
        let popped_h, ok_pop = core::nest_fifo_pop(g_h2_edge_tx_chunks[..], slot.stream_tx_fifo[s_idx]);
        if ok_pop { free_edge_tx_chunk(popped_h); }
        slot.stream_tx_off[s_idx] = 0;
    } else {
        slot.stream_tx_off[s_idx] = next_off;
    }
}

inline fn emit_single_tx_chunk(slot: H2EdgeSlot&, s_idx: i32, stream_id: u32, allowed: i64) -> i64 {
    let head = slot.stream_tx_fifo[s_idx].head as i64;
    guard head >= 0 && head < g_h2_edge_tx_chunks.len else { return 0; }
    let ch .= g_h2_edge_tx_chunks[head].value;
    let off = slot.stream_tx_off[s_idx];
    let next_off = off + allowed;
    guard off >= 0 && allowed >= 0 && next_off >= off && next_off <= ch.buf.len else { return 0; }
    let is_last = next_off == ch.buf.len && g_h2_edge_tx_chunks[head].next_idx < 0;
    let flags: u8 = if is_last && slot.stream_tx_end[s_idx] { rfc::H2_FLAG_END_STREAM } else { 0 };
    guard append_edge_frame(slot, rfc::H2_FRAME_DATA, flags, stream_id, ch.buf[off..next_off]) else {
        return 0;
    }
    finalize_tx_chunk_advance(slot, s_idx, next_off, ch.buf.len);
    if (flags & rfc::H2_FLAG_END_STREAM) != 0 {
        slot.stream_tx_end[s_idx] = false;
        close_local_stream(slot.conn, stream_id);
    }
    return allowed;
}

// Defense(h2-spanned-tx-txn): Gathers bytes non-destructively before `append_edge_frame` and
// pops/advances FIFO chunks only on success so a wire-out failure never drops queued body bytes.
fn emit_spanned_tx_chunks(slot: H2EdgeSlot&, s_idx: i32, stream_id: u32, allowed: i64) -> i64 {
    g_h2_edge_tx_scratch.clear();
    defer { g_h2_edge_tx_scratch.clear(); };
    var left = allowed;
    var c_idx = slot.stream_tx_fifo[s_idx].head as i64;
    var cur_off = slot.stream_tx_off[s_idx];
    var chunks_to_pop: i64 = 0;
    var final_off = cur_off;
    var queue_will_empty = false;
    let tx_chunks_len = g_h2_edge_tx_chunks.len;
    while left > 0 && c_idx >= 0 && c_idx < tx_chunks_len {
        let cur .= g_h2_edge_tx_chunks[c_idx].value;
        guard cur_off >= 0 && cur_off < cur.buf.len else { break; }
        let take = min(left, cur.buf.len - cur_off);
        let end_off = cur_off + take;
        guard take > 0 && end_off >= cur_off && end_off <= cur.buf.len else { break; }
        g_h2_edge_tx_scratch.append(cur.buf[cur_off..end_off]);
        left -= take;
        if end_off >= cur.buf.len {
            chunks_to_pop += 1;
            final_off = 0;
            let nxt = g_h2_edge_tx_chunks[c_idx].next_idx as i64;
            if nxt < 0 {
                queue_will_empty = true;
                break;
            }
            c_idx = nxt;
            cur_off = 0;
        } else {
            final_off = end_off;
            break;
        }
    }
    let flags: u8 = if queue_will_empty && slot.stream_tx_end[s_idx] { rfc::H2_FLAG_END_STREAM } else { 0 };
    guard append_edge_frame(slot, rfc::H2_FRAME_DATA, flags, stream_id, g_h2_edge_tx_scratch[..]) else {
        return 0;
    }
    for _ in chunks_to_pop {
        let popped_h, ok_pop = core::nest_fifo_pop(g_h2_edge_tx_chunks[..], slot.stream_tx_fifo[s_idx]);
        if ok_pop { free_edge_tx_chunk(popped_h); }
    }
    slot.stream_tx_off[s_idx] = final_off;
    if (flags & rfc::H2_FLAG_END_STREAM) != 0 {
        slot.stream_tx_end[s_idx] = false;
        close_local_stream(slot.conn, stream_id);
    }
    return g_h2_edge_tx_scratch.len;
}

fn emit_scheduled_stream_bytes(slot: H2EdgeSlot&, s_idx: i32, stream_id: u32, allowed: i64) -> i64 {
    guard s_idx >= 0 && s_idx < 128 && allowed > 0 else { return 0; }
    let head = slot.stream_tx_fifo[s_idx].head as i64;
    guard head >= 0 && head < g_h2_edge_tx_chunks.len else { return 0; }
    let rem_first = goose_core::sub_sat_i64(g_h2_edge_tx_chunks[head].value.buf.len, slot.stream_tx_off[s_idx]);
    if allowed <= rem_first {
        return emit_single_tx_chunk(slot, s_idx, stream_id, allowed);
    }
    return emit_spanned_tx_chunks(slot, s_idx, stream_id, allowed);
}

fn flush_edge_scheduled_writes(slot: H2EdgeSlot&) -> i64 {
    guard !slot.conn_failed && slot.queued_tx_bytes > 0 else { return 0; }
    let min_needed = H2_EDGE_CTRL_HEADROOM + rfc::H2_FRAME_HEADER_LEN;
    guard H2_EDGE_WIRE_OUT_CAP > min_needed else { return 0; }
    let wire_limit = H2_EDGE_WIRE_OUT_CAP - min_needed;
    var total_flushed: i64 = 0;
    while slot.queued_tx_bytes > 0 {
        let cur_len = edge_wire_out_len(slot);
        guard cur_len < wire_limit else { break; }
        let avail_wire = wire_limit - cur_len;
        let max_chunk = min(avail_wire as u32, slot.conn.peer_max_frame_size);
        let sid, allowed, ok = schedule_next_write(slot.conn, max_chunk);
        guard ok && allowed > 0 else { break; }
        let s_idx, found = find_stream_idx(slot.conn, sid);
        guard found else { break; }
        let written = emit_scheduled_stream_bytes(slot, s_idx, sid, allowed);
        guard written > 0 else { break; }
        slot.queued_tx_bytes = if written < slot.queued_tx_bytes { slot.queued_tx_bytes - written } else { 0 };
        total_flushed += written;
    }
    return total_flushed;
}

// Emits up to the minimum of connection window, stream window, peer max frame size, and wire space.
// Returns `(accepted, true)` on send or flow-control pause (`0`), or `(0, false)` on closed state
// or when a zero-length `end_stream` frame cannot fit in `wire_out`.
//
// Example:
//   stream send window = 1000, data.len = 2500, end_stream = true
//   returns: accepted = 1000, ok = true (END_STREAM withheld until remaining 1500 bytes are sent)
fn h2_edge_send_data(
    sess:       H2EdgeSession&,
    stream_id:  u32,
    data:       const u8[:],
    end_stream: bool,
) -> i64, bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0, false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && stream_id > 0 else { return 0, false; }

    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < slot.conn.streams.len else { return 0, false; }
    let st = slot.conn.streams[s_idx].state;
    guard (st == StreamState.Open || st == StreamState.HalfClosedRemote) &&
          s_idx < 128 && slot.stream_tx_fifo[s_idx].head < 0 && !slot.stream_tx_end[s_idx] else {
        return 0, false;
    }
    guard data.len > 0 else { return send_edge_zero_data(slot, stream_id, end_stream); }

    let quota = compute_stream_send_quota(slot.conn, stream_id);
    guard quota > 0 else { return 0, true; }

    let sent = send_edge_data_loop(slot, s_idx, stream_id, data, quota, end_stream);
    if end_stream && sent == data.len {
        close_local_stream(slot.conn, stream_id);
    } else if sent > 0 {
        sync_stream_urgency_node(slot.conn, s_idx);
    }
    return sent, true;
}

fn queue_stream_tx_chunks(
    slot:       H2EdgeSlot&,
    s_idx:      i32,
    stream_id:  u32,
    data:       const u8[:],
    end_stream: bool,
) -> i64, bool {
    guard data.len > 0 else {
        if end_stream {
            if slot.stream_tx_fifo[s_idx].head < 0 {
                return send_edge_zero_data(slot, stream_id, true);
            }
            slot.stream_tx_end[s_idx] = true;
        }
        return 0, true;
    }
    let data_n = data.len;
    var off: i64 = 0;
    while off >= 0 && off < data_n {
        let take = min(data.len - off, H2_EDGE_EV_DATA_CAP);
        let end_off = off + take;
        guard take > 0 && end_off >= off && end_off <= data.len else { break; }
        let c_h = alloc_edge_tx_chunk(data[off..end_off]);
        guard c_h.generation != 0 else { break; }
        let _ = core::nest_fifo_push(g_h2_edge_tx_chunks[..], slot.stream_tx_fifo[s_idx], c_h);
        off = end_off;
    }
    guard off > 0 else { return 0, true; }
    if end_stream && off == data.len {
        slot.stream_tx_end[s_idx] = true;
    }
    slot.queued_tx_bytes = goose_core::add_sat_i64(slot.queued_tx_bytes, off);
    let _ = enqueue_stream_send_bytes(slot.conn, stream_id, off as u32);
    return off, true;
}

// Queues outbound DATA into the RFC 9218 per-stream scheduler for priority-ordered wire emission.
fn h2_edge_queue_data(
    sess:       H2EdgeSession&,
    stream_id:  u32,
    data:       const u8[:],
    end_stream: bool,
) -> i64, bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0, false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && stream_id > 0 else { return 0, false; }
    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found && s_idx >= 0 && s_idx < 128 && s_idx < slot.conn.streams.len else { return 0, false; }
    let st = slot.conn.streams[s_idx].state;
    guard (st == StreamState.Open || st == StreamState.HalfClosedRemote) && !slot.stream_tx_end[s_idx] else {
        return 0, false;
    }
    return queue_stream_tx_chunks(slot, s_idx, stream_id, data, end_stream);
}

// Flushes queued outbound DATA frames using the RFC 9218 urgency scheduler into `wire_out`.
fn h2_edge_flush_writes(sess: H2EdgeSession&) -> i64 {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0; }
    return flush_edge_scheduled_writes(g_h2_edge_slots[idx].value);
}

// Emits a RST_STREAM frame and closes the local stream state (RFC 9113 Section 6.4).
fn h2_edge_reset_stream(sess: H2EdgeSession&, stream_id: u32, error_code: u32) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && stream_id > 0 && (stream_id & 1) == 1 else { return false; }
    let s_idx, found = find_stream_idx(slot.conn, stream_id);
    guard found || h2_internal::is_closed_stream_id(slot.conn, stream_id) else { return false; }
    guard emit_edge_rst_stream(slot, stream_id, error_code) else { return false; }
    if found {
        clear_stream_tx_queue(slot, s_idx);
    }
    reset_stream(slot.conn, stream_id);
    return true;
}

// Emits a PING frame (`ack` sets ACK bit) on stream 0 (RFC 9113 Section 6.7).
fn h2_edge_send_ping(sess: H2EdgeSession&, opaque_data: u64, ack: bool = false) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed else { return false; }
    return emit_edge_ping(slot, opaque_data, ack);
}

// Defense(h2-settings-server-push): Validates outbound SETTINGS as receiver-is-client so a
// server never emits SETTINGS_ENABLE_PUSH=1 (RFC 9113 §6.5.2); removing causes peer GOAWAY.
inline fn is_supported_edge_send_setting(st: const H2Setting&) -> bool {
    if validate_settings_parameter(st.id, st.value, true) != rfc::H2_ERR_NO_ERROR {
        return false;
    }
    if st.id == rfc::H2_SETTING_MAX_FRAME_SIZE &&
       st.value > H2_EDGE_WIRE_IN_CAP - rfc::H2_FRAME_HEADER_LEN {
        return false;
    }
    if st.id == rfc::H2_SETTING_HEADER_TABLE_SIZE && st.value > HPACK_MAX_ARENA_BYTES {
        return false;
    }
    return true;
}

inline fn apply_or_defer_edge_setting(
    slot:    H2EdgeSlot&,
    st:      const H2Setting&,
    pending: H2PendingSettingsEntry&,
) {
    if st.id == rfc::H2_SETTING_MAX_CONCURRENT_STREAMS {
        let eff = min(st.value, H2_EDGE_MAX_STREAMS);
        if eff >= slot.conn.max_concurrent_streams {
            slot.conn.max_concurrent_streams = eff;
        } else {
            pending.has_max_concurrent = true;
            pending.max_concurrent = eff;
        }
    } else if st.id == rfc::H2_SETTING_MAX_FRAME_SIZE {
        if st.value >= slot.conn.local_max_frame_size {
            slot.conn.local_max_frame_size = st.value;
        } else {
            pending.has_max_frame_size = true;
            pending.max_frame_size = st.value;
        }
    } else if st.id == rfc::H2_SETTING_MAX_HEADER_LIST_SIZE {
        let eff = min(st.value, H2_EDGE_MAX_HEADER_LIST);
        if eff >= slot.conn.max_header_list_size {
            slot.conn.max_header_list_size = eff;
        } else {
            pending.has_max_header_list_size = true;
            pending.max_header_list_size = eff;
        }
    } else if st.id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
        let new_w = st.value as i64;
        if new_w >= slot.conn.local_initial_window_size {
            apply_local_initial_window_size(slot.conn, new_w);
        } else {
            pending.has_initial_window = true;
            pending.initial_window = new_w;
        }
    } else if st.id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
        let new_sz = st.value as u64;
        if new_sz >= slot.conn.hpack_dec.max_allowed_size {
            slot.conn.hpack_dec.max_allowed_size = new_sz;
        } else {
            pending.has_header_table_size = true;
            pending.header_table_size = new_sz;
        }
    } else if st.id == rfc::H2_SETTING_ENABLE_CONNECT_PROTO {
        if st.value >= slot.conn.enable_connect_protocol {
            slot.conn.enable_connect_protocol = st.value;
        } else {
            pending.has_enable_connect = true;
            pending.enable_connect = st.value;
        }
    } else if st.id == rfc::H2_SETTING_NO_RFC7540_PRIORITIES {
        pending.has_no_rfc7540_prio = true;
        pending.no_rfc7540_prio = st.value != 0;
    }
}

// Validates and emits a non-ACK SETTINGS frame, updating matching server-side connection limits (RFC 9113 Section 6.5).
fn h2_edge_send_settings(sess: H2EdgeSession&, settings: const H2Setting[:]) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && slot.pending_settings.len < slot.pending_settings.cap else { return false; }
    var p: u8[>..] = [];
    for &st in settings {
        guard is_supported_edge_send_setting(st) else { return false; }
        p.append_u16_be(st.id);
        p.append_u32_be(st.value);
    }
    guard append_edge_frame(slot, rfc::H2_FRAME_SETTINGS, rfc::H2_FLAG_NONE, 0, p[..]) else {
        return false;
    }
    var pending = H2PendingSettingsEntry { active: true, .. };
    for &st in settings {
        apply_or_defer_edge_setting(slot, st, pending);
    }
    let _ = slot.pending_settings.try_push(pending);
    return true;
}

// Phase 1 of graceful shutdown: emits GOAWAY(2^31-1) + PING(shutdown_ping_opaque) while accepting in-flight streams.
fn h2_edge_begin_graceful_shutdown(sess: H2EdgeSession&, error_code: u32 = 0) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed && !slot.conn.goaway_sent else { return false; }
    if slot.conn.shutdown_notice_sent {
        return true;
    }
    let mark = edge_wire_out_len(slot);
    var committed = false;
    defer if !committed {
        let wo_idx = core::nest_lookup(g_h2_edge_wire_outs[..], slot.wire_out_h);
        if wo_idx >= 0 && wo_idx < g_h2_edge_wire_outs.len {
            g_h2_edge_wire_outs[wo_idx].value.buf.resize(mark);
        }
        if mark == 0 {
            release_edge_wire_out(slot);
        }
    };
    guard emit_edge_goaway_with_id(slot, 0x7FFFFFFF, error_code, false) else { return false; }
    guard emit_edge_ping(slot, slot.conn.shutdown_ping_opaque, false) else { return false; }
    slot.conn.shutdown_notice_sent = true;
    slot.shutdown_error_code = error_code;
    committed = true;
    return true;
}

// Phase 2 of graceful shutdown: emits final GOAWAY carrying `last_peer_stream_id` (RFC 9113 Section 6.8).
fn h2_edge_finish_graceful_shutdown(sess: H2EdgeSession&, error_code: u32 = 0) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    let slot .= g_h2_edge_slots[idx].value;
    guard !slot.conn_failed else { return false; }
    if slot.conn.goaway_sent {
        return true;
    }
    return emit_edge_goaway(slot, error_code);
}

// Emits a GOAWAY frame carrying the highest peer-initiated stream ID processed (RFC 9113 Section 6.8).
fn h2_edge_send_goaway(sess: H2EdgeSession&, error_code: u32) -> bool {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return false; }
    return emit_edge_goaway(g_h2_edge_slots[idx].value, error_code);
}

// Drains all queued outbound HTTP/2 wire bytes from `sess` into `out_wire`, returning byte count copied.
fn h2_edge_drain_wire(sess: H2EdgeSession&, out_wire: u8[>..]&) -> i64 {
    let idx = lookup_live_edge_slot_idx(sess);
    guard idx >= 0 && idx < g_h2_edge_slots.len else { return 0; }
    let slot .= g_h2_edge_slots[idx].value;
    if slot.queued_tx_bytes > 0 {
        let _ = flush_edge_scheduled_writes(slot);
    }
    let wo_idx = core::nest_lookup(g_h2_edge_wire_outs[..], slot.wire_out_h);
    guard wo_idx >= 0 && wo_idx < g_h2_edge_wire_outs.len else { return 0; }
    let buf .= g_h2_edge_wire_outs[wo_idx].value.buf;
    let n = buf.len;
    guard n > 0 else {
        release_edge_wire_out(slot);
        return 0;
    }
    out_wire.append(buf[..]);
    release_edge_wire_out(slot);
    while slot.queued_control_acks > 0 {
        ack_control_frame_flushed(slot.conn);
        slot.queued_control_acks -= 1;
    }
    return n;
}

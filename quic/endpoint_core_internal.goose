// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Role-agnostic QUIC endpoint transport core shared by server_endpoint and endpoint:
// slab buffers, sent-chunk retirement, stream RX/TX framing, flow control, and PTO/loss math.
// ============================================================================
// Endpoint Transport Core (quic/endpoint_core_internal.goose, RFC 9000/9002)
// ----------------------------------------------------------------------------
//   Slabs/Streams: ep_slab_pool_trim / ep_stream_{find_or_alloc,arena_trim}
//     -> ep_{read,write,ingest}_stream_bytes / ep_apply_{reset,stop_sending}_frame
//   TX/Recovery: ep_encode_app_* / ep_seal_and_track_packet / ep_run_loss_detection
//     -> ep_retire_acked_chunks_in_space / ep_mark_lost_chunks_in_space / PTO
//   Index maps: ep_{conn_id,cid}_map_{find,insert,remove,clear}
//
// Usage:
//   let n = quic_internal::ep_calc_total_in_flight_bytes(conn);
// ============================================================================
namespace wing_quic_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.h3_quic;
import .packet;
import .packet_internal;
import .frames;
import .frames_internal;
import .stream;
import .flow_control;
import .AckFrame;
import .bbr;
import .internal;
import .conn_internal;
import .conn_crypto_internal;
import .connection;

namespace core = wing_core;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

// ---- Shared Endpoint Limits & Constants ------------------------------------

const QUIC_EP_DEFAULT_WINDOW:        u64 = 65536;
const QUIC_EP_MAX_STREAM_TX_BUF:     u64 = 262144;
const QUIC_EP_SLAB_BYTES:            u64 = 4096;
const QUIC_EP_SLAB_SHIFT:            u64 = 12;
const QUIC_EP_SLAB_MASK:             u64 = 4095;
const QUIC_EP_MAX_DGRAM_OUT:         u64 = 1280;
const QUIC_EP_INIT_MAX_STREAMS_BIDI: u64 = 100;
const QUIC_EP_INIT_MAX_STREAMS_UNI:  u64 = 100;

// ---- Shared Slab & Stream Arena Types -------------------------------------

struct QuicEpSlab {
    active:   bool     = false,
    next_idx: i64      = -1,
    data:     u8[4096] = [0; 4096],
}

struct QuicEpStreamRx {
    active:             bool                 = false,
    conn_idx:           i64                  = -1,
    conn_id:            u64                  = 0,
    stream_id:          u64                  = 0,
    rx_base_offset:     u64                  = 0,
    rx_contiguous_end:  u64                  = 0,
    rx_final_size:      u64                  = 0,
    rx_fin_received:    bool                 = false,
    rx_fin_delivered:   bool                 = false,
    rx_reset_received:  bool                 = false,
    rx_reset_delivered: bool                 = false,
    rx_reset_error:     u64                  = 0,
    rx_stop_queued:     bool                 = false,
    rx_stop_sent:       bool                 = false,
    rx_stop_acked:      bool                 = false,
    rx_stop_error:      u64                  = 0,
    rx_readable_queued: bool                 = false,
    need_max_sd_tx:     bool                 = false,
    max_sd_tx_val:      u64                  = 0,
    rx_intervals:       quic::Interval[..64] = [],
    rx_head_off:        u64                  = 0,
    rx_buf_len:         u64                  = 0,
    rx_slabs:           i64[..66]            = [],
}

struct QuicEpStreamTx {
    active:              bool      = false,
    tx_unacked_base:     u64       = 0,
    tx_next_offset:      u64       = 0,
    tx_fin_queued:       bool      = false,
    tx_fin_sent:         bool      = false,
    tx_fin_acked:        bool      = false,
    tx_reset_queued:     bool      = false,
    tx_reset_sent:       bool      = false,
    tx_reset_acked:      bool      = false,
    tx_stop_notified:    bool      = false,
    tx_reset_error:      u64       = 0,
    tx_reset_final_size: u64       = 0,
    tx_head_off:         u64       = 0,
    tx_buf_len:          u64       = 0,
    tx_slabs:            i64[..66] = [],
}

struct QuicEpStreamSlot {
    rx: QuicEpStreamRx = QuicEpStreamRx { .. },
    tx: QuicEpStreamTx = QuicEpStreamTx { .. },
}

struct QuicEpStreamArena {
    slots: QuicEpStreamSlot[>..] = [],
}

// ---- Slab Pool & Byte Operations -------------------------------------------

fn ep_slab_alloc(slabs: QuicEpSlab[>..]&, free_slab: i64&) -> i64 {
    let idx = core::intrusive_acquire(slabs, free_slab);
    guard idx >= 0 && idx < slabs.len else { return -1; }
    slabs[idx].active = true;
    return idx;
}

fn ep_slab_free(slabs: QuicEpSlab[>..]&, free_slab: i64&, idx: i64) {
    guard idx >= 0 && idx < slabs.len && slabs[idx].active else { return; }
    let slab .= slabs[idx];
    core::secure_zeroize_slice(slab.data[..]);
    slab.active = false;
    core::intrusive_release(slabs, free_slab, idx);
}

fn ep_slab_free_all(
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    slabs:      i64[..66]&,
    head_off:   u64&,
    buf_len:    u64&,
) {
    for k in slabs.len {
        ep_slab_free(pool_slabs, free_slab, slabs[k]);
    }
    slabs.clear();
    head_off = 0;
    buf_len = 0;
}

fn ep_slab_write_at(
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    slabs:      i64[..66]&,
    head_off:   u64,
    buf_len:    u64&,
    rel_off:    u64,
    src:        const u8[:],
) -> bool {
    let src_len = src.len as u64;
    let end_rel = goose_core::add_sat_u64(rel_off, src_len);
    let needed_abs = goose_core::add_sat_u64(head_off, end_rel);
    let needed_slabs = if needed_abs == 0 {
        0
    } else {
        goose_core::add_sat_u64(needed_abs, QUIC_EP_SLAB_MASK) >> QUIC_EP_SLAB_SHIFT
    };
    let needed_slabs_i = needed_slabs as i64;
    guard needed_slabs <= (slabs.cap as u64) else { return false; }
    while slabs.len < needed_slabs_i {
        let sid = ep_slab_alloc(pool_slabs, free_slab);
        guard slabs.try_push(sid) else {
            ep_slab_free(pool_slabs, free_slab, sid);
            return false;
        }
    }
    var src_pos: i64 = 0;
    let total_i = src.len;
    let base_abs = (head_off + rel_off) as i64;
    let slab_mask_i = QUIC_EP_SLAB_MASK as i64;
    let slab_shift_i = QUIC_EP_SLAB_SHIFT as i64;
    let slab_bytes_i = QUIC_EP_SLAB_BYTES as i64;
    while src_pos < total_i {
        let abs_pos = base_abs + src_pos;
        let si = abs_pos >> slab_shift_i;
        let in_off = abs_pos & slab_mask_i;
        let chunk = min(total_i - src_pos, slab_bytes_i - in_off);
        guard si >= 0 && si < slabs.len else { return false; }
        let slab_id = slabs[si];
        guard slab_id >= 0 && slab_id < pool_slabs.len else { return false; }
        let slab .= pool_slabs[slab_id];
        let dst_end = in_off + chunk;
        let src_end = src_pos + chunk;
        guard in_off >= 0 && dst_end >= in_off && dst_end <= slab.data.len
            && src_pos >= 0 && src_end >= src_pos && src_end <= src.len else {
            return false;
        }
        slab.data[in_off..dst_end].copy_from(src[src_pos..src_end]);
        src_pos += chunk;
    }
    if end_rel > buf_len {
        buf_len = end_rel;
    }
    return true;
}

fn ep_slab_read_into<B>(
    pool_slabs: const QuicEpSlab[>..]&,
    slabs:      const i64[..66]&,
    head_off:   u64,
    buf_len:    u64,
    rel_off:    u64,
    count:      u64,
    out:        B&,
) -> bool {
    guard goose_core::add_sat_u64(rel_off, count) <= buf_len else { return false; }
    let saved_len = out.len;
    let total_i = count as i64;
    let max_abs = goose_core::mul_sat_u64(slabs.cap as u64, QUIC_EP_SLAB_BYTES);
    let end_abs = goose_core::add_sat_u64(head_off, goose_core::add_sat_u64(rel_off, count));
    guard total_i >= 0 && end_abs <= max_abs else { return false; }
    let base_abs = (head_off + rel_off) as i64;
    let slab_mask_i = QUIC_EP_SLAB_MASK as i64;
    let slab_shift_i = QUIC_EP_SLAB_SHIFT as i64;
    let slab_bytes_i = QUIC_EP_SLAB_BYTES as i64;
    var pos: i64 = 0;
    while pos < total_i {
        let abs_pos = base_abs + pos;
        let si = abs_pos >> slab_shift_i;
        let in_off = abs_pos & slab_mask_i;
        let chunk = min(total_i - pos, slab_bytes_i - in_off);
        guard si >= 0 && si < slabs.len else {
            out.resize(saved_len);
            return false;
        }
        let slab_id = slabs[si];
        guard slab_id >= 0 && slab_id < pool_slabs.len else {
            out.resize(saved_len);
            return false;
        }
        let slab .= pool_slabs[slab_id];
        let dst_end = in_off + chunk;
        guard in_off >= 0 && dst_end >= in_off && dst_end <= slab.data.len else {
            out.resize(saved_len);
            return false;
        }
        guard out.try_append(slab.data[in_off..dst_end]) else {
            out.resize(saved_len);
            return false;
        }
        pos += chunk;
    }
    return true;
}

fn ep_slab_copy_slice(
    pool_slabs: const QuicEpSlab[>..]&,
    slabs:      const i64[..66]&,
    head_off:   u64,
    buf_len:    u64,
    rel_off:    u64,
    count:      u64,
    out:        u8[..1500]&,
) -> bool {
    out.clear();
    guard count <= (out.cap as u64) else { return false; }
    return ep_slab_read_into(pool_slabs, slabs, head_off, buf_len, rel_off, count, out);
}

fn ep_slab_consume_front(
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    slabs:      i64[..66]&,
    head_off:   u64&,
    buf_len:    u64&,
    drop_n:     u64,
) {
    guard drop_n > 0 else { return; }
    if drop_n >= buf_len {
        ep_slab_free_all(pool_slabs, free_slab, slabs, head_off, buf_len);
        return;
    }
    let new_abs = head_off + drop_n;
    let drop_slabs = (new_abs >> QUIC_EP_SLAB_SHIFT) as i64;
    if drop_slabs > 0 && drop_slabs <= slabs.len {
        for k in drop_slabs {
            ep_slab_free(pool_slabs, free_slab, slabs[k]);
        }
        let rem_slabs = slabs.len - drop_slabs;
        for k in rem_slabs {
            let src_k = k + drop_slabs;
            if src_k < slabs.len { slabs[k] = slabs[src_k]; }
        }
        slabs.resize(rem_slabs);
    }
    head_off = new_abs & QUIC_EP_SLAB_MASK;
    buf_len -= drop_n;
}

// ---- Stream Arena & Stream TX/RX Operations --------------------------------

fn ep_stream_find_or_alloc(
    arena:     QuicEpStreamArena&,
    conn_idx:  i64,
    conn_id:   u64,
    stream_id: u64,
    create:    bool,
) -> i64 {
    var free_idx: i64 = -1;
    for i in arena.slots.len {
        let rx .= arena.slots[i].rx;
        if !rx.active {
            if free_idx < 0 { free_idx = i; }
            continue;
        }
        if rx.conn_idx == conn_idx && rx.conn_id == conn_id && rx.stream_id == stream_id {
            return i;
        }
    }
    guard create else { return -1; }
    if free_idx < 0 {
        free_idx = arena.slots.len;
        arena.slots.push(QuicEpStreamSlot { .. });
    }
    guard free_idx >= 0 && free_idx < arena.slots.len else { return -1; }
    arena.slots[free_idx].rx = QuicEpStreamRx {
        active:    true,
        conn_idx:  conn_idx,
        conn_id:   conn_id,
        stream_id: stream_id,
        ..
    };
    arena.slots[free_idx].tx = QuicEpStreamTx { active: true, .. };
    return free_idx;
}

fn ep_stream_release(
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    s_slot:     i64,
) {
    guard s_slot >= 0 && s_slot < arena.slots.len else { return; }
    let rx .= arena.slots[s_slot].rx;
    let tx .= arena.slots[s_slot].tx;
    ep_slab_free_all(pool_slabs, free_slab, rx.rx_slabs, rx.rx_head_off, rx.rx_buf_len);
    ep_slab_free_all(pool_slabs, free_slab, tx.tx_slabs, tx.tx_head_off, tx.tx_buf_len);
    rx = QuicEpStreamRx { .. };
    tx = QuicEpStreamTx { .. };
}

fn ep_stream_free_conn(
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    conn_idx:   i64,
    conn_id:    u64,
) {
    for i in arena.slots.len {
        guard i < arena.slots.len else { break; }
        let rx .= arena.slots[i].rx;
        if rx.active && rx.conn_idx == conn_idx && rx.conn_id == conn_id {
            ep_stream_release(arena, pool_slabs, free_slab, i);
        }
    }
}

fn ep_stream_is_tx_stopped(tx: const QuicEpStreamTx&) -> bool {
    return tx.tx_reset_queued || tx.tx_reset_sent || tx.tx_reset_acked;
}

fn ep_stream_merge_rx_interval(rx: QuicEpStreamRx&, start: u64, end_off: u64) -> bool {
    guard merge_reassembly_interval(rx.rx_intervals, start, end_off) else {
        return false;
    }
    if rx.rx_intervals.len > 0 && rx.rx_intervals[0].start <= rx.rx_base_offset {
        rx.rx_contiguous_end = max(rx.rx_contiguous_end, rx.rx_intervals[0].end);
    }
    return true;
}

// ---- Sent Chunk Tracking, ACK Retirement & Loss Detection ------------------

fn ep_has_sent_chunk_room(chunks: const quic::QuicSentChunk[..256]&, needed: u64 = 1) -> bool {
    guard needed <= (chunks.cap as u64) else { return false; }
    let need_i = needed as i64;
    var avail = chunks.cap - chunks.len;
    if avail >= need_i {
        return true;
    }
    for i in chunks.len {
        if !chunks[i].active {
            avail += 1;
            if avail >= need_i {
                return true;
            }
        }
    }
    return false;
}

fn ep_try_track_tx_chunk(
    chunks:    quic::QuicSentChunk[..256]&,
    space:     quic::PnSpaceId,
    pn:        u64,
    kind:      quic::QuicSentChunkKind,
    stream_id: u64,
    offset:    u64,
    length:    u64,
    fin:       bool,
    val:       u64,
    path_id:   u64 = 0,
) -> bool {
    let chunk = quic::QuicSentChunk {
        active:     true,
        in_flight:  true,
        retransmit: false,
        space:      space,
        pn:         pn,
        path_id:    path_id,
        kind:       kind,
        stream_id:  stream_id,
        offset:     offset,
        length:     length,
        fin:        fin,
        val:        val,
    };
    for i in chunks.len {
        if !chunks[i].active {
            chunks[i] = chunk;
            return true;
        }
    }
    return chunks.try_push(chunk);
}

fn ep_commit_retx_chunk(
    chunks:      quic::QuicSentChunk[..256]&,
    ch_idx:      i64,
    pn:          u64,
    val:         u64,
    new_path_id: u64 = 0,
) -> bool {
    guard ch_idx >= 0 && ch_idx < chunks.len else { return false; }
    let ch .= chunks[ch_idx];
    if !ch.in_flight {
        ch.pn = pn;
        ch.path_id = new_path_id;
        ch.in_flight = true;
        ch.retransmit = false;
        ch.val = val;
        return true;
    }
    let copy_ch = ch;
    ch.retransmit = false;
    return ep_try_track_tx_chunk(
        chunks, copy_ch.space, pn, copy_ch.kind,
        copy_ch.stream_id, copy_ch.offset, copy_ch.length, copy_ch.fin, val, new_path_id,
    );
}

fn ep_retire_space_chunks(chunks: quic::QuicSentChunk[..256]&, space_id: quic::PnSpaceId) {
    for i in chunks.len {
        if chunks[i].active && chunks[i].space == space_id {
            chunks[i].active = false;
        }
    }
}

fn ep_find_pending_retx_chunk(chunks: const quic::QuicSentChunk[..256]&, space_id: quic::PnSpaceId) -> i64 {
    for i in chunks.len {
        let ch .= chunks[i];
        if ch.active && ch.retransmit && ch.space == space_id {
            return i;
        }
    }
    return -1;
}

fn ep_deactivate_stream_chunks(chunks: quic::QuicSentChunk[..256]&, stream_id: u64, kind: quic::QuicSentChunkKind) {
    for i in chunks.len {
        let ch .= chunks[i];
        if ch.active && ch.stream_id == stream_id && ch.kind == kind {
            ch.active = false;
        }
    }
}

fn ep_untrack_stream_data_chunk(
    chunks:    quic::QuicSentChunk[..256]&,
    pn:        u64,
    stream_id: u64,
    offset:    u64,
) {
    for i in chunks.len {
        let ch .= chunks[i];
        if ch.active && ch.pn == pn && ch.kind == quic::QuicSentChunkKind.StreamData
            && ch.stream_id == stream_id && ch.offset == offset {
            ch.active = false;
        }
    }
}

fn ep_has_active_stream_tx_or_reset(chunks: const quic::QuicSentChunk[..256]&, stream_id: u64) -> bool {
    for i in chunks.len {
        let ch .= chunks[i];
        if ch.active && ch.stream_id == stream_id
            && (ch.kind == quic::QuicSentChunkKind.StreamData
                || ch.kind == quic::QuicSentChunkKind.ResetStream
                || ch.kind == quic::QuicSentChunkKind.StopSending) {
                return true;
            }
    }
    return false;
}

fn ep_is_pn_in_ack_ranges(ranges: const quic::AckInterval[..65]&, pn: u64) -> bool {
    for i in ranges.len {
        if pn >= ranges[i].smallest && pn <= ranges[i].largest {
            return true;
        }
    }
    return false;
}

fn ep_is_pn_in_sent_packets(sent: const quic::SentPacketMeta[:], pn: u64) -> bool {
    for i in sent.len {
        if sent[i].pn == pn {
            return true;
        }
    }
    return false;
}

fn ep_is_pn_in_path_sent_packets(
    conn:     const quic::QuicConnection&,
    space_id: quic::PnSpaceId,
    path_id:  u64,
    pn:       u64,
) -> bool {
    if space_id == quic::PnSpaceId.ApplicationData && path_id > 0 {
        let p_idx = quic::mp_find_path_slot(conn.mp, path_id);
        guard p_idx >= 0 && p_idx < conn.mp.paths.len else { return false; }
        return ep_is_pn_in_sent_packets(conn.mp.paths[p_idx].tx_sent_packets, pn);
    }
    if space_id == quic::PnSpaceId.Initial {
        return ep_is_pn_in_sent_packets(conn.initial_space.sent_packets, pn);
    }
    if space_id == quic::PnSpaceId.Handshake {
        return ep_is_pn_in_sent_packets(conn.handshake_space.sent_packets, pn);
    }
    return ep_is_pn_in_sent_packets(conn.app_space.sent_packets, pn);
}

fn ep_compact_stream_tx_buffer(
    conn:       quic::QuicConnection&,
    chunks:     const quic::QuicSentChunk[..256]&,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    stream_id:  u64,
) {
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, false);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return; }
    let tx .= arena.slots[s_slot].tx;
    var min_unacked = tx.tx_next_offset;
    for i in chunks.len {
        let ch .= chunks[i];
        if ch.active && ch.kind == quic::QuicSentChunkKind.StreamData && ch.stream_id == stream_id {
            if ch.offset < min_unacked {
                min_unacked = ch.offset;
            }
        }
    }
    if min_unacked > tx.tx_unacked_base {
        let drop_n = goose_core::sub_sat_u64(min_unacked, tx.tx_unacked_base);
        ep_slab_consume_front(pool_slabs, free_slab, tx.tx_slabs, tx.tx_head_off, tx.tx_buf_len, drop_n);
        tx.tx_unacked_base = min_unacked;
    }
    if tx.tx_fin_acked && tx.tx_unacked_base >= tx.tx_next_offset && tx.tx_buf_len == 0 {
        let st_idx, found = quic::find_stream(conn.stream_table, stream_id);
        if found && st_idx >= 0 && st_idx < conn.stream_table.streams.len {
            let _ = quic::on_send_ack(conn.stream_table.streams[st_idx], true);
        }
    }
}

inline fn ep_is_matching_sibling_chunk(sib: const quic::QuicSentChunk&, ref_ch: const quic::QuicSentChunk&) -> bool {
    guard sib.active && sib.kind == ref_ch.kind && sib.space == ref_ch.space else { return false; }
    if ref_ch.kind == quic::QuicSentChunkKind.MaxData
        || ref_ch.kind == quic::QuicSentChunkKind.MaxStreamsBidi
        || ref_ch.kind == quic::QuicSentChunkKind.MaxStreamsUni {
        return sib.val <= ref_ch.val;
    }
    if ref_ch.kind == quic::QuicSentChunkKind.MaxStreamData
        || ref_ch.kind == quic::QuicSentChunkKind.NewToken
        || ref_ch.kind == quic::QuicSentChunkKind.PathStatus
        || ref_ch.kind == quic::QuicSentChunkKind.PathNewConnectionId
        || ref_ch.kind == quic::QuicSentChunkKind.MaxPathId
        || ref_ch.kind == quic::QuicSentChunkKind.PathAbandon {
        return sib.stream_id == ref_ch.stream_id && sib.val <= ref_ch.val;
    }
    return sib.stream_id == ref_ch.stream_id
        && sib.offset >= ref_ch.offset
        && goose_core::add_sat_u64(sib.offset, sib.length) <= goose_core::add_sat_u64(ref_ch.offset, ref_ch.length)
        && (!sib.fin || ref_ch.fin);
}

fn ep_retire_matching_sibling_chunks(chunks: quic::QuicSentChunk[..256]&, ref_ch: const quic::QuicSentChunk&) {
    for j in chunks.len {
        let sib .= chunks[j];
        if ep_is_matching_sibling_chunk(sib, ref_ch) {
            sib.active = false;
        }
    }
}

fn ep_retire_acked_reset_chunk(
    conn:      quic::QuicConnection&,
    arena:     QuicEpStreamArena&,
    c_idx:     i64,
    conn_id:   u64,
    stream_id: u64,
) {
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, false);
    if s_slot >= 0 && s_slot < arena.slots.len {
        arena.slots[s_slot].tx.tx_reset_acked = true;
    }
    let st_idx, found = quic::find_stream(conn.stream_table, stream_id);
    if found && st_idx >= 0 && st_idx < conn.stream_table.streams.len {
        // RFC 9000 Section 3.1: Sending Stream States - Transition ResetSent to ResetRecvd upon ACK.
        let _ = quic::on_send_ack(conn.stream_table.streams[st_idx], true);
    }
}

fn ep_retire_acked_stop_sending_chunk(
    arena:     QuicEpStreamArena&,
    c_idx:     i64,
    conn_id:   u64,
    stream_id: u64,
) {
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, false);
    if s_slot >= 0 && s_slot < arena.slots.len {
        arena.slots[s_slot].rx.rx_stop_acked = true;
    }
}

fn ep_apply_acked_stream_chunk(
    conn:       quic::QuicConnection&,
    chunks:     const quic::QuicSentChunk[..256]&,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    copy_ch:    const quic::QuicSentChunk&,
) {
    if copy_ch.kind == quic::QuicSentChunkKind.StreamData {
        if copy_ch.fin {
            let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, copy_ch.stream_id, false);
            if s_slot >= 0 && s_slot < arena.slots.len { arena.slots[s_slot].tx.tx_fin_acked = true; }
        }
        ep_compact_stream_tx_buffer(
            conn, chunks, arena, pool_slabs, free_slab, c_idx, conn_id, copy_ch.stream_id,
        );
    } else if copy_ch.kind == quic::QuicSentChunkKind.ResetStream {
        ep_retire_acked_reset_chunk(conn, arena, c_idx, conn_id, copy_ch.stream_id);
    } else if copy_ch.kind == quic::QuicSentChunkKind.StopSending {
        ep_retire_acked_stop_sending_chunk(arena, c_idx, conn_id, copy_ch.stream_id);
    }
}

fn ep_retire_acked_chunks_in_space(
    conn:       quic::QuicConnection&,
    chunks:     quic::QuicSentChunk[..256]&,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    space_id:   quic::PnSpaceId,
    ranges:     const quic::AckInterval[..65]&,
    path_id:    u64 = 0,
) {
    for i in chunks.len {
        guard i < chunks.len else { break; }
        let ch .= chunks[i];
        guard ch.active && ch.space == space_id && ch.path_id == path_id && ep_is_pn_in_ack_ranges(ranges, ch.pn) else {
            continue;
        }
        let copy_ch = ch;
        ch.active = false;
        ep_retire_matching_sibling_chunks(chunks, copy_ch);
        ep_apply_acked_stream_chunk(conn, chunks, arena, pool_slabs, free_slab, c_idx, conn_id, copy_ch);
    }
}

fn ep_mark_lost_chunks_in_space(
    conn:     const quic::QuicConnection&,
    chunks:   quic::QuicSentChunk[..256]&,
    space_id: quic::PnSpaceId,
    path_id:  u64 = 0,
) {
    for i in chunks.len {
        let ch .= chunks[i];
        if ch.active && ch.space == space_id && ch.path_id == path_id && ch.in_flight {
            if !ep_is_pn_in_path_sent_packets(conn, space_id, path_id, ch.pn) {
                ch.in_flight = false;
                ch.retransmit = true;
            }
        }
    }
}

fn ep_requeue_drained_path_chunks(chunks: quic::QuicSentChunk[..256]&, path_id: u64) {
    for i in chunks.len {
        let ch .= chunks[i];
        guard ch.active && ch.path_id == path_id else { continue; }
        let path_local_only = ch.stream_id == path_id && (
            ch.kind == quic::QuicSentChunkKind.PathStatus
            || ch.kind == quic::QuicSentChunkKind.PathNewConnectionId
            || ch.kind == quic::QuicSentChunkKind.PathRetireConnectionId
        );
        if path_local_only {
            ch.active = false;
        } else {
            ch.in_flight = false;
            ch.retransmit = true;
        }
    }
}

// ---- Role-Aware Stream Lifecycle, Reclamation & Flow Control ---------------

fn ep_replenish_peer_stream_credit(
    conn:           quic::QuicConnection&,
    role:           quic::QuicRole,
    stream_id:      u64,
    reclaimed_bidi: u64&,
    reclaimed_uni:  u64&,
    need_bidi_tx:   bool&,
    bidi_tx_val:    u64&,
    need_uni_tx:    bool&,
    uni_tx_val:     u64&,
) {
    guard is_peer_initiated_stream(stream_id, role) else { return; }
    let tbl .= conn.stream_table;
    if (stream_id & 2) == 0 {
        reclaimed_bidi = goose_core::add_sat_u64(reclaimed_bidi, 1);
        let new_limit = min(
            goose_core::add_sat_u64(QUIC_EP_INIT_MAX_STREAMS_BIDI, reclaimed_bidi),
            rfc::QUIC_MAX_STREAMS_LIMIT,
        );
        tbl.max_streams_bidi = max(tbl.max_streams_bidi, new_limit);
        if new_limit > bidi_tx_val {
            // RFC 9000 Section 4.6: Controlling Concurrency - Replenish peer bidi stream credit on closure.
            bidi_tx_val = new_limit;
            need_bidi_tx = true;
        }
        return;
    }
    reclaimed_uni = goose_core::add_sat_u64(reclaimed_uni, 1);
    let new_limit = min(
        goose_core::add_sat_u64(QUIC_EP_INIT_MAX_STREAMS_UNI, reclaimed_uni),
        rfc::QUIC_MAX_STREAMS_LIMIT,
    );
    tbl.max_streams_uni = max(tbl.max_streams_uni, new_limit);
    if new_limit > uni_tx_val {
        uni_tx_val = new_limit;
        need_uni_tx = true;
    }
}

inline fn ep_find_active_stream_slot(
    arena:     const QuicEpStreamArena&,
    c_idx:     i64,
    conn_id:   u64,
    stream_id: u64,
) -> i64 {
    for i in arena.slots.len {
        let rx .= arena.slots[i].rx;
        if rx.active && rx.conn_idx == c_idx && rx.conn_id == conn_id && rx.stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn ep_slot_ready_to_reclaim(slot: const QuicEpStreamSlot&) -> bool {
    let rx .= slot.rx;
    let tx .= slot.tx;
    guard rx.rx_buf_len == 0 && !rx.rx_readable_queued && !rx.rx_stop_queued else { return false; }
    if rx.rx_stop_sent && !rx.rx_stop_acked && !rx.rx_reset_received && !rx.rx_fin_received {
        return false;
    }
    guard tx.tx_buf_len == 0 && !tx.tx_reset_queued else { return false; }
    return !tx.tx_reset_sent || tx.tx_reset_acked;
}

fn ep_can_reclaim_stream_slot(
    role:    quic::QuicRole,
    chunks:  const quic::QuicSentChunk[..256]&,
    arena:   const QuicEpStreamArena&,
    c_idx:   i64,
    conn_id: u64,
    qstream: const quic::QuicStream&,
    tbl:     const quic::QuicStreamTable&,
) -> i64, bool {
    guard quic::is_terminal(qstream, role) else { return -1, false; }
    guard can_record_evicted_closed_stream(tbl, qstream.stream_id) else {
        return -1, false;
    }
    guard !ep_has_active_stream_tx_or_reset(chunks, qstream.stream_id) else { return -1, false; }
    let s_slot = ep_find_active_stream_slot(arena, c_idx, conn_id, qstream.stream_id);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return -1, true; }
    guard ep_slot_ready_to_reclaim(arena.slots[s_slot]) else { return -1, false; }
    return s_slot, true;
}

fn ep_reclaim_stream_at_idx(
    conn:             quic::QuicConnection&,
    role:             quic::QuicRole,
    chunks:           quic::QuicSentChunk[..256]&,
    arena:            QuicEpStreamArena&,
    pool_slabs:       QuicEpSlab[>..]&,
    free_slab:        i64&,
    st_idx:           i64,
    s_slot:           i64,
    reclaimed_bidi:   u64&,
    reclaimed_uni:    u64&,
    need_max_bidi_tx: bool&,
    max_bidi_tx_val:  u64&,
    need_max_uni_tx:  bool&,
    max_uni_tx_val:   u64&,
) {
    guard st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return; }
    let sid = conn.stream_table.streams[st_idx].stream_id;
    ep_deactivate_stream_chunks(chunks, sid, quic::QuicSentChunkKind.MaxStreamData);
    if s_slot >= 0 {
        ep_stream_release(arena, pool_slabs, free_slab, s_slot);
    }
    record_evicted_closed_stream(conn.stream_table, sid);
    quic_shift_remove_at(conn.stream_table.streams, st_idx);
    ep_replenish_peer_stream_credit(
        conn, role, sid, reclaimed_bidi, reclaimed_uni,
        need_max_bidi_tx, max_bidi_tx_val, need_max_uni_tx, max_uni_tx_val,
    );
}

inline fn ep_calc_peer_stream_limit(tbl: const quic::QuicStreamTable&, is_bidi: bool) -> u64 {
    // RFC 9000 Section 4.6: Controlling Concurrency - Peer stream limits default to 0 until received.
    if is_bidi {
        return if tbl.has_remote_max_streams_bidi { tbl.remote_max_streams_bidi } else { 0 };
    }
    return if tbl.has_remote_max_streams_uni { tbl.remote_max_streams_uni } else { 0 };
}

fn ep_ensure_role_writable_stream(
    conn:      quic::QuicConnection&,
    role:      quic::QuicRole,
    stream_id: u64,
) -> i32, bool {
    guard quic_stream_can_send(stream_id, role) else { return -1, false; }
    let st_idx, found = quic::find_stream(conn.stream_table, stream_id);
    if found {
        return st_idx, true;
    }
    guard !quic::is_evicted_closed_stream(conn.stream_table, stream_id) else { return -1, false; }
    guard !is_peer_initiated_stream(stream_id, role) else { return -1, false; }
    let is_bidi = (stream_id & 2) == 0;
    let tbl .= conn.stream_table;
    let limit = ep_calc_peer_stream_limit(tbl, is_bidi);
    guard stream_id <= rfc::QUIC_VARINT_MAX && (stream_id >> 2) < limit else { return -1, false; }
    guard tbl.streams.len < tbl.streams.cap else { return -1, false; }
    let new_idx = quic_table_insert_stream(tbl, stream_id, conn.flow_ctrl.local_window_size);
    let next_id = goose_core::add_sat_u64(stream_id, 4);
    if is_bidi {
        tbl.next_local_bidi_id = max(tbl.next_local_bidi_id, next_id);
    } else {
        tbl.next_local_uni_id = max(tbl.next_local_uni_id, next_id);
    }
    return new_idx, true;
}

fn ep_is_rx_slot_aborted(rx: const QuicEpStreamRx&) -> bool {
    return rx.rx_reset_received || rx.rx_stop_queued || rx.rx_stop_sent || rx.rx_stop_acked;
}

fn ep_is_rx_stream_aborted(qstream: const quic::QuicStream&, rx: const QuicEpStreamRx&) -> bool {
    return qstream.stop_sending_sent || ep_is_rx_slot_aborted(rx);
}

fn ep_poll_rx_readable_signal(rx: QuicEpStreamRx&) -> bool {
    let has_data = rx.rx_contiguous_end > rx.rx_base_offset;
    let has_fin = rx.rx_fin_received && !rx.rx_fin_delivered && rx.rx_contiguous_end == rx.rx_final_size;
    guard (has_data || has_fin) && !rx.rx_readable_queued else { return false; }
    rx.rx_readable_queued = true;
    return true;
}

fn ep_slab_write_uncovered_gaps(
    rx:         QuicEpStreamRx&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    eff_start:  u64,
    end_off:    u64,
    raw_offset: u64,
    data:       const u8[:],
) -> bool {
    var cursor = eff_start;
    for &iv in rx.rx_intervals {
        if iv.end <= cursor { continue; }
        if iv.start >= end_off { break; }
        if iv.start > cursor {
            let seg_end = min(iv.start, end_off);
            let src_off = (if cursor > raw_offset { cursor - raw_offset } else { 0 }) as i64;
            let src_end = (if seg_end > raw_offset { seg_end - raw_offset } else { 0 }) as i64;
            let dst_off = if cursor > rx.rx_base_offset { cursor - rx.rx_base_offset } else { 0 };
            guard src_off >= 0 && src_end >= src_off && src_end <= data.len && ep_slab_write_at(
                pool_slabs, free_slab, rx.rx_slabs, rx.rx_head_off, rx.rx_buf_len, dst_off, data[src_off..src_end],
            ) else { return false; }
        }
        cursor = max(cursor, iv.end);
        if cursor >= end_off { break; }
    }
    if cursor < end_off {
        let src_off = goose_core::sub_sat_u64(cursor, raw_offset) as i64;
        let dst_off = goose_core::sub_sat_u64(cursor, rx.rx_base_offset);
        guard src_off >= 0 && src_off <= data.len && ep_slab_write_at(
            pool_slabs, free_slab, rx.rx_slabs, rx.rx_head_off, rx.rx_buf_len, dst_off, data[src_off..],
        ) else { return false; }
    }
    return true;
}

fn ep_ingest_stream_bytes(
    conn:       const quic::QuicConnection&,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    stream_id:  u64,
    offset:     u64,
    data:       const u8[:],
    fin:        bool,
) -> bool, bool {
    let st_idx, found_st = quic::find_stream(conn.stream_table, stream_id);
    guard found_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return true, false; }
    let qstream .= conn.stream_table.streams[st_idx];
    let rs = qstream.recv_state;
    guard rs != quic::QuicRecvState.ResetRecvd && rs != quic::QuicRecvState.ResetRead else {
        return true, false;
    }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, true);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return true, false; }
    let rx .= arena.slots[s_slot].rx;
    if ep_is_rx_stream_aborted(qstream, rx) {
        if fin { rx.rx_fin_received = true; }
        return true, false;
    }
    let end_off = goose_core::add_sat_u64(offset, data.len as u64);
    if data.len > 0 && end_off > rx.rx_base_offset {
        let eff_start = max(offset, rx.rx_base_offset);
        guard ep_slab_write_uncovered_gaps(rx, pool_slabs, free_slab, eff_start, end_off, offset, data)
            && ep_stream_merge_rx_interval(rx, eff_start, end_off) else {
            return false, false;
        }
    }
    if fin {
        rx.rx_fin_received = true;
        rx.rx_final_size = end_off;
    }
    return true, ep_poll_rx_readable_signal(rx);
}

fn ep_apply_reset_stream_frame(
    conn:       quic::QuicConnection&,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    stream_id:  u64,
    err_code:   u64,
) -> bool, bool, u64 {
    let st_idx, found_st = quic::find_stream(conn.stream_table, stream_id);
    guard found_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return false, false, 0; }
    let rs = conn.stream_table.streams[st_idx].recv_state;
    guard rs == quic::QuicRecvState.ResetRecvd || rs == quic::QuicRecvState.ResetRead else { return false, false, 0; }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, true);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return false, false, 0; }
    let rx .= arena.slots[s_slot].rx;
    ep_slab_free_all(pool_slabs, free_slab, rx.rx_slabs, rx.rx_head_off, rx.rx_buf_len);
    rx.rx_intervals.clear();
    rx.rx_readable_queued = false;
    rx.rx_reset_received = true;
    rx.rx_reset_error = err_code;
    let new_md, need_md = quic::check_conn_window_update(conn.flow_ctrl);
    var emit_ev = false;
    if !rx.rx_reset_delivered {
        rx.rx_reset_delivered = true;
        emit_ev = true;
    }
    return emit_ev, need_md, new_md;
}

fn ep_apply_stop_sending_frame(
    conn:       quic::QuicConnection&,
    chunks:     quic::QuicSentChunk[..256]&,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    stream_id:  u64,
) -> bool, u64 {
    let st_idx, found_st = quic::find_stream(conn.stream_table, stream_id);
    guard found_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return false, 0; }
    let qstream .= conn.stream_table.streams[st_idx];
    // RFC 9000 Section 3.5: Stop sending STREAM and emit RESET_STREAM on STOP_SENDING.
    guard qstream.send_state == quic::QuicSendState.ResetSent else { return false, 0; }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, true);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return false, 0; }
    let tx .= arena.slots[s_slot].tx;
    ep_slab_free_all(pool_slabs, free_slab, tx.tx_slabs, tx.tx_head_off, tx.tx_buf_len);
    ep_deactivate_stream_chunks(chunks, stream_id, quic::QuicSentChunkKind.StreamData);
    if !ep_stream_is_tx_stopped(tx) {
        tx.tx_reset_queued = true;
        tx.tx_reset_error = qstream.send_error_code;
        tx.tx_reset_final_size = qstream.send_final_size;
    }
    if !tx.tx_stop_notified {
        tx.tx_stop_notified = true;
        return true, qstream.send_error_code;
    }
    return false, 0;
}

fn ep_advance_rx_after_consume(
    conn:       quic::QuicConnection&,
    rx:         QuicEpStreamRx&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    stream_id:  u64,
    avail:      u64,
) -> bool, u64 {
    ep_slab_consume_front(pool_slabs, free_slab, rx.rx_slabs, rx.rx_head_off, rx.rx_buf_len, avail);
    rx.rx_base_offset = goose_core::add_sat_u64(rx.rx_base_offset, avail);
    if rx.rx_intervals.len > 0 {
        if rx.rx_base_offset >= rx.rx_intervals[0].end {
            quic_shift_remove_at(rx.rx_intervals, 0);
        } else {
            rx.rx_intervals[0].start = rx.rx_base_offset;
        }
    }
    let st_idx, found_st = quic::find_stream(conn.stream_table, stream_id);
    guard found_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return false, 0; }
    let qstream .= conn.stream_table.streams[st_idx];
    quic::on_app_read(conn.flow_ctrl, qstream, avail);
    let _ = quic::on_app_read(qstream, 0);
    let new_md, need_md = quic::check_conn_window_update(conn.flow_ctrl);
    let new_msd, need_msd = quic::check_stream_window_update(qstream, QUIC_EP_DEFAULT_WINDOW);
    if need_msd {
        rx.need_max_sd_tx = true;
        rx.max_sd_tx_val = new_msd;
    }
    return need_md, new_md;
}

fn ep_read_stream_bytes<B>(
    conn:       quic::QuicConnection&,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    stream_id:  u64,
    out:        B&,
    out_fin:    bool&,
    max_bytes:  u64 = 0xFFFFFFFFFFFFFFFF,
) -> i64, bool, u64 {
    out_fin = false;
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, false);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return -1, false, 0; }
    let rx .= arena.slots[s_slot].rx;
    guard !ep_is_rx_slot_aborted(rx) else {
        return -1, false, 0;
    }

    var need_md = false;
    var new_md = 0 as u64;
    let avail = goose_core::sub_sat_u64(rx.rx_contiguous_end, rx.rx_base_offset);
    let read_n = min(avail, max_bytes);
    if read_n > 0 {
        guard avail <= rx.rx_buf_len else { return -1, false, 0; }
        guard ep_slab_read_into(pool_slabs, rx.rx_slabs, rx.rx_head_off, rx.rx_buf_len, 0, read_n, out) else {
            return -1, false, 0;
        }
        let md_upd, md_val = ep_advance_rx_after_consume(
            conn, rx, pool_slabs, free_slab, stream_id, read_n,
        );
        need_md = md_upd;
        new_md = md_val;
    }
    rx.rx_readable_queued = false;
    if rx.rx_fin_received && rx.rx_base_offset >= rx.rx_final_size {
        out_fin = true;
        rx.rx_fin_delivered = true;
        let st_idx, found_st = quic::find_stream(conn.stream_table, stream_id);
        if found_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len {
            let _ = quic::on_app_read(conn.stream_table.streams[st_idx], 0);
        }
    }
    return read_n as i64, need_md, new_md;
}

fn ep_write_stream_bytes(
    conn:       quic::QuicConnection&,
    role:       quic::QuicRole,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    stream_id:  u64,
    data:       const u8[:],
    fin:        bool,
) -> i64, bool {
    let st_idx, ok_st = ep_ensure_role_writable_stream(conn, role, stream_id);
    guard ok_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return 0, false; }
    let qstream .= conn.stream_table.streams[st_idx];
    guard qstream.send_state == quic::QuicSendState.Ready || qstream.send_state == quic::QuicSendState.Send else {
        return 0, false;
    }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, true);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return 0, false; }
    let tx .= arena.slots[s_slot].tx;
    guard !tx.tx_fin_queued else { return 0, false; }

    let cap_rem = goose_core::sub_sat_u64(QUIC_EP_MAX_STREAM_TX_BUF, tx.tx_buf_len);
    let take = min(data.len as u64, cap_rem);
    let take_i = take as i64;
    if take > 0 && take_i >= 0 && take_i <= data.len {
        guard ep_slab_write_at(
            pool_slabs, free_slab, tx.tx_slabs, tx.tx_head_off, tx.tx_buf_len, tx.tx_buf_len, data[..take_i],
        ) else {
            return 0, false;
        }
    }
    if fin && take == (data.len as u64) {
        tx.tx_fin_queued = true;
    }
    return take_i, true;
}

fn ep_reset_stream_tx(
    conn:       quic::QuicConnection&,
    role:       quic::QuicRole,
    chunks:     quic::QuicSentChunk[..256]&,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    stream_id:  u64,
    error_code: u64,
) -> bool {
    guard error_code <= rfc::QUIC_VARINT_MAX && quic_stream_can_send(stream_id, role) else {
        return false;
    }
    let st_idx, found = quic::find_stream(conn.stream_table, stream_id);
    guard found && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return false; }
    let qstream .= conn.stream_table.streams[st_idx];
    if qstream.send_state == quic::QuicSendState.ResetSent
        || qstream.send_state == quic::QuicSendState.ResetRecvd {
        return true;
    }
    let _, ok_r = quic::on_send_reset(qstream, error_code, qstream.bytes_sent);
    guard ok_r else { return false; }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, true);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return false; }
    let tx .= arena.slots[s_slot].tx;
    ep_slab_free_all(pool_slabs, free_slab, tx.tx_slabs, tx.tx_head_off, tx.tx_buf_len);
    tx.tx_fin_queued = false;
    ep_deactivate_stream_chunks(chunks, stream_id, quic::QuicSentChunkKind.StreamData);
    if !ep_stream_is_tx_stopped(tx) {
        tx.tx_reset_queued = true;
        tx.tx_reset_error = error_code;
        tx.tx_reset_final_size = qstream.send_final_size;
    }
    return true;
}

fn ep_stop_sending_stream_rx(
    conn:       quic::QuicConnection&,
    role:       quic::QuicRole,
    arena:      QuicEpStreamArena&,
    pool_slabs: QuicEpSlab[>..]&,
    free_slab:  i64&,
    c_idx:      i64,
    conn_id:    u64,
    stream_id:  u64,
    error_code: u64,
) -> bool, bool, u64 {
    guard error_code <= rfc::QUIC_VARINT_MAX && quic_stream_can_recv(stream_id, role) else {
        return false, false, 0;
    }
    let st_idx, found = quic::find_stream(conn.stream_table, stream_id);
    guard found && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return false, false, 0; }
    let qstream .= conn.stream_table.streams[st_idx];
    if qstream.recv_state == quic::QuicRecvState.DataRead
        || qstream.recv_state == quic::QuicRecvState.ResetRecvd
        || qstream.recv_state == quic::QuicRecvState.ResetRead {
        return true, false, 0;
    }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, stream_id, true);
    guard s_slot >= 0 && s_slot < arena.slots.len else { return false, false, 0; }
    let rx .= arena.slots[s_slot].rx;
    ep_slab_free_all(pool_slabs, free_slab, rx.rx_slabs, rx.rx_head_off, rx.rx_buf_len);
    rx.rx_intervals.clear();
    rx.rx_contiguous_end = rx.rx_base_offset;
    rx.rx_readable_queued = false;
    rx.need_max_sd_tx = false;
    let unread = goose_core::sub_sat_u64(qstream.bytes_recv, qstream.recv_consumed);
    if unread > 0 { quic::on_app_read(conn.flow_ctrl, qstream, unread); }
    let new_md, need_md = quic::check_conn_window_update(conn.flow_ctrl);
    if qstream.recv_state == quic::QuicRecvState.DataRecvd {
        qstream.recv_state = quic::QuicRecvState.DataRead;
        rx.rx_fin_delivered = true;
        rx.rx_stop_acked = true;
        return true, need_md, new_md;
    }
    qstream.stop_sending_sent = true;
    if !rx.rx_stop_queued && !rx.rx_stop_sent && !rx.rx_stop_acked {
        rx.rx_stop_queued = true;
        rx.rx_stop_error = error_code;
    }
    return true, need_md, new_md;
}

// ---- Packet Sealing, Crypto/App TX Framing, PTO & Loss Math ----------------

inline fn ep_space_in_flight_bytes(space: const quic::PnSpaceState&) -> u64 {
    var total: i64 = 0;
    for i in space.sent_packets.len {
        if space.sent_packets[i].in_flight {
            total += space.sent_packets[i].size_bytes as i64;
        }
    }
    return if total > 0 { total as u64 } else { 0 };
}

inline fn ep_calc_total_in_flight_bytes(conn: const quic::QuicConnection&) -> u64 {
    return goose_core::add_sat_u64(
        ep_space_in_flight_bytes(conn.initial_space),
        goose_core::add_sat_u64(
            ep_space_in_flight_bytes(conn.handshake_space),
            ep_space_in_flight_bytes(conn.app_space),
        ),
    );
}

inline fn ep_calc_remaining_aa_budget(conn: const quic::QuicConnection&, max_budget: u64) -> u64 {
    if conn.validated_address {
        return max_budget;
    }
    let lim = calc_amplification_limit(conn.bytes_received);
    let rem = goose_core::sub_sat_u64(lim, conn.bytes_sent);
    return min(rem, max_budget);
}

inline fn ep_calc_pn_len(
    conn:     const quic::QuicConnection&,
    space_id: quic::PnSpaceId,
    pn:       u64,
    path_id:  u64 = 0,
) -> u8 {
    var has_acked = false;
    var largest_acked = 0 as u64;
    if space_id == quic::PnSpaceId.Initial {
        has_acked = conn.initial_space.has_acked_packets;
        largest_acked = conn.initial_space.largest_acked_pn;
    } else if space_id == quic::PnSpaceId.Handshake {
        has_acked = conn.handshake_space.has_acked_packets;
        largest_acked = conn.handshake_space.largest_acked_pn;
    } else if path_id > 0 {
        let p_idx = quic::mp_find_path_slot(conn.mp, path_id);
        if p_idx >= 0 && p_idx < conn.mp.paths.len {
            has_acked = conn.mp.paths[p_idx].tx_has_acked;
            largest_acked = conn.mp.paths[p_idx].tx_largest_acked_pn;
        }
    } else {
        has_acked = conn.app_space.has_acked_packets;
        largest_acked = conn.app_space.largest_acked_pn;
    }
    let num_unacked = if has_acked && pn >= largest_acked {
        goose_core::add_sat_u64(goose_core::sub_sat_u64(pn, largest_acked), 1)
    } else {
        goose_core::add_sat_u64(pn, 1)
    };
    if num_unacked < 128 { return 1; }
    if num_unacked < 32768 { return 2; }
    if num_unacked < 8388608 { return 3; }
    return 4;
}

fn ep_seal_and_track_packet<B>(
    conn:          quic::QuicConnection&,
    space_id:      quic::PnSpaceId,
    hdr:           const quic::QuicHeader&,
    plain:         u8[..1500]&,
    ack_eliciting: bool,
    now_us:        u64,
    out_pkt:       B&,
    path_id:       u64 = 0,
) -> bool {
    let pn_len = ep_calc_pn_len(conn, space_id, hdr.packet_number, path_id);
    // RFC 9001 Section 5.4.2: Pad payload + PN to >= 4 bytes for 16-byte HP sample.
    while plain.len + pn_len < 4 {
        guard plain.try_push(0) else { return false; }
    }
    let before_len = out_pkt.len;
    var ok_seal = false;
    if space_id == quic::PnSpaceId.Initial {
        ok_seal = quic::seal_packet_tracked(conn.tx_initial_space, hdr, pn_len, plain[..], out_pkt);
    } else if space_id == quic::PnSpaceId.Handshake {
        ok_seal = quic::seal_packet_tracked(conn.tx_handshake_space, hdr, pn_len, plain[..], out_pkt);
    } else {
        ok_seal = quic::seal_packet_tracked(conn.tx_app_space, hdr, pn_len, plain[..], out_pkt, path_id);
    }
    guard ok_seal else {
        out_pkt.resize(before_len);
        return false;
    }
    let pkt_sz = goose_core::sub_sat_u64(out_pkt.len as u64, before_len as u64);
    if space_id == quic::PnSpaceId.ApplicationData && path_id > 0 {
        let p_idx = quic::mp_find_path_slot(conn.mp, path_id);
        if p_idx >= 0 && p_idx < conn.mp.paths.len {
            quic::mp_record_path_tx_packet(
                conn.mp.paths[p_idx], hdr.packet_number, pkt_sz, ack_eliciting, now_us,
                conn.tx_app_space.key_update_count,
            );
        }
        conn.bytes_sent = goose_core::add_sat_u64(conn.bytes_sent, pkt_sz);
        conn.packets_tx = goose_core::add_sat_u64(conn.packets_tx, 1);
        return true;
    }
    if conn.mp.negotiated && space_id == quic::PnSpaceId.ApplicationData {
        let p0_idx = quic::mp_find_path_slot(conn.mp, 0);
        if p0_idx >= 0 && p0_idx < conn.mp.paths.len {
            conn.mp.paths[p0_idx].bytes_tx = goose_core::add_sat_u64(conn.mp.paths[p0_idx].bytes_tx, pkt_sz);
        }
    }
    quic::record_sent(conn, space_id, hdr.packet_number, pkt_sz, ack_eliciting, now_us);
    return true;
}

fn ep_pick_next_app_skip_pn(conn: const quic::QuicConnection&, rng: goose_core::WyRand&, cur_pn: u64) -> u64 {
    let cwnd_pkts = max(conn.bbr.cwnd_bytes / 1200, 2);
    let stride_base = goose_core::add_sat_u64(20, cwnd_pkts / 2);
    let jitter = goose_core::next_u64(rng) & 15;
    return goose_core::add_sat_u64(cur_pn, goose_core::add_sat_u64(stride_base, jitter));
}

fn ep_advance_app_tx_pn(
    conn:             quic::QuicConnection&,
    next_tx_pn_app:   u64&,
    rng:              goose_core::WyRand&,
    next_app_skip_pn: u64&,
) {
    var next_pn = goose_core::add_sat_u64(next_tx_pn_app, 1);
    if next_pn >= 20 {
        if next_app_skip_pn == 0 {
            next_app_skip_pn = ep_pick_next_app_skip_pn(conn, rng, next_pn);
        }
        if next_pn == next_app_skip_pn {
            quic::record_skipped_pn(conn.app_space, next_pn);
            next_pn = goose_core::add_sat_u64(next_pn, 1);
            next_app_skip_pn = ep_pick_next_app_skip_pn(conn, rng, next_pn);
        }
    }
    next_tx_pn_app = next_pn;
}

inline fn ep_calc_drain_duration_ns(conn: const quic::QuicConnection&) -> u64 {
    let is_est = conn.state == quic::QuicConnState.Established || conn.tx_app_space.keys_installed;
    let pto_us = quic::compute_pto_duration(conn.rtt, 0, is_est);
    return goose_core::mul_sat_u64(goose_core::mul_sat_u64(pto_us, 3), 1000);
}

inline fn ep_calc_idle_deadline_ns(
    conn:             const quic::QuicConnection&,
    idle_timeout_ms:  u64,
    last_activity_ns: u64,
) -> u64 {
    guard idle_timeout_ms > 0 && last_activity_ns > 0 else { return 0; }
    let pto_us = quic::compute_pto_duration(conn.rtt, 0, conn.state == quic::QuicConnState.Established);
    let min_idle_ns = goose_core::mul_sat_u64(goose_core::mul_sat_u64(pto_us, 3), 1000);
    let cfg_idle_ns = goose_core::mul_sat_u64(idle_timeout_ms, 1000000);
    let eff_idle_ns = max(cfg_idle_ns, min_idle_ns);
    return goose_core::add_sat_u64(last_activity_ns, eff_idle_ns);
}

inline fn ep_calc_crypto_chunk_aa_need(
    conn:      const quic::QuicConnection&,
    space_id:  quic::PnSpaceId,
    chunk_len: u64,
) -> u64 {
    let base_ov: u64 = if space_id == quic::PnSpaceId.Initial { 28 } else { 27 };
    let cid_len = goose_core::add_sat_u64(conn.dcid.len as u64, conn.scid.len as u64);
    let hdr_ov = goose_core::add_sat_u64(base_ov, cid_len);
    return goose_core::add_sat_u64(hdr_ov, goose_core::add_sat_u64(8, chunk_len));
}

inline fn ep_space_pto_min_aa(
    conn:     const quic::QuicConnection&,
    chunks:   const quic::QuicSentChunk[..256]&,
    space_id: quic::PnSpaceId,
) -> u64 {
    let idx = ep_find_pending_retx_chunk(chunks, space_id);
    guard idx >= 0 && idx < chunks.len else { return 0; }
    return max(128, ep_calc_crypto_chunk_aa_need(conn, space_id, chunks[idx].length));
}

inline fn ep_calc_pto_min_aa_bytes(
    conn:   const quic::QuicConnection&,
    chunks: const quic::QuicSentChunk[..256]&,
) -> u64 {
    let init_need = ep_space_pto_min_aa(conn, chunks, quic::PnSpaceId.Initial);
    let hs_need = ep_space_pto_min_aa(conn, chunks, quic::PnSpaceId.Handshake);
    if init_need > 0 && hs_need > 0 { return min(init_need, hs_need); }
    return max(128, max(init_need, hs_need));
}

inline fn ep_eval_role_pto(
    conn:      const quic::QuicConnection&,
    chunks:    const quic::QuicSentChunk[..256]&,
    is_server: bool,
    pto_count: u32,
    now_us:    u64,
) -> quic::PtoTimerDecision {
    let spaces: quic::PnSpaceState[3] = [
        conn.initial_space,
        conn.handshake_space,
        conn.app_space,
    ];
    let aa_need = if !is_server || conn.validated_address { 128 } else { ep_calc_pto_min_aa_bytes(conn, chunks) };
    let aa_limited = is_server && !conn.validated_address && !quic::can_send(conn, aa_need);
    let ctx = quic::PtoContext {
        is_server:                      is_server,
        is_amplification_limited:       aa_limited,
        peer_completed_addr_validation: conn.validated_address,
        handshake_confirmed:            conn.state == quic::QuicConnState.Established,
    };
    return quic::evaluate_pto_timer(spaces, conn.rtt, pto_count, now_us, ctx);
}

inline fn ep_chunk_fits_aa_probe(
    conn:      const quic::QuicConnection&,
    is_server: bool,
    space_id:  quic::PnSpaceId,
    ch:        const quic::QuicSentChunk&,
) -> bool {
    if !is_server || conn.validated_address || space_id == quic::PnSpaceId.ApplicationData {
        return true;
    }
    return quic::can_send(conn, ep_calc_crypto_chunk_aa_need(conn, space_id, ch.length));
}

fn ep_schedule_pto_probe(
    conn:               const quic::QuicConnection&,
    chunks:             quic::QuicSentChunk[..256]&,
    is_server:          bool,
    space_id:           quic::PnSpaceId,
    ping_probe_pending: bool&,
    ping_probe_space:   quic::PnSpaceId&,
) {
    var marked: u32 = 0;
    for i in chunks.len {
        let ch .= chunks[i];
        if ch.active && ch.space == space_id && ch.in_flight && !ch.retransmit {
            guard ep_chunk_fits_aa_probe(conn, is_server, space_id, ch) else { continue; }
            ch.retransmit = true;
            marked += 1;
            if marked >= 2 { return; }
        }
    }
    if marked == 0 {
        ping_probe_pending = true;
        ping_probe_space = space_id;
    }
}

fn ep_run_loss_detection(
    conn:               quic::QuicConnection&,
    chunks:             quic::QuicSentChunk[..256]&,
    space_id:           quic::PnSpaceId,
    now_us:             u64,
    has_dplpmtud_probe: bool& = false,
    dplpmtud_probe_pn:  u64   = 0,
) {
    var lost_pkts: quic::SentPacketMeta[..128] = [];
    var in_flight = 0 as u64;
    if space_id == quic::PnSpaceId.Initial {
        let _ = quic::detect_lost_packets(conn.initial_space, conn.rtt, now_us, lost_pkts);
        in_flight = ep_space_in_flight_bytes(conn.initial_space);
    } else if space_id == quic::PnSpaceId.Handshake {
        let _ = quic::detect_lost_packets(conn.handshake_space, conn.rtt, now_us, lost_pkts);
        in_flight = ep_space_in_flight_bytes(conn.handshake_space);
    } else {
        let _ = quic::detect_lost_packets(conn.app_space, conn.rtt, now_us, lost_pkts);
        in_flight = ep_space_in_flight_bytes(conn.app_space);
    }
    var lost_bytes = 0 as u64;
    var newest_lost_sent_us = 0 as u64;
    let now_ms = now_us / 1000;
    for &p in lost_pkts {
        if p.in_flight {
            let rem_cap = goose_core::U64_MAX - lost_bytes;
            lost_bytes = if p.size_bytes > rem_cap { goose_core::U64_MAX } else { lost_bytes + p.size_bytes };
            if p.time_sent_us > newest_lost_sent_us {
                newest_lost_sent_us = p.time_sent_us;
            }
        }
        if space_id == quic::PnSpaceId.ApplicationData && has_dplpmtud_probe && p.pn == dplpmtud_probe_pn {
            has_dplpmtud_probe = false;
            let _ = quic::on_probe_lost(conn.dplpmtud, p.size_bytes as u32, now_ms);
        }
    }
    if lost_bytes > 0 {
        if conn.cc_algo == quic::QuicCcAlgorithm.Cubic {
            let sig_sent_us = if newest_lost_sent_us > 0 { newest_lost_sent_us } else { now_us };
            quic::on_loss(conn.cubic, now_us, sig_sent_us);
            conn.bbr.cwnd_bytes = max(goose_core::mul_sat_u64(conn.cubic.cwnd_segments, rfc::PMTU_BASE), 2400);
        } else {
            quic::on_congestion_signal(conn.bbr, in_flight, lost_bytes, lost_bytes, 0, 0);
            quic::update_pacing_and_cwnd(conn.bbr, 0);
        }
        pacer_set_rate(conn.pacer, conn.bbr.pacer.pacing_rate_bps);
    }
    ep_mark_lost_chunks_in_space(conn, chunks, space_id);
}

// ---- Crypto, Stream & Flow-Control TX Frame Builders -----------------------

fn ep_encode_space_ack(
    space:         const quic::PnSpaceState&,
    needs_ack:     bool&,
    max_plain:     u64,
    plain:         u8[..1500]&,
    now_us:        u64 = 0,
    ack_delay_exp: u64 = 3,
) {
    guard needs_ack && space.recv_ranges.len > 0 else { return; }
    let mark = plain.len;
    let delay = if now_us > 0 && space.largest_recv_time_us > 0 && now_us >= space.largest_recv_time_us {
        let exp = if ack_delay_exp <= 20 { ack_delay_exp } else { 3 };
        (now_us - space.largest_recv_time_us) >> exp
    } else {
        0 as u64
    };
    let ack, ok_a = quic::build_ack_frame(space.recv_ranges, delay);
    if ok_a && quic::encode_ack_frame(ack, plain) && (plain.len as u64) <= max_plain {
        needs_ack = false;
    } else {
        plain.resize(mark);
    }
}

fn ep_commit_tracked_ctrl_frame(
    chunks:    quic::QuicSentChunk[..256]&,
    pn:        u64,
    kind:      quic::QuicSentChunkKind,
    stream_id: u64,
    val:       u64,
    saved_len: i64,
    plain:     u8[..1500]&,
    ack_el:    bool&,
    path_id:   u64 = 0,
) -> bool {
    if ep_try_track_tx_chunk(chunks, quic::PnSpaceId.ApplicationData, pn, kind, stream_id, 0, 0, false, val, path_id) {
        ack_el = true;
        return true;
    }
    plain.resize(saved_len);
    return false;
}

fn ep_try_emit_crypto_retx_frame(
    chunks:     quic::QuicSentChunk[..256]&,
    tx_crypto:  const u8[:],
    retx_idx:   i64,
    pn:         u64,
    max_plain:  u64,
    plain:      u8[..1500]&,
    out_ack_el: bool&,
) {
    guard retx_idx >= 0 && retx_idx < chunks.len else { return; }
    let ch .= chunks[retx_idx];
    let need_plain = goose_core::add_sat_u64(plain.len as u64, goose_core::add_sat_u64(8, ch.length));
    guard need_plain <= max_plain && (!ch.in_flight || ep_has_sent_chunk_room(chunks, 1)) else { return; }

    let end_off = goose_core::add_sat_u64(ch.offset, ch.length);
    let off_i = ch.offset as i64;
    let end_i = end_off as i64;
    guard end_off <= (tx_crypto.len as u64) && off_i >= 0 && end_i >= off_i && end_i <= tx_crypto.len else { return; }
    let mark = plain.len;
    guard quic::encode_crypto_frame(ch.offset, tx_crypto[off_i..end_i], plain) else {
        return;
    }
    guard ep_commit_retx_chunk(chunks, retx_idx, pn, 0) else {
        plain.resize(mark);
        return;
    }
    out_ack_el = true;
}

fn ep_try_emit_crypto_new_frame(
    chunks:     quic::QuicSentChunk[..256]&,
    tx_crypto:  const u8[:],
    sent_off:   u64&,
    space_id:   quic::PnSpaceId,
    pn:         u64,
    max_plain:  u64,
    plain:      u8[..1500]&,
    out_ack_el: bool&,
) {
    let kind = if space_id == quic::PnSpaceId.Initial {
        quic::QuicSentChunkKind.CryptoInitial
    } else {
        quic::QuicSentChunkKind.CryptoHandshake
    };
    let hdr_room = goose_core::add_sat_u64(plain.len as u64, 8);
    let unsent = goose_core::sub_sat_u64(tx_crypto.len as u64, sent_off);
    let room = goose_core::sub_sat_u64(max_plain, hdr_room);
    let take = min(unsent, room);
    guard take > 0 && max_plain > hdr_room && ep_has_sent_chunk_room(chunks, 1) else { return; }

    let mark = plain.len;
    let start_i = sent_off as i64;
    let end_i = goose_core::add_sat_u64(sent_off, take) as i64;
    guard start_i >= 0 && end_i >= start_i && end_i <= tx_crypto.len else { return; }
    guard quic::encode_crypto_frame(sent_off, tx_crypto[start_i..end_i], plain) else { return; }
    guard ep_try_track_tx_chunk(chunks, space_id, pn, kind, 0, sent_off, take, false, 0) else {
        plain.resize(mark);
        return;
    }
    sent_off = goose_core::add_sat_u64(sent_off, take);
    out_ack_el = true;
}

fn ep_query_tx_stream_send_window(
    conn:         const quic::QuicConnection&,
    stream_id:    u64,
    conn_cred:    u64,
    unsent_bytes: u64,
    need_fin:     bool,
) -> i32, u64, bool {
    let st_idx, found_st = quic::find_stream(conn.stream_table, stream_id);
    guard found_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { return -1, 0, false; }
    let qstream .= conn.stream_table.streams[st_idx];
    // RFC 9000 Section 3.5: Do not send STREAM frames once reset is initiated.
    guard qstream.send_state == quic::QuicSendState.Ready || qstream.send_state == quic::QuicSendState.Send else {
        return -1, 0, false;
    }
    let avail_fc = min(conn_cred, quic::remaining_stream_credit(qstream));
    guard unsent_bytes == 0 || avail_fc > 0 else { return -1, 0, false; }
    if !need_fin && avail_fc == 0 { return -1, 0, false; }
    return st_idx, avail_fc, true;
}

fn ep_emit_and_commit_stream_frame(
    conn:       quic::QuicConnection&,
    chunks:     quic::QuicSentChunk[..256]&,
    arena:      QuicEpStreamArena&,
    pool_slabs: const QuicEpSlab[>..]&,
    slot_idx:   i64,
    st_idx:     i32,
    pn:         u64,
    unsent_rel: u64,
    send_len:   u64,
    send_fin:   bool,
    plain:      u8[..1500]&,
    ack_el:     bool&,
    path_id:    u64 = 0,
) -> bool {
    guard slot_idx >= 0 && slot_idx < arena.slots.len
        && st_idx >= 0 && st_idx < conn.stream_table.streams.len else {
        return false;
    }
    let rx .= arena.slots[slot_idx].rx;
    let tx .= arena.slots[slot_idx].tx;
    var slice_buf: u8[..1500] = [];
    guard ep_slab_copy_slice(
        pool_slabs, tx.tx_slabs, tx.tx_head_off, tx.tx_buf_len, unsent_rel, send_len, slice_buf,
    ) else {
        return false;
    }
    let mark = plain.len;
    let flags = quic::QuicStreamFlags { fin: send_fin, with_len: true, .. };
    guard quic::encode_stream_frame(rx.stream_id, tx.tx_next_offset, slice_buf[..], plain, flags) else {
        plain.resize(mark);
        return false;
    }
    guard ep_try_track_tx_chunk(
        chunks, quic::PnSpaceId.ApplicationData, pn, quic::QuicSentChunkKind.StreamData,
        rx.stream_id, tx.tx_next_offset, send_len, send_fin, 0, path_id,
    ) else {
        plain.resize(mark);
        return false;
    }
    guard st_idx >= 0 && st_idx < conn.stream_table.streams.len else {
        plain.resize(mark);
        return false;
    }
    let qstream .= conn.stream_table.streams[st_idx];
    let prev_bytes_sent = qstream.bytes_sent;
    let prev_total_sent = conn.flow_ctrl.bytes_sent_total;
    let prev_blocked = conn.flow_ctrl.is_data_blocked;
    if send_len > 0 {
        guard quic::record_send(conn.flow_ctrl, qstream, tx.tx_next_offset, send_len) else {
            plain.resize(mark);
            ep_untrack_stream_data_chunk(chunks, pn, rx.stream_id, tx.tx_next_offset);
            return false;
        }
    }
    let _, ok_send = quic::on_send_data(qstream, tx.tx_next_offset, send_len, send_fin);
    guard ok_send else {
        qstream.bytes_sent = prev_bytes_sent;
        conn.flow_ctrl.bytes_sent_total = prev_total_sent;
        conn.flow_ctrl.is_data_blocked = prev_blocked;
        plain.resize(mark);
        ep_untrack_stream_data_chunk(chunks, pn, rx.stream_id, tx.tx_next_offset);
        return false;
    }
    tx.tx_next_offset = goose_core::add_sat_u64(tx.tx_next_offset, send_len);
    if send_fin { tx.tx_fin_sent = true; }
    ack_el = true;
    return true;
}

fn ep_try_emit_stream_tx_slot(
    conn:       quic::QuicConnection&,
    chunks:     quic::QuicSentChunk[..256]&,
    arena:      QuicEpStreamArena&,
    pool_slabs: const QuicEpSlab[>..]&,
    slot_idx:   i64,
    pn:         u64,
    conn_cred:  u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    path_id:    u64 = 0,
) -> bool {
    guard slot_idx >= 0 && slot_idx < arena.slots.len else { return false; }
    let rx .= arena.slots[slot_idx].rx;
    let tx .= arena.slots[slot_idx].tx;
    guard !ep_stream_is_tx_stopped(tx) else { return false; }
    let unsent_rel = goose_core::sub_sat_u64(tx.tx_next_offset, tx.tx_unacked_base);
    let unsent_bytes = goose_core::sub_sat_u64(tx.tx_buf_len, unsent_rel);
    let fin_pending = tx.tx_fin_queued && !tx.tx_fin_sent;
    guard unsent_bytes > 0 || fin_pending else { return false; }

    let st_idx, avail_fc, ok_fc = ep_query_tx_stream_send_window(
        conn, rx.stream_id, conn_cred, unsent_bytes, unsent_bytes == 0,
    );
    guard ok_fc && ep_has_sent_chunk_room(chunks, 1) else { return false; }

    let used = goose_core::add_sat_u64(plain.len as u64, 25);
    guard used <= max_plain else { return false; }
    let send_len = min(unsent_bytes, min(avail_fc, goose_core::sub_sat_u64(max_plain, used)));
    let send_fin = fin_pending && (send_len == unsent_bytes);
    guard send_len > 0 || send_fin else { return false; }
    return ep_emit_and_commit_stream_frame(
        conn, chunks, arena, pool_slabs, slot_idx, st_idx, pn, unsent_rel, send_len, send_fin, plain, ack_el, path_id,
    );
}

fn ep_encode_app_unsent_stream_data(
    conn:       quic::QuicConnection&,
    chunks:     quic::QuicSentChunk[..256]&,
    arena:      QuicEpStreamArena&,
    pool_slabs: const QuicEpSlab[>..]&,
    c_idx:      i64,
    conn_id:    u64,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    path_id:    u64 = 0,
    rr_cursor:  i64 = 0,
) -> i64 {
    let total = arena.slots.len;
    guard total > 0 else { return 0; }
    let conn_cred = quic::remaining_conn_credit(conn.flow_ctrl);
    var idx = if rr_cursor >= 0 && rr_cursor < total { rr_cursor } else { 0 };
    for _ in total {
        let next_idx = if idx + 1 >= total { 0 } else { idx + 1 };
        guard idx >= 0 && idx < arena.slots.len else { return 0; }
        let rx .= arena.slots[idx].rx;
        let sent = rx.active
            && rx.conn_idx == c_idx
            && rx.conn_id == conn_id
            && ep_try_emit_stream_tx_slot(
                conn, chunks, arena, pool_slabs, idx, pn, conn_cred, plain, max_plain, ack_el, path_id,
            );
        if sent && (max_plain <= 32 || (plain.len as u64) >= max_plain - 32) {
            return next_idx;
        }
        idx = next_idx;
    }
    return idx;
}

fn ep_encode_app_stream_resets(
    chunks:    quic::QuicSentChunk[..256]&,
    arena:     QuicEpStreamArena&,
    c_idx:     i64,
    conn_id:   u64,
    pn:        u64,
    plain:     u8[..1500]&,
    max_plain: u64,
    ack_el:    bool&,
    path_id:   u64 = 0,
) {
    for i in arena.slots.len {
        guard i < arena.slots.len else { break; }
        let rx .= arena.slots[i].rx;
        let tx .= arena.slots[i].tx;
        guard rx.active && rx.conn_idx == c_idx && rx.conn_id == conn_id && tx.tx_reset_queued else {
            continue;
        }
        guard (plain.len as u64) + 25 <= max_plain && ep_has_sent_chunk_room(chunks, 1) else { return; }
        let mark = plain.len;
        // RFC 9000 Section 19.4: Send RESET_STREAM error_code and final_size reliably.
        guard quic::encode_reset_stream_frame(rx.stream_id, tx.tx_reset_error, tx.tx_reset_final_size, plain) else {
            plain.resize(mark);
            return;
        }
        guard ep_commit_tracked_ctrl_frame(
            chunks, pn, quic::QuicSentChunkKind.ResetStream, rx.stream_id,
            tx.tx_reset_error, mark, plain, ack_el, path_id,
        ) else {
            return;
        }
        tx.tx_reset_queued = false;
        tx.tx_reset_sent = true;
    }
}

fn ep_encode_app_stream_stop_sendings(
    chunks:    quic::QuicSentChunk[..256]&,
    arena:     QuicEpStreamArena&,
    c_idx:     i64,
    conn_id:   u64,
    pn:        u64,
    plain:     u8[..1500]&,
    max_plain: u64,
    ack_el:    bool&,
    path_id:   u64 = 0,
) {
    for i in arena.slots.len {
        guard i < arena.slots.len else { break; }
        let rx .= arena.slots[i].rx;
        guard rx.active && rx.conn_idx == c_idx && rx.conn_id == conn_id && rx.rx_stop_queued else {
            continue;
        }
        guard (plain.len as u64) + 17 <= max_plain && ep_has_sent_chunk_room(chunks, 1) else { return; }
        let mark = plain.len;
        // RFC 9000 Section 19.5: Send STOP_SENDING stream_id and error_code reliably.
        guard quic::encode_stop_sending_frame(rx.stream_id, rx.rx_stop_error, plain) else {
            plain.resize(mark);
            return;
        }
        guard ep_commit_tracked_ctrl_frame(
            chunks, pn, quic::QuicSentChunkKind.StopSending, rx.stream_id,
            rx.rx_stop_error, mark, plain, ack_el, path_id,
        ) else {
            return;
        }
        rx.rx_stop_queued = false;
        rx.rx_stop_sent = true;
    }
}

fn ep_encode_app_stream_window_updates(
    chunks:    quic::QuicSentChunk[..256]&,
    arena:     QuicEpStreamArena&,
    c_idx:     i64,
    conn_id:   u64,
    pn:        u64,
    plain:     u8[..1500]&,
    max_plain: u64,
    ack_el:    bool&,
    path_id:   u64 = 0,
) {
    for i in arena.slots.len {
        guard i < arena.slots.len else { break; }
        let rx .= arena.slots[i].rx;
        guard rx.active && rx.conn_idx == c_idx && rx.conn_id == conn_id && rx.need_max_sd_tx else {
            continue;
        }
        guard (plain.len as u64) + 16 <= max_plain && ep_has_sent_chunk_room(chunks, 1) else { return; }
        let mark = plain.len;
        if quic::encode_max_stream_data_frame(rx.stream_id, rx.max_sd_tx_val, plain)
            && ep_commit_tracked_ctrl_frame(
                chunks, pn, quic::QuicSentChunkKind.MaxStreamData, rx.stream_id,
                rx.max_sd_tx_val, mark, plain, ack_el, path_id,
            ) {
                rx.need_max_sd_tx = false;
            }
    }
}

fn ep_insert_chunk_slot(
    chunks: quic::QuicSentChunk[..256]&,
    chunk:  const quic::QuicSentChunk&,
) -> i64 {
    for i in chunks.len {
        if !chunks[i].active {
            chunks[i] = chunk;
            return i;
        }
    }
    let idx = chunks.len;
    guard chunks.try_push(chunk) else { return -1; }
    return idx;
}

fn ep_split_retx_stream_chunk(
    chunks:   quic::QuicSentChunk[..256]&,
    ch_idx:   i64,
    copy_ch:  const quic::QuicSentChunk&,
    send_len: u64,
) -> i64, bool {
    let rem_len = goose_core::sub_sat_u64(copy_ch.length, send_len);
    let rem_off = goose_core::add_sat_u64(copy_ch.offset, send_len);
    var rem_ch = copy_ch;
    rem_ch.offset = rem_off;
    rem_ch.length = rem_len;
    rem_ch.active = true;
    rem_ch.retransmit = true;
    let rem_idx = ep_insert_chunk_slot(chunks, rem_ch);
    guard rem_idx >= 0 && ch_idx >= 0 && ch_idx < chunks.len else { return -1, false; }
    chunks[ch_idx].length = send_len;
    chunks[ch_idx].fin = false;
    return rem_idx, true;
}

fn ep_try_retx_stream_data_chunk(
    conn:        const quic::QuicConnection&,
    chunks:      quic::QuicSentChunk[..256]&,
    arena:       QuicEpStreamArena&,
    pool_slabs:  const QuicEpSlab[>..]&,
    c_idx:       i64,
    conn_id:     u64,
    ch_idx:      i64,
    pn:          u64,
    plain:       u8[..1500]&,
    max_plain:   u64,
    ack_el:      bool&,
    new_path_id: u64 = 0,
) -> bool {
    guard ch_idx >= 0 && ch_idx < chunks.len else { return false; }
    let ch .= chunks[ch_idx];
    let copy_ch = ch;
    guard !copy_ch.in_flight || ep_has_sent_chunk_room(chunks, 1) else { return false; }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, copy_ch.stream_id, false);
    guard s_slot >= 0 && s_slot < arena.slots.len else { ch.active = false; return false; }
    let tx .= arena.slots[s_slot].tx;
    guard !ep_stream_is_tx_stopped(tx) else { ch.active = false; return false; }
    let st_idx, found_st = quic::find_stream(conn.stream_table, copy_ch.stream_id);
    guard found_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len else { ch.active = false; return false; }
    let ss = conn.stream_table.streams[st_idx].send_state;
    guard ss != quic::QuicSendState.ResetSent && ss != quic::QuicSendState.ResetRecvd else {
        ch.active = false;
        return false;
    }
    guard copy_ch.offset >= tx.tx_unacked_base else { return false; }
    let rel = goose_core::sub_sat_u64(copy_ch.offset, tx.tx_unacked_base);
    let clen = copy_ch.length;
    guard goose_core::add_sat_u64(rel, clen) <= tx.tx_buf_len else { return false; }
    let hdr_used = goose_core::add_sat_u64(plain.len as u64, 20);
    guard hdr_used <= max_plain else { return false; }
    let avail_room = goose_core::sub_sat_u64(max_plain, hdr_used);
    guard clen == 0 || avail_room > 0 else { return false; }

    let is_split = clen > avail_room;
    let send_len = if is_split { avail_room } else { clen };
    let send_fin = if is_split { false } else { copy_ch.fin };
    let extra_slots: u64 = if is_split && copy_ch.in_flight { 2 } else if is_split { 1 } else { 0 };
    guard extra_slots == 0 || ep_has_sent_chunk_room(chunks, extra_slots) else { return false; }

    var slice_buf: u8[..1500] = [];
    guard ep_slab_copy_slice(pool_slabs, tx.tx_slabs, tx.tx_head_off, tx.tx_buf_len, rel, send_len, slice_buf) else {
        return false;
    }
    let mark = plain.len;
    let flags = quic::QuicStreamFlags { fin: send_fin, with_len: true, .. };
    guard quic::encode_stream_frame(copy_ch.stream_id, copy_ch.offset, slice_buf[..], plain, flags) else {
        return false;
    }
    var rem_idx: i64 = -1;
    if is_split {
        let r_i, ok_sp = ep_split_retx_stream_chunk(chunks, ch_idx, copy_ch, send_len);
        guard ok_sp else { plain.resize(mark); return false; }
        rem_idx = r_i;
    }
    guard ep_commit_retx_chunk(chunks, ch_idx, pn, 0, new_path_id) else {
        plain.resize(mark);
        if is_split && rem_idx >= 0 && rem_idx < chunks.len && ch_idx >= 0 && ch_idx < chunks.len {
            chunks[rem_idx].active = false;
            chunks[ch_idx] = copy_ch;
        }
        return false;
    }
    ack_el = true;
    return true;
}

fn ep_try_retx_max_streams_chunk(
    conn:        const quic::QuicConnection&,
    chunks:      quic::QuicSentChunk[..256]&,
    ch_idx:      i64,
    pn:          u64,
    plain:       u8[..1500]&,
    max_plain:   u64,
    ack_el:      bool&,
    new_path_id: u64 = 0,
) -> bool {
    guard ch_idx >= 0 && ch_idx < chunks.len else { return false; }
    let copy_ch = chunks[ch_idx];
    guard (!copy_ch.in_flight || ep_has_sent_chunk_room(chunks, 1))
        && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain else {
        return false;
    }
    let is_bidi = copy_ch.kind == quic::QuicSentChunkKind.MaxStreamsBidi;
    let tbl_val = if is_bidi { conn.stream_table.max_streams_bidi } else { conn.stream_table.max_streams_uni };
    let cur_val = max(tbl_val, copy_ch.val);
    let mark = plain.len;
    guard quic::encode_max_streams_frame(cur_val, is_bidi, plain) else { return false; }
    guard ep_commit_retx_chunk(chunks, ch_idx, pn, cur_val, new_path_id) else {
        plain.resize(mark);
        return false;
    }
    ack_el = true;
    return true;
}

fn ep_try_retx_window_chunk(
    conn:        const quic::QuicConnection&,
    chunks:      quic::QuicSentChunk[..256]&,
    ch_idx:      i64,
    pn:          u64,
    plain:       u8[..1500]&,
    max_plain:   u64,
    ack_el:      bool&,
    new_path_id: u64 = 0,
) -> bool {
    guard ch_idx >= 0 && ch_idx < chunks.len else { return false; }
    let ch .= chunks[ch_idx];
    let copy_ch = ch;
    let plen = plain.len as u64;
    guard !copy_ch.in_flight || ep_has_sent_chunk_room(chunks, 1) else { return false; }
    let mark = plain.len;
    if copy_ch.kind == quic::QuicSentChunkKind.MaxData && goose_core::add_sat_u64(plen, 10) <= max_plain {
        let cur_val = max(conn.flow_ctrl.max_data_local, copy_ch.val);
        guard quic::encode_max_data_frame(cur_val, plain) else { return false; }
        guard ep_commit_retx_chunk(chunks, ch_idx, pn, cur_val, new_path_id) else {
            plain.resize(mark);
            return false;
        }
        ack_el = true;
        return true;
    }
    if copy_ch.kind == quic::QuicSentChunkKind.MaxStreamData && goose_core::add_sat_u64(plen, 16) <= max_plain {
        let st_idx, found_st = quic::find_stream(conn.stream_table, copy_ch.stream_id);
        let cur_val = if found_st && st_idx >= 0 && st_idx < conn.stream_table.streams.len {
            max(conn.stream_table.streams[st_idx].recv_max_data, copy_ch.val)
        } else {
            copy_ch.val
        };
        guard quic::encode_max_stream_data_frame(copy_ch.stream_id, cur_val, plain) else { return false; }
        guard ep_commit_retx_chunk(chunks, ch_idx, pn, cur_val, new_path_id) else {
            plain.resize(mark);
            return false;
        }
        ack_el = true;
        return true;
    }
    return false;
}

fn ep_try_retx_reset_stream_chunk(
    chunks:      quic::QuicSentChunk[..256]&,
    arena:       QuicEpStreamArena&,
    c_idx:       i64,
    conn_id:     u64,
    ch_idx:      i64,
    pn:          u64,
    plain:       u8[..1500]&,
    max_plain:   u64,
    ack_el:      bool&,
    new_path_id: u64 = 0,
) -> bool {
    guard ch_idx >= 0 && ch_idx < chunks.len else { return false; }
    let ch .= chunks[ch_idx];
    let copy_ch = ch;
    guard (!copy_ch.in_flight || ep_has_sent_chunk_room(chunks, 1))
        && goose_core::add_sat_u64(plain.len as u64, 25) <= max_plain else {
        return false;
    }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, copy_ch.stream_id, false);
    guard s_slot >= 0 && s_slot < arena.slots.len else { ch.active = false; return false; }
    let tx .= arena.slots[s_slot].tx;
    guard !tx.tx_reset_acked else { ch.active = false; return false; }
    let mark = plain.len;
    guard quic::encode_reset_stream_frame(copy_ch.stream_id, tx.tx_reset_error, tx.tx_reset_final_size, plain) else {
        plain.resize(mark);
        return false;
    }
    guard ep_commit_retx_chunk(chunks, ch_idx, pn, tx.tx_reset_error, new_path_id) else {
        plain.resize(mark);
        return false;
    }
    ack_el = true;
    return true;
}

fn ep_try_retx_stop_sending_chunk(
    chunks:      quic::QuicSentChunk[..256]&,
    arena:       QuicEpStreamArena&,
    c_idx:       i64,
    conn_id:     u64,
    ch_idx:      i64,
    pn:          u64,
    plain:       u8[..1500]&,
    max_plain:   u64,
    ack_el:      bool&,
    new_path_id: u64 = 0,
) -> bool {
    guard ch_idx >= 0 && ch_idx < chunks.len else { return false; }
    let ch .= chunks[ch_idx];
    let copy_ch = ch;
    guard (!copy_ch.in_flight || ep_has_sent_chunk_room(chunks, 1))
        && goose_core::add_sat_u64(plain.len as u64, 17) <= max_plain else {
        return false;
    }
    let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, copy_ch.stream_id, false);
    guard s_slot >= 0 && s_slot < arena.slots.len else { ch.active = false; return false; }
    let rx .= arena.slots[s_slot].rx;
    guard !rx.rx_stop_acked && !rx.rx_reset_received && !rx.rx_fin_received else {
        ch.active = false;
        return false;
    }
    let mark = plain.len;
    guard quic::encode_stop_sending_frame(copy_ch.stream_id, rx.rx_stop_error, plain) else {
        plain.resize(mark);
        return false;
    }
    guard ep_commit_retx_chunk(chunks, ch_idx, pn, rx.rx_stop_error, new_path_id) else {
        plain.resize(mark);
        return false;
    }
    ack_el = true;
    return true;
}

fn ep_try_emit_max_streams_kind(
    chunks:    quic::QuicSentChunk[..256]&,
    is_bidi:   bool,
    pn:        u64,
    need_tx:   bool&,
    val:       u64,
    plain:     u8[..1500]&,
    max_plain: u64,
    ack_el:    bool&,
    path_id:   u64 = 0,
) {
    guard need_tx && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain
        && ep_has_sent_chunk_room(chunks, 1) else {
        return;
    }
    let kind = if is_bidi { quic::QuicSentChunkKind.MaxStreamsBidi } else { quic::QuicSentChunkKind.MaxStreamsUni };
    let mark = plain.len;
    // RFC 9000 Section 19.11: Advertise updated cumulative peer stream limit.
    guard quic::encode_max_streams_frame(val, is_bidi, plain) else { return; }
    guard ep_commit_tracked_ctrl_frame(chunks, pn, kind, 0, val, mark, plain, ack_el, path_id) else { return; }
    need_tx = false;
}

fn ep_populate_crypto_space_frames(
    space:              const quic::PnSpaceState&,
    chunks:             quic::QuicSentChunk[..256]&,
    tx_crypto:          const u8[:],
    tx_sent:            u64&,
    space_id:           quic::PnSpaceId,
    needs_ack:          bool&,
    retx_idx:           i64,
    has_probe:          bool,
    pn:                 u64,
    ping_probe_pending: bool&,
    max_plain:          u64,
    plain:              u8[..1500]&,
    out_ack_el:         bool&,
) {
    ep_encode_space_ack(space, needs_ack, max_plain, plain);
    if retx_idx >= 0 {
        ep_try_emit_crypto_retx_frame(chunks, tx_crypto, retx_idx, pn, max_plain, plain, out_ack_el);
    } else {
        ep_try_emit_crypto_new_frame(chunks, tx_crypto, tx_sent, space_id, pn, max_plain, plain, out_ack_el);
    }
    if has_probe && (plain.len as u64) < max_plain && quic::encode_ping_frame(plain) {
        ping_probe_pending = false;
        out_ack_el = true;
    }
}

// Checks and records a Retry token digest in a fixed 64-entry ring replay cache.
// Returns `false` if the token was already seen (replay attack), advancing `ring_pos` on overwrite.
//
// Example:
//   hashes = [], ring_pos = 0, token_bytes = "tok1"
//   returns: true (second call with "tok1" returns false)
fn ep_replay_cache_check_and_insert(
    hashes:      u64[..64]&,
    ring_pos:    u32&,
    token_bytes: const u8[:],
) -> bool {
    guard token_bytes.len > 0 else { return false; }
    let digest = core::sha256(token_bytes);
    let tag = goose_core::read_le_u64(digest[..], 0);
    for h in hashes {
        if h == tag {
            return false;
        }
    }
    if hashes.len < hashes.cap {
        guard hashes.try_push(tag) else { return false; }
    } else {
        let idx = (ring_pos % (hashes.cap as u32)) as i64;
        guard idx >= 0 && idx < hashes.len else { return false; }
        hashes[idx] = tag;
        ring_pos = (ring_pos + 1) & 63; // hashes is u64[..64]&; wraps u32::MAX to 0.
    }
    return true;
}

// Rolls back stream TX offsets and reset state for newly emitted chunks at `pn` on seal failure.
fn ep_rollback_app_tx_pn_chunks(
    chunks:  const quic::QuicSentChunk[..256]&,
    arena:   QuicEpStreamArena&,
    c_idx:   i64,
    conn_id: u64,
    pn:      u64,
    path_id: u64 = 0,
) {
    for &ch in chunks {
        guard ch.active && ch.space == quic::PnSpaceId.ApplicationData
            && ch.pn == pn && ch.path_id == path_id else {
            continue;
        }
        let s_slot = ep_stream_find_or_alloc(arena, c_idx, conn_id, ch.stream_id, false);
        guard s_slot >= 0 && s_slot < arena.slots.len else { continue; }
        let tx .= arena.slots[s_slot].tx;
        if ch.kind == quic::QuicSentChunkKind.StreamData {
            if ch.offset < tx.tx_next_offset {
                tx.tx_next_offset = ch.offset;
            }
            if ch.fin {
                tx.tx_fin_sent = false;
            }
        } else if ch.kind == quic::QuicSentChunkKind.ResetStream {
            tx.tx_reset_queued = true;
            tx.tx_reset_sent = false;
        }
    }
}

fn ep_apply_common_peer_tp(
    conn:                  quic::QuicConnection&,
    tp:                    const quic::QuicTransportParams&,
    peer_max_udp_payload:  u64&,
    peer_active_cid_limit: u64&,
    idle_timeout_ms:       u64&,
) {
    conn.flow_ctrl.max_data_remote = min(tp.initial_max_data, rfc::QUIC_VARINT_MAX);
    let tbl .= conn.stream_table;
    tbl.remote_max_streams_bidi = tp.initial_max_streams_bidi;
    tbl.has_remote_max_streams_bidi = true;
    tbl.remote_max_streams_uni = tp.initial_max_streams_uni;
    tbl.has_remote_max_streams_uni = true;
    tbl.peer_init_sd_bidi_peer_init = min(tp.initial_max_stream_data_bidi_local, rfc::QUIC_VARINT_MAX);
    tbl.peer_init_sd_bidi_self_init = min(tp.initial_max_stream_data_bidi_remote, rfc::QUIC_VARINT_MAX);
    tbl.peer_init_sd_uni = min(tp.initial_max_stream_data_uni, rfc::QUIC_VARINT_MAX);
    conn.rtt.max_ack_delay_us = goose_core::mul_sat_u64(tp.max_ack_delay, 1000);
    conn.peer_ack_delay_exponent = min(tp.ack_delay_exponent, 20);
    peer_max_udp_payload = max(min(tp.max_udp_payload_size, 1500), rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN);
    peer_active_cid_limit = max(tp.active_connection_id_limit, 2);
    if tp.max_idle_timeout > 0 && (idle_timeout_ms == 0 || tp.max_idle_timeout < idle_timeout_ms) {
        idle_timeout_ms = tp.max_idle_timeout;
    }
}

fn ep_rotate_active_peer_cid(conn: quic::QuicConnection&) {
    guard conn.peer_cids.len > 0 && conn.peer_cid_seqs.len > 0 else { return; }
    let old_seq = conn.active_peer_cid_seq;
    let next_cid = copy(conn.peer_cids[0]);
    let next_seq = conn.peer_cid_seqs[0];
    quic_shift_remove_at(conn.peer_cids, 0);
    quic_shift_remove_at(conn.peer_cid_seqs, 0);
    if conn.dcid.try_set(next_cid[..]) {
        conn.active_peer_cid_seq = next_seq;
        let _ = retire_peer_cid_seq(conn, old_seq);
    }
}

fn ep_retire_local_cid_seq(
    conn:               quic::QuicConnection&,
    issued_cid_max_seq: u64,
    scid_retired:       bool&,
    alt_cid:            u8[..20]&,
    pkt_dcid:           const u8[:],
    seq:                u64,
) -> const u8[:], bool {
    guard conn.scid.len > 0 && seq <= issued_cid_max_seq else { return "invalid retire cid", false; }
    if seq == 0 {
        guard !(pkt_dcid.len > 0 && core::ct_eq_bytes(pkt_dcid, conn.scid[..])) else {
            return "retire active scid", false;
        }
        scid_retired = true;
        return "", true;
    }
    let alt_i = (seq - 1) as i64;
    if alt_i >= 0 && alt_i < conn.alt_scids.len {
        let alt .= conn.alt_scids[alt_i];
        let cur = alt[..];
        guard !(cur.len > 0 && pkt_dcid.len > 0 && core::ct_eq_bytes(pkt_dcid, cur)) else {
            return "retire active alt cid", false;
        }
        conn.alt_scids[alt_i].clear();
    }
    if seq == 1 {
        guard !(alt_cid.len > 0 && pkt_dcid.len > 0 && core::ct_eq_bytes(pkt_dcid, alt_cid[..])) else {
            return "retire active alt cid", false;
        }
        alt_cid.clear();
    }
    return "", true;
}

// ---- O(1) Connection-ID / CID Open-Addressed Indexes & Arena Trimmers -------

struct QuicConnIdMapEntry {
    occupied: bool = false,
    ep_idx:   i64  = -1,
    ep_gen:   u64  = 0,
    conn_id:  u64  = 0,
    c_idx:    i64  = -1,
}

struct QuicCidMapEntry {
    occupied: bool     = false,
    ep_idx:   i64      = -1,
    ep_gen:   u64      = 0,
    cid:      u8[..20] = [],
    c_idx:    i64      = -1,
}

const QUIC_EP_INDEX_INIT_CAP: i64 = 64;
const QUIC_EP_INDEX_MAX_CAP:  i64 = 1048576;

inline fn ep_hash_conn_id_key(ep_idx: i64, ep_gen: u64, conn_id: u64) -> u64 {
    let h0 = core::flat_index_hash_u64(conn_id ^ ep_gen);
    return core::flat_index_hash_u64(h0 ^ ((ep_idx as u64) + 0x9E3779B97F4A7C15));
}

inline fn ep_hash_cid_key(ep_idx: i64, ep_gen: u64, cid: const u8[:]) -> u64 {
    let h0 = core::fnv1a_64(cid);
    let h1 = core::flat_index_hash_u64(h0 ^ ep_gen);
    return core::flat_index_hash_u64(h1 ^ ((ep_idx as u64) + 0x9E3779B97F4A7C15));
}

fn ep_conn_id_map_rehash(
    entries: QuicConnIdMapEntry[>..]&,
    count:   i64&,
    new_cap: i64,
) {
    guard new_cap > 0 && new_cap <= QUIC_EP_INDEX_MAX_CAP else { return; }
    let cap_u = new_cap as u64;
    guard goose_core::is_pow2_u64(cap_u) else { return; }
    var next: QuicConnIdMapEntry[>..] = [];
    for _ in new_cap {
        next.push(QuicConnIdMapEntry { .. });
    }
    let mask = cap_u - 1;
    var placed: i64 = 0;
    for i in entries.len {
        let e = entries[i];
        guard e.occupied else { continue; }
        var pos = ep_hash_conn_id_key(e.ep_idx, e.ep_gen, e.conn_id) & mask;
        for _ in new_cap {
            let p_i = pos as i64;
            if p_i >= 0 && p_i < next.len && !next[p_i].occupied {
                next[p_i] = e;
                placed += 1;
                break;
            }
            pos = (pos + 1) & mask;
        }
    }
    entries = copy(next);
    count = placed;
}

fn ep_conn_id_map_maybe_grow(entries: QuicConnIdMapEntry[>..]&, count: i64&) {
    if entries.len == 0 {
        ep_conn_id_map_rehash(entries, count, QUIC_EP_INDEX_INIT_CAP);
        return;
    }
    if goose_core::mul_sat_u64(goose_core::add_sat_u64(count as u64, 1), 2) >= (entries.len as u64) {
        let doubled = entries.len * 2;
        if doubled <= QUIC_EP_INDEX_MAX_CAP {
            ep_conn_id_map_rehash(entries, count, doubled);
        }
    }
}

fn ep_conn_id_map_insert(
    entries: QuicConnIdMapEntry[>..]&,
    count:   i64&,
    ep_idx:  i64,
    ep_gen:  u64,
    conn_id: u64,
    c_idx:   i64,
) {
    guard conn_id != 0 && ep_idx >= 0 && c_idx >= 0 else { return; }
    ep_conn_id_map_maybe_grow(entries, count);
    let cap_u = entries.len as u64;
    guard cap_u > 0 && goose_core::is_pow2_u64(cap_u) else { return; }
    let mask = cap_u - 1;
    var pos = ep_hash_conn_id_key(ep_idx, ep_gen, conn_id) & mask;
    for _ in entries.len {
        let p_i = pos as i64;
        guard p_i >= 0 && p_i < entries.len else { return; }
        let e .= entries[p_i];
        if !e.occupied {
            e = QuicConnIdMapEntry {
                occupied: true, ep_idx: ep_idx, ep_gen: ep_gen, conn_id: conn_id, c_idx: c_idx,
            };
            count += 1;
            return;
        }
        if e.ep_idx == ep_idx && e.ep_gen == ep_gen && e.conn_id == conn_id {
            e.c_idx = c_idx;
            return;
        }
        pos = (pos + 1) & mask;
    }
}

fn ep_conn_id_map_find(
    entries: const QuicConnIdMapEntry[>..]&,
    ep_idx:  i64,
    ep_gen:  u64,
    conn_id: u64,
) -> i64 {
    guard conn_id != 0 && entries.len > 0 else { return -1; }
    let cap_u = entries.len as u64;
    guard goose_core::is_pow2_u64(cap_u) else { return -1; }
    let mask = cap_u - 1;
    var pos = ep_hash_conn_id_key(ep_idx, ep_gen, conn_id) & mask;
    for _ in entries.len {
        let p_i = pos as i64;
        guard p_i >= 0 && p_i < entries.len else { return -1; }
        let e .= entries[p_i];
        guard e.occupied else { return -1; }
        if e.ep_idx == ep_idx && e.ep_gen == ep_gen && e.conn_id == conn_id {
            return e.c_idx;
        }
        pos = (pos + 1) & mask;
    }
    return -1;
}

fn ep_conn_id_map_shift_delete(entries: QuicConnIdMapEntry[>..]&, init_h: i64, mask: u64) {
    entries[init_h] = QuicConnIdMapEntry { .. };
    var hole = init_h as u64;
    var j = (hole + 1) & mask;
    for _ in entries.len {
        let j_idx = j as i64;
        let h_idx = hole as i64;
        guard j_idx >= 0 && j_idx < entries.len && h_idx >= 0 && h_idx < entries.len else { return; }
        guard entries[j_idx].occupied else { return; }
        let e = entries[j_idx];
        let home = ep_hash_conn_id_key(e.ep_idx, e.ep_gen, e.conn_id) & mask;
        if ((hole - home) & mask) < ((j - home) & mask) {
            entries[h_idx] = e;
            entries[j_idx] = QuicConnIdMapEntry { .. };
            hole = j;
        }
        j = (j + 1) & mask;
    }
}

fn ep_conn_id_map_remove(
    entries: QuicConnIdMapEntry[>..]&,
    count:   i64&,
    ep_idx:  i64,
    ep_gen:  u64,
    conn_id: u64,
) {
    guard conn_id != 0 && entries.len > 0 else { return; }
    let cap_u = entries.len as u64;
    guard goose_core::is_pow2_u64(cap_u) else { return; }
    let mask = cap_u - 1;
    var pos = ep_hash_conn_id_key(ep_idx, ep_gen, conn_id) & mask;
    for _ in entries.len {
        let p_i = pos as i64;
        guard p_i >= 0 && p_i < entries.len else { return; }
        let e .= entries[p_i];
        guard e.occupied else { return; }
        if e.ep_idx == ep_idx && e.ep_gen == ep_gen && e.conn_id == conn_id {
            ep_conn_id_map_shift_delete(entries, p_i, mask);
            if count > 0 { count -= 1; }
            return;
        }
        pos = (pos + 1) & mask;
    }
}

fn ep_conn_id_map_clear(entries: QuicConnIdMapEntry[>..]&, count: i64&) {
    entries.clear();
    count = 0;
}

fn ep_cid_map_rehash(entries: QuicCidMapEntry[>..]&, count: i64&, new_cap: i64) {
    guard new_cap > 0 && new_cap <= QUIC_EP_INDEX_MAX_CAP else { return; }
    let cap_u = new_cap as u64;
    guard goose_core::is_pow2_u64(cap_u) else { return; }
    var next: QuicCidMapEntry[>..] = [];
    for _ in new_cap {
        next.push(QuicCidMapEntry { .. });
    }
    let mask = cap_u - 1;
    var placed: i64 = 0;
    for i in entries.len {
        let e = entries[i];
        guard e.occupied else { continue; }
        var pos = ep_hash_cid_key(e.ep_idx, e.ep_gen, e.cid[..]) & mask;
        for _ in new_cap {
            let p_i = pos as i64;
            if p_i >= 0 && p_i < next.len && !next[p_i].occupied {
                next[p_i] = e;
                placed += 1;
                break;
            }
            pos = (pos + 1) & mask;
        }
    }
    entries = copy(next);
    count = placed;
}

inline fn ep_cid_entry_matches(
    e:      const QuicCidMapEntry&,
    ep_idx: i64,
    ep_gen: u64,
    cid:    const u8[:],
) -> bool {
    return e.ep_idx == ep_idx && e.ep_gen == ep_gen && core::ct_eq_bytes(e.cid[..], cid);
}

fn ep_cid_map_maybe_grow(entries: QuicCidMapEntry[>..]&, count: i64&) {
    if entries.len == 0 {
        ep_cid_map_rehash(entries, count, QUIC_EP_INDEX_INIT_CAP);
        return;
    }
    if goose_core::mul_sat_u64(goose_core::add_sat_u64(count as u64, 1), 2) >= (entries.len as u64) {
        let doubled = entries.len * 2;
        if doubled <= QUIC_EP_INDEX_MAX_CAP {
            ep_cid_map_rehash(entries, count, doubled);
        }
    }
}

fn ep_cid_map_insert(
    entries: QuicCidMapEntry[>..]&,
    count:   i64&,
    ep_idx:  i64,
    ep_gen:  u64,
    cid:     const u8[:],
    c_idx:   i64,
) {
    guard ep_idx >= 0 && c_idx >= 0 && cid.len <= 20 else { return; }
    ep_cid_map_maybe_grow(entries, count);
    let cap_u = entries.len as u64;
    guard cap_u > 0 && goose_core::is_pow2_u64(cap_u) else { return; }
    let mask = cap_u - 1;
    var pos = ep_hash_cid_key(ep_idx, ep_gen, cid) & mask;
    for _ in entries.len {
        let p_i = pos as i64;
        guard p_i >= 0 && p_i < entries.len else { return; }
        let e .= entries[p_i];
        if !e.occupied {
            e = QuicCidMapEntry { occupied: true, ep_idx: ep_idx, ep_gen: ep_gen, c_idx: c_idx, .. };
            let _ = e.cid.try_set(cid);
            count += 1;
            return;
        }
        if ep_cid_entry_matches(e, ep_idx, ep_gen, cid) {
            e.c_idx = c_idx;
            return;
        }
        pos = (pos + 1) & mask;
    }
}

fn ep_cid_map_find(
    entries: const QuicCidMapEntry[>..]&,
    ep_idx:  i64,
    ep_gen:  u64,
    cid:     const u8[:],
) -> i64 {
    guard entries.len > 0 && cid.len <= 20 else { return -1; }
    let cap_u = entries.len as u64;
    guard goose_core::is_pow2_u64(cap_u) else { return -1; }
    let mask = cap_u - 1;
    var pos = ep_hash_cid_key(ep_idx, ep_gen, cid) & mask;
    for _ in entries.len {
        let p_i = pos as i64;
        guard p_i >= 0 && p_i < entries.len else { return -1; }
        let e .= entries[p_i];
        guard e.occupied else { return -1; }
        if ep_cid_entry_matches(e, ep_idx, ep_gen, cid) {
            return e.c_idx;
        }
        pos = (pos + 1) & mask;
    }
    return -1;
}

fn ep_cid_map_shift_delete(entries: QuicCidMapEntry[>..]&, init_h: i64, mask: u64) {
    entries[init_h] = QuicCidMapEntry { .. };
    var hole = init_h as u64;
    var j = (hole + 1) & mask;
    for _ in entries.len {
        let j_idx = j as i64;
        let h_idx = hole as i64;
        guard j_idx >= 0 && j_idx < entries.len && h_idx >= 0 && h_idx < entries.len else { return; }
        guard entries[j_idx].occupied else { return; }
        let e = entries[j_idx];
        let home = ep_hash_cid_key(e.ep_idx, e.ep_gen, e.cid[..]) & mask;
        if ((hole - home) & mask) < ((j - home) & mask) {
            entries[h_idx] = e;
            entries[j_idx] = QuicCidMapEntry { .. };
            hole = j;
        }
        j = (j + 1) & mask;
    }
}

fn ep_cid_map_remove(
    entries: QuicCidMapEntry[>..]&,
    count:   i64&,
    ep_idx:  i64,
    ep_gen:  u64,
    cid:     const u8[:],
    c_idx:   i64,
) {
    guard entries.len > 0 && cid.len <= 20 else { return; }
    let cap_u = entries.len as u64;
    guard goose_core::is_pow2_u64(cap_u) else { return; }
    let mask = cap_u - 1;
    var pos = ep_hash_cid_key(ep_idx, ep_gen, cid) & mask;
    for _ in entries.len {
        let p_i = pos as i64;
        guard p_i >= 0 && p_i < entries.len else { return; }
        let e .= entries[p_i];
        guard e.occupied else { return; }
        if ep_cid_entry_matches(e, ep_idx, ep_gen, cid) {
            guard e.c_idx == c_idx else { return; }
            ep_cid_map_shift_delete(entries, p_i, mask);
            if count > 0 { count -= 1; }
            return;
        }
        pos = (pos + 1) & mask;
    }
}

fn ep_cid_map_clear(entries: QuicCidMapEntry[>..]&, count: i64&) {
    entries.clear();
    count = 0;
}

// Reclaims trailing inactive slabs and rebuilds the intrusive freelist over 0..new_len.
fn ep_slab_pool_trim(slabs: QuicEpSlab[>..]&, free_slab: i64&) -> i64 {
    let old_len = slabs.len;
    guard old_len > 0 else { return 0; }
    var high = old_len;
    while high > 0 && !slabs[high - 1].active {
        high -= 1;
    }
    guard high < old_len else { return 0; }
    slabs.resize(high);
    free_slab = -1;
    for i in high {
        if !slabs[i].active {
            slabs[i].next_idx = if free_slab < 0 {
                core::POOL_FREE_TAIL_IDX
            } else {
                free_slab
            };
            free_slab = i;
        }
    }
    return old_len - high;
}

// Reclaims trailing inactive stream slots from `arena`.
fn ep_stream_arena_trim(arena: QuicEpStreamArena&) -> i64 {
    let old_len = arena.slots.len;
    guard old_len > 0 else { return 0; }
    var high = old_len;
    while high > 0 && !arena.slots[high - 1].rx.active && !arena.slots[high - 1].tx.active {
        high -= 1;
    }
    guard high < old_len else { return 0; }
    arena.slots.resize(high);
    return old_len - high;
}

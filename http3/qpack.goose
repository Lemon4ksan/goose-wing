// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === QPACK Field Compression & Dynamic Table Engine (RFC 9204) ===
//
// Module map:
//   table  -> new_qpack_table / qpack_set_capacity / qpack_insert_* / qpack_lookup_absolute
//   stream -> qpack_process_{encoder,decoder}_instruction / qpack_{is_stream_,release_all_}blocked
//   codec  -> decode[_or_block,_or_track_blocked]_qpack_* / encode_qpack_field[_dynamic]
//
// Usage:
//   var tbl = http3::new_qpack_table();
//   let err = http3::decode_qpack_to_map(tbl, section, pseudo, headers);

// HTTP/3 QPACK Field Compression Engine (RFC 9204).
// Implements zero-allocation dynamic table ring, blocked streams manager,
// encoder/decoder stream instruction processors, and Header Accordion defenses.
namespace wing_http3;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.h3_quic;
import http.headers;
import rfc.huffman;
import .internal;
import .types;
import .qpack_codec;
import .qpack_internal;

namespace core = wing_core;
namespace h3_internal = wing_h3_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Dynamic Table Construction, Insertion & Eviction ----------------------

inline fn new_qpack_table(
    max_capacity:     u64 = 4096,
    max_blocked:      u32 = 16,
    initial_capacity: u64 = 4096,
) -> QpackTable {
    let eff_cap = min(initial_capacity, max_capacity);
    return QpackTable {
        capacity_bytes:     eff_cap,
        max_capacity_bytes: max_capacity,
        max_blocked:        max_blocked,
        ..
    };
}

// Resets `tbl` in place in O(blocked) without zeroing the 16 KiB dynamic arena backing.
fn reset_qpack_table_inplace(
    tbl:              QpackTable&,
    max_capacity:     u64 = 4096,
    max_blocked:      u32 = 16,
    initial_capacity: u64 = 4096,
) {
    qpack_release_all_blocked(tbl);
    let eff_cap = min(initial_capacity, max_capacity);
    tbl.capacity_bytes = eff_cap;
    tbl.max_capacity_bytes = max_capacity;
    tbl.used_bytes = 0;
    tbl.insert_count = 0;
    tbl.known_rcvd_count = 0;
    tbl.draining_index = 0;
    tbl.max_blocked = max_blocked;
    tbl.unacked_sections.clear();
    tbl.arena_write_pos = 0;
    tbl.entries.clear();
}

// Updates dynamic table capacity via Set Dynamic Table Capacity instruction.
fn qpack_set_capacity(tbl: QpackTable&, new_cap: u64) -> bool {
    guard new_cap <= tbl.max_capacity_bytes else { return false; }
    let ok = h3_internal::qpack_evict_until(tbl, new_cap);
    guard ok else { return false; }
    tbl.capacity_bytes = new_cap;
    return true;
}

// Inserts an entry into the dynamic table with literal name and value.
fn qpack_insert_literal(tbl: QpackTable&, name: const u8[:], val: const u8[:]) -> bool {
    guard h3_internal::validate_literal_inputs(name, val) else { return false; }

    let cost = h3_internal::qpack_entry_cost(name.len as u64, val.len as u64);
    let raw_len = (name.len + val.len) as u32;
    guard h3_internal::prepare_table_for_entry(tbl, cost, raw_len) else { return false; }

    let n_off, v_off = h3_internal::copy_to_arena(tbl, name, val);
    let ent = h3_internal::DynamicEntryDesc {
        abs_index: tbl.insert_count,
        ref_count: 0,
        name_off:  n_off,
        name_len:  name.len as u16,
        val_off:   v_off,
        val_len:   val.len as u16,
    };
    tbl.entries.push(ent);

    tbl.insert_count++;
    tbl.used_bytes += cost;
    return true;
}

// Inserts an entry referencing a static name index.
fn qpack_insert_named_static(tbl: QpackTable&, static_idx: u64, val: const u8[:]) -> bool {
    let s_ent, ok = get_qpack_static_field(static_idx);
    guard ok else { return false; }
    return qpack_insert_literal(tbl, s_ent.name, val);
}

// Inserts an entry referencing a dynamic name by relative index.
fn qpack_insert_named_dynamic(tbl: QpackTable&, rel_idx: u64, val: const u8[:]) -> bool {
    guard tbl.insert_count > rel_idx else { return false; }
    let target_abs = tbl.insert_count - rel_idx - 1;

    let name_slice, ok_n = h3_internal::qpack_lookup_name_absolute(tbl, target_abs);
    guard ok_n else { return false; }
    var n_buf: u8[..256] = [];
    guard n_buf.try_set(name_slice) else { return false; }
    return qpack_insert_literal(tbl, n_buf[..], val);
}

// Duplicates an existing dynamic table entry by relative index.
fn qpack_duplicate(tbl: QpackTable&, rel_idx: u64) -> bool {
    guard tbl.insert_count > rel_idx else { return false; }
    let target_abs = tbl.insert_count - rel_idx - 1;

    let name_slice, val_slice, ok_l = qpack_lookup_absolute(tbl, target_abs);
    guard ok_l else { return false; }
    var n_buf: u8[..256]  = [];
    var v_buf: u8[..4096] = [];
    guard n_buf.try_set(name_slice) && v_buf.try_set(val_slice) else { return false; }
    return qpack_insert_literal(tbl, n_buf[..], v_buf[..]);
}

// ---- Pinning, Unacked Section Tracking & Blocked Streams -------------------

// Pins an entry in the dynamic table in O(1) to prevent eviction while in active use (RFC 9204 §2.1.1).
checkfree fn qpack_pin_entry(tbl: QpackTable&, abs_idx: u64) -> bool {
    let n = tbl.entries.len;
    guard n > 0 else { return false; }
    let first_abs = tbl.entries[0].abs_index;
    guard abs_idx >= first_abs else { return false; }
    let diff = abs_idx - first_abs;
    guard diff < (n as u64) else { return false; }
    let pos = diff as i64;
    guard pos >= 0 && pos < n && tbl.entries[pos].abs_index == abs_idx else { return false; }
    tbl.entries[pos].ref_count += 1;
    return true;
}

// Unpins an entry in the dynamic table in O(1) after active reference is released.
checkfree fn qpack_unpin_entry(tbl: QpackTable&, abs_idx: u64) -> bool {
    let n = tbl.entries.len;
    guard n > 0 else { return false; }
    let first_abs = tbl.entries[0].abs_index;
    guard abs_idx >= first_abs else { return false; }
    let diff = abs_idx - first_abs;
    guard diff < (n as u64) else { return false; }
    let pos = diff as i64;
    guard pos >= 0 && pos < n && tbl.entries[pos].abs_index == abs_idx else { return false; }
    if tbl.entries[pos].ref_count > 0 {
        tbl.entries[pos].ref_count -= 1;
    }
    return true;
}

checkfree fn qpack_can_track_stream_ref(tbl: const QpackTable&, stream_id: u64) -> bool {
    for &sec in tbl.unacked_sections {
        if sec.stream_id == stream_id && sec.ric == 0 {
            return sec.ref_entries.len < sec.ref_entries.cap;
        }
    }
    return tbl.unacked_sections.len < tbl.unacked_sections.cap;
}

// Tracks an unacknowledged stream section with its Required Insert Count (RFC 9204 §4.4.1).
fn qpack_track_unacked_stream(tbl: QpackTable&, stream_id: u64, ric: u64) -> bool {
    for &sec in tbl.unacked_sections {
        if sec.stream_id == stream_id && sec.ric == 0 {
            sec.ric = ric;
            return true;
        }
    }
    let entry = h3_internal::UnackedSection {
        stream_id:   stream_id,
        ric:         ric,
        ref_entries: [],
    };
    return tbl.unacked_sections.try_push(entry);
}

// Associates a dynamic table entry reference with an unacknowledged stream (RFC 9204 §2.1.1, §4.4.2).
// Pins the dynamic table entry and records the reference for subsequent ACK or cancellation release.
fn qpack_track_stream_ref(tbl: QpackTable&, stream_id: u64, abs_idx: u64) -> bool {
    guard qpack_pin_entry(tbl, abs_idx) else {
        return false;
    }
    for &sec in tbl.unacked_sections {
        if sec.stream_id == stream_id && sec.ric == 0 {
            guard sec.ref_entries.try_push(abs_idx) else {
                let _ = qpack_unpin_entry(tbl, abs_idx);
                return false;
            }
            return true;
        }
    }
    var entry = h3_internal::UnackedSection {
        stream_id:   stream_id,
        ric:         0,
        ref_entries: [],
    };
    entry.ref_entries.push(abs_idx);
    guard tbl.unacked_sections.try_push(entry) else {
        let _ = qpack_unpin_entry(tbl, abs_idx);
        return false;
    }
    return true;
}

// Section Acknowledgment instruction handler (Decoder -> Encoder) (RFC 9204 §4.4.1).
// Updates known_rcvd_count to max(known_rcvd_count, section.ric), releases dynamic table
// entry references, and removes the unacknowledged stream entry.
// Returns QpackError.DecoderStreamError if stream was not unacknowledged or had ric == 0.
fn qpack_ack_section(tbl: QpackTable&, stream_id: u64, ric: u64 = 0) -> QpackError {
    let found_idx, ok_found = h3_internal::find_unacked_stream_idx(tbl, stream_id);
    var effective_ric = ric;
    if ok_found && found_idx >= 0 && found_idx < tbl.unacked_sections.len {
        let refs = tbl.unacked_sections[found_idx].ref_entries;
        effective_ric = max(effective_ric, tbl.unacked_sections[found_idx].ric);
        h3_internal::release_section_refs(tbl, refs[..]);
        let n = tbl.unacked_sections.len;
        if found_idx < n {
            for k in (found_idx + 1)..n {
                guard k >= 1 && k < tbl.unacked_sections.len else { break; }
                tbl.unacked_sections[k - 1] = tbl.unacked_sections[k];
            }
            tbl.unacked_sections.resize(n - 1);
        }
    } else {
        guard effective_ric > 0 else {
            return QpackError.DecoderStreamError;
        }
    }

    tbl.known_rcvd_count = max(tbl.known_rcvd_count, effective_ric);

    let _ = qpack_unblock_stream(tbl, stream_id);
    return QpackError.None;
}

// Stream Cancellation instruction handler (Decoder -> Encoder) (RFC 9204 §4.4.2).
// Releases all dynamic table entry references held by the identified stream.
fn qpack_cancel_stream(tbl: QpackTable&, stream_id: u64) {
    h3_internal::release_and_remove_unacked(tbl, stream_id);
    let _ = qpack_unblock_stream(tbl, stream_id);
}

// Insert Count Increment instruction handler (Decoder -> Encoder).
fn qpack_increment_received(tbl: QpackTable&, inc: u64) {
    tbl.known_rcvd_count += inc;
}

// Checks if a new stream can be blocked according to SETTINGS_QPACK_BLOCKED_STREAMS (RFC 9204 Section 2.1.2).
fn qpack_can_block_stream(tbl: const QpackTable&) -> bool {
    return h3_internal::qpack_count_blocked_streams(tbl) < tbl.max_blocked &&
        tbl.blocked_streams.len < tbl.blocked_streams.cap;
}

fn qpack_alloc_blocked_entry(
    tbl:             const QpackTable&,
    stream_id:       u64,
    ric:             u64,
    is_push_promise: bool = false,
    push_id:         u64  = 0,
) -> h3_internal::BlockedStreamEntry, bool {
    if !qpack_is_stream_blocked(tbl, stream_id) {
        guard qpack_can_block_stream(tbl) else {
            return h3_internal::BlockedStreamEntry { .. }, false;
        }
    }
    guard tbl.blocked_streams.len < tbl.blocked_streams.cap else {
        return h3_internal::BlockedStreamEntry { .. }, false;
    }
    return h3_internal::BlockedStreamEntry {
        stream_id:        stream_id,
        req_insert_count: ric,
        is_push_promise:  is_push_promise,
        push_id:          push_id,
        ..
    }, true;
}

// Records a blocked field section waiting for TotalNumberOfInserts to reach req_insert_count (RFC 9204 Section 2.1.2).
fn qpack_block_stream(
    tbl:             QpackTable&,
    stream_id:       u64,
    ric:             u64,
    data:            const u8[:],
    is_push_promise: bool = false,
    push_id:         u64  = 0,
) -> bool {
    var entry, ok = qpack_alloc_blocked_entry(tbl, stream_id, ric, is_push_promise, push_id);
    guard ok else { return false; }
    let data_slot, ok_buf = h3_internal::qpack_alloc_blocked_buf(data);
    guard ok_buf else { return false; }
    entry.data_slot = data_slot;
    if !tbl.blocked_streams.try_push(entry) {
        h3_internal::qpack_free_blocked_buf(data_slot);
        return false;
    }
    return true;
}

// Records a blocked stream ID and required insert count without buffering field bytes.
fn qpack_track_blocked_stream(tbl: QpackTable&, stream_id: u64, ric: u64) -> bool {
    let entry, ok = qpack_alloc_blocked_entry(tbl, stream_id, ric, false, 0);
    guard ok else { return false; }
    return tbl.blocked_streams.try_push(entry);
}

// Checks if a stream is currently recorded as blocked.
fn qpack_is_stream_blocked(tbl: const QpackTable&, stream_id: u64) -> bool {
    for &b in tbl.blocked_streams {
        if b.stream_id == stream_id {
            return true;
        }
    }
    return false;
}

// Unblocks and removes all blocked entries for `stream_id`.
fn qpack_unblock_stream(tbl: QpackTable&, stream_id: u64) -> bool {
    let total = tbl.blocked_streams.len;
    var w = 0;
    for i in total {
        guard i >= 0 && i < tbl.blocked_streams.len && w >= 0 && w <= i else { break; }
        let entry = tbl.blocked_streams[i];
        if entry.stream_id == stream_id {
            h3_internal::qpack_free_blocked_buf(entry.data_slot);
        } else {
            if w != i {
                tbl.blocked_streams[w] = entry;
            }
            w++;
        }
    }
    let removed = w < total;
    tbl.blocked_streams.resize(w);
    return removed;
}

// Returns the stored encoded field-section bytes for blocked entry `idx`, or empty if out of range.
fn qpack_blocked_stream_data(tbl: const QpackTable&, idx: i64) -> const u8[:] {
    guard idx >= 0 && idx < tbl.blocked_streams.len else { return ""; }
    return h3_internal::qpack_blocked_entry_data(tbl.blocked_streams[idx]);
}

// Releases all pooled blocked-stream buffers owned by `tbl` and clears `tbl.blocked_streams`.
fn qpack_release_all_blocked(tbl: QpackTable&) {
    for &b in tbl.blocked_streams {
        h3_internal::qpack_free_blocked_buf(b.data_slot);
    }
    tbl.blocked_streams.clear();
}

// ---- Encoder & Decoder Stream Instruction Processors -----------------------

fn qpack_apply_enc_name_ref<B>(
    tbl:       QpackTable&,
    src:       const u8[:],
    offset:    u64,
    is_static: bool,
    val_buf:   B&,
) -> u64, QpackError {
    let name_idx, val_off, ok_idx = qpack_decode_int(src, offset, 6);
    guard ok_idx else { return offset, QpackError.EncoderStreamError; }
    let end_off, ok_val = decode_qpack_string(src, val_off, 7, val_buf);
    guard ok_val else { return offset, QpackError.EncoderStreamError; }
    let ok_ins = if is_static {
        qpack_insert_named_static(tbl, name_idx, val_buf[..])
    } else {
        qpack_insert_named_dynamic(tbl, name_idx, val_buf[..])
    };
    guard ok_ins else { return offset, QpackError.EncoderStreamError; }
    return end_off, QpackError.None;
}

fn qpack_apply_enc_lit_name<N, B>(
    tbl:      QpackTable&,
    src:      const u8[:],
    offset:   u64,
    name_buf: N&,
    val_buf:  B&,
) -> u64, QpackError {
    let val_start, ok_name = decode_qpack_string(src, offset, 5, name_buf);
    guard ok_name else { return offset, QpackError.EncoderStreamError; }
    let end_off, ok_val = decode_qpack_string(src, val_start, 7, val_buf);
    guard ok_val else { return offset, QpackError.EncoderStreamError; }
    guard qpack_insert_literal(tbl, name_buf[..], val_buf[..]) else {
        return offset, QpackError.EncoderStreamError;
    }
    return end_off, QpackError.None;
}

// Parses and applies a single instruction from Encoder Stream (RFC 9204 Section 4.3).
// Uses tiered stack scratch (`u8[..256]` when remaining input <= 128 B, since max Huffman
// expansion is < 2x) to avoid zeroing 4 KiB per short encoder-stream instruction.
fn qpack_process_encoder_instruction(tbl: QpackTable&, src: const u8[:], offset: u64) -> u64, QpackError {
    let off_i = offset as i64;
    guard off_i >= 0 && off_i < src.len else { return offset, QpackError.EncoderStreamError; }
    let b = src[off_i];

    // 1. Set Dynamic Table Capacity: 001xxxxx (5-bit prefix)
    if (b & 0xE0) == 0x20 {
        let cap, next_off, ok = qpack_decode_int(src, offset, 5);
        guard ok else { return offset, QpackError.EncoderStreamError; }
        guard qpack_set_capacity(tbl, cap) else { return offset, QpackError.EncoderStreamError; }
        return next_off, QpackError.None;
    }

    // 2. Insert with Name Reference: 1Txxxxxx (6-bit prefix)
    guard tbl.capacity_bytes > 0 else { return offset, QpackError.EncoderStreamError; }
    let rem = src.len - off_i;
    if (b & 0x80) != 0 {
        let is_static = (b & 0x40) != 0;
        if rem <= 128 {
            var val_small: u8[..256] = [];
            return qpack_apply_enc_name_ref(tbl, src, offset, is_static, val_small);
        }
        var val_large: u8[..4096] = [];
        return qpack_apply_enc_name_ref(tbl, src, offset, is_static, val_large);
    }

    // 3. Insert with Literal Name: 01Hxxxxx (5-bit prefix)
    if (b & 0xC0) == 0x40 {
        if rem <= 128 {
            var name_small: u8[..256] = [];
            var val_small:  u8[..256] = [];
            return qpack_apply_enc_lit_name(tbl, src, offset, name_small, val_small);
        }
        var name_large: u8[..256]  = [];
        var val_large:  u8[..4096] = [];
        return qpack_apply_enc_lit_name(tbl, src, offset, name_large, val_large);
    }

    // 4. Duplicate: 000xxxxx (5-bit prefix)
    if (b & 0xE0) == 0x00 {
        let rel_idx, next_off, ok = qpack_decode_int(src, offset, 5);
        guard ok else { return offset, QpackError.EncoderStreamError; }
        guard qpack_duplicate(tbl, rel_idx) else { return offset, QpackError.EncoderStreamError; }
        return next_off, QpackError.None;
    }

    return offset, QpackError.EncoderStreamError;
}

// Parses and applies a single instruction from Decoder Stream (RFC 9204 Section 4.4).
fn qpack_process_decoder_instruction(tbl: QpackTable&, src: const u8[:], offset: u64) -> u64, QpackError {
    let off_i = offset as i64;
    guard off_i >= 0 && off_i < src.len else { return offset, QpackError.DecoderStreamError; }
    let b = src[off_i];

    // 1. Section Acknowledgment: 1xxxxxxx (7-bit prefix)
    if (b & 0x80) != 0 {
        let stream_id, next_off, ok = qpack_decode_int(src, offset, 7);
        guard ok else { return offset, QpackError.DecoderStreamError; }
        let ack_err = qpack_ack_section(tbl, stream_id, 0);
        guard ack_err == QpackError.None else { return offset, ack_err; }
        return next_off, QpackError.None;
    }

    // 2. Stream Cancellation: 01xxxxxx (6-bit prefix)
    if (b & 0xC0) == 0x40 {
        let stream_id, next_off, ok = qpack_decode_int(src, offset, 6);
        guard ok else { return offset, QpackError.DecoderStreamError; }
        qpack_cancel_stream(tbl, stream_id);
        return next_off, QpackError.None;
    }

    // 3. Insert Count Increment: 00xxxxxx (6-bit prefix)
    if (b & 0xC0) == 0x00 {
        let inc, next_off, ok = qpack_decode_int(src, offset, 6);
        guard ok && inc > 0 else { return offset, QpackError.DecoderStreamError; }
        guard (0xFFFFFFFFFFFFFFFF - tbl.known_rcvd_count) >= inc else { return offset, QpackError.DecoderStreamError; }
        guard (tbl.known_rcvd_count + inc) <= tbl.insert_count else { return offset, QpackError.DecoderStreamError; }
        qpack_increment_received(tbl, inc);
        return next_off, QpackError.None;
    }

    return offset, QpackError.DecoderStreamError;
}

// ---- Complete Field Section Decoders ---------------------------------------

// Decodes a complete QPACK Encoded Field Section (RFC 9204 Section 4.5).
// Enforces Header Accordion defenses (CVE-2026-12523 / CVE-2026-40898),
// post-decode RIC validation, and flow-control limits.
//
// Example:
//   src = [0x00, 0x00, 0xD1], out_fields = []
//   returns: QpackError.None, out_fields has decoded entries
fn decode_qpack_section<F>(
    tbl:               const QpackTable&,
    src:               const u8[:],
    out_fields:        F&,
    max_field_section: u64  = 16384,
    strict_ric:        bool = false,
) -> QpackError {
    let ric, base, fields_off, prefix_err = decode_qpack_map_prefix(tbl, src);
    guard prefix_err == QpackError.None else { return prefix_err; }

    out_fields.clear();
    var budget = max_field_section;
    var offset = fields_off as i64;
    var max_dyn_abs_used = 0 as u64;
    var used_any_dyn = false;
    var name_buf: u8[..256]  = [];
    var val_buf:  u8[..4096] = [];

    for _ in src.len {
        if offset >= src.len { break; }
        let f_err = h3_internal::decode_qpack_field_line(
            tbl, src, offset, base, ric, budget, out_fields, name_buf, val_buf,
            max_dyn_abs_used, used_any_dyn,
        );
        guard f_err == QpackError.None else {
            out_fields.clear();
            return f_err;
        }
    }

    let min_ric = if used_any_dyn { goose_core::add_sat_u64(max_dyn_abs_used, 1) } else { 0 };
    let ric_ok = if strict_ric { ric == min_ric } else { ric >= min_ric };
    guard ric_ok && ric <= tbl.insert_count else {
        out_fields.clear();
        return QpackError.DecompressionFailed;
    }
    return QpackError.None;
}

// Decodes an Encoded Field Section or blocks the stream when RIC exceeds insert_count (RFC 9204 Section 2.1.2).
//
// Example:
//   src = [0x00, 0x00, 0xd1], stream_id = 4
//   returns: QpackError.None, out_fields contains parsed headers
fn decode_or_block_qpack_section<F>(
    tbl:               QpackTable&,
    stream_id:         u64,
    src:               const u8[:],
    out_fields:        F&,
    max_field_section: u64  = 16384,
    is_push_promise:   bool = false,
    push_id:           u64  = 0,
) -> QpackError {
    let track_err = track_qpack_blocked_prefix(
        tbl, stream_id, src, QpackTrackMode.BufferSection, is_push_promise, push_id,
    );
    guard track_err == QpackError.None else { return track_err; }
    return decode_qpack_section(tbl, src, out_fields, max_field_section);
}

fn reset_qpack_map_outputs<A>(
    out_pseudo:  PseudoHeaders&,
    out_headers: http::HeaderMap&,
    out_arena:   A&,
    spill_mode:  h3_internal::QpackSpillMode,
) {
    h3_internal::clear_h3_pseudo_headers(out_pseudo, true);
    out_headers.clear();
    h3_internal::reset_qpack_arena(out_arena, spill_mode);
}

// Decodes and validates the QPACK section prefix (RIC, Delta Base, Base).
//
// Example:
//   src = [0x00, 0x00, 0xD1], tbl = QpackTable { .. }
//   returns: ric = 0, base = 0, fields_off = 2, err = QpackError.None
fn decode_qpack_map_prefix(
    tbl: const QpackTable&,
    src: const u8[:],
) -> u64, u64, u64, QpackError {
    guard src.len >= 2 else { return 0, 0, 0, QpackError.DecompressionFailed; }
    if src[0] == 0x00 && src[1] == 0x00 {
        return 0, 0, 2, QpackError.None;
    }
    let enc_ric, base_off, ok_ric = qpack_decode_int(src, 0, 8);
    guard ok_ric else { return 0, 0, 0, QpackError.DecompressionFailed; }

    let ric, ric_err = decode_ric(enc_ric, tbl.insert_count, tbl.max_capacity_bytes);
    guard ric_err == QpackError.None else { return 0, 0, 0, ric_err; }

    if ric > tbl.insert_count && !qpack_can_block_stream(tbl) {
        return 0, 0, 0, QpackError.BlockedStreamsExhausted;
    }

    let boff = base_off as i64;
    guard boff >= 0 && boff < src.len else { return 0, 0, 0, QpackError.DecompressionFailed; }
    let sign_bit: u8 = if (src[boff] & 0x80) != 0 { 1 } else { 0 };
    let delta_base, fields_off, ok_db = qpack_decode_int(src, base_off, 7);
    guard ok_db else { return 0, 0, 0, QpackError.DecompressionFailed; }

    let base, base_err = decode_base(sign_bit, delta_base, ric);
    guard base_err == QpackError.None else { return 0, 0, 0, base_err; }
    return ric, base, fields_off, QpackError.None;
}

// Decodes a complete QPACK Encoded Field Section directly into `out_pseudo` and `out_headers` (RFC 9204 §4.5).
//
// Example:
//   src = [0x00, 0x00, 0xD1], decode_qpack_to_map(tbl, src, out_pseudo, out_headers, 16384)
fn decode_qpack_to_map_impl<A, B>(
    tbl:               const QpackTable&,
    src:               const u8[:],
    out_pseudo:        PseudoHeaders&,
    out_headers:       http::HeaderMap&,
    out_arena:         A&,
    spill_mode:        h3_internal::QpackSpillMode,
    val_buf:           B&,
    max_field_section: u64,
    strict_ric:        bool = false,
) -> QpackError {
    let ric, base, fields_off, prefix_err = decode_qpack_map_prefix(tbl, src);
    guard prefix_err == QpackError.None else { return prefix_err; }

    reset_qpack_map_outputs(out_pseudo, out_headers, out_arena, spill_mode);
    defer {
        if val_buf.len > 0 {
            core::secure_zeroize_slice(val_buf[..]);
        }
        val_buf.clear();
    };
    var committed = false;
    defer if !committed {
        reset_qpack_map_outputs(out_pseudo, out_headers, out_arena, spill_mode);
    };

    var budget = max_field_section;
    var offset = fields_off as i64;
    var max_dyn_abs_used = 0 as u64;
    var used_any_dyn = false;
    var name_buf: u8[..256] = [];

    let line_opts = h3_internal::QpackFieldLineOpts {
        src:        src,
        base:       base,
        ric:        ric,
        spill_mode: spill_mode,
    };
    for _ in src.len {
        if offset >= src.len { break; }
        let f_err = h3_internal::decode_qpack_field_line_to_map(
            tbl,
            line_opts,
            offset,
            budget,
            out_pseudo,
            out_headers,
            out_arena,
            name_buf,
            val_buf,
            max_dyn_abs_used,
            used_any_dyn,
        );
        guard f_err == QpackError.None else { return f_err; }
    }

    let min_ric = if used_any_dyn { goose_core::add_sat_u64(max_dyn_abs_used, 1) } else { 0 };
    let ric_ok = if strict_ric { ric == min_ric } else { ric >= min_ric };
    guard ric_ok && ric <= tbl.insert_count else { return QpackError.DecompressionFailed; }
    committed = true;
    return QpackError.None;
}

// Decodes an Encoded Field Section directly into `out_pseudo` and `out_headers`.
// Uses tiered 512 B value scratch when `src.len <= 256` (max Huffman output <= 512 B) to avoid
// zeroing 8 KiB on typical HTTP/3 request/response header sections.
//
// Example:
//   src = [0x00, 0x00, 0xD1], tbl = QpackTable { .. }
//   returns: QpackError.None, out_pseudo.method = "GET"
fn decode_qpack_to_map(
    tbl:               const QpackTable&,
    src:               const u8[:],
    out_pseudo:        PseudoHeaders&,
    out_headers:       http::HeaderMap&,
    max_field_section: u64  = 16384,
    strict_ric:        bool = false,
) -> QpackError {
    var unused_arena = h3_internal::NoQpackArena { .. };
    if src.len <= 256 {
        var val_small: u8[..512] = [];
        return decode_qpack_to_map_impl(
            tbl,
            src,
            out_pseudo,
            out_headers,
            unused_arena,
            h3_internal::QpackSpillMode.StackOnly,
            val_small,
            max_field_section,
            strict_ric,
        );
    }
    var val_buf: u8[..8192] = [];
    return decode_qpack_to_map_impl(
        tbl,
        src,
        out_pseudo,
        out_headers,
        unused_arena,
        h3_internal::QpackSpillMode.StackOnly,
        val_buf,
        max_field_section,
        strict_ric,
    );
}

// Decodes and validates the Required Insert Count prefix from an encoded QPACK field section.
//
// Example:
//   src = [0x00, 0x00, 0xD1], tbl.insert_count = 0
//   returns: ric = 0, QpackError.None
fn decode_qpack_section_ric(tbl: const QpackTable&, src: const u8[:]) -> u64, QpackError {
    guard src.len >= 2 else { return 0, QpackError.DecompressionFailed; }
    let enc_ric, _, ok_ric = qpack_decode_int(src, 0, 8);
    guard ok_ric else { return 0, QpackError.DecompressionFailed; }
    return decode_ric(enc_ric, tbl.insert_count, tbl.max_capacity_bytes);
}

// Decodes an Encoded Field Section directly into `out_pseudo` and `out_headers`,
// or records the stream as blocked if RIC exceeds `insert_count` (RFC 9204 Section 2.1.2).
//
// Example:
//   src = [0x00, 0x00, 0xD1], stream_id = 4
//   returns: QpackError.None, out_pseudo and out_headers populated
fn decode_or_block_qpack_to_map(
    tbl:               QpackTable&,
    stream_id:         u64,
    src:               const u8[:],
    out_pseudo:        PseudoHeaders&,
    out_headers:       http::HeaderMap&,
    max_field_section: u64 = 16384,
) -> QpackError {
    let track_err = track_qpack_blocked_prefix(tbl, stream_id, src, QpackTrackMode.BufferSection);
    guard track_err == QpackError.None else { return track_err; }
    return decode_qpack_to_map(tbl, src, out_pseudo, out_headers, max_field_section);
}

// Controls whether `track_qpack_blocked_prefix` copies raw encoded field bytes into the blocked
// stream buffer pool or records only the stream ID and Required Insert Count (RIC).
// `decode_or_block_qpack_*` uses `BufferSection`; `decode_or_track_blocked_qpack_*` uses `TrackOnly`.
enum QpackTrackMode {
    // Record `(stream_id, ric)` without copying `src` (avoids 4096 B slot limit when caller buffers).
    TrackOnly,
    // Copy `src` into the blocked-stream pool via `qpack_block_stream` for later replay.
    BufferSection,
}

inline fn track_qpack_blocked_prefix(
    tbl:             QpackTable&,
    stream_id:       u64,
    src:             const u8[:],
    mode:            QpackTrackMode = QpackTrackMode.TrackOnly,
    is_push_promise: bool           = false,
    push_id:         u64            = 0,
) -> QpackError {
    let ric, ric_err = decode_qpack_section_ric(tbl, src);
    guard ric_err == QpackError.None else { return ric_err; }
    let already_blocked = qpack_is_stream_blocked(tbl, stream_id);
    if already_blocked || ric > tbl.insert_count {
        if !already_blocked && !qpack_can_block_stream(tbl) {
            return QpackError.BlockedStreamsExhausted;
        }
        let ok = if mode == QpackTrackMode.BufferSection {
            qpack_block_stream(tbl, stream_id, ric, src, is_push_promise, push_id)
        } else {
            qpack_track_blocked_stream(tbl, stream_id, ric)
        };
        guard ok else { return QpackError.BlockedStreamsExhausted; }
        return QpackError.StreamBlocked;
    }
    return QpackError.None;
}

// Decodes an Encoded Field Section using caller-supplied value scratch into `out_pseudo` and
// `out_headers`, or tracks blocked stream RIC without copying `src`.
//
// Example:
//   src = [0x00, 0x00, 0xD1], stream_id = 0, val_buf = []
//   returns: QpackError.None, out_pseudo.method = "GET"
fn decode_or_track_blocked_qpack_to_map_with_scratch<B>(
    tbl:               QpackTable&,
    stream_id:         u64,
    src:               const u8[:],
    out_pseudo:        PseudoHeaders&,
    out_headers:       http::HeaderMap&,
    val_buf:           B&,
    max_field_section: u64 = 16384,
) -> QpackError {
    let track_err = track_qpack_blocked_prefix(tbl, stream_id, src);
    guard track_err == QpackError.None else { return track_err; }
    var unused_arena = h3_internal::NoQpackArena { .. };
    return decode_qpack_to_map_impl(
        tbl,
        src,
        out_pseudo,
        out_headers,
        unused_arena,
        h3_internal::QpackSpillMode.StackOnly,
        val_buf,
        max_field_section,
        false,
    );
}

// Decodes an Encoded Field Section directly into `out_pseudo` and `out_headers`,
// or tracks blocked stream RIC without copying `src` into the 4096-byte slot buffer.
//
// Example:
//   src = [0x02, 0x00, ...], stream_id = 0, tbl.insert_count = 0
//   returns: QpackError.StreamBlocked (even when src.len > 4096)
fn decode_or_track_blocked_qpack_to_map(
    tbl:               QpackTable&,
    stream_id:         u64,
    src:               const u8[:],
    out_pseudo:        PseudoHeaders&,
    out_headers:       http::HeaderMap&,
    max_field_section: u64 = 16384,
) -> QpackError {
    let track_err = track_qpack_blocked_prefix(tbl, stream_id, src);
    guard track_err == QpackError.None else { return track_err; }
    return decode_qpack_to_map(tbl, src, out_pseudo, out_headers, max_field_section);
}

// Decodes an Encoded Field Section up to 64 KiB into `out_headers` + `out_arena`,
// or tracks blocked stream RIC without copying `src`.
//
// Example:
//   src = [0x00, 0x00, 0xD1, ...], stream_id = 0, max_field_section = 65535
//   returns: QpackError.None, oversized entries spilled to out_arena
fn decode_or_track_blocked_qpack_to_map_spill(
    tbl:               QpackTable&,
    stream_id:         u64,
    src:               const u8[:],
    out_pseudo:        PseudoHeaders&,
    out_headers:       http::HeaderMap&,
    out_arena:         http::OverflowArena&,
    max_field_section: u64 = 65535,
) -> QpackError {
    let track_err = track_qpack_blocked_prefix(tbl, stream_id, src);
    guard track_err == QpackError.None else { return track_err; }
    var val_buf: u8[>..] = [];
    return decode_qpack_to_map_impl(
        tbl,
        src,
        out_pseudo,
        out_headers,
        out_arena,
        h3_internal::QpackSpillMode.AllowSpill,
        val_buf,
        max_field_section,
    );
}

// ---- QPACK Field & Encoder Stream Encoding ---------------------------------

// Send-side indexing policy for `encode_qpack_field` (RFC 9204 Section 4.5).
// Simpler than `http2::HpackIndexing` because `encode_qpack_field_dynamic` separately decides
// dynamic table insertion; `Default` allows static indexing and `NeverIndex` sets the N-bit.
// Note: Huffman disabling is controlled by `is_qpack_sensitive_name` and `use_huffman`, not by
// this policy; pass `use_huffman = false` for custom sensitive headers.
enum QpackIndexingPolicy {
    // Allow exact static-table indexing and Huffman coding (unless name is sensitive).
    Default,
    // Force literal encoding with the never-indexed N-bit set. Does not disable Huffman on its own
    // for non-sensitive custom names; pass `use_huffman = false` if Huffman must be skipped.
    NeverIndex,
}

checkfree inline fn is_qpack_sensitive_name(name: const u8[:]) -> bool {
    return match name.len {
        6 => name.eq_ascii_fold("cookie"),
        10 => name.eq_ascii_fold("set-cookie"),
        13 => name.eq_ascii_fold("authorization"),
        19 => name.eq_ascii_fold("proxy-authorization"),
        _ => false,
    };
}

checkfree fn find_qpack_static_name(name: const u8[:]) -> i64, bool {
    let s_idx, _, found = find_qpack_static_field_info(name, "");
    guard found else { return 0, false; }
    return s_idx as i64, true;
}

// Encodes a QPACK literal name using single-pass speculative Huffman for `name.len <= 63`.
inline fn encode_qpack_lit_name<B>(
    out:         B&,
    name:        const u8[:],
    prefix_bits: u8,
    huff_mask:   u8,
    plain_mask:  u8,
    eff_huffman: bool,
) -> bool {
    let nlen = name.len;
    if eff_huffman && nlen > 0 && nlen <= 63 {
        var hbuf: u8[64] = [0; 64];
        let wire_len = rfc::huff_encode_short_literal(name, hbuf);
        if wire_len > 1 && wire_len <= 64 {
            let plen = (wire_len - 1) as u64;
            return rfc::hpack_encode_int(out, plen, prefix_bits, huff_mask) &&
                out.try_append(hbuf[1..wire_len]);
        }
        return rfc::hpack_encode_int(out, nlen as u64, prefix_bits, plain_mask) &&
            out.try_append(name);
    }
    if eff_huffman {
        let huff_len = rfc::huff_encoded_byte_len(name);
        if huff_len < (nlen as u64) {
            return rfc::hpack_encode_int(out, huff_len, prefix_bits, huff_mask) &&
                rfc::huff_encode_bytes(name, out);
        }
    }
    return rfc::hpack_encode_int(out, nlen as u64, prefix_bits, plain_mask) &&
        out.try_append(name);
}

// Encodes a single field line with single O(1) static MPH lookup, returning false on buffer overflow.
fn encode_qpack_field<B>(
    out:         B&,
    name:        const u8[:],
    val:         const u8[:],
    use_huffman: bool                = true,
    indexing:    QpackIndexingPolicy = QpackIndexingPolicy.Default,
) -> bool {
    let start_len = out.len;
    var committed = false;
    defer if !committed { out.resize(start_len); };

    let is_sensitive = is_qpack_sensitive_name(name);
    let never_index = indexing == QpackIndexingPolicy.NeverIndex || is_sensitive;
    let eff_huffman = use_huffman && !is_sensitive;
    let s_idx, exact_s, has_static_name = find_qpack_static_field_info(name, val);
    if !never_index && exact_s {
        if s_idx < 63 {
            guard out.try_push((0xC0 | (s_idx as u8))) else { return false; }
        } else {
            guard rfc::hpack_encode_int(out, s_idx, 6, 0xC0) else { return false; }
        }
        committed = true;
        return true;
    }

    if has_static_name {
        let name_ref_mask: u8 = if never_index { 0x70 } else { 0x50 };
        let ok_hdr = if s_idx < 15 {
            out.try_push(name_ref_mask | (s_idx as u8))
        } else {
            rfc::hpack_encode_int(out, s_idx, 4, name_ref_mask)
        };
        guard ok_hdr && rfc::encode_hpack_string_literal(out, val, eff_huffman) else {
            return false;
        }
        committed = true;
        return true;
    }

    let huff_mask:  u8 = if never_index { 0x38 } else { 0x28 };
    let plain_mask: u8 = if never_index { 0x30 } else { 0x20 };
    guard encode_qpack_lit_name(out, name, 3, huff_mask, plain_mask, eff_huffman) &&
          rfc::encode_hpack_string_literal(out, val, eff_huffman) else {
        return false;
    }
    committed = true;
    return true;
}

// Searches the dynamic table for an entry matching `name` and `val` (or `name` only).
// Returns `(abs_index, exact_value_match, name_found)`.
fn find_qpack_dynamic_field(
    tbl:  const QpackTable&,
    name: const u8[:],
    val:  const u8[:],
) -> u64, bool, bool {
    var matched_name_abs = 0 as u64;
    var name_found = false;
    var i = tbl.entries.len - 1;
    while i >= 0 {
        let e .= tbl.entries[i];
        i--;
        let n_start = e.name_off as i64;
        let n_end = n_start + e.name_len;
        let v_start = e.val_off as i64;
        let v_end = v_start + e.val_len;
        guard n_start >= 0 && n_start <= n_end && n_end <= 16384 &&
              v_start >= 0 && v_start <= v_end && v_end <= 16384 else {
            continue;
        }
        guard tbl.arena[n_start..n_end] == name else { continue; }
        if tbl.arena[v_start..v_end] == val {
            return e.abs_index, true, true;
        }
        if !name_found {
            matched_name_abs = e.abs_index;
            name_found = true;
        }
    }
    return matched_name_abs, false, name_found;
}

// Emits a Set Dynamic Table Capacity instruction (001xxxxx, 5-bit prefix) onto `out`
// and updates `tbl.capacity_bytes` (RFC 9204 §4.3.1).
fn encode_qpack_set_capacity<B>(tbl: QpackTable&, new_cap: u64, out: B&) -> bool {
    guard new_cap <= tbl.max_capacity_bytes else { return false; }
    var enc_buf: u8[..16] = [];
    guard rfc::hpack_encode_int(enc_buf, new_cap, 5, 0x20) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append(enc_buf[..]) else { return false; }
    guard qpack_set_capacity(tbl, new_cap) else { return false; }
    committed = true;
    return true;
}

// Emits a Section Acknowledgment decoder-stream instruction (1xxxxxxx, 7-bit prefix, RFC 9204 §4.4.1).
fn encode_qpack_section_ack<B>(out: B&, stream_id: u64) -> bool {
    return rfc::hpack_encode_int(out, stream_id, 7, 0x80);
}

// Emits a Stream Cancellation decoder-stream instruction (01xxxxxx, 6-bit prefix, RFC 9204 §4.4.2).
fn encode_qpack_stream_cancel<B>(out: B&, stream_id: u64) -> bool {
    return rfc::hpack_encode_int(out, stream_id, 6, 0x40);
}

// Emits an Insert Count Increment decoder-stream instruction (00xxxxxx, 6-bit prefix, RFC 9204 §4.4.3).
fn encode_qpack_insert_count_inc<B>(out: B&, inc: u64) -> bool {
    guard inc > 0 else { return false; }
    return rfc::hpack_encode_int(out, inc, 6, 0x00);
}

inline fn has_unacked_stream_before(
    secs:       const h3_internal::UnackedSection[:],
    idx:        i64,
    sid:        u64,
    known_rcvd: u64,
) -> bool {
    for j in idx {
        if secs[j].stream_id == sid && (secs[j].ric == 0 || secs[j].ric > known_rcvd) {
            return true;
        }
    }
    return false;
}

fn qpack_can_encoder_block_stream(tbl: const QpackTable&, stream_id: u64, abs_idx: u64) -> bool {
    if abs_idx < tbl.known_rcvd_count {
        return true;
    }
    guard tbl.max_blocked > 0 else { return false; }
    var distinct: u32 = 0;
    for i in tbl.unacked_sections.len {
        let sec .= tbl.unacked_sections[i];
        if sec.ric > 0 && sec.ric <= tbl.known_rcvd_count {
            continue;
        }
        if sec.stream_id == stream_id {
            return true;
        }
        if !has_unacked_stream_before(tbl.unacked_sections[..], i, sec.stream_id, tbl.known_rcvd_count) {
            if distinct < 0xFFFFFFFF {
                distinct += 1;
            }
        }
    }
    return distinct < tbl.max_blocked;
}

// Emits an Encoder Stream insertion instruction (Insert with Static Name Reference 11xxxxxx
// or Insert with Literal Name 01Hxxxxx) and inserts the entry into `tbl` (RFC 9204 §4.3.2, §4.3.3).
fn encode_qpack_dynamic_insert<B>(
    tbl:         QpackTable&,
    name:        const u8[:],
    val:         const u8[:],
    out:         B&,
    use_huffman: bool = true,
) -> u64, bool {
    guard tbl.capacity_bytes > 0 else { return 0, false; }
    let s_idx_name, has_static_name = find_qpack_static_name(name);

    let saved_enc_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_enc_len); };
    if has_static_name {
        guard rfc::hpack_encode_int(out, s_idx_name as u64, 6, 0xC0) &&
              rfc::encode_hpack_string_literal(out, val, use_huffman) else {
            return 0, false;
        }
    } else {
        guard encode_qpack_lit_name(out, name, 5, 0x60, 0x40, use_huffman) &&
              rfc::encode_hpack_string_literal(out, val, use_huffman) else {
            return 0, false;
        }
    }
    let ins_ok = if has_static_name {
        qpack_insert_named_static(tbl, s_idx_name as u64, val)
    } else {
        qpack_insert_literal(tbl, name, val)
    };
    guard ins_ok else { return 0, false; }
    committed = true;
    return tbl.insert_count - 1, true;
}

inline fn try_encode_qpack_dyn_line<B1, B2>(
    tbl:              QpackTable&,
    stream_id:        u64,
    base:             u64,
    name:             const u8[:],
    val:              const u8[:],
    out_section:      B1&,
    out_enc_stream:   B2&,
    max_dyn_abs_used: u64&,
    used_any_dyn:     bool&,
    use_huffman:      bool,
) -> bool {
    guard tbl.capacity_bytes > 0 else { return false; }
    let dyn_abs, exact_d, _ = find_qpack_dynamic_field(tbl, name, val);
    if exact_d && qpack_can_encoder_block_stream(tbl, stream_id, dyn_abs) &&
       qpack_can_track_stream_ref(tbl, stream_id) {
        var line_tmp: u8[..16] = [];
        let saved_sec = out_section.len;
        if h3_internal::encode_qpack_dyn_index_line(line_tmp, dyn_abs, base) &&
           out_section.try_append(line_tmp[..]) {
            if qpack_track_stream_ref(tbl, stream_id, dyn_abs) {
                h3_internal::record_dynamic_abs_used(dyn_abs, max_dyn_abs_used, used_any_dyn);
                return true;
            }
            out_section.resize(saved_sec);
        }
        return false;
    }
    guard qpack_can_encoder_block_stream(tbl, stream_id, tbl.insert_count) &&
          qpack_can_track_stream_ref(tbl, stream_id) else {
        return false;
    }
    let pred_abs = tbl.insert_count;
    var line_tmp: u8[..16] = [];
    guard h3_internal::encode_qpack_dyn_index_line(line_tmp, pred_abs, base) else { return false; }
    let saved_sec = out_section.len;
    guard out_section.try_append(line_tmp[..]) else { return false; }
    let new_abs, ins_ok = encode_qpack_dynamic_insert(tbl, name, val, out_enc_stream, use_huffman);
    guard ins_ok && new_abs == pred_abs && qpack_track_stream_ref(tbl, stream_id, new_abs) else {
        out_section.resize(saved_sec);
        return false;
    }
    h3_internal::record_dynamic_abs_used(new_abs, max_dyn_abs_used, used_any_dyn);
    return true;
}

// RFC 9204 Section 3.2: Dynamic Table - Encodes a field line using Static Table, Dynamic Table lookup/insertion,
// or Literal fallback, rolling back encoder and dynamic table state on field section overflow.
fn encode_qpack_field_dynamic<B1, B2>(
    tbl:              QpackTable&,
    stream_id:        u64,
    base:             u64,
    name:             const u8[:],
    val:              const u8[:],
    out_section:      B1&,
    out_enc_stream:   B2&,
    max_dyn_abs_used: u64&,
    used_any_dyn:     bool&,
    use_huffman:      bool = true,
) -> bool {
    if is_qpack_sensitive_name(name) {
        return encode_qpack_field(out_section, name, val, false, QpackIndexingPolicy.NeverIndex);
    }

    let s_idx, exact_s, _ = find_qpack_static_field_info(name, val);
    if exact_s {
        if s_idx < 63 {
            return out_section.try_push((0xC0 | (s_idx as u8)));
        }
        return rfc::hpack_encode_int(out_section, s_idx, 6, 0xC0);
    }

    if try_encode_qpack_dyn_line(
        tbl, stream_id, base, name, val, out_section, out_enc_stream,
        max_dyn_abs_used, used_any_dyn, use_huffman,
    ) {
        return true;
    }

    return encode_qpack_field(out_section, name, val, use_huffman);
}

// Encodes the QPACK Encoded Field Section prefix (`RIC` || `S|DeltaBase`) and tracks unacked sections.
fn prepend_qpack_section_prefix<B>(
    tbl:          QpackTable&,
    stream_id:    u64,
    base:         u64,
    max_dyn_abs:  u64,
    used_any_dyn: bool,
    out:          B&,
) -> bool {
    let saved_len = out.len;
    if used_any_dyn {
        // RFC 9204 Section 4.5.1.1: Required Insert Count = largest abs index referenced + 1.
        let ric = max_dyn_abs + 1;
        var pfx: u8[..24] = [];
        let enc_ric = encode_ric(ric, tbl.max_capacity_bytes);
        let sign_bit, delta_base = encode_base(base, ric);
        let sign_mask: u8 = if sign_bit != 0 { 0x80 } else { 0x00 };
        guard rfc::hpack_encode_int(pfx, enc_ric, 8, 0x00) &&
              rfc::hpack_encode_int(pfx, delta_base, 7, sign_mask) &&
              out.try_append(pfx[..]) else {
            return false;
        }
        guard qpack_track_unacked_stream(tbl, stream_id, ric) else {
            out.resize(saved_len);
            return false;
        }
        return true;
    }
    guard out.try_push(0x00 as u8) && out.try_push(0x00 as u8) else {
        out.resize(saved_len);
        return false;
    }
    return true;
}

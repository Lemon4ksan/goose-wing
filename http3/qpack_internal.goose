// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === QPACK Arena, Eviction & Field-Line Decoder Internal Helpers ===
//
// Module map:
//   arena   -> qpack_evict_until / copy_to_arena / prepare_table_for_entry
//   unacked -> find_unacked_stream_idx / release_section_refs / release_and_remove_unacked
//   decode  -> clear_h3_pseudo_headers / decode_qpack_field_line[_to_map]
//
// Usage:
//   let ok = h3_internal::qpack_evict_until(tbl, target_bytes);
//   let err = h3_internal::decode_qpack_field_line_to_map(tbl, src, idx, base, ric, ...);

// Internal QPACK arena management, eviction, unacked section tracking, and field-line decoders.
namespace wing_h3_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.h3_quic;
import http.headers;
import .internal;
import .types;
import .qpack_codec;

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace rfc = wing_rfc;

// ---- Dynamic Table Arena & Eviction ----------------------------------------

fn shift_arena_slice(arena: u8[16384]&, dst_off: i64, src_off: i64, n: i64) {
    let dst_end = dst_off + n;
    let src_end = src_off + n;
    guard dst_off >= 0 && src_off >= 0 && n > 0 && dst_off < src_off &&
          dst_off <= dst_end && dst_end <= 16384 && src_off <= src_end && src_end <= 16384 else {
        return;
    }
    if dst_end <= src_off {
        arena[dst_off..dst_end].copy_from(arena[src_off..src_end]);
        return;
    }
    for j in n {
        let di = dst_off + j;
        let si = src_off + j;
        guard di >= 0 && di < 16384 && si >= 0 && si < 16384 else { break; }
        arena[di] = arena[si];
    }
}

// Compacts dynamic table arena in place (monotonic left-shift, zero scratch buffer).
fn qpack_compact_arena(tbl: http3::QpackTable&) {
    var new_pos: i64 = 0;
    for &e in tbl.entries {
        let n_len = e.name_len as i64;
        let v_len = e.val_len as i64;
        let old_n = e.name_off as i64;
        let old_v = e.val_off as i64;
        shift_arena_slice(tbl.arena, new_pos, old_n, n_len);
        e.name_off = new_pos as u32;
        new_pos += n_len;
        shift_arena_slice(tbl.arena, new_pos, old_v, v_len);
        e.val_off = new_pos as u32;
        new_pos += v_len;
    }
    tbl.arena_write_pos = new_pos as u32;
}

// Simulates evicting oldest entries until `sim_used <= target_bytes` without mutating `tbl`.
// Returns `(evict_count, surviving_raw_bytes, ok)`.
fn qpack_plan_eviction(tbl: const http3::QpackTable&, target_bytes: u64) -> i64, u32, u64, bool {
    var sim_used = tbl.used_bytes;
    var evict_cnt:     i64 = 0;
    var surviving_raw: i64 = 0;
    for &ent in tbl.entries {
        if sim_used > target_bytes {
            if ent.ref_count > 0 { return 0, 0, 0, false; }
            let cost = qpack_entry_cost(ent.name_len, ent.val_len);
            sim_used = if sim_used >= cost { sim_used - cost } else { 0 };
            evict_cnt += 1;
        } else {
            surviving_raw += ent.name_len + ent.val_len;
        }
    }
    guard sim_used <= target_bytes else { return 0, 0, 0, false; }
    return evict_cnt, min(surviving_raw, 0xFFFFFFFF) as u32, sim_used, true;
}

fn qpack_apply_eviction(tbl: http3::QpackTable&, evict_cnt: i64, new_used: u64) {
    tbl.used_bytes = new_used;
    let n = tbl.entries.len;
    if evict_cnt > 0 && evict_cnt <= n {
        let keep = n - evict_cnt;
        for i in keep {
            let src_i = i + evict_cnt;
            guard src_i >= 0 && src_i < n else { break; }
            tbl.entries[i] = tbl.entries[src_i];
        }
        tbl.entries.resize(keep);
    }
    tbl.draining_index = if tbl.entries.len > 0 { tbl.entries[0].abs_index } else { tbl.insert_count };
    if tbl.entries.len == 0 {
        tbl.arena_write_pos = 0;
    }
}

// Evicts entries from the dynamic table until used_bytes <= target_bytes atomically.
// Returns false if an eviction barrier (referenced entry) prevents eviction, leaving `tbl` untouched.
fn qpack_evict_until(tbl: http3::QpackTable&, target_bytes: u64) -> bool {
    let evict_cnt, _, new_used, ok = qpack_plan_eviction(tbl, target_bytes);
    guard ok else { return false; }
    qpack_apply_eviction(tbl, evict_cnt, new_used);
    return true;
}

fn copy_to_arena(tbl: http3::QpackTable&, name: const u8[:], val: const u8[:]) -> u32, u32 {
    let n_off_i = tbl.arena_write_pos as i64;
    let v_off_i = n_off_i + name.len;
    let end_i = v_off_i + val.len;
    guard n_off_i >= 0 && name.len >= 0 && val.len >= 0 &&
          n_off_i <= v_off_i && v_off_i <= end_i && end_i <= 16384 else {
        return 0, 0;
    }
    tbl.arena[n_off_i..v_off_i].copy_from(name);
    tbl.arena[v_off_i..end_i].copy_from(val);
    tbl.arena_write_pos = end_i as u32;
    return n_off_i as u32, v_off_i as u32;
}

inline fn ensure_arena_capacity(tbl: http3::QpackTable&, raw_len: u32) -> bool {
    if tbl.arena_write_pos + raw_len > 16384 {
        qpack_compact_arena(tbl);
    }
    return tbl.arena_write_pos + raw_len <= 16384;
}

inline fn validate_literal_inputs(name: const u8[:], val: const u8[:]) -> bool {
    guard name.len > 0 && http3::validate_qpack_field_name(name) else { return false; }
    return http3::validate_qpack_field_val(val);
}

inline fn prepare_table_for_entry(tbl: http3::QpackTable&, cost: u64, raw_len: u32) -> bool {
    guard cost <= tbl.capacity_bytes else { return false; }
    let target = goose_core::sub_sat_u64(tbl.capacity_bytes, cost);
    let evict_cnt, surviving_raw, new_used, can_evict = qpack_plan_eviction(tbl, target);
    guard can_evict else { return false; }
    let remaining_entries = goose_core::sub_sat_i64(tbl.entries.len, evict_cnt);
    guard remaining_entries < tbl.entries.cap else { return false; }
    guard goose_core::add_sat_u32(surviving_raw, raw_len) <= 16384 else { return false; }
    qpack_apply_eviction(tbl, evict_cnt, new_used);
    return ensure_arena_capacity(tbl, raw_len);
}

// RFC 9204 Section 4.5.4: Literal Field Line with Name Reference - Reads only the field name in O(1).
checkfree fn qpack_lookup_name_absolute(tbl: const http3::QpackTable&, abs_idx: u64) -> const u8[:], bool {
    let n = tbl.entries.len;
    guard n > 0 else { return "", false; }
    let first_abs = tbl.entries[0].abs_index;
    guard abs_idx >= first_abs else { return "", false; }
    let diff = abs_idx - first_abs;
    guard diff < (n as u64) else { return "", false; }
    let pos = diff as i64;
    guard pos >= 0 && pos < n else { return "", false; }
    let e .= tbl.entries[pos];
    guard e.abs_index == abs_idx else { return "", false; }
    let n_start = e.name_off as i64;
    let n_end = n_start + e.name_len;
    guard n_start >= 0 && n_start <= n_end && n_end <= 16384 else { return "", false; }
    return tbl.arena[n_start..n_end], true;
}

// ---- Unacked Section & Blocked Stream Helpers ------------------------------

checkfree fn find_unacked_stream_idx(tbl: const http3::QpackTable&, stream_id: u64) -> i64, bool {
    for &sec, i in tbl.unacked_sections {
        if sec.stream_id == stream_id {
            return i, true;
        }
    }
    return 0, false;
}

inline fn release_section_refs(tbl: http3::QpackTable&, refs: const u64[:]) {
    for ref_abs in refs {
        let _ = http3::qpack_unpin_entry(tbl, ref_abs);
    }
}

inline fn release_and_remove_unacked(tbl: http3::QpackTable&, stream_id: u64) {
    var w = 0;
    let n = tbl.unacked_sections.len;
    for i in n {
        guard i < tbl.unacked_sections.len && w < tbl.unacked_sections.len else { break; }
        let sec = tbl.unacked_sections[i];
        if sec.stream_id == stream_id {
            release_section_refs(tbl, sec.ref_entries[..]);
        } else {
            if w != i {
                tbl.unacked_sections[w] = sec;
            }
            w++;
        }
    }
    tbl.unacked_sections.resize(w);
}

// RFC 9204 Section 2.1.2: Blocked Streams - SETTINGS_QPACK_BLOCKED_STREAMS bounds distinct blocked streams.
fn qpack_count_blocked_streams(tbl: const http3::QpackTable&) -> u32 {
    var count: u32 = 0;
    for i in tbl.blocked_streams.len {
        if !has_blocked_stream_before(tbl.blocked_streams[..], i, tbl.blocked_streams[i].stream_id) {
            count++;
        }
    }
    return count;
}

// ---- Field Line Decoders & HeaderMap Emitter -------------------------------

checkfree fn clear_h3_pseudo_headers(pseudo: http3::PseudoHeaders&, preserve_is_trailer: bool = true) {
    let keep_trailer = if preserve_is_trailer { pseudo.is_trailer } else { false };
    pseudo.method.clear();
    pseudo.scheme.clear();
    pseudo.authority.clear();
    pseudo.path.clear();
    pseudo.protocol.clear();
    pseudo.status = 0;
    pseudo.has_method = false;
    pseudo.has_scheme = false;
    pseudo.has_authority = false;
    pseudo.has_path = false;
    pseudo.has_protocol = false;
    pseudo.has_status = false;
    pseudo.has_regular_header = false;
    pseudo.content_length = -1;
    pseudo.is_trailer = keep_trailer;
}

fn resolve_qpack_dyn_abs(
    base:         u64,
    ric:          u64,
    rel_idx:      u64,
    is_post_base: bool,
) -> u64, bool {
    if is_post_base {
        guard (0xFFFFFFFFFFFFFFFF - base) >= rel_idx else { return 0, false; }
        let abs_idx = base + rel_idx;
        return abs_idx, abs_idx < ric;
    }
    guard base > rel_idx else { return 0, false; }
    let abs_idx = base - rel_idx - 1;
    return abs_idx, abs_idx < ric;
}

fn read_qpack_val_into<B>(
    src:     const u8[:],
    off:     u64,
    val_buf: B&,
    max_val: i64,
) -> u64, bool {
    if val_buf.len > 0 {
        core::secure_zeroize_slice(val_buf[..]);
        val_buf.clear();
    }
    let next_off, ok = http3::decode_qpack_string(src, off, 7, val_buf);
    return next_off, ok && val_buf.len <= max_val;
}

// Resolves an Indexed or Post-Base Indexed QPACK field line (RFC 9204 Section 4.5.2/4.5.3).
//
// Example:
//   src = "\xd1" (static index 17 ':method: GET'), idx_u = 0 -> ":method", "GET", next_off = 1, ok = true
fn resolve_qpack_indexed(
    tbl:   const http3::QpackTable&,
    src:   const u8[:],
    idx_u: u64,
    b:     u8,
    base:  u64,
    ric:   u64,
) -> const u8[:], const u8[:], u64, bool, u64, bool {
    let is_post = (b & 0x80) == 0;
    let tbl_idx, next_off, ok = http3::qpack_decode_int(src, idx_u, if is_post { 4 } else { 6 });
    guard ok else { return "", "", 0, false, 0, false; }
    if !is_post && (b & 0x40) != 0 {
        let s_ent, s_ok = http3::get_qpack_static_field(tbl_idx);
        guard s_ok else { return "", "", 0, false, 0, false; }
        return s_ent.name, s_ent.val, 0, false, next_off, true;
    }
    let abs_idx, ok_abs = resolve_qpack_dyn_abs(base, ric, tbl_idx, is_post);
    guard ok_abs else { return "", "", 0, false, 0, false; }
    let n, v, ok_l = http3::qpack_lookup_absolute(tbl, abs_idx);
    guard ok_l else { return "", "", 0, false, 0, false; }
    return n, v, abs_idx, true, next_off, true;
}

// Resolves a Literal Field Line With Name Reference (RFC 9204 Section 4.5.4/4.5.5).
//
// Example:
//   src = "\x50\x03GET" (static name index 0 ':authority', val "GET"), idx_u = 0 -> ok = true
fn resolve_qpack_literal_name_ref<B>(
    tbl:     const http3::QpackTable&,
    src:     const u8[:],
    idx_u:   u64,
    b:       u8,
    base:    u64,
    ric:     u64,
    val_buf: B&,
    max_val: i64,
) -> const u8[:], const u8[:], bool, u64, bool, u64, bool {
    let is_post = (b & 0xC0) == 0;
    let never_idx = if is_post { (b & 0x08) != 0 } else { (b & 0x20) != 0 };
    let name_idx, vstart, ok_i = http3::qpack_decode_int(src, idx_u, if is_post { 3 } else { 4 });
    guard ok_i else { return "", "", false, 0, false, 0, false; }
    let noff, ok_v = read_qpack_val_into(src, vstart, val_buf, max_val);
    guard ok_v else { return "", "", false, 0, false, 0, false; }
    if !is_post && (b & 0x10) != 0 {
        let s_ent, s_ok = http3::get_qpack_static_field(name_idx);
        guard s_ok else { return "", "", false, 0, false, 0, false; }
        return s_ent.name, val_buf[..], never_idx, 0, false, noff, true;
    }
    let abs_idx, ok_abs = resolve_qpack_dyn_abs(base, ric, name_idx, is_post);
    guard ok_abs else { return "", "", false, 0, false, 0, false; }
    let d_name, ok_dn = qpack_lookup_name_absolute(tbl, abs_idx);
    guard ok_dn else { return "", "", false, 0, false, 0, false; }
    return d_name, val_buf[..], never_idx, abs_idx, true, noff, true;
}

// Decodes one QPACK field line into `(name, val, never_idx, dyn_abs, dyn_used, next_off, ok)`.
//
// Example:
//   src = "\xd1", idx = 0, base = 0, ric = 0 -> ":method", "GET", false, 0, false, 1, true
fn resolve_qpack_field_line<B>(
    tbl:      const http3::QpackTable&,
    src:      const u8[:],
    idx:      i64,
    base:     u64,
    ric:      u64,
    name_buf: u8[..256]&,
    val_buf:  B&,
    max_val:  i64,
) -> const u8[:], const u8[:], bool, u64, bool, u64, bool {
    guard idx >= 0 && idx < src.len else { return "", "", false, 0, false, 0, false; }
    let idx_u = idx as u64;
    let b = src[idx];
    if (b & 0x80) != 0 || (b & 0xF0) == 0x10 {
        let n, v, da, du, noff, ok = resolve_qpack_indexed(tbl, src, idx_u, b, base, ric);
        return n, v, false, da, du, noff, ok;
    }
    if (b & 0xC0) == 0x40 || (b & 0xF0) == 0x00 {
        return resolve_qpack_literal_name_ref(tbl, src, idx_u, b, base, ric, val_buf, max_val);
    }
    guard (b & 0xE0) == 0x20 else { return "", "", false, 0, false, 0, false; }
    name_buf.clear();
    let vstart, ok_n = http3::decode_qpack_string(src, idx_u, 3, name_buf);
    guard ok_n else { return "", "", false, 0, false, 0, false; }
    let noff, ok_v = read_qpack_val_into(src, vstart, val_buf, max_val);
    guard ok_v else { return "", "", false, 0, false, 0, false; }
    return name_buf[..], val_buf[..], (b & 0x10) != 0, 0, false, noff, true;
}

// Decodes a single QPACK field line representation using caller-provided scratch buffers.
//
// Example:
//   src = [0xD1], idx = 0
//   returns: QpackError.None, idx = 1, out_fields has decoded field
fn decode_qpack_field_line<F>(
    tbl:              const http3::QpackTable&,
    src:              const u8[:],
    idx:              i64&,
    base:             u64,
    ric:              u64,
    budget:           u64&,
    out_fields:       F&,
    name_buf:         u8[..256]&,
    val_buf:          u8[..4096]&,
    max_dyn_abs_used: u64&,
    used_any_dyn:     bool&,
) -> http3::QpackError {
    let n, v, never_idx, dyn_abs, dyn_used, next_off, ok = resolve_qpack_field_line(
        tbl, src, idx, base, ric, name_buf, val_buf, 4096,
    );
    guard ok else { return http3::QpackError.DecompressionFailed; }
    let err = http3::emit_field_checked(out_fields, budget, n, v, never_idx);
    guard err == http3::QpackError.None else { return err; }
    if dyn_used {
        record_dynamic_abs_used(dyn_abs, max_dyn_abs_used, used_any_dyn);
    }
    idx = next_off as i64;
    return http3::QpackError.None;
}

fn emit_qpack_pseudo_field(
    out_pseudo: http3::PseudoHeaders&,
    name:       const u8[:],
    val:        const u8[:],
) -> http3::QpackError {
    guard !out_pseudo.is_trailer && !out_pseudo.has_regular_header else {
        return http3::QpackError.MessageError;
    }
    if name == ":status" {
        guard !out_pseudo.has_status && val.len == 3 else { return http3::QpackError.MessageError; }
        let sc, ok_sc = val.parse_i32_dec();
        guard ok_sc && sc >= 100 && sc <= 599 && sc != 101 else { return http3::QpackError.MessageError; }
        out_pseudo.status = sc;
        out_pseudo.has_status = true;
        return http3::QpackError.None;
    }
    if name == ":method" {
        guard !out_pseudo.has_method && is_valid_http_method_token(val) && out_pseudo.method.try_set(val) else {
            return http3::QpackError.MessageError;
        }
        out_pseudo.has_method = true;
        return http3::QpackError.None;
    }
    if name == ":scheme" {
        guard !out_pseudo.has_scheme && is_valid_uri_scheme(val) && out_pseudo.scheme.try_set(val) else {
            return http3::QpackError.MessageError;
        }
        out_pseudo.has_scheme = true;
        return http3::QpackError.None;
    }
    if name == ":authority" {
        let valid_auth = is_valid_authority_or_host(val);
        guard !out_pseudo.has_authority && valid_auth && out_pseudo.authority.try_set(val) else {
            return http3::QpackError.MessageError;
        }
        out_pseudo.has_authority = true;
        return http3::QpackError.None;
    }
    if name == ":path" {
        let valid_p = is_valid_h3_path_bytes(val);
        guard !out_pseudo.has_path && valid_p && out_pseudo.path.try_set(val) else {
            return http3::QpackError.MessageError;
        }
        out_pseudo.has_path = true;
        return http3::QpackError.None;
    }
    if name == ":protocol" {
        guard !out_pseudo.has_protocol && val.len > 0 && out_pseudo.protocol.try_set(val) else {
            return http3::QpackError.MessageError;
        }
        out_pseudo.has_protocol = true;
        return http3::QpackError.None;
    }
    return http3::QpackError.MessageError;
}

// Controls whether QPACK decode helpers store decoded headers strictly inside inline `HeaderMap`
// capacity or spill overflow entries into `http::OverflowArena`.
// Mirrors `h2_internal::HpackSpillMode` for HPACK decoding.
enum QpackSpillMode {
    // Keep decoded entries inside `HeaderMap` only (paired with 1-byte `NoQpackArena`).
    StackOnly,
    // Spill oversized header names/values/entries into `http::OverflowArena`.
    AllowSpill,
}

// 1-byte placeholder avoiding 76 KiB http::OverflowArena stack zeroing on StackOnly QPACK paths.
struct NoQpackArena {
    _pad: u8 = 0,
}

inline fn reset_qpack_arena(a: http::OverflowArena&, spill_mode: QpackSpillMode) {
    if spill_mode == QpackSpillMode.AllowSpill {
        http::reset_overflow_arena(a);
    }
}

inline fn reset_qpack_arena(a: NoQpackArena&, spill_mode: QpackSpillMode) {
    let _ = a._pad;
    let _ = spill_mode;
}

fn qpack_spill_slices(
    a:          const http::OverflowArena&,
    fallback:   const http::HeaderEntry[:],
    spill_mode: QpackSpillMode,
) -> const http::HeaderEntry[:], const u8[:] {
    if spill_mode == QpackSpillMode.AllowSpill {
        return a.spill_entries[..], a.spill_raw[..];
    }
    return fallback[..0], "";
}

fn qpack_spill_slices(
    a:          const NoQpackArena&,
    fallback:   const http::HeaderEntry[:],
    spill_mode: QpackSpillMode,
) -> const http::HeaderEntry[:], const u8[:] {
    let _ = a._pad;
    let _ = spill_mode;
    return fallback[..0], "";
}

fn append_qpack_header_entry(
    out_headers: http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    spill_mode:  QpackSpillMode,
    name:        const u8[:],
    val:         const u8[:],
    never_index: bool,
) -> http3::QpackError {
    let sens_flag: u8 = if never_index { http::HEADER_FLAG_SENSITIVE } else { 0 };
    if spill_mode == QpackSpillMode.AllowSpill {
        guard http::append_header_spill(out_headers, out_arena, name, val, sens_flag) else {
            return http3::QpackError.HeaderListTooLarge;
        }
        return http3::QpackError.None;
    }
    guard http::append_header(out_headers, name, val) else {
        return http3::QpackError.HeaderListTooLarge;
    }
    if never_index && out_headers.entries.len > 0 {
        let last_idx = out_headers.entries.len - 1;
        out_headers.entries[last_idx].flags = out_headers.entries[last_idx].flags | http::HEADER_FLAG_SENSITIVE;
    }
    return http3::QpackError.None;
}

fn append_qpack_header_entry(
    out_headers: http::HeaderMap&,
    out_arena:   NoQpackArena&,
    spill_mode:  QpackSpillMode,
    name:        const u8[:],
    val:         const u8[:],
    never_index: bool,
) -> http3::QpackError {
    let _ = out_arena._pad;
    let _ = spill_mode;
    guard http::append_header(out_headers, name, val) else {
        return http3::QpackError.HeaderListTooLarge;
    }
    if never_index && out_headers.entries.len > 0 {
        let last_idx = out_headers.entries.len - 1;
        out_headers.entries[last_idx].flags = out_headers.entries[last_idx].flags | http::HEADER_FLAG_SENSITIVE;
    }
    return http3::QpackError.None;
}

fn emit_qpack_field_to_map<A>(
    out_pseudo:  http3::PseudoHeaders&,
    out_headers: http::HeaderMap&,
    out_arena:   A&,
    spill_mode:  QpackSpillMode,
    budget_left: u64&,
    name:        const u8[:],
    val:         const u8[:],
    never_index: bool = false,
) -> http3::QpackError {
    guard http3::validate_qpack_field_name(name) && http3::validate_qpack_field_val(val) else {
        return http3::QpackError.DecompressionFailed;
    }
    let cost = qpack_entry_cost(name.len as u64, val.len as u64);
    guard budget_left >= cost else { return http3::QpackError.HeaderListTooLarge; }
    budget_left -= cost;

    if name.len > 0 && name[0] == ':' {
        return emit_qpack_pseudo_field(out_pseudo, name, val);
    }

    guard !is_forbidden_connection_header(name, val) else { return http3::QpackError.MessageError; }
    if out_pseudo.has_status && name == "te" {
        return http3::QpackError.MessageError;
    }
    if out_pseudo.is_trailer {
        guard name != "content-length" && name != "host" && name != "trailer" && name != "te"
            && !rfc::is_disallowed_trailer_field(name) else {
            return http3::QpackError.MessageError;
        }
    }
    if name == "host" {
        let spill_entries, spill_raw = qpack_spill_slices(out_arena, out_headers.entries[..], spill_mode);
        guard !http::has_header_slices(out_headers, spill_entries, spill_raw, "host") &&
              is_valid_authority_or_host(val) else {
            return http3::QpackError.MessageError;
        }
        if out_pseudo.has_authority && !out_pseudo.authority[..].eq_ascii_fold(val) {
            return http3::QpackError.MessageError;
        }
    }

    out_pseudo.has_regular_header = true;
    if name == "content-length" {
        guard !out_pseudo.has_status || out_pseudo.status >= 200 else { return http3::QpackError.MessageError; }
        let cl, ok_cl = val.parse_i64_dec();
        let _, ok_u = val.parse_u64_dec();
        guard ok_cl && ok_u else { return http3::QpackError.MessageError; }
        if out_pseudo.content_length >= 0 && out_pseudo.content_length != cl {
            return http3::QpackError.MessageError;
        }
        out_pseudo.content_length = cl;
    }

    return append_qpack_header_entry(out_headers, out_arena, spill_mode, name, val, never_index);
}

struct QpackFieldLineOpts {
    src:        const u8[:]    = "",
    base:       u64            = 0,
    ric:        u64            = 0,
    spill_mode: QpackSpillMode = QpackSpillMode.StackOnly,
}

// Direct 1-byte static-indexed pseudo-header fast path for top RFC 9204 Appendix A entries
// (`0xD1` `:method: GET`, `0xD4` `:method: POST`, `0xD6` `:scheme: http`, `0xD7` `:scheme: https`,
// `0xC1` `:path: /`, `0xD9` `:status: 200`).
inline fn try_decode_qpack_static_pseudo_fast(
    b:          u8,
    budget:     u64&,
    out_pseudo: http3::PseudoHeaders&,
) -> bool {
    guard !out_pseudo.is_trailer && !out_pseudo.has_regular_header else { return false; }
    if b == 0xD1 || b == 0xD4 {
        let cost: u64 = if b == 0xD1 { 42 } else { 43 };
        guard budget >= cost && !out_pseudo.has_method else { return false; }
        let m: const u8[:] = if b == 0xD1 { "GET" } else { "POST" };
        guard out_pseudo.method.try_set(m) else { return false; }
        budget -= cost;
        out_pseudo.has_method = true;
        return true;
    }
    if b == 0xD7 || b == 0xD6 {
        let cost: u64 = if b == 0xD7 { 44 } else { 43 };
        guard budget >= cost && !out_pseudo.has_scheme else { return false; }
        let s: const u8[:] = if b == 0xD7 { "https" } else { "http" };
        guard out_pseudo.scheme.try_set(s) else { return false; }
        budget -= cost;
        out_pseudo.has_scheme = true;
        return true;
    }
    if b == 0xC1 {
        guard budget >= 38 && !out_pseudo.has_path && out_pseudo.path.try_set("/") else {
            return false;
        }
        budget -= 38;
        out_pseudo.has_path = true;
        return true;
    }
    if b == 0xD9 {
        guard budget >= 42 && !out_pseudo.has_status else { return false; }
        budget -= 42;
        out_pseudo.status = 200;
        out_pseudo.has_status = true;
        return true;
    }
    return false;
}

// Fast path for static name-reference `:authority` (`0x50`) and `:path` (`0x51`) field lines.
//
// Example:
//   src = "\x51\x01/", idx = 0, b = 0x51 -> true, out_err = QpackError.None, idx = 3
inline fn try_decode_qpack_static_auth_path_fast<B>(
    src:        const u8[:],
    idx:        i64&,
    b:          u8,
    budget:     u64&,
    out_pseudo: http3::PseudoHeaders&,
    val_buf:    B&,
    out_err:    http3::QpackError&,
) -> bool {
    guard (b == 0x50 || b == 0x51) && !out_pseudo.is_trailer && !out_pseudo.has_regular_header else {
        return false;
    }
    let next_off, ok_v = read_qpack_val_into(src, (idx + 1) as u64, val_buf, 65536);
    guard ok_v else {
        out_err = http3::QpackError.DecompressionFailed;
        return true;
    }
    let val = val_buf[..];
    guard http3::validate_qpack_field_val(val) else {
        out_err = http3::QpackError.DecompressionFailed;
        return true;
    }
    let nlen: u64 = if b == 0x50 { 10 } else { 5 };
    let cost = qpack_entry_cost(nlen, val.len as u64);
    guard budget >= cost else {
        out_err = http3::QpackError.HeaderListTooLarge;
        return true;
    }
    budget -= cost;
    if b == 0x50 {
        guard !out_pseudo.has_authority && is_valid_authority_or_host(val) && out_pseudo.authority.try_set(val) else {
            out_err = http3::QpackError.MessageError;
            return true;
        }
        out_pseudo.has_authority = true;
    } else {
        guard !out_pseudo.has_path && is_valid_h3_path_bytes(val) && out_pseudo.path.try_set(val) else {
            out_err = http3::QpackError.MessageError;
            return true;
        }
        out_pseudo.has_path = true;
    }
    idx = next_off as i64;
    out_err = http3::QpackError.None;
    return true;
}

// Decodes a single QPACK field line directly into `out_headers` and optional `out_arena` (RFC 9204 §4.5.2–4.5.6).
// Advances `idx` past the decoded field line.
//
// Example:
//   src = [0xD1], idx = 0 (static index 17: ":method: GET")
//   returns: QpackError.None, idx = 1, out_pseudo.method = "GET"
fn decode_qpack_field_line_to_map<A, B>(
    tbl:              const http3::QpackTable&,
    opts:             const QpackFieldLineOpts&,
    idx:              i64&,
    budget:           u64&,
    out_pseudo:       http3::PseudoHeaders&,
    out_headers:      http::HeaderMap&,
    out_arena:        A&,
    name_buf:         u8[..256]&,
    val_buf:          B&,
    max_dyn_abs_used: u64&,
    used_any_dyn:     bool&,
) -> http3::QpackError {
    let cur = idx;
    let src = opts.src;
    let base = opts.base;
    let ric = opts.ric;
    let spill_mode = opts.spill_mode;
    guard cur >= 0 && cur < src.len else { return http3::QpackError.DecompressionFailed; }
    let b = src[cur];
    if b >= 0xC1 && b <= 0xD9 && try_decode_qpack_static_pseudo_fast(b, budget, out_pseudo) {
        idx = cur + 1;
        return http3::QpackError.None;
    }
    if !out_pseudo.is_trailer && spill_mode == QpackSpillMode.StackOnly && (b & 0xC0) == 0xC0 {
        let s_i = (b & 0x3F) as i64;
        if s_i < 63 && http3::QPACK_STATIC_SAFE_REG[s_i] != 0 {
            let row = QPACK_STATIC_TABLE[s_i];
            let cost = qpack_entry_cost(row.name.len as u64, row.val.len as u64);
            guard budget >= cost else { return http3::QpackError.HeaderListTooLarge; }
            budget -= cost;
            out_pseudo.has_regular_header = true;
            guard http::append_header(out_headers, row.name, row.val) else {
                return http3::QpackError.HeaderListTooLarge;
            }
            idx = cur + 1;
            return http3::QpackError.None;
        }
    }
    if b == 0x50 || b == 0x51 {
        var err_ap = http3::QpackError.None;
        if try_decode_qpack_static_auth_path_fast(src, idx, b, budget, out_pseudo, val_buf, err_ap) {
            return err_ap;
        }
    }
    let n, v, never_idx, dyn_abs, dyn_used, next_off, ok = resolve_qpack_field_line(
        tbl, src, cur, base, ric, name_buf, val_buf, 65536,
    );
    guard ok else { return http3::QpackError.DecompressionFailed; }
    let err = emit_qpack_field_to_map(
        out_pseudo, out_headers, out_arena, spill_mode, budget, n, v, never_idx,
    );
    guard err == http3::QpackError.None else { return err; }
    if dyn_used {
        record_dynamic_abs_used(dyn_abs, max_dyn_abs_used, used_any_dyn);
    }
    idx = next_off as i64;
    return http3::QpackError.None;
}

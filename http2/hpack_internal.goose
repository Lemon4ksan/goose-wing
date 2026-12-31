// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HPACK dynamic table mechanics and HTTP/2 header validation helpers.
// ============================================================================
// Internal HPACK Table & Field Validators (http2/hpack_internal.goose)
// ----------------------------------------------------------------------------
//   Table:     compute_hpack_hash_slot / next_hpack_generation / pack_header_into_arena
//              compact_hpack_arena / evict_oldest_entry / hpack_hash_lookup / find_*
//   Decode:    decode_hpack_field_step_{impl,with_scratch} / join_existing_cookie_impl
//   Validate:  validate_{h2_field_*,pseudo_*,regular_header_slices} / is_{forbidden,valid}_*
//   Usage:     let ok = h2_internal::validate_h2_field_name(name);
// ============================================================================
namespace wing_h2_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.crypto.ct;
import core.ufcs_base;
import rfc.h2;
import http.headers;
import .framing;
import .hpack;
import .hpack_tables_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace rfc = wing_rfc;

// ---- HPACK Dynamic Table & Validation Helpers ----------------------------

// 8-byte word-at-a-time mixer (8 bytes/mul vs 1 byte/mul in FNV-1a) for HPACK hash buckets.
abortfree inline fn hpack_fast_hash64(s: const u8[:]) -> u64 {
    let n = s.len;
    var h = (n as u64) * 0x9E3779B97F4A7C15;
    if n >= 8 {
        h ^= goose_core::read_le_u64(s, 0);
        h *= 0xBF58476D1CE4E5B9;
        if n > 8 {
            h ^= goose_core::read_le_u64(s, n - 8);
            h *= 0x94D049BB133111EB;
        }
        if n > 16 {
            var i: i64 = 8;
            while i >= 0 && i < n - 8 {
                h ^= goose_core::read_le_u64(s, i);
                h *= 0x9E3779B97F4A7C15;
                i += 8;
            }
        }
        return h ^ (h >> 32);
    }
    if n >= 4 {
        let w = goose_core::read_le_u32(s, 0) | ((goose_core::read_le_u32(s, n - 4) as u64) << 32);
        h = (h ^ w) * 0xBF58476D1CE4E5B9;
        return h ^ (h >> 32);
    }
    if n > 0 {
        let w = s[0] | ((s[n >> 1] as u64) << 8) | ((s[n - 1] as u64) << 16);
        h = (h ^ w) * 0xBF58476D1CE4E5B9;
    }
    return h ^ (h >> 32);
}

// Folds a 64-bit HPACK digest into an 8-bit bucket index (0..255).
abortfree inline fn fold_hpack_hash8(h: u64) -> u8 {
    return (((h ^ (h >> 16) ^ (h >> 8)) & 0xFF)) as u8;
}

// Computes an 8-bit direct-mapped pair slot from a precomputed name digest and value slice.
abortfree inline fn compute_hpack_pair_slot(h_name: u64, val: const u8[:]) -> u8 {
    let hv = hpack_fast_hash64(val);
    let mix = (h_name ^ ((hv << 13) | (hv >> 51))) * 0x9E3779B97F4A7C15;
    return ((mix >> 56) & 0xFF) as u8;
}

// Computes an 8-bit direct-mapped slot index (0..255) for an HPACK (name, val) pair.
abortfree inline fn compute_hpack_hash_slot(name: const u8[:], val: const u8[:]) -> u8 {
    return compute_hpack_pair_slot(hpack_fast_hash64(name), val);
}

// Advances the monotonic generation counter, skipping 0 (reserved for empty/invalidated slots).
abortfree inline fn next_hpack_generation(dt: http2::DynamicTable&) -> u8 {
    let g = dt.next_generation;
    let next_g: u8 = if g == 255 { 1 } else { goose_core::add_sat_u32(g, 1) as u8 };
    dt.next_generation = next_g;
    return if g > 1 { g } else { 1 };
}

// Invalidates any hash table slot pointing to an evicted ring index & generation in O(1).
abortfree inline fn invalidate_hpack_hash_entry(
    dt:       http2::DynamicTable&,
    ring_idx: u64,
    entry:    const http2::HpackHeaderField&,
) {
    let slot = entry.hash_slot;
    let encoded_ref = goose_core::add_sat_u64(ring_idx, 1) as u16;
    if dt.hash_table.slots[slot] == encoded_ref && dt.hash_table.generations[slot] == entry.generation {
        dt.hash_table.slots[slot] = 0;
        dt.hash_table.generations[slot] = 0;
    }
}

// Evicts the oldest entry from the dynamic table and updates arena_tail & hash generations.
abortfree fn evict_oldest_entry(dt: http2::DynamicTable&) {
    guard dt.count > 0 else { return; }
    let head_u = dt.head & HPACK_RING_MASK;
    let head_i = head_u as i64;
    guard head_i >= 0 && head_i < dt.entries.len else { return; }
    let oldest .= dt.entries[head_i];
    let oldest_size = oldest.meta_size;
    let oslot = oldest.hash_slot;
    let onslot = oldest.name_slot;
    invalidate_hpack_hash_entry(dt, head_u, oldest);
    let w_idx = head_i >> 6;
    if w_idx >= 0 && w_idx < 32 {
        dt.safe_reg_bits[w_idx] &= ~((1 as u64) << ((head_i & 63) as u32));
    }
    if dt.hash_table.slot_counts[oslot] > 0 {
        dt.hash_table.slot_counts[oslot] -= 1;
    }
    if dt.hash_table.name_counts[onslot] > 0 {
        dt.hash_table.name_counts[onslot] -= 1;
    }
    dt.used_bytes = goose_core::sub_sat_u64(dt.used_bytes, oldest_size);
    let next_u = goose_core::add_sat_u64(head_u, 1) & HPACK_RING_MASK;
    dt.head = next_u;
    dt.count = goose_core::sub_sat_u64(dt.count, 1);
    if dt.count == 0 {
        dt.arena_head = 0;
        dt.arena_tail = 0;
        dt.arena_write_pos = 0;
    } else {
        let next_i = next_u as i64;
        if next_i >= 0 && next_i < dt.entries.len {
            dt.arena_tail = dt.entries[next_i].name_off;
        }
    }
}

// Non-inline 32B stack-bounce copy so GCC `-O2` SROA lowers slice copies to SSE2 16B `movdqu`.
abortfree fn hpack_copy_span(dst: u8[:], src: const u8[:]) {
    let n = src.len;
    guard n > 0 && n <= dst.len else { return; }
    var blk: u8[32] = [0; 32];
    var pos: i64    = 0;
    while pos + 32 <= n {
        blk[..].copy_from(src[pos..pos + 32]);
        dst[pos..pos + 32].copy_from(blk[..]);
        pos += 32;
    }
    if pos < n {
        let d = dst[pos..n];
        let s = src[pos..n];
        guard d.len == s.len else { return; }
        d.copy_from(s);
    }
}

abortfree inline fn hpack_arena_shift_left(dt: http2::DynamicTable&, dst_off: i64, src_off: i64, nbytes: i64) {
    let arena_len = dt.arena.len;
    guard dst_off < src_off && dst_off >= 0 && nbytes > 0 else { return; }
    let dst_end = dst_off + nbytes;
    let src_end = src_off + nbytes;
    guard dst_end >= dst_off && dst_end <= arena_len &&
          src_end >= src_off && src_end <= arena_len else {
        return;
    }
    if dst_end <= src_off {
        hpack_copy_span(dt.arena[dst_off..dst_end], dt.arena[src_off..src_end]);
        return;
    }
    for j in nbytes {
        let di = dst_off + j;
        let si = src_off + j;
        guard di >= 0 && di < arena_len && si >= 0 && si < arena_len else { return; }
        dt.arena[di] = dt.arena[si];
    }
}

// Shifts contiguous live arena bytes `[shift..write_pos)` left to `[0..live_len)` in 32B chunks.
// Safe when `shift >= 32` because each forward 32B read lies strictly ahead of its write span.
abortfree fn hpack_bulk_shift_arena_left(arena: u8[65536]&, shift: i64, live_len: i64) {
    guard shift >= 32 && live_len > 0 && shift + live_len <= 65536 else { return; }
    var blk: u8[32] = [0; 32];
    var pos: i64    = 0;
    while pos >= 0 && pos <= live_len - 32 {
        let s = shift + pos;
        guard s >= 0 && s <= 65504 && pos <= 65504 else { break; }
        let src32 = arena[s..s + 32];
        blk[..].copy_from(src32);
        arena[pos..pos + 32].copy_from(blk[..]);
        pos += 32;
    }
    while pos >= 0 && pos < live_len {
        let s = shift + pos;
        guard s >= 0 && s < 65536 && pos < 65536 else { break; }
        arena[pos] = arena[s];
        pos += 1;
    }
}

// RFC 7541 Section 2.3.2: Dynamic Table - Compacts surviving ring entries left without evicting live data.
abortfree fn compact_hpack_arena(dt: http2::DynamicTable&) {
    let cnt = dt.count;
    guard cnt > 0 else {
        dt.arena_write_pos = 0;
        dt.arena_tail = 0;
        return;
    }
    let head_i = (dt.head & HPACK_RING_MASK) as i64;
    let last_i = ((dt.head + cnt - 1) & HPACK_RING_MASK) as i64;
    if head_i >= 0 && head_i < dt.entries.len && last_i >= 0 && last_i < dt.entries.len {
        let shift = dt.entries[head_i].name_off as i64;
        let last_end = (dt.entries[last_i].val_off as i64) + dt.entries[last_i].val_len;
        let wp = dt.arena_write_pos as i64;
        if shift >= 32 && last_end == wp && wp > shift && wp <= 65536 {
            let live_len = wp - shift;
            let shift_u32 = shift as u32;
            hpack_bulk_shift_arena_left(dt.arena, shift, live_len);
            for k in cnt {
                let idx = ((dt.head + k) & HPACK_RING_MASK) as i64;
                guard idx >= 0 && idx < dt.entries.len else { break; }
                let n_o = dt.entries[idx].name_off;
                let v_o = dt.entries[idx].val_off;
                dt.entries[idx].name_off = if n_o >= shift_u32 { n_o - shift_u32 } else { 0 };
                dt.entries[idx].val_off = if v_o >= shift_u32 { v_o - shift_u32 } else { 0 };
            }
            dt.arena_write_pos = live_len as u32;
            dt.arena_tail = 0;
            return;
        }
    }
    var new_pos: i64 = 0;
    let arena_len = dt.arena.len;
    for k in cnt {
        let idx = ((dt.head + k) & HPACK_RING_MASK) as i64;
        guard idx >= 0 && idx < dt.entries.len else { break; }
        let old_n = dt.entries[idx].name_off as i64;
        let n_len = dt.entries[idx].name_len as i64;
        let old_v = dt.entries[idx].val_off as i64;
        let v_len = dt.entries[idx].val_len as i64;
        guard new_pos >= 0 && new_pos + n_len + v_len <= arena_len else { break; }
        hpack_arena_shift_left(dt, new_pos, old_n, n_len);
        dt.entries[idx].name_off = new_pos as u32;
        new_pos += n_len;
        hpack_arena_shift_left(dt, new_pos, old_v, v_len);
        dt.entries[idx].val_off = new_pos as u32;
        new_pos += v_len;
    }
    dt.arena_write_pos = new_pos as u32;
    dt.arena_tail = 0;
}

abortfree fn pack_header_into_arena(dt: http2::DynamicTable&, name: const u8[:], val: const u8[:]) -> u32, u32 {
    let n_len = name.len;
    let v_len = val.len;
    let name_off = dt.arena_write_pos as i64;
    let val_off = goose_core::add_sat_i64(name_off, n_len);
    let end_off = goose_core::add_sat_i64(val_off, v_len);
    guard name_off >= 0 && val_off >= name_off && end_off >= val_off && end_off <= dt.arena.len else {
        return 0, 0;
    }
    if n_len >= 32 {
        hpack_copy_span(dt.arena[name_off..val_off], name);
    } else if n_len > 0 {
        let d = dt.arena[name_off..val_off];
        guard d.len == name.len else { return 0, 0; }
        d.copy_from(name);
    }
    if v_len >= 32 {
        hpack_copy_span(dt.arena[val_off..end_off], val);
    } else if v_len > 0 {
        let d = dt.arena[val_off..end_off];
        guard d.len == val.len else { return 0, 0; }
        d.copy_from(val);
    }
    dt.arena_head = name_off as u32;
    dt.arena_write_pos = end_off as u32;
    return name_off as u32, val_off as u32;
}

// RFC 7541 Section 2.3.2: Dynamic Table - Direct-mapped O(1) hash lookup on HpackHashTable.
// Returns (slot_entry_ref, has_active_slot).
abortfree fn hpack_hash_lookup(tbl: const http2::HpackHashTable&, name: const u8[:], val: const u8[:]) -> u16, bool {
    let slot = compute_hpack_hash_slot(name, val);
    let entry_ref = tbl.slots[slot];
    let gen = tbl.generations[slot];
    guard entry_ref > 0 && gen > 0 else { return 0, false; }
    return entry_ref, true;
}

// Verifies a precomputed hash slot against the dynamic table using constant-time byte equality.
fn hpack_hash_lookup_slot(
    dt:   const http2::DynamicTable&,
    slot: u8,
    name: const u8[:],
    val:  const u8[:],
) -> u16, bool {
    guard dt.count > 0 else { return 0, false; }
    let entry_ref = dt.hash_table.slots[slot];
    let slot_gen = dt.hash_table.generations[slot];
    guard entry_ref > 0 && slot_gen > 0 else { return 0, false; }

    let ring_idx = goose_core::sub_sat_u64(entry_ref, 1);
    guard ring_idx < HPACK_MAX_RING_ENTRIES else { return 0, false; }
    let wrapped = goose_core::add_sat_u64(ring_idx, HPACK_MAX_RING_ENTRIES);
    let dist = goose_core::sub_sat_u64(wrapped, dt.head) & HPACK_RING_MASK;
    guard dist < dt.count else { return 0, false; }

    let entry .= dt.entries[ring_idx];
    guard entry.generation == slot_gen && !entry.never_index else { return 0, false; }
    guard entry.name_len == name.len && entry.val_len == val.len else { return 0, false; }

    let n_off: i64 = entry.name_off;
    let v_off: i64 = entry.val_off;
    let n_end = goose_core::add_sat_i64(n_off, entry.name_len);
    let v_end = goose_core::add_sat_i64(v_off, entry.val_len);
    guard n_off >= 0 && n_off <= n_end && n_end <= dt.arena.len &&
          v_off >= 0 && v_off <= v_end && v_end <= dt.arena.len else {
        return 0, false;
    }
    let entry_name = dt.arena[n_off..n_end];
    let entry_val = dt.arena[v_off..v_end];

    guard core::ct_eq_bytes(entry_name, name) && core::ct_eq_bytes(entry_val, val) else {
        return 0, false;
    }

    let offset_from_newest = goose_core::sub_sat_u64(goose_core::sub_sat_u64(dt.count, 1), dist);
    return goose_core::add_sat_u64(62, offset_from_newest) as u16, true;
}

// RFC 7541 Section 2.3.2: Dynamic Table - Verifies O(1) direct-mapped hash hit against the dynamic table
// using constant-time byte equality (`core::ct_eq_bytes`) and generation validation, returning the
// external HPACK index (>= 62) on exact match.
fn hpack_hash_lookup(dt: const http2::DynamicTable&, name: const u8[:], val: const u8[:]) -> u16, bool {
    guard dt.count > 0 else { return 0, false; }
    return hpack_hash_lookup_slot(dt, compute_hpack_hash_slot(name, val), name, val);
}

// Looks up an external dynamic index (idx >= 62).
abortfree fn lookup_dynamic_index(dt: const http2::DynamicTable&, external_idx: u64) -> http2::HpackHeaderField, bool {
    guard external_idx >= 62 else { return http2::HpackHeaderField { .. }, false; }
    let offset = goose_core::sub_sat_u64(external_idx, 62);
    guard offset < dt.count else { return http2::HpackHeaderField { .. }, false; }

    let tail = goose_core::sub_sat_u64(goose_core::add_sat_u64(dt.head, dt.count), 1);
    let pos = (goose_core::sub_sat_u64(tail, offset) & HPACK_RING_MASK) as i64;
    guard pos >= 0 && pos < dt.entries.len else { return http2::HpackHeaderField { .. }, false; }
    return dt.entries[pos], true;
}

// Fetches indexed header name slice directly without buffer copying.
abortfree fn get_indexed_header_name_slice(dt: const http2::DynamicTable&, idx: u64) -> const u8[:], bool {
    guard idx >= 1 else { return "", false; }

    if idx <= rfc::HPACK_STATIC_TABLE_ENTRIES {
        let s, ok = get_hpack_static_field(idx);
        guard ok else { return "", false; }
        return s.name, true;
    }

    let entry, ok = lookup_dynamic_index(dt, idx);
    guard ok else { return "", false; }

    let n_off = entry.name_off as i64;
    let n_end = goose_core::add_sat_i64(n_off, entry.name_len);
    guard n_off >= 0 && n_off <= n_end && n_end <= dt.arena.len else { return "", false; }
    return dt.arena[n_off..n_end], true;
}

// RFC 9113 Section 8.2.1: 8-byte SWAR fast-accept for lowercase ASCII letters ('a'..'z') and '-',
// falling back to exact `core::is_tchar` check only when non-letter/hyphen bytes appear.
abortfree fn validate_h2_field_name(name: const u8[:]) -> bool {
    let n = name.len;
    guard n > 0 else { return false; }

    var i: i64 = if name[0] == ':' { 1 } else { 0 };
    guard i < n else { return false; }

    while i >= 0 && i + 8 <= n {
        let w = goose_core::read_le_u64(name, i);
        // Check if every byte is in 'a'..'z' (0x61..0x7A) or '-' (0x2D) without cross-lane borrows:
        // using `lo7` (bit 7 = 0) guarantees zero carry/borrow between lanes so `'-'` in lane k
        // can never mask an illegal `','` (0x2C) in lane k+1.
        let is_non_ascii = w & 0x8080808080808080;
        let lo7 = w & 0x7F7F7F7F7F7F7F7F;
        let lo_a = (~(lo7 + 0x1F1F1F1F1F1F1F1F)) & 0x8080808080808080;
        let hi_z = (lo7 + 0x0505050505050505) & 0x8080808080808080;
        let x_dash = w ^ 0x2D2D2D2D2D2D2D2D;
        let is_dash = (~(((x_dash & 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) | x_dash)) &
            0x8080808080808080;
        let bad = (is_non_ascii | lo_a | hi_z) & (~is_dash);
        if bad != 0 {
            let hit = i + (ctz(bad) >> 3);
            guard hit >= 0 && hit < n else { return false; }
            let c = name[hit];
            if (c >= 'A' && c <= 'Z') || !goose_core::is_tchar(c) {
                return false;
            }
            i = hit + 1;
            continue;
        }
        i += 8;
    }
    while i >= 0 && i < n {
        let c = name[i];
        if (c >= 'A' && c <= 'Z') || !goose_core::is_tchar(c) {
            return false;
        }
        i += 1;
    }
    return true;
}

// RFC 9113 Section 8.2.1: Single-pass 8-byte SWAR validator rejecting leading/trailing OWS,
// 0x7F (DEL), and 0x00..0x1F except HTAB (0x09).
abortfree fn validate_h2_field_value(val: const u8[:]) -> bool {
    let n = val.len;
    guard n > 0 else { return true; }
    let head = val[0];
    let tail = val[n - 1];
    if head == ' ' || head == '\t' || tail == ' ' || tail == '\t' {
        return false;
    }
    var i: i64 = 0;
    while i + 8 <= n {
        let w = goose_core::read_le_u64(val, i);
        let lo7 = w & 0x7F7F7F7F7F7F7F7F;
        let bad = ((lo7 - 0x2020202020202020) | (lo7 + 0x0101010101010101)) & (~w) & 0x8080808080808080;
        if bad != 0 {
            let hit = i + (ctz(bad) >> 3);
            guard hit >= 0 && hit < n else { return false; }
            if val[hit] != '\t' {
                return false;
            }
            i = hit + 1;
            continue;
        }
        i += 8;
    }
    while i >= 0 && i < n {
        let b = val[i];
        if (b < 0x20 && b != '\t') || b == 0x7F {
            return false;
        }
        i += 1;
    }
    return true;
}

abortfree inline fn is_forbidden_authority_byte(b: u8) -> bool {
    return b <= 0x20 || b >= 0x7F || b == '/' || b == '?' || b == '#' || b == '@' || b == ','
        || b == '\\' || b == '"' || b == '<' || b == '>' || b == '^' || b == '`'
        || b == '{' || b == '|' || b == '}';
}

abortfree inline fn is_forbidden_path_byte(b: u8) -> bool {
    return b <= 0x20 || b >= 0x7F || b == '#' || b == '<' || b == '>' || b == '"'
        || b == '\\' || b == '^' || b == '{' || b == '|' || b == '}';
}

fn is_valid_h2_token(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    for b in val {
        guard goose_core::is_tchar(b) else { return false; }
    }
    return true;
}

fn validate_pseudo_status_code(pseudo: const http2::PseudoHeaders&, val: const u8[:]) -> i32, u32 {
    let sc, ok_sc = val.parse_i32_dec();
    guard val.len == 3 && ok_sc && sc >= 100 && sc <= 599 && sc != 101 else {
        return 0, rfc::H2_ERR_PROTOCOL_ERROR;
    }
    guard !pseudo.has_method && !pseudo.has_scheme && !pseudo.has_path
          && !pseudo.has_protocol && !pseudo.has_authority else {
        return 0, rfc::H2_ERR_PROTOCOL_ERROR;
    }
    return sc, rfc::H2_ERR_NO_ERROR;
}

abortfree fn validate_pseudo_path(val: const u8[:], pseudo: const http2::PseudoHeaders&) -> u32 {
    guard http2::is_valid_path(val) else { return rfc::H2_ERR_PROTOCOL_ERROR; }
    if val.len == 1 && val[0] == '*' {
        guard !pseudo.has_method || pseudo.method[..] == "OPTIONS" else {
            return rfc::H2_ERR_PROTOCOL_ERROR;
        }
    }
    return rfc::H2_ERR_NO_ERROR;
}

fn validate_content_length_pseudo(pseudo: http2::PseudoHeaders&, val: const u8[:]) -> u32 {
    guard val.len > 0 && val.len <= 19 else { return rfc::H2_ERR_PROTOCOL_ERROR; }
    let parsed_u, ok_u = val.parse_u64_dec();
    guard ok_u && parsed_u <= 9223372036854775807 else { return rfc::H2_ERR_PROTOCOL_ERROR; }
    let parsed_len = parsed_u as i64;
    if pseudo.has_content_length {
        guard pseudo.content_length_val == parsed_len else { return rfc::H2_ERR_PROTOCOL_ERROR; }
    } else {
        pseudo.has_content_length = true;
        pseudo.content_length_val = parsed_len;
    }
    return rfc::H2_ERR_NO_ERROR;
}

// Controls whether HPACK decode helpers keep decoded headers strictly in inline `HeaderMap`
// storage or spill overflow entries into an `http::OverflowArena`.
// Mirrors `http3::QpackSpillMode` for QPACK decoding.
enum HpackSpillMode {
    // Keep decoded entries inside `HeaderMap` only (paired with 1-byte `NoHpackArena`).
    StackOnly,
    // Spill oversized header names/values/entries into `http::OverflowArena`.
    AllowSpill,
}

// 1-byte placeholder avoiding 76 KiB http::OverflowArena stack zeroing on StackOnly HPACK paths.
struct NoHpackArena {
    _pad: u8 = 0,
}

// 1-byte placeholder deferring 8 KiB cookie join scratch allocation until duplicate cookies occur.
struct NoCookieBuf {
    _pad: u8 = 0,
}

inline fn reset_hpack_arena(a: http::OverflowArena&, spill_mode: HpackSpillMode) {
    if spill_mode == HpackSpillMode.AllowSpill {
        http::reset_overflow_arena(a);
    }
}

inline fn reset_hpack_arena(a: NoHpackArena&, spill_mode: HpackSpillMode) {
    let _ = a._pad;
    let _ = spill_mode;
}

fn hpack_spill_slices(
    a:          const http::OverflowArena&,
    fallback:   const http::HeaderEntry[:],
    spill_mode: HpackSpillMode,
) -> const http::HeaderEntry[:], const u8[:] {
    if spill_mode == HpackSpillMode.AllowSpill {
        return a.spill_entries[..], a.spill_raw[..];
    }
    return fallback[..0], "";
}

fn hpack_spill_slices(
    a:          const NoHpackArena&,
    fallback:   const http::HeaderEntry[:],
    spill_mode: HpackSpillMode,
) -> const http::HeaderEntry[:], const u8[:] {
    let _ = a._pad;
    let _ = spill_mode;
    return fallback[..0], "";
}

fn append_hpack_regular_entry(
    out_headers: http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    spill_mode:  HpackSpillMode,
    name:        const u8[:],
    val:         const u8[:],
    extra_flags: u8,
) -> bool {
    if spill_mode == HpackSpillMode.AllowSpill {
        return http::append_validated_header_spill(out_headers, out_arena, name, val, extra_flags);
    }
    guard http::append_validated_header(out_headers, name, val) else { return false; }
    if extra_flags != 0 && out_headers.entries.len > 0 {
        let last_idx = goose_core::sub_sat_i64(out_headers.entries.len, 1);
        guard last_idx >= 0 && last_idx < out_headers.entries.len else { return false; }
        out_headers.entries[last_idx].flags |= extra_flags;
    }
    return true;
}

fn append_hpack_regular_entry(
    out_headers: http::HeaderMap&,
    out_arena:   NoHpackArena&,
    spill_mode:  HpackSpillMode,
    name:        const u8[:],
    val:         const u8[:],
    extra_flags: u8,
) -> bool {
    let _ = out_arena._pad;
    let _ = spill_mode;
    guard http::append_validated_header(out_headers, name, val) else { return false; }
    if extra_flags != 0 && out_headers.entries.len > 0 {
        let last_idx = goose_core::sub_sat_i64(out_headers.entries.len, 1);
        guard last_idx >= 0 && last_idx < out_headers.entries.len else { return false; }
        out_headers.entries[last_idx].flags |= extra_flags;
    }
    return true;
}

fn validate_h2_host_header_slices(
    pseudo:        const http2::PseudoHeaders&,
    out_headers:   const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    val:           const u8[:],
) -> u32 {
    guard val.len > 0 else { return rfc::H2_ERR_PROTOCOL_ERROR; }
    for b in val {
        guard !is_forbidden_authority_byte(b) else { return rfc::H2_ERR_PROTOCOL_ERROR; }
    }
    guard !http::has_header_slices(out_headers, spill_entries, spill_raw, "host") else {
        return rfc::H2_ERR_PROTOCOL_ERROR;
    }
    if pseudo.has_authority {
        guard pseudo.authority[..].eq_ascii_fold(val) else {
            return rfc::H2_ERR_PROTOCOL_ERROR;
        }
    }
    return rfc::H2_ERR_NO_ERROR;
}

// RFC 9110 Section 6.5.1: Limitations on Use of Trailers - Rejects framing/routing fields in trailers.
// Defense(h2-trailer-allowlist): Rejects connection-specific and rfc::is_disallowed_trailer_field
// names when pseudo.is_trailer is set; removing accepts framing/auth headers in trailers (RFC
// 9110 Section 6.5.1).
inline fn is_forbidden_h2_trailer(name: const u8[:]) -> bool {
    return name == "content-length" || name == "host" || name == "trailer" || name == "te"
        || rfc::is_connection_specific_header(name) || rfc::is_disallowed_trailer_field(name);
}

// RFC 9113 Section 8.2.2: TE header field is forbidden in responses and must equal "trailers" in requests.
inline fn validate_h2_te_header(pseudo: const http2::PseudoHeaders&, val: const u8[:]) -> u32 {
    if pseudo.has_status || val != "trailers" {
        return rfc::H2_ERR_PROTOCOL_ERROR;
    }
    return rfc::H2_ERR_NO_ERROR;
}

fn validate_regular_header_slices(
    pseudo:        http2::PseudoHeaders&,
    out_headers:   const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    name:          const u8[:],
    val:           const u8[:],
) -> u32 {
    if pseudo.is_trailer {
        guard !is_forbidden_h2_trailer(name) else { return rfc::H2_ERR_PROTOCOL_ERROR; }
    }
    guard !rfc::is_connection_specific_header(name) else { return rfc::H2_ERR_PROTOCOL_ERROR; }

    let err_reg: u32 = match name.len {
        2 => if name == "te" { validate_h2_te_header(pseudo, val) } else { rfc::H2_ERR_NO_ERROR },
        4 => if name == "host" {
            validate_h2_host_header_slices(pseudo, out_headers, spill_entries, spill_raw, val)
        } else { rfc::H2_ERR_NO_ERROR },
        14 => if name == "content-length" { validate_content_length_pseudo(pseudo, val) } else { rfc::H2_ERR_NO_ERROR },
        _ => rfc::H2_ERR_NO_ERROR,
    };
    guard err_reg == rfc::H2_ERR_NO_ERROR else { return err_reg; }

    pseudo.has_regular_header = true;
    return rfc::H2_ERR_NO_ERROR;
}

inline fn validate_h2_field_by_origin(
    name:   const u8[:],
    val:    const u8[:],
    origin: http2::FieldOrigin,
) -> bool {
    return match origin {
        StaticBoth => true,
        StaticName => validate_h2_field_value(val),
        Wire => http2::validate_field_syntax(name, val),
    };
}

// Result of coalescing duplicate HTTP/2 `Cookie` header fields with `"; "` per RFC 9113
// Section 8.2.3 (`join_existing_cookie_impl`).
enum CookieJoinStatus {
    // Header was not `cookie` or no prior `cookie` entry existed; caller inserts normally.
    NotCookie,
    // Existing `cookie` entry was updated with `prev + "; " + val` (preserving sensitive flag).
    Joined,
    // Combined length exceeded `max_list_len` (capped at 8192 B stack-only) or insert failed.
    Overflow,
}

fn has_sensitive_header_slices(
    map:           const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    name:          const u8[:],
) -> bool {
    for &e in map.entries {
        if http::is_sensitive(e) && http::resolve_entry_name_buf(map.raw_buf[..], spill_raw, e).eq_ascii_fold(name) {
            return true;
        }
    }
    for &e in spill_entries {
        if http::is_sensitive(e) && http::resolve_entry_name_buf(map.raw_buf[..], spill_raw, e).eq_ascii_fold(name) {
            return true;
        }
    }
    return false;
}

fn mark_cookie_sensitive_flags(map: http::HeaderMap&, flags: u8) {
    guard flags != 0 else { return; }
    for i in 0..map.entries.len {
        if http::entry_name(map, map.entries[i]).eq_ascii_fold("cookie") {
            map.entries[i].flags |= flags;
        }
    }
}

fn commit_coalesced_cookie_value<C>(
    out_headers: http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    spill_mode:  HpackSpillMode,
    cookie_buf:  C&,
    ck_flags:    u8,
) -> CookieJoinStatus {
    var ok = false;
    if spill_mode == HpackSpillMode.AllowSpill {
        ok = http::set_or_replace_spill(out_headers, out_arena, "cookie", cookie_buf[..], ck_flags);
    } else {
        ok = http::insert_header(out_headers, "cookie", cookie_buf[..]);
        if ok {
            mark_cookie_sensitive_flags(out_headers, ck_flags);
        }
    }
    if cookie_buf.len > 0 {
        core::secure_zeroize_slice(cookie_buf[..]);
    }
    cookie_buf.clear();
    return if ok { CookieJoinStatus.Joined } else { CookieJoinStatus.Overflow };
}

fn commit_coalesced_cookie_value<C>(
    out_headers: http::HeaderMap&,
    out_arena:   NoHpackArena&,
    spill_mode:  HpackSpillMode,
    cookie_buf:  C&,
    ck_flags:    u8,
) -> CookieJoinStatus {
    let _ = out_arena._pad;
    let _ = spill_mode;
    let ok = http::insert_header(out_headers, "cookie", cookie_buf[..]);
    if ok {
        mark_cookie_sensitive_flags(out_headers, ck_flags);
    }
    if cookie_buf.len > 0 {
        core::secure_zeroize_slice(cookie_buf[..]);
    }
    cookie_buf.clear();
    return if ok { CookieJoinStatus.Joined } else { CookieJoinStatus.Overflow };
}

fn join_cookie_into_buf<A>(
    out_headers: http::HeaderMap&,
    out_arena:   A&,
    spill_mode:  HpackSpillMode,
    cookie_buf:  u8[>..]&,
    prev:        const u8[:],
    val:         const u8[:],
    ck_flags:    u8,
) -> CookieJoinStatus {
    cookie_buf.clear();
    cookie_buf.append(prev);
    cookie_buf.append("; ");
    cookie_buf.append(val);
    return commit_coalesced_cookie_value(out_headers, out_arena, spill_mode, cookie_buf, ck_flags);
}

fn join_cookie_into_buf<A>(
    out_headers: http::HeaderMap&,
    out_arena:   A&,
    spill_mode:  HpackSpillMode,
    cookie_buf:  NoCookieBuf&,
    prev:        const u8[:],
    val:         const u8[:],
    ck_flags:    u8,
) -> CookieJoinStatus {
    let _ = cookie_buf._pad;
    var local_ck: u8[..8192] = [];
    local_ck.append(prev);
    local_ck.append("; ");
    local_ck.append(val);
    return commit_coalesced_cookie_value(out_headers, out_arena, spill_mode, local_ck, ck_flags);
}

// RFC 9113 Section 8.2.3: Compressing the Cookie Header Field - Concatenates extra cookie fields with "; ".
fn join_existing_cookie_impl<A, C>(
    out_headers:  http::HeaderMap&,
    out_arena:    A&,
    spill_mode:   HpackSpillMode,
    cookie_buf:   C&,
    name:         const u8[:],
    val:          const u8[:],
    max_list_len: u32,
    extra_flags:  u8 = 0,
) -> CookieJoinStatus {
    let spill_entries, spill_raw = hpack_spill_slices(out_arena, out_headers.entries[..], spill_mode);
    guard name.eq_ascii_fold("cookie") &&
          http::has_header_slices(out_headers, spill_entries, spill_raw, "cookie") else {
        return CookieJoinStatus.NotCookie;
    }
    let prev = http::get_header_slices(out_headers, spill_entries, spill_raw, "cookie");
    let total_len = goose_core::add_sat_i64(goose_core::add_sat_i64(prev.len, 2), val.len);
    let max_bytes: i64 = if spill_mode == HpackSpillMode.AllowSpill {
        min(max_list_len as i64, http::MAX_OVERFLOW_RAW_BYTES)
    } else {
        min(max_list_len as i64, 8192)
    };
    guard total_len <= max_bytes else { return CookieJoinStatus.Overflow; }
    let keep_sens = (extra_flags & http::HEADER_FLAG_SENSITIVE) != 0 ||
        has_sensitive_header_slices(out_headers, spill_entries, spill_raw, "cookie");
    let ck_flags: u8 = if keep_sens { http::HEADER_FLAG_SENSITIVE } else { 0 };

    return join_cookie_into_buf(out_headers, out_arena, spill_mode, cookie_buf, prev, val, ck_flags);
}

fn append_decoded_header_impl<A, C>(
    out_pseudo:           http2::PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
    spill_mode:           HpackSpillMode,
    cookie_buf:           C&,
    name:                 const u8[:],
    val:                  const u8[:],
    max_header_list_size: u32,
    validate_http2_rules: bool,
    origin:               http2::FieldOrigin = http2::FieldOrigin.Wire,
    extra_flags:          u8                 = 0,
) -> u32 {
    let field_size = goose_core::add_sat_u64(goose_core::add_sat_u64(name.len as u64, val.len as u64), 32);
    let next_wireframe = goose_core::add_sat_u64(out_pseudo.wireframe_size, field_size);
    guard next_wireframe <= max_header_list_size else {
        out_pseudo.wireframe_size = min(next_wireframe, 0xFFFFFFFF) as u32;
        return rfc::H2_ERR_ENHANCE_YOUR_CALM;
    }
    out_pseudo.wireframe_size = next_wireframe as u32;
    if name.len > 0 && name[0] == ':' {
        if validate_http2_rules && !validate_h2_field_by_origin(name, val, origin) {
            return rfc::H2_ERR_PROTOCOL_ERROR;
        }
        return http2::validate_and_record_pseudo_header(out_pseudo, name, val, validate_http2_rules);
    }
    return http2::validate_header_ordering_impl(
        out_pseudo,
        out_headers,
        out_arena,
        spill_mode,
        cookie_buf,
        name,
        val,
        max_header_list_size,
        validate_http2_rules,
        origin,
        extra_flags,
    );
}

abortfree inline fn hpack_indexed_origin(idx: u64) -> http2::FieldOrigin {
    return if idx <= rfc::HPACK_STATIC_TABLE_ENTRIES {
        http2::FieldOrigin.StaticBoth
    } else {
        http2::FieldOrigin.Wire
    };
}

// Applies an HPACK dynamic table size update instruction at `offset` (RFC 7541 Section 6.3).
//
// Example:
//   src = [0x20], offset = 0, updates_allowed = true, update_count = 0
//   returns: next_offset = 1, error_code = ERR_NO_ERROR, update_count = 1
fn decode_hpack_table_size_update(
    dt:              http2::DynamicTable&,
    src:             const u8[:],
    offset:          u64,
    updates_allowed: bool,
    update_count:    u32&,
) -> u64, u32 {
    guard updates_allowed && update_count < 16 else {
        return offset, rfc::H2_ERR_COMPRESSION_ERROR;
    }
    update_count = goose_core::add_sat_u64(update_count, 1) as u32;

    let new_size, next_off, ok_size = rfc::hpack_decode_int(src, offset, 5);
    guard ok_size && http2::update_dynamic_table_max_size(dt, new_size) else {
        return offset, rfc::H2_ERR_COMPRESSION_ERROR;
    }
    if dt.pending_size_update_req && new_size <= dt.pending_min_table_size {
        dt.pending_size_update_req = false;
    }
    return next_off, rfc::H2_ERR_NO_ERROR;
}

struct HpackStepOpts {
    src:                  const u8[:]    = "",
    offset:               u64            = 0,
    first_byte:           u8             = 0,
    spill_mode:           HpackSpillMode = HpackSpillMode.StackOnly,
    max_header_list_size: u32            = 0,
    validate_http2_rules: bool           = false,
}

// Decodes HPACK Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx) (RFC 7541 Section 6.2.2/6.2.3).
//
// Example:
//   src = [0x10, 0x01, 'k', 0x01, 'v'], offset = 0
//   returns: next_offset = 5, error_code = ERR_NO_ERROR (HEADER_FLAG_SENSITIVE set)
fn decode_hpack_literal_unindexed<A, N, B, C>(
    dt:          const http2::DynamicTable&,
    step:        const HpackStepOpts&,
    out_pseudo:  http2::PseudoHeaders&,
    out_headers: http::HeaderMap&,
    out_arena:   A&,
    name_buf:    N&,
    val_buf:     B&,
    cookie_buf:  C&,
) -> u64, u32 {
    name_buf.clear();
    if val_buf.len > 0 {
        core::secure_zeroize_slice(val_buf[..]);
    }
    val_buf.clear();
    defer {
        if val_buf.len > 0 {
            core::secure_zeroize_slice(val_buf[..]);
        }
        val_buf.clear();
    };
    let val_next_off, name_slice, origin, err_dec = http2::decode_literal_field_slices(
        dt,
        step.src,
        step.offset,
        4,
        name_buf,
        val_buf,
    );
    guard err_dec == rfc::H2_ERR_NO_ERROR else { return step.offset, err_dec; }
    let extra_flags: u8 = if (step.first_byte & 0x10) != 0 { http::HEADER_FLAG_SENSITIVE } else { 0 };
    let err = append_decoded_header_impl(
        out_pseudo,
        out_headers,
        out_arena,
        step.spill_mode,
        cookie_buf,
        name_slice,
        val_buf[..],
        step.max_header_list_size,
        step.validate_http2_rules,
        origin,
        extra_flags,
    );
    return val_next_off, err;
}

// Decodes a single HPACK field using caller scratch into `out_pseudo`, `out_headers`, and optional `out_arena`.
//
// Example:
//   src = [0x82], offset = 0, name_buf = [], val_buf = []
//   returns: next_offset = 1, error_code = ERR_NO_ERROR, out_pseudo.method = "GET"
fn decode_hpack_field_step_impl<A, N, B, C>(
    dt:              http2::DynamicTable&,
    step:            const HpackStepOpts&,
    updates_allowed: bool&,
    update_count:    u32&,
    out_pseudo:      http2::PseudoHeaders&,
    out_headers:     http::HeaderMap&,
    out_arena:       A&,
    name_buf:        N&,
    val_buf:         B&,
    cookie_buf:      C&,
) -> u64, u32 {
    guard step.offset <= 0x7FFFFFFFFFFFFFFF else { return step.offset, rfc::H2_ERR_COMPRESSION_ERROR; }
    let off_i = step.offset as i64;
    guard off_i >= 0 && off_i < step.src.len else { return step.offset, rfc::H2_ERR_COMPRESSION_ERROR; }
    let b = step.src[off_i];
    if (b & 0xE0) != 0x20 {
        // RFC 7541 Section 4.2: Maximum Table Size - Reject missing or oversized dynamic table size update.
        guard !dt.pending_size_update_req && dt.current_max_size <= dt.max_allowed_size else {
            return step.offset, rfc::H2_ERR_COMPRESSION_ERROR;
        }
    }

    // 1. Indexed Header Field Representation: 1xxxxxxx (7-bit prefix)
    if (b & 0x80) != 0 {
        updates_allowed = false;
        let idx, next_off, ok_int = rfc::hpack_decode_int(step.src, step.offset, 7);
        guard ok_int && idx != 0 else { return step.offset, rfc::H2_ERR_COMPRESSION_ERROR; }

        let name_slice, val_slice, ok_get = http2::get_indexed_header_slices(dt, idx);
        guard ok_get else { return step.offset, rfc::H2_ERR_COMPRESSION_ERROR; }

        let origin = hpack_indexed_origin(idx);
        let err = append_decoded_header_impl(
            out_pseudo,
            out_headers,
            out_arena,
            step.spill_mode,
            cookie_buf,
            name_slice,
            val_slice,
            step.max_header_list_size,
            step.validate_http2_rules,
            origin,
        );
        return next_off, err;
    }

    // 2. Literal Header Field with Incremental Indexing: 01xxxxxx (6-bit prefix)
    if (b & 0xC0) == 0x40 {
        updates_allowed = false;
        name_buf.clear();
        val_buf.clear();
        let val_next_off, name_slice, origin, err_dec = http2::decode_literal_field_slices(
            dt,
            step.src,
            step.offset,
            6,
            name_buf,
            val_buf,
        );
        guard err_dec == rfc::H2_ERR_NO_ERROR else { return step.offset, err_dec; }

        http2::insert_header(dt, name_slice, val_buf[..], false);
        let err = append_decoded_header_impl(
            out_pseudo,
            out_headers,
            out_arena,
            step.spill_mode,
            cookie_buf,
            name_slice,
            val_buf[..],
            step.max_header_list_size,
            step.validate_http2_rules,
            origin,
        );
        return val_next_off, err;
    }

    // 3. Dynamic Table Size Update: 001xxxxx (5-bit prefix)
    if (b & 0xE0) == 0x20 {
        return decode_hpack_table_size_update(dt, step.src, step.offset, updates_allowed, update_count);
    }

    // 4. Literal Header without Indexing (0000xxxx) or Never Indexed (0001xxxx)
    updates_allowed = false;
    let lit_step = HpackStepOpts {
        src:                  step.src,
        offset:               step.offset,
        first_byte:           b,
        spill_mode:           step.spill_mode,
        max_header_list_size: step.max_header_list_size,
        validate_http2_rules: step.validate_http2_rules,
    };
    return decode_hpack_literal_unindexed(
        dt, lit_step, out_pseudo, out_headers, out_arena, name_buf, val_buf, cookie_buf,
    );
}

// Decodes a single HPACK field using caller-supplied stack scratch buffers into `out_pseudo` and `out_headers`.
//
// Example:
//   src = [0x82], offset = 0, name_buf = [], val_buf = []
//   returns: next_offset = 1, error_code = ERR_NO_ERROR, out_pseudo.method = "GET"
fn decode_hpack_field_step_with_scratch<N, B>(
    dt:                   http2::DynamicTable&,
    src:                  const u8[:],
    offset:               u64,
    updates_allowed:      bool&,
    update_count:         u32&,
    out_pseudo:           http2::PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    max_header_list_size: u32,
    validate_http2_rules: bool,
    name_buf:             N&,
    val_buf:              B&,
) -> u64, u32 {
    var unused_arena = NoHpackArena { .. };
    var ck = NoCookieBuf { .. };
    let step = HpackStepOpts {
        src:                  src,
        offset:               offset,
        first_byte:           0,
        spill_mode:           HpackSpillMode.StackOnly,
        max_header_list_size: max_header_list_size,
        validate_http2_rules: validate_http2_rules,
    };
    return decode_hpack_field_step_impl(
        dt, step, updates_allowed, update_count, out_pseudo, out_headers, unused_arena, name_buf, val_buf, ck,
    );
}

inline fn is_valid_connect_port(port_slice: const u8[:]) -> bool {
    guard port_slice.len >= 1 && port_slice.len <= 5 else { return false; }
    for c in port_slice {
        guard goose_core::is_ascii_digit(c) else { return false; }
    }
    let port, ok = port_slice.parse_u32_dec();
    return ok && port >= 1 && port <= 65535;
}

inline fn is_valid_connect_ipv6_authority(auth: const u8[:]) -> bool {
    let ipv6_body, tail, has_close = auth[1..].split_once_byte(']');
    guard has_close && ipv6_body.len > 0 && tail.len >= 2 && tail[0] == ':' else {
        return false;
    }
    for b in ipv6_body {
        let ok = goose_core::is_ascii_hexdigit(b) || b == ':' || b == '.';
        guard ok else { return false; }
    }
    return is_valid_connect_port(tail[1..]);
}

// RFC 9113 Section 8.5: The CONNECT Method - Validates authority-form `host:port` for standard CONNECT.
fn is_valid_connect_authority(auth: const u8[:]) -> bool {
    guard auth.len >= 3 else { return false; }
    if auth[0] == '[' {
        return is_valid_connect_ipv6_authority(auth);
    }
    let host, port_slice, has_colon = auth.rsplit_once_byte(':');
    guard has_colon && host.len > 0 else { return false; }
    guard !host.contains_byte(':') && !host.contains_byte('[') && !host.contains_byte(']') else {
        return false;
    }
    return is_valid_connect_port(port_slice);
}

fn find_hpack_dynamic_field(dt: const http2::DynamicTable&, name: const u8[:], val: const u8[:]) -> u64, bool {
    var d_match_idx: i64 = 0;
    let count = min(dt.count, HPACK_MAX_RING_ENTRIES) as i64;
    let base_tail = goose_core::sub_sat_u64(goose_core::add_sat_u64(dt.head, dt.count), 1) & HPACK_RING_MASK;
    for i in count {
        let pos = ((base_tail + HPACK_MAX_RING_ENTRIES - (i as u64)) & HPACK_RING_MASK) as i64;
        guard pos >= 0 && pos < dt.entries.len else { continue; }
        let entry .= dt.entries[pos];
        guard !entry.never_index && entry.name_len == name.len else { continue; }
        let n_off = entry.name_off as i64;
        let n_end = n_off + entry.name_len;
        guard n_off >= 0 && n_off <= n_end && n_end <= dt.arena.len else { continue; }
        guard core::ct_eq_bytes(dt.arena[n_off..n_end], name) else { continue; }
        let ext_idx = (62 + i) as u64;
        if entry.val_len == val.len {
            let v_off = entry.val_off as i64;
            let v_end = v_off + entry.val_len;
            if v_off >= 0 && v_off <= v_end && v_end <= dt.arena.len &&
               core::ct_eq_bytes(dt.arena[v_off..v_end], val) {
                return ext_idx, true;
            }
        }
        if d_match_idx == 0 {
            d_match_idx = 62 + i;
        }
    }
    return d_match_idx as u64, false;
}

inline fn is_hpack_volatile_header(name: const u8[:]) -> bool {
    return name.eq_ascii_fold(":path") ||
           name.eq_ascii_fold("age") ||
           name.eq_ascii_fold("content-length") ||
           name.eq_ascii_fold("etag") ||
           name.eq_ascii_fold("if-modified-since") ||
           name.eq_ascii_fold("if-none-match") ||
           name.eq_ascii_fold("location") ||
           name.eq_ascii_fold("set-cookie");
}

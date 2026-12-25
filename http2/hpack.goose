// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP/2 HPACK Header Compression and 256-State Huffman FSM (RFC 7541, RFC 9113 Section 8.2).
// Implements 16 KiB L1-cache Huffman decoding FSM, zero-allocation ring-buffer dynamic table,
// integer shift overflow protection (Trail of Bits FIND-401), and RFC 9113 header field validation.
namespace wing_http2;

import std;
import core;
import core.io.molt;
import .framing;
import rfc.huffman;
import .hpack_tables_internal;
import .hpack_internal;
import http.headers;

namespace core = wing_core;
namespace h2_internal = wing_h2_internal;
namespace http = wing_http;
namespace rfc = wing_rfc;

// =========================================================================
// http2/hpack.goose - HPACK Codec, Dynamic Table & Slot Pool (RFC 7541)
// -------------------------------------------------------------------------
//
//   DynamicTable (FIFO ring, 2048 entries, 65536 B arena)
//     entries[head] (oldest) ... entries[(head+count-1) & 2047] (newest)
//     arena:   [... compact_hpack_arena shifts left: dst_off < src_off ...]
//     hash:    HpackHashTable { slots: u16[256], generations: u8[256] }
//              lookup checks entry_ref, dist < count, !never_index, ct_eq
//     gen:     u8 skips 0, wraps 255 -> 1 (hpack_internal.goose)
//
//   decode_hpack_to_map_impl
//     +-> decode_hpack_to_map_loop (<=16 size updates at block start only)
//     |     +-> insert_header mutates dt (kept synced on stream PROTOCOL_ERROR)
//     |     +-> cookie join sets HEADER_FLAG_SENSITIVE + secure_zeroize
//     +-> defer restores dt on COMPRESSION_ERROR/ENHANCE_YOUR_CALM and clears
//         out_pseudo/out_headers/out_arena on every error exit
//
//   encode_hpack_field
//     +-> NeverIndexed disables Huffman (eff_huffman = false)
//
//   g_hpack_slots (grow-only core::NestSlot<PooledHpackState>[>..], cap 4096)
//     +-> g_hpack_free (core::NestFreeState O(1) freelist & generation counter)
//
// Usage:
//   var dt = http2::new_dynamic_table(4096);
//   let err = http2::decode_hpack_to_map(dt, block, pseudo, headers);
// =========================================================================

// ---- hpack public constants ----------------------------------------------

const HPACK_MAX_ARENA_BYTES: u64 = 65536;

// ---- zero-allocation dynamic table (rfc 7541 section 4) ------------------

struct HpackHeaderField {
    name_off:    u32  = 0,
    name_len:    u16  = 0,
    val_off:     u32  = 0,
    val_len:     u16  = 0,
    meta_size:   u32  = 0, // name_len + val_len + 32
    generation:  u8   = 0,
    never_index: bool = false,
    hash_slot:   u8   = 0,
}

// RFC 7541 Section 2.3.2: Dynamic Table - O(1) direct-mapped encoder hash table with generation tracking.
struct HpackHashTable {
    slots:       u16[256] = [0; 256],
    generations: u8[256]  = [0; 256],
}

// Invariant(hpack-ring-fifo): entries is a 2048-slot ring indexed by (head + k) & 2047.
// In http2/hpack_internal.goose, hpack_arena_shift_left requires dst_off < src_off, which holds
// because compact_hpack_arena iterates strictly from oldest (head) to newest.
// Quirk(hpack-gen-wrap): next_hpack_generation in http2/hpack_internal.goose skips 0 and wraps
// 255 -> 1. A u8 generation can repeat after 255 inserts; hpack_hash_lookup guards against stale
// hits with entry_ref, dist < dt.count, !entry.never_index, and core::ct_eq_bytes.
struct DynamicTable {
    entries:                 HpackHeaderField[2048] = [HpackHeaderField { .. }; 2048],
    arena:                   u8[65536]              = [0; 65536],
    hash_table:              HpackHashTable         = HpackHashTable { .. },
    head:                    u64                    = 0, // Oldest entry index in ring
    count:                   u64                    = 0, // Current number of active entries
    arena_write_pos:         u32                    = 0, // Sequential write cursor in arena
    arena_head:              u32                    = 0, // Linearized boundary write start offset
    arena_tail:              u32                    = 0, // Linearized boundary oldest live byte offset
    next_generation:         u8                     = 1, // Monotonic non-zero generation counter
    used_bytes:              u64                    = 0, // Total protocol size (sum of meta_size)
    max_allowed_size:        u64                    = 4096, // From SETTINGS_HEADER_TABLE_SIZE
    current_max_size:        u64                    = 4096, // Set by HPACK size updates
    pending_size_update_req: bool                   = false,
    pending_min_table_size:  u64                    = 4096,
}

checkfree fn new_dynamic_table(max_allowed: u64 = 4096) -> DynamicTable {
    let clamped = min(max_allowed, HPACK_MAX_ARENA_BYTES);
    return DynamicTable {
        max_allowed_size:       clamped,
        current_max_size:       clamped,
        pending_min_table_size: clamped,
        ..
    };
}

// Evicts oldest entries from head until used_bytes <= target_size.
checkfree fn evict_until(dt: DynamicTable&, target_size: u64) {
    while dt.count > 0 && dt.used_bytes > target_size {
        h2_internal::evict_oldest_entry(dt);
    }
}

// Inserts a (name, val) pair into the dynamic table using the linearized boundary ring buffer
// and O(1) direct-mapped hash table without heap allocations or O(N) compaction copies.
// Quirk(hpack-arena-floor): arena_limit floors at 4096 B even when dt.max_allowed_size < 4096,
// while eviction uses dt.current_max_size. Entries exceeding current_max_size empty the table
// instead of failing (RFC 7541 Section 4.4).
// Invariant(hpack-ring-cap-evict): Evicts oldest entries while dt.count >= HPACK_MAX_RING_ENTRIES
// (2048); removing overwrites live ring slots when max_allowed_size permits > 2048 minimal
// entries.
checkfree fn insert_header(dt: DynamicTable&, name: const u8[:], val: const u8[:], never_index: bool = false) {
    let entry_weight = (name.len as u64) + (val.len as u64) + rfc::HPACK_ENTRY_OVERHEAD;

    // RFC 7541 Section 4.4: if entry exceeds current max size, table is emptied
    if entry_weight > dt.current_max_size {
        evict_until(dt, 0);
        return;
    }

    evict_until(dt, dt.current_max_size - entry_weight);

    let total_raw = ((name.len as u64) + (val.len as u64)) as u32;
    let arena_limit = min(HPACK_MAX_ARENA_BYTES as u32, max(4096, dt.max_allowed_size as u32));
    guard total_raw <= arena_limit else {
        evict_until(dt, 0);
        return;
    }

    if dt.arena_write_pos + total_raw > arena_limit {
        h2_internal::compact_hpack_arena(dt);
    }
    while dt.count > 0 && dt.arena_write_pos + total_raw > arena_limit {
        h2_internal::evict_oldest_entry(dt);
        h2_internal::compact_hpack_arena(dt);
    }
    guard dt.arena_write_pos + total_raw <= arena_limit else {
        evict_until(dt, 0);
        return;
    }
    while dt.count >= h2_internal::HPACK_MAX_RING_ENTRIES {
        h2_internal::evict_oldest_entry(dt);
    }

    let head_i = (dt.head & h2_internal::HPACK_RING_MASK) as i64;
    let insert_i = ((dt.head + dt.count) & h2_internal::HPACK_RING_MASK) as i64;
    guard head_i >= 0 && head_i < dt.entries.len && insert_i >= 0 && insert_i < dt.entries.len else { return; }
    let name_off, val_off = h2_internal::pack_header_into_arena(dt, name, val);
    let gen = h2_internal::next_hpack_generation(dt);
    let slot = h2_internal::compute_hpack_hash_slot(name, val);
    dt.entries[insert_i] = HpackHeaderField {
        name_off:    name_off,
        name_len:    name.len as u16,
        val_off:     val_off,
        val_len:     val.len as u16,
        meta_size:   entry_weight as u32,
        generation:  gen,
        never_index: never_index,
        hash_slot:   slot,
    };
    dt.count += 1;
    dt.used_bytes += entry_weight;
    dt.arena_tail = dt.entries[head_i].name_off;

    dt.hash_table.slots[slot] = (insert_i as u16) + 1;
    dt.hash_table.generations[slot] = gen;
}

// Fetches indexed header name and value slices directly without buffer copying.
// Invariant(hpack-index-bounds): Rejects index 0 (RFC 7541 Section 6.1), routes 1..61 to the
// static table, and bounds-checks n_off <= n_end <= arena.len and v_off <= v_end <= arena.len
// before slicing dynamic entries.
checkfree fn get_indexed_header_slices(dt: const DynamicTable&, idx: u64) -> const u8[:], const u8[:], bool {
    guard idx >= 1 else { return "", "", false; } // Index 0 is invalid (RFC 7541 Section 6.1)

    if idx <= rfc::HPACK_STATIC_TABLE_ENTRIES {
        let s, ok = h2_internal::get_hpack_static_field(idx);
        guard ok else { return "", "", false; }
        return s.name, s.val, true;
    }

    let entry, ok = h2_internal::lookup_dynamic_index(dt, idx);
    guard ok else { return "", "", false; }

    let n_off = entry.name_off as i64;
    let n_end = n_off + entry.name_len;
    let v_off = entry.val_off as i64;
    let v_end = v_off + entry.val_len;
    guard n_off >= 0 && n_off <= n_end && n_end <= dt.arena.len else { return "", "", false; }
    guard v_off >= 0 && v_off <= v_end && v_end <= dt.arena.len else { return "", "", false; }

    return dt.arena[n_off..n_end], dt.arena[v_off..v_end], true;
}

// Fetches an indexed header from Static Table (1..61) or Dynamic Table (>= 62).
// Buffers are cleared only if the entry is successfully resolved and fits both capacities.
fn get_indexed_header<B1, B2>(dt: const DynamicTable&, idx: u64, out_name: B1&, out_val: B2&) -> bool {
    let name_slice, val_slice, ok = get_indexed_header_slices(dt, idx);
    guard ok && name_slice.len <= out_name.cap && val_slice.len <= out_val.cap else {
        return false;
    }
    return out_name.try_set(name_slice) && out_val.try_set(val_slice);
}

// Updates dynamic table maximum size per HPACK instruction (001xxxxx).
checkfree fn update_dynamic_table_max_size(dt: DynamicTable&, new_max: u64) -> bool {
    guard new_max <= dt.max_allowed_size else { return false; }
    dt.current_max_size = new_max;
    evict_until(dt, new_max);
    return true;
}

// ---- full hpack block decoder & rfc 9113 header validator ----------------

struct PseudoHeaders {
    method:             u8[..16]   = [],
    scheme:             u8[..16]   = [],
    authority:          u8[..256]  = [],
    path:               u8[..8192] = [],
    protocol:           u8[..64]   = [],
    status:             i32        = 0,
    has_method:         bool       = false,
    has_scheme:         bool       = false,
    has_authority:      bool       = false,
    has_path:           bool       = false,
    has_protocol:       bool       = false,
    has_status:         bool       = false,
    has_regular_header: bool       = false,
    has_content_length: bool       = false,
    content_length_val: i64        = -1,
    is_trailer:         bool       = false,
    wireframe_size:     u32        = 0,
}

checkfree fn clear_pseudo_headers(p: PseudoHeaders&, keep_trailer_flag: bool = true) {
    let tr = if keep_trailer_flag { p.is_trailer } else { false };
    p.method.clear();
    p.scheme.clear();
    p.authority.clear();
    p.path.clear();
    p.protocol.clear();
    p.status = 0;
    p.has_method = false;
    p.has_scheme = false;
    p.has_authority = false;
    p.has_path = false;
    p.has_protocol = false;
    p.has_status = false;
    p.has_regular_header = false;
    p.has_content_length = false;
    p.content_length_val = -1;
    p.is_trailer = tr;
    p.wireframe_size = 0;
}

enum FieldOrigin {
    Wire,
    StaticName,
    StaticBoth,
}

// Validates RFC 9113 Section 8.2.1 header field syntax:
// 1. Name must be lowercase ASCII token without whitespace or uppercase.
// 2. Value must not contain NUL, CR, or LF, nor leading/trailing SP/HTAB.
fn validate_field_syntax(name: const u8[:], val: const u8[:]) -> bool {
    return h2_internal::validate_h2_field_name(name) && h2_internal::validate_h2_field_value(val);
}

// Decodes string literal from HPACK stream (with Huffman or raw octets).
//
// Example:
//   src = [0x05, 'c', 'u', 's', 't', 'm'], offset = 0, out: appends "custm"
//   returns: consumed_offset = 6, ok = true
// Defense(hpack-int-overflow): Guards offset, next_off, and str_len against 0x7FFFFFFFFFFFFFFF
// before casting u64 to i64, caps str_len at HPACK_MAX_HUFF_OUT_BYTES, and uses add_sat_i64.
fn decode_hpack_string<B>(src: const u8[:], offset: u64, out: B&) -> u64, bool {
    guard offset <= 0x7FFFFFFFFFFFFFFF else { return offset, false; }
    let off_i = offset as i64;
    guard off_i >= 0 && off_i < src.len else { return offset, false; }
    let is_huff = (src[off_i] & 0x80) != 0;
    let str_len, next_off, ok_len = rfc::hpack_decode_int(src, offset, 7);
    guard ok_len && str_len <= (rfc::HPACK_MAX_HUFF_OUT_BYTES as u64) else { return offset, false; }
    guard next_off <= 0x7FFFFFFFFFFFFFFF && str_len <= 0x7FFFFFFFFFFFFFFF else { return offset, false; }

    let n_start = next_off as i64;
    let n_len = str_len as i64;
    let n_end = core::add_sat_i64(n_start, n_len);
    guard n_start >= 0 && n_end >= n_start && n_end <= src.len else {
        return offset, false;
    }

    let raw_slice = src[n_start..n_end];
    if is_huff {
        let ok_huff = rfc::huff_decode_bytes(raw_slice, out);
        guard ok_huff else { return offset, false; }
    } else {
        guard out.try_append(raw_slice) else { return offset, false; }
    }

    return next_off + str_len, true;
}

fn is_valid_scheme(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    guard core::is_ascii_alpha(val[0]) else { return false; }
    for b in val[1..] {
        let ok = core::is_ascii_alpha(b) || core::is_ascii_digit(b)
            || b == '+' || b == '-' || b == '.';
        guard ok else { return false; }
    }
    return true;
}

checkfree fn is_valid_authority(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    for b in val {
        guard !h2_internal::is_forbidden_authority_byte(b) else { return false; }
    }
    return true;
}

checkfree fn is_valid_path(val: const u8[:]) -> bool {
    let n = val.len;
    guard n > 0 else { return false; }
    if val == "*" { return true; }
    guard val[0] == '/' else { return false; }
    var i: i64 = 0;
    while i < n {
        let b = val[i];
        guard !h2_internal::is_forbidden_path_byte(b) else { return false; }
        if b == '%' {
            guard i + 2 < n
                && core::is_ascii_hexdigit(val[i + 1])
                && core::is_ascii_hexdigit(val[i + 2]) else {
                return false;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    return true;
}

fn validate_and_record_pseudo_header(
    pseudo:               PseudoHeaders&,
    name:                 const u8[:],
    val:                  const u8[:],
    validate_http2_rules: bool,
) -> u32 {
    if validate_http2_rules {
        guard !pseudo.is_trailer && !pseudo.has_regular_header else {
            return rfc::H2_ERR_PROTOCOL_ERROR;
        }
    }

    if name == ":status" {
        if validate_http2_rules {
            guard !pseudo.has_status else { return rfc::H2_ERR_PROTOCOL_ERROR; }
            let code, err = h2_internal::validate_pseudo_status_code(pseudo, val);
            guard err == rfc::H2_ERR_NO_ERROR else { return err; }
            pseudo.status = code;
        } else {
            let parsed, ok_p = val.parse_u32_dec();
            if ok_p { pseudo.status = parsed as i32; }
        }
        pseudo.has_status = true;
        return rfc::H2_ERR_NO_ERROR;
    }

    if name == ":method" {
        if validate_http2_rules {
            guard !pseudo.has_method && !pseudo.has_status && h2_internal::is_valid_h2_token(val) else {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
            if val != "OPTIONS" && pseudo.has_path && pseudo.path[..] == "*" {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
        }
        guard pseudo.method.try_set(val) else { return rfc::H2_ERR_PROTOCOL_ERROR; }
        pseudo.has_method = true;
        return rfc::H2_ERR_NO_ERROR;
    }

    if name == ":scheme" {
        if validate_http2_rules {
            guard !pseudo.has_scheme && !pseudo.has_status && is_valid_scheme(val) else {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
        }
        guard pseudo.scheme.try_set(val) else { return rfc::H2_ERR_PROTOCOL_ERROR; }
        pseudo.has_scheme = true;
        return rfc::H2_ERR_NO_ERROR;
    }

    if name == ":authority" {
        if validate_http2_rules {
            guard !pseudo.has_authority && !pseudo.has_status && is_valid_authority(val) else {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
        }
        guard pseudo.authority.try_set(val) else { return rfc::H2_ERR_PROTOCOL_ERROR; }
        pseudo.has_authority = true;
        return rfc::H2_ERR_NO_ERROR;
    }

    if name == ":path" {
        if validate_http2_rules {
            guard !pseudo.has_path && !pseudo.has_status else {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
            let err = h2_internal::validate_pseudo_path(val, pseudo);
            guard err == rfc::H2_ERR_NO_ERROR else { return err; }
        }
        guard pseudo.path.try_set(val) else { return rfc::H2_ERR_PROTOCOL_ERROR; }
        pseudo.has_path = true;
        return rfc::H2_ERR_NO_ERROR;
    }

    if name == ":protocol" {
        if validate_http2_rules {
            guard !pseudo.has_protocol && !pseudo.has_status && h2_internal::is_valid_h2_token(val) else {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
        }
        guard pseudo.protocol.try_set(val) else { return rfc::H2_ERR_PROTOCOL_ERROR; }
        pseudo.has_protocol = true;
        return rfc::H2_ERR_NO_ERROR;
    }

    return if validate_http2_rules { rfc::H2_ERR_PROTOCOL_ERROR } else { rfc::H2_ERR_NO_ERROR };
}

fn validate_regular_field_rules(
    out_pseudo:           PseudoHeaders&,
    out_headers:          const http::HeaderMap&,
    out_arena:            const http::OverflowArena&,
    spill_mode:           h2_internal::HpackSpillMode,
    name:                 const u8[:],
    val:                  const u8[:],
    validate_http2_rules: bool,
) -> u32 {
    if !validate_http2_rules {
        out_pseudo.has_regular_header = true;
        return rfc::H2_ERR_NO_ERROR;
    }
    let spill_entries = if spill_mode == h2_internal::HpackSpillMode.AllowSpill {
        out_arena.spill_entries[..]
    } else {
        out_headers.entries[..0]
    };
    let spill_raw = if spill_mode == h2_internal::HpackSpillMode.AllowSpill {
        out_arena.spill_raw[..]
    } else {
        ""
    };
    return h2_internal::validate_regular_header_slices(
        out_pseudo, out_headers, spill_entries, spill_raw, name, val,
    );
}

fn append_regular_entry_impl(
    out_headers: http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    spill_mode:  h2_internal::HpackSpillMode,
    name:        const u8[:],
    val:         const u8[:],
    extra_flags: u8,
) -> bool {
    if spill_mode == h2_internal::HpackSpillMode.AllowSpill {
        return http::append_validated_header_spill(out_headers, out_arena, name, val, extra_flags);
    }
    guard http::append_validated_header(out_headers, name, val) else { return false; }
    if extra_flags != 0 && out_headers.entries.len > 0 {
        let last_idx = core::sub_sat_i64(out_headers.entries.len, 1);
        guard last_idx >= 0 && last_idx < out_headers.entries.len else { return false; }
        out_headers.entries[last_idx].flags |= extra_flags;
    }
    return true;
}

// Defense(hpack-cookie-zeroize): Rolls back has_regular_header, has_content_length, and
// content_length_val on error. Duplicate cookie fields join via join_existing_cookie_impl, which
// propagates HEADER_FLAG_SENSITIVE and wipes cookie_buf via secure_zeroize_slice (unindexed
// literal decoding also wipes val_buf).
fn record_validated_regular_field<C>(
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            http::OverflowArena&,
    spill_mode:           h2_internal::HpackSpillMode,
    cookie_buf:           C&,
    name:                 const u8[:],
    val:                  const u8[:],
    max_header_list_size: u32,
    validate_http2_rules: bool,
    extra_flags:          u8 = 0,
) -> u32 {
    let saved_has_reg = out_pseudo.has_regular_header;
    let saved_has_cl = out_pseudo.has_content_length;
    let saved_cl_val = out_pseudo.content_length_val;
    var committed = false;
    defer if !committed {
        out_pseudo.has_regular_header = saved_has_reg;
        out_pseudo.has_content_length = saved_has_cl;
        out_pseudo.content_length_val = saved_cl_val;
    };

    let v_reg = validate_regular_field_rules(
        out_pseudo, out_headers, out_arena, spill_mode, name, val, validate_http2_rules,
    );
    guard v_reg == rfc::H2_ERR_NO_ERROR else { return v_reg; }

    let is_cookie = if validate_http2_rules { name == "cookie" } else { name.eq_ascii_fold("cookie") };
    if is_cookie {
        let join_st = h2_internal::join_existing_cookie_impl(
            out_headers, out_arena, spill_mode, cookie_buf, name, val, max_header_list_size, extra_flags,
        );
        if join_st == h2_internal::CookieJoinStatus.Overflow {
            return rfc::H2_ERR_ENHANCE_YOUR_CALM;
        }
        if join_st == h2_internal::CookieJoinStatus.Joined {
            committed = true;
            return rfc::H2_ERR_NO_ERROR;
        }
    }

    guard append_regular_entry_impl(out_headers, out_arena, spill_mode, name, val, extra_flags) else {
        return rfc::H2_ERR_ENHANCE_YOUR_CALM;
    }
    committed = true;
    return rfc::H2_ERR_NO_ERROR;
}

// Invariant(hpack-connect-pseudo): Rejects :path and :scheme on standard CONNECT requests
// (!has_protocol), allowing them only on RFC 8441 extended CONNECT when :protocol is present.
fn validate_header_ordering_impl<C>(
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            http::OverflowArena&,
    spill_mode:           h2_internal::HpackSpillMode,
    cookie_buf:           C&,
    name:                 const u8[:],
    val:                  const u8[:],
    max_header_list_size: u32,
    validate_http2_rules: bool,
    origin:               FieldOrigin,
    extra_flags:          u8 = 0,
) -> u32 {
    if validate_http2_rules {
        guard h2_internal::validate_h2_field_by_origin(name, val, origin) else {
            return rfc::H2_ERR_PROTOCOL_ERROR;
        }
    } else {
        guard name.len > 0 else { return rfc::H2_ERR_PROTOCOL_ERROR; }
    }
    guard name.len > 0 else { return rfc::H2_ERR_PROTOCOL_ERROR; }

    if name[0] == ':' {
        if validate_http2_rules && (name == ":path" || name == ":scheme") &&
           out_pseudo.has_method && out_pseudo.method[..] == "CONNECT" && !out_pseudo.has_protocol {
            return rfc::H2_ERR_PROTOCOL_ERROR;
        }
        return validate_and_record_pseudo_header(out_pseudo, name, val, validate_http2_rules);
    }

    return record_validated_regular_field(
        out_pseudo,
        out_headers,
        out_arena,
        spill_mode,
        cookie_buf,
        name,
        val,
        max_header_list_size,
        validate_http2_rules,
        extra_flags,
    );
}

// Validates and records a single decoded HPACK field into `out_pseudo` and `out_headers`.
fn validate_header_ordering_and_rules(
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    name:                 const u8[:],
    val:                  const u8[:],
    validate_http2_rules: bool        = true,
    origin:               FieldOrigin = FieldOrigin.Wire,
) -> u32 {
    var unused_arena = http::OverflowArena { .. };
    var ck: u8[..8192] = [];
    return validate_header_ordering_impl(
        out_pseudo,
        out_headers,
        unused_arena,
        h2_internal::HpackSpillMode.StackOnly,
        ck,
        name,
        val,
        8192,
        validate_http2_rules,
        origin,
    );
}

// Decodes an HPACK literal header field with given prefix bits into bounded or resizable name/value buffers.
//
// Example:
//   src = [0x00, 0x04, 'n', 'a', 'm', 'e', 0x03, 'v', 'a', 'l'], offset = 0, prefix_bits = 4
//   returns: val_next_off = 10, error_code = ERR_NO_ERROR
// Invariant(hpack-literal-rollback): Restores name_buf and val_buf to name_mark/val_mark on error
// and caps val_buf.len <= 65536. Static-name indices 1..61 return a static-table slice directly
// without copying into name_buf.
fn decode_literal_field_slices<N, B>(
    dt:          const DynamicTable&,
    src:         const u8[:],
    offset:      u64,
    prefix_bits: u8,
    name_buf:    N&,
    val_buf:     B&,
) -> u64, const u8[:], FieldOrigin, u32 {
    let name_mark = name_buf.len;
    let val_mark = val_buf.len;
    let name_idx, init_off, ok_idx = rfc::hpack_decode_int(src, offset, prefix_bits);
    guard ok_idx else { return offset, "", FieldOrigin.Wire, rfc::H2_ERR_COMPRESSION_ERROR; }
    var mut_off = init_off;

    if name_idx == 0 {
        let next_name_off, ok_name = decode_hpack_string(src, mut_off, name_buf);
        guard ok_name else {
            name_buf.resize(name_mark);
            return offset, "", FieldOrigin.Wire, rfc::H2_ERR_COMPRESSION_ERROR;
        }
        mut_off = next_name_off;
    } else if name_idx > 61 {
        let name_slice, ok_n = h2_internal::get_indexed_header_name_slice(dt, name_idx);
        guard ok_n && name_buf.try_set(name_slice) else {
            name_buf.resize(name_mark);
            return offset, "", FieldOrigin.Wire, rfc::H2_ERR_COMPRESSION_ERROR;
        }
    }

    let val_next_off, ok_val = decode_hpack_string(src, mut_off, val_buf);
    guard ok_val && val_buf.len <= 65536 else {
        name_buf.resize(name_mark);
        val_buf.resize(val_mark);
        return offset, "", FieldOrigin.Wire, rfc::H2_ERR_COMPRESSION_ERROR;
    }
    guard name_idx >= 1 && name_idx <= 61 else {
        return val_next_off, name_buf[..], FieldOrigin.Wire, rfc::H2_ERR_NO_ERROR;
    }
    let st_idx = name_idx as i64;
    guard st_idx >= 1 && st_idx < h2_internal::HPACK_STATIC_TABLE.len else {
        return val_next_off, name_buf[..], FieldOrigin.Wire, rfc::H2_ERR_NO_ERROR;
    }
    return val_next_off, h2_internal::HPACK_STATIC_TABLE[st_idx].name, FieldOrigin.StaticName, rfc::H2_ERR_NO_ERROR;
}

// Decodes a single HPACK field representation step directly into `out_pseudo` and `out_headers`.
//
// Example:
//   src = [0x82], offset = 0, dt = DynamicTable { .. }
//   returns: next_offset = 1, error_code = ERR_NO_ERROR, out_pseudo.method = "GET"
fn decode_hpack_field_step_to_map(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    offset:               u64,
    updates_allowed:      bool&,
    update_count:         u32&,
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    max_header_list_size: u32,
    validate_http2_rules: bool,
) -> u64, u32 {
    var name_buf: u8[..4096] = [];
    var val_buf:  u8[..8192] = [];
    return h2_internal::decode_hpack_field_step_with_scratch(
        dt,
        src,
        offset,
        updates_allowed,
        update_count,
        out_pseudo,
        out_headers,
        max_header_list_size,
        validate_http2_rules,
        name_buf,
        val_buf,
    );
}

// RFC 9113 Section 8.3.1 & 8.3.2: Verify mandatory pseudo-headers in non-trailer header blocks
// Invariant(hpack-mandatory-pseudo): Enforces disjoint request/response pseudos, requires
// host:port :authority with no :scheme/:path for standard CONNECT, requires :scheme/:path/
// :authority for extended CONNECT, and restricts :path == "*" to OPTIONS.
fn validate_mandatory_pseudo_headers(pseudo: const PseudoHeaders&) -> u32 {
    if pseudo.has_status {
        guard !pseudo.has_method && !pseudo.has_scheme && !pseudo.has_path
              && !pseudo.has_authority && !pseudo.has_protocol else {
            return rfc::H2_ERR_PROTOCOL_ERROR;
        }
        return rfc::H2_ERR_NO_ERROR;
    }
    if pseudo.has_method {
        let is_connect = (pseudo.method[..] == "CONNECT");
        if is_connect && !pseudo.has_protocol {
            guard pseudo.has_authority && h2_internal::is_valid_connect_authority(pseudo.authority[..]) else {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
            guard !pseudo.has_scheme && !pseudo.has_path else { return rfc::H2_ERR_PROTOCOL_ERROR; }
        } else if is_connect && pseudo.has_protocol {
            guard pseudo.has_scheme && pseudo.has_path && pseudo.has_authority else {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
        } else {
            guard !pseudo.has_protocol else { return rfc::H2_ERR_PROTOCOL_ERROR; }
            guard pseudo.has_scheme && pseudo.has_path else { return rfc::H2_ERR_PROTOCOL_ERROR; }
        }
        if pseudo.has_path && pseudo.path[..] == "*" {
            guard pseudo.method[..] == "OPTIONS" else { return rfc::H2_ERR_PROTOCOL_ERROR; }
        }
        return rfc::H2_ERR_NO_ERROR;
    }
    return rfc::H2_ERR_PROTOCOL_ERROR;
}

struct HpackLoopState {
    offset:          i64  = 0,
    updates_allowed: bool = true,
    update_count:    u32  = 0,
    first_err:       u32  = 0,
}

// Continues decoding from the first HPACK instruction that may mutate `dt` (`01xxxxxx` or
// `001xxxxx`), snapshotting `dt` only on that path so static/unindexed blocks stay zero-copy.
// Restores `dt = saved_dt` on COMPRESSION_ERROR / ENHANCE_YOUR_CALM; keeps `dt` synchronized on
// stream-level errors (e.g. PROTOCOL_ERROR) per Section 4.3 of RFC 9113.
//
// Example:
//   src = [0x40, 0x03, 'f', 'o', 'o', 0x81] (truncated/invalid Huffman)
//   returns: H2_ERR_COMPRESSION_ERROR, with `dt` restored to its pre-block state
fn decode_hpack_loop_with_rollback<N, B, C>(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    st:                   HpackLoopState&,
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            http::OverflowArena&,
    spill_mode:           h2_internal::HpackSpillMode,
    name_buf:             N&,
    val_buf:              B&,
    cookie_buf:           C&,
    max_header_list_size: u32,
    validate_http2_rules: bool,
) -> u32 {
    let saved_dt = dt;
    let src_len = src.len;
    while st.offset < src_len {
        let step = h2_internal::HpackStepOpts {
            src:                  src,
            offset:               st.offset as u64,
            first_byte:           0,
            spill_mode:           spill_mode,
            max_header_list_size: max_header_list_size,
            validate_http2_rules: validate_http2_rules,
        };
        let next_off, err = h2_internal::decode_hpack_field_step_impl(
            dt, step, st.updates_allowed, st.update_count, out_pseudo, out_headers, out_arena,
            name_buf, val_buf, cookie_buf,
        );
        if err == rfc::H2_ERR_COMPRESSION_ERROR || err == rfc::H2_ERR_ENHANCE_YOUR_CALM {
            dt = saved_dt;
            return err;
        }
        if err != rfc::H2_ERR_NO_ERROR && st.first_err == rfc::H2_ERR_NO_ERROR {
            st.first_err = err;
        }
        st.offset = next_off as i64;
    }
    guard !dt.pending_size_update_req && dt.current_max_size <= dt.max_allowed_size else {
        dt = saved_dt;
        return rfc::H2_ERR_COMPRESSION_ERROR;
    }
    return st.first_err;
}

// Decodes a complete HPACK block into `out_pseudo`, `out_headers`, and optional `out_arena`.
//
// Example:
//   src = [0x82, 0x86, 0x84], spill_mode = AllowSpill
//   returns: H2_ERR_NO_ERROR
// Invariant(hpack-size-update-gate): decode_hpack_table_size_update permits at most 16 size
// updates at block start. Non-compression/non-calm errors latch in first_err so dt updates keep
// decoding, and pending shrunk table acks are checked before returning.
fn decode_hpack_to_map_loop<N, B, C>(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            http::OverflowArena&,
    spill_mode:           h2_internal::HpackSpillMode,
    name_buf:             N&,
    val_buf:              B&,
    cookie_buf:           C&,
    max_header_list_size: u32,
    validate_http2_rules: bool,
) -> u32 {
    var st = HpackLoopState { .. };
    let src_len = src.len;

    while st.offset < src_len {
        let off = st.offset;
        guard off >= 0 && off < src.len else {
            return rfc::H2_ERR_COMPRESSION_ERROR;
        }
        let b = src[off];
        if (b & 0xC0) == 0x40 || (b & 0xE0) == 0x20 {
            return decode_hpack_loop_with_rollback(
                dt, src, st, out_pseudo, out_headers, out_arena, spill_mode,
                name_buf, val_buf, cookie_buf, max_header_list_size, validate_http2_rules,
            );
        }
        let step = h2_internal::HpackStepOpts {
            src:                  src,
            offset:               st.offset as u64,
            first_byte:           0,
            spill_mode:           spill_mode,
            max_header_list_size: max_header_list_size,
            validate_http2_rules: validate_http2_rules,
        };
        let next_off, err = h2_internal::decode_hpack_field_step_impl(
            dt, step, st.updates_allowed, st.update_count, out_pseudo, out_headers, out_arena,
            name_buf, val_buf, cookie_buf,
        );
        if err == rfc::H2_ERR_COMPRESSION_ERROR || err == rfc::H2_ERR_ENHANCE_YOUR_CALM {
            return err;
        }
        if err != rfc::H2_ERR_NO_ERROR && st.first_err == rfc::H2_ERR_NO_ERROR {
            st.first_err = err;
        }
        st.offset = next_off as i64;
    }

    guard !dt.pending_size_update_req && dt.current_max_size <= dt.max_allowed_size else {
        return rfc::H2_ERR_COMPRESSION_ERROR;
    }
    return st.first_err;
}

// Decodes and validates a complete HPACK block into `out_pseudo`, `out_headers`, and optional `out_arena`.
//
// Example:
//   src = [0x82, 0x86, 0x84], out_pseudo = PseudoHeaders { .. }, out_headers = http::HeaderMap { .. }
//   returns: error_code = ERR_NO_ERROR, out_pseudo.method = "GET"
// Invariant(hpack-dt-error-rollback): Lazily snapshots dt on the first mutating instruction
// (`01xxxxxx` or `001xxxxx`) and restores it on COMPRESSION_ERROR / ENHANCE_YOUR_CALM so
// half-decoded mutations never leak, while static/unindexed blocks stay zero-copy. Stream-level
// errors (e.g. PROTOCOL_ERROR on an otherwise decodable block) keep dt synchronized per
// Section 4.3 of RFC 9113 so subsequent streams on the same connection stay in sync.
fn decode_hpack_to_map_impl<N, B, C>(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            http::OverflowArena&,
    spill_mode:           h2_internal::HpackSpillMode,
    name_buf:             N&,
    val_buf:              B&,
    cookie_buf:           C&,
    max_header_list_size: u32,
    validate_http2_rules: bool,
) -> u32 {
    var committed = false;
    clear_pseudo_headers(out_pseudo, true);
    out_headers.clear();
    if spill_mode == h2_internal::HpackSpillMode.AllowSpill {
        http::reset_overflow_arena(out_arena);
    }
    name_buf.clear();
    val_buf.clear();
    defer if !committed {
        clear_pseudo_headers(out_pseudo, true);
        out_headers.clear();
        if spill_mode == h2_internal::HpackSpillMode.AllowSpill {
            http::reset_overflow_arena(out_arena);
        }
    };

    let err = decode_hpack_to_map_loop(
        dt, src, out_pseudo, out_headers, out_arena, spill_mode,
        name_buf, val_buf, cookie_buf, max_header_list_size, validate_http2_rules,
    );
    guard err == rfc::H2_ERR_NO_ERROR else { return err; }

    if validate_http2_rules && !out_pseudo.is_trailer {
        let v_err = validate_mandatory_pseudo_headers(out_pseudo);
        guard v_err == rfc::H2_ERR_NO_ERROR else { return v_err; }
    }

    committed = true;
    return rfc::H2_ERR_NO_ERROR;
}

// Decodes a complete HPACK header block directly into `out_pseudo` and `out_headers` (RFC 7541, RFC 9113 §8.2).
// Enforces RFC 9113 pseudo-header ordering, duplicate content-length checks (CVE-2026-78660),
// iterative dynamic table size updates only at the start of the block, and `max_header_list_size`.
//
// Example:
//   src = [0x82, 0x86, 0x84], out_pseudo = PseudoHeaders { .. }, out_headers = http::HeaderMap { .. }
//   returns: error_code = ERR_NO_ERROR, out_pseudo.method = "GET"
fn decode_hpack_to_map_with_scratch<N, B>(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    name_buf:             N&,
    val_buf:              B&,
    max_header_list_size: u32  = 8192,
    validate_http2_rules: bool = true,
) -> u32 {
    var unused_arena = http::OverflowArena { .. };
    var ck: u8[..8192] = [];
    return decode_hpack_to_map_impl(
        dt,
        src,
        out_pseudo,
        out_headers,
        unused_arena,
        h2_internal::HpackSpillMode.StackOnly,
        name_buf,
        val_buf,
        ck,
        max_header_list_size,
        validate_http2_rules,
    );
}

// Decodes a complete HPACK header block into `out_pseudo` and `out_headers` using stack scratch buffers.
//
// Example:
//   src = [0x82, 0x86, 0x84], out_pseudo = PseudoHeaders { .. }, out_headers = http::HeaderMap { .. }
//   returns: error_code = ERR_NO_ERROR, out_pseudo.method = "GET"
// Defense(h2-cl-path-and-txn): Rejects >19-digit Content-Length, empty/absolute :path (RFC 9113
// Section 8.3.1), and rolls back partial headers on decode error.
fn decode_hpack_to_map(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    max_header_list_size: u32  = 8192,
    validate_http2_rules: bool = true,
) -> u32 {
    var name_buf: u8[..4096] = [];
    var val_buf:  u8[..8192] = [];
    return decode_hpack_to_map_with_scratch(
        dt,
        src,
        out_pseudo,
        out_headers,
        name_buf,
        val_buf,
        max_header_list_size,
        validate_http2_rules,
    );
}

// Decodes an HPACK header block up to `max_header_list_size` (<= 65535) bytes into `out_headers` + `out_arena`.
//
// Example:
//   src = [0x82, 0x86, 0x84], out_pseudo = PseudoHeaders { .. }, out_arena = OverflowArena { .. }
//   returns: error_code = ERR_NO_ERROR, oversized values and > 128 entries spill into out_arena
fn decode_hpack_to_map_spill(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            http::OverflowArena&,
    max_header_list_size: u32  = 65535,
    validate_http2_rules: bool = true,
) -> u32 {
    var name_buf: u8[>..] = [];
    var val_buf:  u8[>..] = [];
    var ck_buf:   u8[>..] = [];
    return decode_hpack_to_map_impl(
        dt,
        src,
        out_pseudo,
        out_headers,
        out_arena,
        h2_internal::HpackSpillMode.AllowSpill,
        name_buf,
        val_buf,
        ck_buf,
        min(max_header_list_size, http::MAX_OVERFLOW_RAW_BYTES as u32),
        validate_http2_rules,
    );
}

enum HpackIndexing {
    Incremental,
    None,
    NeverIndexed,
}

// Encodes a single HTTP/2 header field into out with optional Huffman and dynamic indexing.
// Defense(hpack-never-index-huff): Disables Huffman encoding (eff_huffman = false) whenever
// indexing is NeverIndexed and rolls back out to start_len on failure.
fn encode_hpack_field<B>(
    dt:          DynamicTable&,
    out:         B&,
    name:        const u8[:],
    val:         const u8[:],
    indexing:    HpackIndexing = HpackIndexing.Incremental,
    use_huffman: bool          = true,
) -> bool {
    let start_len = out.len;
    var committed = false;
    defer if !committed { out.resize(start_len); };
    let is_never = (indexing == HpackIndexing.NeverIndexed);
    let is_inc = (indexing == HpackIndexing.Incremental);
    let eff_huffman = use_huffman && !is_never;

    var s_idx = 0 as u64;
    var d_match_idx = 0 as u64;
    if !is_never {
        // 1. Check for exact match in static table
        let found_s, exact_s = h2_internal::find_hpack_static_field(name, val);
        s_idx = found_s;
        if s_idx > 0 && exact_s {
            guard rfc::hpack_encode_int(out, s_idx, 7, 0x80) else { return false; }
            committed = true;
            return true;
        }

        // 2. Check for O(1) direct-mapped hash hit in dynamic table
        let fast_idx, fast_ok = h2_internal::hpack_hash_lookup(dt, name, val);
        if fast_ok && fast_idx >= 62 {
            guard rfc::hpack_encode_int(out, fast_idx as u64, 7, 0x80) else { return false; }
            committed = true;
            return true;
        }

        // 3. Fallback scan for name-only match or collision resolution in dynamic table
        let dyn_idx, d_exact = h2_internal::find_hpack_dynamic_field(dt, name, val);
        d_match_idx = dyn_idx;
        if d_exact {
            guard rfc::hpack_encode_int(out, d_match_idx, 7, 0x80) else { return false; }
            committed = true;
            return true;
        }
    } else {
        let found_s, _ = h2_internal::find_hpack_static_field(name, val);
        s_idx = found_s;
    }

    let prefix_mask: u8 = if is_inc { 0x40 } else if is_never { 0x10 } else { 0x00 };
    let prefix_bits: u8 = if is_inc { 6 } else { 4 };

    let name_ref_idx = if s_idx > 0 { s_idx } else { d_match_idx };
    if name_ref_idx > 0 {
        guard rfc::hpack_encode_int(out, name_ref_idx, prefix_bits, prefix_mask) else { return false; }
    } else {
        guard rfc::hpack_encode_int(out, 0, prefix_bits, prefix_mask) &&
              rfc::encode_hpack_string_literal(out, name, eff_huffman) else {
            return false;
        }
    }

    guard rfc::encode_hpack_string_literal(out, val, eff_huffman) else { return false; }

    if is_inc {
        insert_header(dt, name, val, false);
    }
    committed = true;
    return true;
}

// Selects the HPACK indexing representation for a header field (RFC 7541 §7.1).
// Protects sensitive credentials with NeverIndexed and omits volatile or oversized entries from the dynamic table.
// Defense(hpack-sensitive-policy): Classifies authorization, proxy-authorization, cookie, and
// set-cookie as NeverIndexed (RFC 7541 Section 7.1.3), and marks volatile headers or entries
// above 3/4 of max_table_size as None.
fn select_hpack_indexing(name: const u8[:], val: const u8[:], max_table_size: i64) -> HpackIndexing {
    if name.eq_ascii_fold("authorization") || name.eq_ascii_fold("proxy-authorization") ||
       name.eq_ascii_fold("cookie") || name.eq_ascii_fold("set-cookie") {
        return HpackIndexing.NeverIndexed;
    }
    let entry_size = core::add_sat_i64(core::add_sat_i64(name.len, val.len), 32);
    let q_size = max(0, max_table_size) >> 2;
    let threshold = core::add_sat_i64(core::add_sat_i64(q_size, q_size), q_size);
    if h2_internal::is_hpack_volatile_header(name) || entry_size > threshold {
        return HpackIndexing.None;
    }
    return HpackIndexing.Incremental;
}

// ---- pooled HPACK dynamic table slots (owned by wing_http2) ----------------

struct PooledHpackState {
    enc: DynamicTable = new_dynamic_table(4096),
    dec: DynamicTable = new_dynamic_table(4096),
}

// Invariant(hpack-pool-lifetime): g_hpack_slots is grow-only up to MAX_POOLED_HPACK_SLOTS (4096)
// so DynamicTable& references returned by hpack_enc_slot and hpack_dec_slot remain valid across
// pushes. client/session/h1_h2_internal.goose caps its sidecar tables at 64 slots.
const MAX_POOLED_HPACK_SLOTS: i64 = 4096;

var g_hpack_slots: core::NestSlot<PooledHpackState>[>..] = [];
var g_hpack_free = core::NestFreeState { .. };

fn unlink_hpack_free_slot(target: i32) {
    var prev: i32 = core::NEST_INVALID_IDX;
    var cur = g_hpack_free.free_head;
    for _ in g_hpack_slots.len {
        guard cur >= 0 && cur < g_hpack_slots.len else { return; }
        let nxt = g_hpack_slots[cur].next_idx;
        if cur == target {
            if prev >= 0 && prev < g_hpack_slots.len {
                g_hpack_slots[prev].next_idx = nxt;
            } else {
                g_hpack_free.free_head = nxt;
            }
            g_hpack_slots[cur].next_idx = core::NEST_INVALID_IDX;
            return;
        }
        prev = cur;
        cur = nxt;
    }
}

fn grow_hpack_slots_to(idx: i64) {
    while g_hpack_slots.len <= idx {
        let new_i = g_hpack_slots.len;
        g_hpack_slots.push(core::NestSlot<PooledHpackState> { .. });
        if new_i < idx && new_i >= g_hpack_free.hw_mark {
            g_hpack_slots[new_i].next_idx = g_hpack_free.free_head;
            g_hpack_free.free_head = new_i as! i32;
        }
    }
    if idx >= g_hpack_free.hw_mark {
        g_hpack_free.hw_mark = (idx + 1) as! i32;
    }
}

// Invariant(hpack-nest-pool): Uses core::NestSlot + core::NestFreeState without a global busy
// latch; direct-index callers (reset_hpack_slot) unlink/arm skipped slots so alloc_hpack_slot
// stays O(1) and never aliases a live slot.
fn ensure_and_get_hpack_slot(slot_idx: i32) -> PooledHpackState& {
    assert(slot_idx >= 0 && slot_idx < MAX_POOLED_HPACK_SLOTS);
    let idx = slot_idx as i64;
    if idx >= g_hpack_slots.len {
        grow_hpack_slots_to(idx);
    }
    guard idx >= 0 && idx < g_hpack_slots.len else {
        abort("hpack slot allocation failed");
    }
    let ns .= g_hpack_slots[idx];
    if ns.molt.phase == core::MoltPhase.Free {
        if idx < g_hpack_free.hw_mark {
            unlink_hpack_free_slot(slot_idx);
        } else {
            g_hpack_free.hw_mark = (idx + 1) as! i32;
        }
        let _, ok = core::molt_arm(ns.molt);
        assert(ok);
        let gen = if g_hpack_free.next_gen == 0 { 1 } else { g_hpack_free.next_gen };
        ns.molt.generation = gen;
        g_hpack_free.next_gen = core::molt_next_gen(gen);
        ns.next_idx = core::NEST_INVALID_IDX;
        g_hpack_free.live_count += 1;
    }
    return ns.value;
}

// Allocates a pooled HPACK dynamic table slot in O(1) with non-aliasing index bounds.
fn alloc_hpack_slot() -> i32, bool {
    let h, ok = core::nest_arena_acquire(
        g_hpack_slots, g_hpack_free, MAX_POOLED_HPACK_SLOTS as i32, PooledHpackState { .. },
    );
    guard ok else { return -1, false; }
    return h.slot_idx as i32, true;
}

// Releases a pooled HPACK slot allocated via `alloc_hpack_slot` in O(1) (idempotent).
fn free_hpack_slot(slot_idx: i32) {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_hpack_slots.len else { return; }
    let ns .= g_hpack_slots[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    guard core::nest_release(g_hpack_slots[..], g_hpack_free, h) else { return; }
    if g_hpack_free.live_count == 0 {
        let _ = hpack_pool_trim();
    }
}

// Reclaims pooled HPACK arena backing storage when no slots remain live while preserving `next_gen`.
fn hpack_pool_trim() -> bool {
    guard g_hpack_free.live_count == 0 else { return false; }
    return core::nest_arena_trim(g_hpack_slots, g_hpack_free) > 0;
}

fn reset_hpack_slot(slot_idx: i32) {
    guard slot_idx >= 0 && slot_idx < MAX_POOLED_HPACK_SLOTS else { return; }
    let slot .= ensure_and_get_hpack_slot(slot_idx);
    slot.enc = new_dynamic_table(4096);
    slot.dec = new_dynamic_table(4096);
}

fn hpack_enc_slot(slot_idx: i32) -> DynamicTable& {
    let slot .= ensure_and_get_hpack_slot(slot_idx);
    return slot.enc;
}

fn hpack_dec_slot(slot_idx: i32) -> DynamicTable& {
    let slot .= ensure_and_get_hpack_slot(slot_idx);
    return slot.dec;
}

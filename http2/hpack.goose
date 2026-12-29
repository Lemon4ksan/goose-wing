// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP/2 HPACK Header Compression and 256-State Huffman FSM (RFC 7541, RFC 9113 Section 8.2).
// Implements 16 KiB L1-cache Huffman decoding FSM, zero-allocation ring-buffer dynamic table,
// integer shift overflow protection (Trail of Bits FIND-401), and RFC 9113 header field validation.
namespace wing_http2;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core.io.nest;
import core.io.molt;
import core.crypto.ct;
import core.ufcs_base;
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
    name_slot:   u8   = 0,
}

// RFC 7541 Section 2.3.2: Dynamic Table - O(1) direct-mapped encoder hash table with generation
// tracking and exact per-bucket live counters (`slot_counts`, `name_counts`) proving empty/unique
// buckets in O(1) so encoders skip O(N) dynamic table scans on misses.
struct HpackHashTable {
    slots:       u16[256] = [0; 256],
    generations: u8[256]  = [0; 256],
    slot_counts: u16[256] = [0; 256],
    name_counts: u16[256] = [0; 256],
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
    safe_reg_bits:           u64[32]                = [0; 32], // 1 bit per ring slot: RFC 9113 safe regular hdr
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

// Resets `dt` in place in O(live_entries) without zeroing the 115 KiB entries/arena backing.
checkfree fn reset_dynamic_table_inplace(dt: DynamicTable&, max_allowed: u64 = 4096) {
    evict_until(dt, 0);
    let clamped = min(max_allowed, HPACK_MAX_ARENA_BYTES);
    dt.head = 0;
    dt.count = 0;
    dt.arena_write_pos = 0;
    dt.arena_head = 0;
    dt.arena_tail = 0;
    dt.next_generation = 1;
    dt.used_bytes = 0;
    dt.max_allowed_size = clamped;
    dt.current_max_size = clamped;
    dt.pending_size_update_req = false;
    dt.pending_min_table_size = clamped;
}

// Bit 15 of `prev_ref_flags` marks an eviction undo entry (`0x8000`); bits 0..14 hold `prev_ref` (<= 2048).
const HPACK_UNDO_EVICT_BIT: u16 = 0x8000;

struct HpackHashUndo {
    prev_ref_flags: u16 = 0,
    slot:           u8  = 0,
    prev_gen:       u8  = 0,
    name_slot:      u8  = 0,
}

// Lightweight O(1) rollback checkpoint for DynamicTable (384 B vs 115 KiB full snapshot).
// Records both evictions and non-compacting inserts so decoders and encoders roll back on error
// without copying the 64 KiB arena and 48 KiB entry ring on steady-state full-table blocks.
struct HpackUndoLog {
    head:                    u64                 = 0,
    count:                   u64                 = 0,
    arena_write_pos:         u32                 = 0,
    arena_head:              u32                 = 0,
    arena_tail:              u32                 = 0,
    next_generation:         u8                  = 1,
    used_bytes:              u64                 = 0,
    current_max_size:        u64                 = 4096,
    pending_size_update_req: bool                = false,
    pending_min_table_size:  u64                 = 4096,
    inserts:                 u64                 = 0,
    hash_undo:               HpackHashUndo[..64] = [],
}

checkfree inline fn hpack_undo_init(log: HpackUndoLog&, dt: const DynamicTable&) {
    log.head = dt.head;
    log.count = dt.count;
    log.arena_write_pos = dt.arena_write_pos;
    log.arena_head = dt.arena_head;
    log.arena_tail = dt.arena_tail;
    log.next_generation = dt.next_generation;
    log.used_bytes = dt.used_bytes;
    log.current_max_size = dt.current_max_size;
    log.pending_size_update_req = dt.pending_size_update_req;
    log.pending_min_table_size = dt.pending_min_table_size;
    log.inserts = 0;
    log.hash_undo.clear();
}

checkfree fn hpack_undo_begin(dt: const DynamicTable&) -> HpackUndoLog {
    return HpackUndoLog {
        head:                    dt.head,
        count:                   dt.count,
        arena_write_pos:         dt.arena_write_pos,
        arena_head:              dt.arena_head,
        arena_tail:              dt.arena_tail,
        next_generation:         dt.next_generation,
        used_bytes:              dt.used_bytes,
        current_max_size:        dt.current_max_size,
        pending_size_update_req: dt.pending_size_update_req,
        pending_min_table_size:  dt.pending_min_table_size,
        inserts:                 0,
        hash_undo:               [],
    };
}

// Returns true when inserting `(name, val)` (including any FIFO evictions) fits without
// compacting the arena, wrapping onto pre-block ring entries, or overflowing `log.hash_undo`.
checkfree fn hpack_can_fast_insert(
    dt:   const DynamicTable&,
    log:  const HpackUndoLog&,
    name: const u8[:],
    val:  const u8[:],
) -> bool {
    guard log.count + log.inserts < h2_internal::HPACK_MAX_RING_ENTRIES else {
        return false;
    }
    let raw_u64 = (name.len as u64) + (val.len as u64);
    let entry_weight = raw_u64 + rfc::HPACK_ENTRY_OVERHEAD;
    guard entry_weight <= dt.current_max_size else { return false; }
    let arena_limit = min(HPACK_MAX_ARENA_BYTES, max(4096, dt.max_allowed_size));
    let eff_write_pos = max(dt.arena_write_pos, log.arena_write_pos);
    guard eff_write_pos + raw_u64 <= arena_limit else { return false; }

    let base_undo = log.hash_undo.len;
    // Every live entry weighs >= 32 B (`HPACK_ENTRY_OVERHEAD`), so when `dt.used_bytes <= current_max_size`
    // at most `ceil(entry_weight / 32) + 1` entries can be evicted (O(1) proof skipping simulation loop).
    if dt.used_bytes <= dt.current_max_size {
        let max_evicts = ((entry_weight + 31) >> 5) + 1;
        if (base_undo as u64) + max_evicts + 1 <= 64 {
            return true;
        }
    }

    let target_size = dt.current_max_size - entry_weight;
    var sim_used = dt.used_bytes;
    var sim_count = dt.count;
    var sim_head = dt.head;
    var sim_evict: i64 = 0;
    while sim_count > 0 && (sim_used > target_size || sim_count >= h2_internal::HPACK_MAX_RING_ENTRIES) {
        let idx = (sim_head & h2_internal::HPACK_RING_MASK) as i64;
        guard idx >= 0 && idx < dt.entries.len else { return false; }
        let ms = dt.entries[idx].meta_size;
        sim_used = if sim_used > ms { sim_used - ms } else { 0 };
        sim_head = (sim_head + 1) & h2_internal::HPACK_RING_MASK;
        sim_count -= 1;
        sim_evict += 1;
        guard base_undo + sim_evict + 1 <= 64 else { return false; }
    }
    return base_undo + sim_evict + 1 <= 64;
}

// Evicts oldest entries as needed (logging every hash slot mutation) and inserts `(name, val)`
// strictly past `log.arena_write_pos` without overwriting pre-block arena or ring entries.
checkfree fn hpack_insert_logged(
    dt:          DynamicTable&,
    log:         HpackUndoLog&,
    name:        const u8[:],
    val:         const u8[:],
    never_index: bool = false,
) {
    let entry_weight = (name.len as u64) + (val.len as u64) + rfc::HPACK_ENTRY_OVERHEAD;
    let target_size = dt.current_max_size - entry_weight;
    while dt.count > 0 && (dt.used_bytes > target_size || dt.count >= h2_internal::HPACK_MAX_RING_ENTRIES) {
        let head_i = (dt.head & h2_internal::HPACK_RING_MASK) as i64;
        guard head_i >= 0 && head_i < dt.entries.len else { break; }
        let oslot = dt.entries[head_i].hash_slot;
        let onslot = dt.entries[head_i].name_slot;
        let _ = log.hash_undo.try_push(HpackHashUndo {
            prev_ref_flags: dt.hash_table.slots[oslot] | HPACK_UNDO_EVICT_BIT,
            slot:           oslot,
            prev_gen:       dt.hash_table.generations[oslot],
            name_slot:      onslot,
        });
        h2_internal::evict_oldest_entry(dt);
    }
    if dt.arena_write_pos < log.arena_write_pos {
        dt.arena_write_pos = log.arena_write_pos;
    }
    let head_i = (dt.head & h2_internal::HPACK_RING_MASK) as i64;
    let insert_i = ((dt.head + dt.count) & h2_internal::HPACK_RING_MASK) as i64;
    guard head_i >= 0 && head_i < dt.entries.len && insert_i >= 0 && insert_i < dt.entries.len else {
        return;
    }
    let h_name = h2_internal::hpack_fast_hash64(name);
    let nslot = h2_internal::fold_hpack_hash8(h_name);
    let slot = h2_internal::compute_hpack_pair_slot(h_name, val);
    let _ = log.hash_undo.try_push(HpackHashUndo {
        prev_ref_flags: dt.hash_table.slots[slot],
        slot:           slot,
        prev_gen:       dt.hash_table.generations[slot],
        name_slot:      nslot,
    });
    let name_off, val_off = h2_internal::pack_header_into_arena(dt, name, val);
    let gen = h2_internal::next_hpack_generation(dt);
    dt.entries[insert_i] = HpackHeaderField {
        name_off:    name_off,
        name_len:    name.len as u16,
        val_off:     val_off,
        val_len:     val.len as u16,
        meta_size:   entry_weight as u32,
        generation:  gen,
        never_index: never_index,
        hash_slot:   slot,
        name_slot:   nslot,
    };
    let w_idx = insert_i >> 6;
    if w_idx >= 0 && w_idx < 32 {
        dt.safe_reg_bits[w_idx] &= ~((1 as u64) << ((insert_i & 63) as u32));
    }
    dt.count += 1;
    dt.used_bytes += entry_weight;
    dt.arena_tail = dt.entries[head_i].name_off;
    dt.hash_table.slots[slot] = (insert_i as u16) + 1;
    dt.hash_table.generations[slot] = gen;
    dt.hash_table.slot_counts[slot] += 1;
    dt.hash_table.name_counts[nslot] += 1;
    log.inserts += 1;
}

// Restores `dt` to the exact pre-block state captured in `log`.
checkfree fn hpack_undo_rollback(dt: DynamicTable&, log: const HpackUndoLog&) {
    var i = log.hash_undo.len - 1;
    while i >= 0 {
        let u = log.hash_undo[i];
        let is_evict = (u.prev_ref_flags & HPACK_UNDO_EVICT_BIT) != 0;
        dt.hash_table.slots[u.slot] = u.prev_ref_flags & (~HPACK_UNDO_EVICT_BIT);
        dt.hash_table.generations[u.slot] = u.prev_gen;
        if is_evict {
            dt.hash_table.slot_counts[u.slot] += 1;
            dt.hash_table.name_counts[u.name_slot] += 1;
        } else {
            if dt.hash_table.slot_counts[u.slot] > 0 {
                dt.hash_table.slot_counts[u.slot] -= 1;
            }
            if dt.hash_table.name_counts[u.name_slot] > 0 {
                dt.hash_table.name_counts[u.name_slot] -= 1;
            }
        }
        i -= 1;
    }
    dt.head = log.head;
    dt.count = log.count;
    dt.arena_write_pos = log.arena_write_pos;
    dt.arena_head = log.arena_head;
    dt.arena_tail = log.arena_tail;
    dt.next_generation = log.next_generation;
    dt.used_bytes = log.used_bytes;
    dt.current_max_size = log.current_max_size;
    dt.pending_size_update_req = log.pending_size_update_req;
    dt.pending_min_table_size = log.pending_min_table_size;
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
    let h_name = h2_internal::hpack_fast_hash64(name);
    let nslot = h2_internal::fold_hpack_hash8(h_name);
    let slot = h2_internal::compute_hpack_pair_slot(h_name, val);
    dt.entries[insert_i] = HpackHeaderField {
        name_off:    name_off,
        name_len:    name.len as u16,
        val_off:     val_off,
        val_len:     val.len as u16,
        meta_size:   entry_weight as u32,
        generation:  gen,
        never_index: never_index,
        hash_slot:   slot,
        name_slot:   nslot,
    };
    let w_idx = insert_i >> 6;
    if w_idx >= 0 && w_idx < 32 {
        dt.safe_reg_bits[w_idx] &= ~((1 as u64) << ((insert_i & 63) as u32));
    }
    dt.count += 1;
    dt.used_bytes += entry_weight;
    dt.arena_tail = dt.entries[head_i].name_off;

    dt.hash_table.slots[slot] = (insert_i as u16) + 1;
    dt.hash_table.generations[slot] = gen;
    dt.hash_table.slot_counts[slot] += 1;
    dt.hash_table.name_counts[nslot] += 1;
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

// Provenance of a decoded HPACK field used by `validate_h2_field_by_origin` to skip redundant
// syntax validation on already-trusted RFC 7541 Appendix A static table strings.
// Defaults to `Wire` at call sites so untrusted fields are validated strictly.
enum FieldOrigin {
    // Both name and value came from the wire or dynamic table; validate full name and value.
    Wire,
    // Name came from the static table; skip name validation and validate only the value.
    StaticName,
    // Both name and value came from the static table (`idx <= 61`); skip syntax validation.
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
    let first_b = src[off_i];
    let is_huff = (first_b & 0x80) != 0;
    let low7 = first_b & 0x7F;
    var str_len = low7 as u64;
    var next_off = offset + 1;
    if low7 == 0x7F {
        let dec_len, dec_off, ok_len = rfc::hpack_decode_int(src, offset, 7);
        guard ok_len && dec_len <= (rfc::HPACK_MAX_HUFF_OUT_BYTES as u64) else { return offset, false; }
        guard dec_off <= 0x7FFFFFFFFFFFFFFF && dec_len <= 0x7FFFFFFFFFFFFFFF else { return offset, false; }
        str_len = dec_len;
        next_off = dec_off;
    }

    let n_start = next_off as i64;
    let n_len = str_len as i64;
    let n_end = goose_core::add_sat_i64(n_start, n_len);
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
    guard goose_core::is_ascii_alpha(val[0]) else { return false; }
    for b in val[1..] {
        let ok = goose_core::is_ascii_alpha(b) || goose_core::is_ascii_digit(b)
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
                && goose_core::is_ascii_hexdigit(val[i + 1])
                && goose_core::is_ascii_hexdigit(val[i + 2]) else {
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

fn validate_regular_field_rules<A>(
    out_pseudo:           PseudoHeaders&,
    out_headers:          const http::HeaderMap&,
    out_arena:            const A&,
    spill_mode:           h2_internal::HpackSpillMode,
    name:                 const u8[:],
    val:                  const u8[:],
    validate_http2_rules: bool,
) -> u32 {
    if !validate_http2_rules {
        out_pseudo.has_regular_header = true;
        return rfc::H2_ERR_NO_ERROR;
    }
    let spill_entries, spill_raw = h2_internal::hpack_spill_slices(
        out_arena, out_headers.entries[..], spill_mode,
    );
    return h2_internal::validate_regular_header_slices(
        out_pseudo, out_headers, spill_entries, spill_raw, name, val,
    );
}

// Defense(hpack-cookie-zeroize): Rolls back has_regular_header, has_content_length, and
// content_length_val on error. Duplicate cookie fields join via join_existing_cookie_impl, which
// propagates HEADER_FLAG_SENSITIVE and wipes cookie_buf via secure_zeroize_slice (unindexed
// literal decoding also wipes val_buf).
fn record_validated_regular_field<A, C>(
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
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

    guard h2_internal::append_hpack_regular_entry(
        out_headers, out_arena, spill_mode, name, val, extra_flags,
    ) else {
        return rfc::H2_ERR_ENHANCE_YOUR_CALM;
    }
    committed = true;
    return rfc::H2_ERR_NO_ERROR;
}

// Invariant(hpack-connect-pseudo): Rejects :path and :scheme on standard CONNECT requests
// (!has_protocol), allowing them only on RFC 8441 extended CONNECT when :protocol is present.
fn validate_header_ordering_impl<A, C>(
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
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
    var unused_arena = h2_internal::NoHpackArena { .. };
    var ck = h2_internal::NoCookieBuf { .. };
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
    var name_idx = 0 as u64;
    var mut_off = offset;
    let off_i = offset as i64;
    let pmask: u8 = if prefix_bits == 6 { 0x3F } else if prefix_bits == 4 { 0x0F } else { 0 };
    if pmask != 0 && offset <= 0x7FFFFFFFFFFFFFFF && off_i >= 0 && off_i < src.len && (src[off_i] & pmask) < pmask {
        name_idx = (src[off_i] & pmask) as u64;
        mut_off = offset + 1;
    } else {
        let dec_idx, init_off, ok_idx = rfc::hpack_decode_int(src, offset, prefix_bits);
        guard ok_idx else { return offset, "", FieldOrigin.Wire, rfc::H2_ERR_COMPRESSION_ERROR; }
        name_idx = dec_idx;
        mut_off = init_off;
    }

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

// Continues decoding from the first HPACK instruction that evicts/compacts `dt` or updates
// table size (`001xxxxx`), taking a full `dt` snapshot only on that cold path.
// Restores `dt = saved_dt` on COMPRESSION_ERROR / ENHANCE_YOUR_CALM; keeps `dt` synchronized on
// stream-level errors (e.g. PROTOCOL_ERROR) per Section 4.3 of RFC 9113.
//
// Example:
//   src = [0x40, 0x03, 'f', 'o', 'o', 0x81] (truncated/invalid Huffman)
//   returns: H2_ERR_COMPRESSION_ERROR, with `dt` restored to its pre-block state
fn decode_hpack_loop_with_rollback<A, N, B, C>(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    st:                   HpackLoopState&,
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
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

// Direct 1-byte static indexed pseudo-header fast path for RFC 7541 indices 2..8
// (`:method: GET/POST`, `:path: /`, `:scheme: http/https`, `:status: 200`).
// Returns true when handled without error; falls back on non-fast bytes or validation errors.
inline fn try_decode_hpack_static_pseudo_fast(
    b:                    u8,
    out_pseudo:           PseudoHeaders&,
    max_header_list_size: u32,
) -> bool {
    guard !out_pseudo.is_trailer && !out_pseudo.has_regular_header else { return false; }
    if b == 0x82 || b == 0x83 {
        let fsize: u64 = if b == 0x82 { 42 } else { 43 };
        let next_wf = goose_core::add_sat_u64(out_pseudo.wireframe_size, fsize);
        guard next_wf <= max_header_list_size && !out_pseudo.has_method && !out_pseudo.has_status else {
            return false;
        }
        if out_pseudo.has_path && out_pseudo.path[..] == "*" { return false; }
        let m: const u8[:] = if b == 0x82 { "GET" } else { "POST" };
        guard out_pseudo.method.try_set(m) else { return false; }
        out_pseudo.wireframe_size = next_wf as u32;
        out_pseudo.has_method = true;
        return true;
    }
    if b == 0x86 || b == 0x87 {
        let fsize: u64 = if b == 0x86 { 43 } else { 44 };
        let next_wf = goose_core::add_sat_u64(out_pseudo.wireframe_size, fsize);
        guard next_wf <= max_header_list_size && !out_pseudo.has_scheme && !out_pseudo.has_status else {
            return false;
        }
        if out_pseudo.has_method && out_pseudo.method[..] == "CONNECT" && !out_pseudo.has_protocol {
            return false;
        }
        let s: const u8[:] = if b == 0x86 { "http" } else { "https" };
        guard out_pseudo.scheme.try_set(s) else { return false; }
        out_pseudo.wireframe_size = next_wf as u32;
        out_pseudo.has_scheme = true;
        return true;
    }
    if b == 0x84 {
        let next_wf = goose_core::add_sat_u64(out_pseudo.wireframe_size, 38);
        guard next_wf <= max_header_list_size && !out_pseudo.has_path && !out_pseudo.has_status else {
            return false;
        }
        if out_pseudo.has_method && out_pseudo.method[..] == "CONNECT" && !out_pseudo.has_protocol {
            return false;
        }
        guard out_pseudo.path.try_set("/") else { return false; }
        out_pseudo.wireframe_size = next_wf as u32;
        out_pseudo.has_path = true;
        return true;
    }
    if b == 0x88 {
        let next_wf = goose_core::add_sat_u64(out_pseudo.wireframe_size, 42);
        guard next_wf <= max_header_list_size && !out_pseudo.has_status && !out_pseudo.has_method
            && !out_pseudo.has_scheme && !out_pseudo.has_path && !out_pseudo.has_authority
            && !out_pseudo.has_protocol else {
            return false;
        }
        out_pseudo.wireframe_size = next_wf as u32;
        out_pseudo.status = 200;
        out_pseudo.has_status = true;
        return true;
    }
    return false;
}

// Direct incremental-indexed `:authority` (`0x41`) and `:path` (`0x44`) fast path.
// Both `is_valid_authority` and `is_valid_path` strictly reject <= 0x20 and >= 0x7F, subsuming
// `validate_h2_field_value` in a single scan.
fn try_decode_hpack_inc_pseudo_fast<B>(
    dt:                   DynamicTable&,
    undo:                 HpackUndoLog&,
    has_undo:             bool&,
    src:                  const u8[:],
    st:                   HpackLoopState&,
    nidx:                 i64,
    out_pseudo:           PseudoHeaders&,
    val_buf:              B&,
    max_header_list_size: u32,
) -> bool, bool, u32 {
    guard (nidx == 1 || nidx == 4) && !out_pseudo.is_trailer && !out_pseudo.has_regular_header else {
        return false, true, rfc::H2_ERR_NO_ERROR;
    }
    let off = st.offset;
    val_buf.clear();
    let v_next, ok_v = decode_hpack_string(src, (off + 1) as u64, val_buf);
    guard ok_v && val_buf.len <= 65536 else { return true, true, rfc::H2_ERR_COMPRESSION_ERROR; }
    let name_slice: const u8[:] = if nidx == 1 { ":authority" } else { ":path" };
    let val_slice = val_buf[..];
    guard hpack_can_fast_insert(dt, undo, name_slice, val_slice) else {
        return true, false, rfc::H2_ERR_NO_ERROR;
    }
    st.updates_allowed = false;
    hpack_insert_logged(dt, undo, name_slice, val_slice, false);
    has_undo = true;
    let fsize = goose_core::add_sat_u64(goose_core::add_sat_u64(name_slice.len as u64, val_slice.len as u64), 32);
    let next_wf = goose_core::add_sat_u64(out_pseudo.wireframe_size, fsize);
    guard next_wf <= max_header_list_size else {
        out_pseudo.wireframe_size = min(next_wf, 0xFFFFFFFF) as u32;
        return true, true, rfc::H2_ERR_ENHANCE_YOUR_CALM;
    }
    out_pseudo.wireframe_size = next_wf as u32;
    var err = rfc::H2_ERR_NO_ERROR;
    if nidx == 1 {
        if out_pseudo.has_authority || out_pseudo.has_status || !is_valid_authority(val_slice) ||
           !out_pseudo.authority.try_set(val_slice) {
            err = rfc::H2_ERR_PROTOCOL_ERROR;
        } else {
            out_pseudo.has_authority = true;
        }
    } else {
        let connect_no_proto = out_pseudo.has_method && out_pseudo.method[..] == "CONNECT" && !out_pseudo.has_protocol;
        if connect_no_proto || out_pseudo.has_path || out_pseudo.has_status ||
           h2_internal::validate_pseudo_path(val_slice, out_pseudo) != rfc::H2_ERR_NO_ERROR ||
           !out_pseudo.path.try_set(val_slice) {
            err = rfc::H2_ERR_PROTOCOL_ERROR;
        } else {
            out_pseudo.has_path = true;
        }
    }
    if err != rfc::H2_ERR_NO_ERROR && st.first_err == rfc::H2_ERR_NO_ERROR {
        st.first_err = err;
    }
    st.offset = v_next as i64;
    return true, true, err;
}

checkfree inline fn mark_hpack_newest_safe_reg(dt: DynamicTable&) {
    guard dt.count > 0 else { return; }
    let newest_i = ((dt.head + dt.count - 1) & h2_internal::HPACK_RING_MASK) as i64;
    let w_idx = newest_i >> 6;
    if w_idx >= 0 && w_idx < 32 {
        dt.safe_reg_bits[w_idx] |= (1 as u64) << ((newest_i & 63) as u32);
    }
}

// Handles one non-evicting incremental-indexed field (`01xxxxxx`) under the lightweight `undo` log.
// Returns `(handled_without_snapshot, err)`. When `handled_without_snapshot` is false, the caller
// delegates the remainder from `st.offset` to `decode_hpack_loop_with_rollback`.
//
// Example:
//   src = [0x40, 0x03, 'f', 'o', 'o', 0x03, 'b', 'a', 'r'], st.offset = 0
//   returns: (true, H2_ERR_NO_ERROR), logging 1 hash undo entry instead of copying 115 KiB
fn decode_hpack_inc_fast_step<A, N, B, C>(
    dt:                   DynamicTable&,
    undo:                 HpackUndoLog&,
    has_undo:             bool&,
    src:                  const u8[:],
    st:                   HpackLoopState&,
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
    spill_mode:           h2_internal::HpackSpillMode,
    name_buf:             N&,
    val_buf:              B&,
    cookie_buf:           C&,
    max_header_list_size: u32,
    validate_http2_rules: bool,
) -> bool, u32 {
    guard !dt.pending_size_update_req && dt.current_max_size <= dt.max_allowed_size else {
        return true, rfc::H2_ERR_COMPRESSION_ERROR;
    }
    let off = st.offset;
    guard off >= 0 && off < src.len else { return true, rfc::H2_ERR_COMPRESSION_ERROR; }
    let nidx = (src[off] & 0x3F) as i64;
    if validate_http2_rules && (nidx == 1 || nidx == 4) {
        let matched, handled_p, err_p = try_decode_hpack_inc_pseudo_fast(
            dt, undo, has_undo, src, st, nidx, out_pseudo, val_buf, max_header_list_size,
        );
        if matched { return handled_p, err_p; }
    }
    if validate_http2_rules && !out_pseudo.is_trailer && nidx >= 15 && nidx <= 61 &&
       h2_internal::HPACK_STATIC_SAFE_REG[nidx] != 0 {
        val_buf.clear();
        let v_next, ok_v = decode_hpack_string(src, (off + 1) as u64, val_buf);
        guard ok_v && val_buf.len <= 65536 else { return true, rfc::H2_ERR_COMPRESSION_ERROR; }
        let name_slice = h2_internal::HPACK_STATIC_TABLE[nidx].name;
        let val_slice = val_buf[..];
        guard hpack_can_fast_insert(dt, undo, name_slice, val_slice) else {
            return false, rfc::H2_ERR_NO_ERROR;
        }
        st.updates_allowed = false;
        hpack_insert_logged(dt, undo, name_slice, val_slice, false);
        has_undo = true;
        let fsize = goose_core::add_sat_u64(goose_core::add_sat_u64(name_slice.len as u64, val_slice.len as u64), 32);
        let next_wf = goose_core::add_sat_u64(out_pseudo.wireframe_size, fsize);
        guard next_wf <= max_header_list_size else {
            out_pseudo.wireframe_size = min(next_wf, 0xFFFFFFFF) as u32;
            return true, rfc::H2_ERR_ENHANCE_YOUR_CALM;
        }
        out_pseudo.wireframe_size = next_wf as u32;
        var err = rfc::H2_ERR_NO_ERROR;
        if !h2_internal::validate_h2_field_value(val_slice) {
            err = rfc::H2_ERR_PROTOCOL_ERROR;
        } else {
            mark_hpack_newest_safe_reg(dt);
            out_pseudo.has_regular_header = true;
            if !h2_internal::append_hpack_regular_entry(out_headers, out_arena, spill_mode, name_slice, val_slice, 0) {
                err = rfc::H2_ERR_ENHANCE_YOUR_CALM;
            }
        }
        if err != rfc::H2_ERR_NO_ERROR && st.first_err == rfc::H2_ERR_NO_ERROR {
            st.first_err = err;
        }
        st.offset = v_next as i64;
        return true, err;
    }

    name_buf.clear();
    val_buf.clear();
    let val_next_off, name_slice, origin, err_dec = decode_literal_field_slices(
        dt, src, off as u64, 6, name_buf, val_buf,
    );
    guard err_dec == rfc::H2_ERR_NO_ERROR else { return true, err_dec; }
    guard hpack_can_fast_insert(dt, undo, name_slice, val_buf[..]) else {
        return false, rfc::H2_ERR_NO_ERROR;
    }
    st.updates_allowed = false;
    hpack_insert_logged(dt, undo, name_slice, val_buf[..], false);
    has_undo = true;
    let err = h2_internal::append_decoded_header_impl(
        out_pseudo, out_headers, out_arena, spill_mode, cookie_buf,
        name_slice, val_buf[..], max_header_list_size, validate_http2_rules, origin,
    );
    if err != rfc::H2_ERR_NO_ERROR && st.first_err == rfc::H2_ERR_NO_ERROR {
        st.first_err = err;
    }
    st.offset = val_next_off as i64;
    return true, err;
}

// Fast path for Literal Without Indexing (`0x00`, new literal name & literal value, e.g. `x-request-id`)
// avoiding the cold 1700-insn `decode_hpack_field_step_impl` dispatcher while preserving full
// RFC 9113 validation and `val_buf` zeroization.
//
// Example:
//   src = [0x00, 0x05, 'x', '-', 'k', 'e', 'y', 0x01, '1'], st.offset = 0
//   returns: H2_ERR_NO_ERROR, st.offset = 9
fn decode_hpack_lit_zero_fast<A, N, B, C>(
    src:                  const u8[:],
    st:                   HpackLoopState&,
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
    spill_mode:           h2_internal::HpackSpillMode,
    name_buf:             N&,
    val_buf:              B&,
    cookie_buf:           C&,
    max_header_list_size: u32,
) -> u32 {
    let off = st.offset;
    name_buf.clear();
    val_buf.clear();
    defer {
        if val_buf.len > 0 {
            core::secure_zeroize_slice(val_buf[..]);
        }
        val_buf.clear();
    };
    let n_next, ok_n = decode_hpack_string(src, (off + 1) as u64, name_buf);
    guard ok_n else { return rfc::H2_ERR_COMPRESSION_ERROR; }
    let v_next, ok_v = decode_hpack_string(src, n_next, val_buf);
    guard ok_v && val_buf.len <= 65536 else { return rfc::H2_ERR_COMPRESSION_ERROR; }
    st.updates_allowed = false;
    let name_slice = name_buf[..];
    let val_slice = val_buf[..];
    let fsize = goose_core::add_sat_u64(goose_core::add_sat_u64(name_slice.len as u64, val_slice.len as u64), 32);
    let next_wf = goose_core::add_sat_u64(out_pseudo.wireframe_size, fsize);
    guard next_wf <= max_header_list_size else {
        out_pseudo.wireframe_size = min(next_wf, 0xFFFFFFFF) as u32;
        return rfc::H2_ERR_ENHANCE_YOUR_CALM;
    }
    out_pseudo.wireframe_size = next_wf as u32;
    let nlen = name_slice.len;
    var err = rfc::H2_ERR_NO_ERROR;
    if !out_pseudo.is_trailer && nlen > 0 && name_slice[0] != ':' &&
       nlen != 2 && nlen != 4 && nlen != 6 && nlen != 7 && nlen != 10 &&
       nlen != 14 && nlen != 16 && nlen != 17 {
        if !h2_internal::validate_h2_field_name(name_slice) || !h2_internal::validate_h2_field_value(val_slice) {
            err = rfc::H2_ERR_PROTOCOL_ERROR;
        } else {
            out_pseudo.has_regular_header = true;
            if !h2_internal::append_hpack_regular_entry(out_headers, out_arena, spill_mode, name_slice, val_slice, 0) {
                err = rfc::H2_ERR_ENHANCE_YOUR_CALM;
            }
        }
    } else {
        err = validate_header_ordering_impl(
            out_pseudo, out_headers, out_arena, spill_mode, cookie_buf,
            name_slice, val_slice, max_header_list_size, true, FieldOrigin.Wire, 0,
        );
    }
    if err != rfc::H2_ERR_NO_ERROR && st.first_err == rfc::H2_ERR_NO_ERROR {
        st.first_err = err;
    }
    st.offset = v_next as i64;
    return err;
}

// Fast path for single-byte indexed dynamic table hits (`0xBE..0xFE`) whose ring slot is stamped
// in `dt.safe_reg_bits` as an already-validated RFC 9113 safe regular header.
inline fn try_decode_hpack_dyn_safe_fast<A>(
    dt:                   const DynamicTable&,
    b:                    u8,
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
    spill_mode:           h2_internal::HpackSpillMode,
    max_header_list_size: u32,
    out_err:              u32&,
) -> bool {
    guard !out_pseudo.is_trailer else { return false; }
    let dyn_off = ((b & 0x7F) as u64) - 62;
    guard dyn_off < dt.count else { return false; }
    let tail = (dt.head + dt.count - 1) & h2_internal::HPACK_RING_MASK;
    let pos = ((tail + h2_internal::HPACK_MAX_RING_ENTRIES - dyn_off) & h2_internal::HPACK_RING_MASK) as i64;
    guard pos >= 0 && pos < dt.entries.len else { return false; }
    let w_idx = pos >> 6;
    guard w_idx >= 0 && w_idx < 32 && (dt.safe_reg_bits[w_idx] & ((1 as u64) << ((pos & 63) as u32))) != 0 else {
        return false;
    }
    let e .= dt.entries[pos];
    let n_off = e.name_off as i64;
    let n_end = n_off + e.name_len;
    let v_off = e.val_off as i64;
    let v_end = v_off + e.val_len;
    guard n_off >= 0 && n_off <= n_end && n_end <= dt.arena.len &&
          v_off >= 0 && v_off <= v_end && v_end <= dt.arena.len else {
        return false;
    }
    let fsize = e.meta_size as u64;
    let next_wf = goose_core::add_sat_u64(out_pseudo.wireframe_size, fsize);
    guard next_wf <= max_header_list_size else {
        out_pseudo.wireframe_size = min(next_wf, 0xFFFFFFFF) as u32;
        out_err = rfc::H2_ERR_ENHANCE_YOUR_CALM;
        return true;
    }
    out_pseudo.wireframe_size = next_wf as u32;
    out_pseudo.has_regular_header = true;
    guard h2_internal::append_hpack_regular_entry(
        out_headers, out_arena, spill_mode, dt.arena[n_off..n_end], dt.arena[v_off..v_end], 0,
    ) else {
        out_err = rfc::H2_ERR_ENHANCE_YOUR_CALM;
        return true;
    }
    out_err = rfc::H2_ERR_NO_ERROR;
    return true;
}

// Decodes one HPACK instruction under the lightweight `undo` log; returns `(need_full_snap, err)`.
//
// Example:
//   src = [0x82], st.offset = 0
//   returns: (false, H2_ERR_NO_ERROR)
fn decode_hpack_fast_loop_step<A, N, B, C>(
    dt:                   DynamicTable&,
    undo:                 HpackUndoLog&,
    has_undo:             bool&,
    src:                  const u8[:],
    st:                   HpackLoopState&,
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
    spill_mode:           h2_internal::HpackSpillMode,
    name_buf:             N&,
    val_buf:              B&,
    cookie_buf:           C&,
    max_header_list_size: u32,
    validate_http2_rules: bool,
) -> bool, u32 {
    let off = st.offset;
    guard off >= 0 && off < src.len else {
        return false, rfc::H2_ERR_COMPRESSION_ERROR;
    }
    let b = src[off];
    if (b & 0xE0) == 0x20 {
        return true, rfc::H2_ERR_NO_ERROR;
    }
    if validate_http2_rules && !dt.pending_size_update_req && dt.current_max_size <= dt.max_allowed_size {
        if b >= 0x82 && b <= 0x88 && try_decode_hpack_static_pseudo_fast(b, out_pseudo, max_header_list_size) {
            st.updates_allowed = false;
            st.offset = off + 1;
            return false, rfc::H2_ERR_NO_ERROR;
        }
        if b >= 0xBE && b < 0xFF {
            var dyn_err = rfc::H2_ERR_NO_ERROR;
            if try_decode_hpack_dyn_safe_fast(
                dt, b, out_pseudo, out_headers, out_arena, spill_mode, max_header_list_size, dyn_err,
            ) {
                st.updates_allowed = false;
                st.offset = off + 1;
                return false, dyn_err;
            }
        }
        if b == 0x00 {
            let z_err = decode_hpack_lit_zero_fast(
                src, st, out_pseudo, out_headers, out_arena, spill_mode,
                name_buf, val_buf, cookie_buf, max_header_list_size,
            );
            return false, z_err;
        }
    }
    if (b & 0xC0) == 0x40 {
        let handled, inc_err = decode_hpack_inc_fast_step(
            dt, undo, has_undo, src, st, out_pseudo, out_headers, out_arena, spill_mode,
            name_buf, val_buf, cookie_buf, max_header_list_size, validate_http2_rules,
        );
        return !handled, inc_err;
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
    if err != rfc::H2_ERR_NO_ERROR && st.first_err == rfc::H2_ERR_NO_ERROR {
        st.first_err = err;
    }
    st.offset = next_off as i64;
    return false, err;
}

// Decodes a complete HPACK block into `out_pseudo`, `out_headers`, and optional `out_arena`.
//
// Example:
//   src = [0x82, 0x86, 0x84], spill_mode = AllowSpill
//   returns: H2_ERR_NO_ERROR
// Invariant(hpack-size-update-gate): decode_hpack_table_size_update permits at most 16 size
// updates at block start. Non-compression/non-calm errors latch in first_err so dt updates keep
// decoding, and pending shrunk table acks are checked before returning.
fn decode_hpack_to_map_loop<A, N, B, C>(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
    spill_mode:           h2_internal::HpackSpillMode,
    name_buf:             N&,
    val_buf:              B&,
    cookie_buf:           C&,
    max_header_list_size: u32,
    validate_http2_rules: bool,
) -> u32 {
    let arena_limit = min(HPACK_MAX_ARENA_BYTES, max(4096, dt.max_allowed_size)) as u32;
    let headroom = min(arena_limit >> 3, 384);
    if dt.count > 0 && dt.arena_write_pos + headroom > arena_limit {
        h2_internal::compact_hpack_arena(dt);
    }
    var st = HpackLoopState { .. };
    var undo = HpackUndoLog { .. };
    hpack_undo_init(undo, dt);
    var has_undo = false;
    let src_len = src.len;

    while st.offset < src_len {
        let need_snap, err = decode_hpack_fast_loop_step(
            dt, undo, has_undo, src, st, out_pseudo, out_headers, out_arena, spill_mode,
            name_buf, val_buf, cookie_buf, max_header_list_size, validate_http2_rules,
        );
        if need_snap {
            let snap_err = decode_hpack_loop_with_rollback(
                dt, src, st, out_pseudo, out_headers, out_arena, spill_mode,
                name_buf, val_buf, cookie_buf, max_header_list_size, validate_http2_rules,
            );
            let is_fatal = snap_err == rfc::H2_ERR_COMPRESSION_ERROR
                || snap_err == rfc::H2_ERR_ENHANCE_YOUR_CALM;
            if has_undo && is_fatal {
                hpack_undo_rollback(dt, undo);
            }
            return snap_err;
        }
        if err == rfc::H2_ERR_COMPRESSION_ERROR || err == rfc::H2_ERR_ENHANCE_YOUR_CALM {
            if has_undo { hpack_undo_rollback(dt, undo); }
            return err;
        }
    }

    guard !dt.pending_size_update_req && dt.current_max_size <= dt.max_allowed_size else {
        if has_undo { hpack_undo_rollback(dt, undo); }
        return rfc::H2_ERR_COMPRESSION_ERROR;
    }
    return st.first_err;
}

// Decodes and validates a complete HPACK block into `out_pseudo`, `out_headers`, and optional `out_arena`.
//
// Example:
//   src = [0x82, 0x86, 0x84], out_pseudo = PseudoHeaders { .. }, out_headers = http::HeaderMap { .. }
//   returns: error_code = ERR_NO_ERROR, out_pseudo.method = "GET"
// Invariant(hpack-dt-error-rollback): Logs non-evicting dynamic inserts in a 208 B HpackUndoLog
// and falls back to a full dt snapshot only on eviction/compaction/size-update, restoring dt on
// COMPRESSION_ERROR / ENHANCE_YOUR_CALM while keeping dt synced on stream-level PROTOCOL_ERROR
// per Section 4.3 of RFC 9113.
fn decode_hpack_to_map_impl<A, N, B, C>(
    dt:                   DynamicTable&,
    src:                  const u8[:],
    out_pseudo:           PseudoHeaders&,
    out_headers:          http::HeaderMap&,
    out_arena:            A&,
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
    h2_internal::reset_hpack_arena(out_arena, spill_mode);
    name_buf.clear();
    val_buf.clear();
    defer if !committed {
        clear_pseudo_headers(out_pseudo, true);
        out_headers.clear();
        h2_internal::reset_hpack_arena(out_arena, spill_mode);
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
    var unused_arena = h2_internal::NoHpackArena { .. };
    var ck = h2_internal::NoCookieBuf { .. };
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

// Send-side HPACK field representation policy for `encode_hpack_field*` (RFC 7541 Section 6.2).
// Distinct from `http3::QpackIndexingPolicy`, which only has `Default` and `NeverIndex` because
// QPACK decides dynamic insertion dynamically in `encode_qpack_field_dynamic`.
// `select_hpack_indexing` maps sensitive credential headers to `NeverIndexed` and volatile or
// oversized (> 3/4 `max_table_size`) headers to `None`.
enum HpackIndexing {
    // Prefix `01xxxxxx` (6-bit): insert into the dynamic table and allow intermediaries to index.
    Incremental,
    // Prefix `0000xxxx` (4-bit): do not insert locally, though proxies may still index it.
    None,
    // Prefix `0001xxxx` (4-bit): forbid indexing anywhere and disable Huffman encoding.
    NeverIndexed,
}

// Encodes an indexed header field (`1xxxxxxx`, 7-bit prefix) with 1-byte fast path for `idx < 127`.
inline fn hpack_emit_indexed<B>(out: B&, idx: u64) -> bool {
    if idx < 127 {
        return out.try_push((0x80 | (idx as u8)));
    }
    return rfc::hpack_encode_int(out, idx, 7, 0x80);
}

// Probes static MPH + O(1) exact counting hash-filter on `dt` before scanning dynamic entries.
// Returns `(static_name_idx, dyn_match_idx, exact_indexed_idx)`.
fn hpack_resolve_encode_index(
    dt:       const DynamicTable&,
    name:     const u8[:],
    val:      const u8[:],
    is_never: bool,
) -> u64, u64, u64 {
    let found_s, exact_s = h2_internal::find_hpack_static_field(name, val);
    if is_never {
        return found_s, 0, 0;
    }
    if found_s > 0 && exact_s {
        return found_s, 0, found_s;
    }
    guard dt.count > 0 else { return found_s, 0, 0; }
    let h_name = h2_internal::hpack_fast_hash64(name);
    let nslot = h2_internal::fold_hpack_hash8(h_name);
    guard dt.hash_table.name_counts[nslot] > 0 else { return found_s, 0, 0; }

    let pslot = h2_internal::compute_hpack_pair_slot(h_name, val);
    let pcnt = dt.hash_table.slot_counts[pslot];
    if pcnt > 0 {
        let fast_idx, fast_ok = h2_internal::hpack_hash_lookup_slot(dt, pslot, name, val);
        if fast_ok && fast_idx >= 62 {
            return found_s, 0, fast_idx;
        }
    }
    // Because `dt` is strictly FIFO, `pcnt <= 1` proves the sole entry in `pslot` (if any) was
    // already checked above; when `found_s > 0` we also do not need a dynamic name-only fallback.
    if found_s > 0 && pcnt <= 1 {
        return found_s, 0, 0;
    }
    let dyn_idx, d_exact = h2_internal::find_hpack_dynamic_field(dt, name, val);
    if d_exact {
        return found_s, dyn_idx, dyn_idx;
    }
    return found_s, dyn_idx, 0;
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

    let s_idx, d_match_idx, exact_idx = hpack_resolve_encode_index(dt, name, val, is_never);
    if exact_idx > 0 {
        guard hpack_emit_indexed(out, exact_idx) else { return false; }
        committed = true;
        return true;
    }

    let prefix_mask: u8 = if is_inc { 0x40 } else if is_never { 0x10 } else { 0x00 };
    let prefix_bits: u8 = if is_inc { 6 } else { 4 };

    let name_ref_idx = if s_idx > 0 { s_idx } else { d_match_idx };
    if name_ref_idx > 0 {
        guard rfc::hpack_encode_int(out, name_ref_idx, prefix_bits, prefix_mask) else { return false; }
    } else {
        guard out.try_push(prefix_mask) &&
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

// Encodes a single HTTP/2 header field into `out`, logging dynamic inserts into `undo` when
// possible. Returns `(used_fast_log, ok)`; when `used_fast_log` is false and `ok` is true, the
// caller must not assume `undo` alone can roll back `dt` (rare compaction/overflow path).
fn encode_hpack_field_logged<B>(
    dt:          DynamicTable&,
    undo:        HpackUndoLog&,
    out:         B&,
    name:        const u8[:],
    val:         const u8[:],
    indexing:    HpackIndexing = HpackIndexing.Incremental,
    use_huffman: bool          = true,
) -> bool, bool {
    let start_len = out.len;
    var committed = false;
    defer if !committed { out.resize(start_len); };
    let is_never = (indexing == HpackIndexing.NeverIndexed);
    let is_inc = (indexing == HpackIndexing.Incremental);
    let eff_huffman = use_huffman && !is_never;

    let s_idx, d_match_idx, exact_idx = hpack_resolve_encode_index(dt, name, val, is_never);
    if exact_idx > 0 {
        guard hpack_emit_indexed(out, exact_idx) else { return true, false; }
        committed = true;
        return true, true;
    }

    if is_inc && !hpack_can_fast_insert(dt, undo, name, val) {
        return false, false;
    }

    let prefix_mask: u8 = if is_inc { 0x40 } else if is_never { 0x10 } else { 0x00 };
    let prefix_bits: u8 = if is_inc { 6 } else { 4 };
    let name_ref_idx = if s_idx > 0 { s_idx } else { d_match_idx };
    if name_ref_idx > 0 {
        guard rfc::hpack_encode_int(out, name_ref_idx, prefix_bits, prefix_mask) else {
            return true, false;
        }
    } else {
        guard out.try_push(prefix_mask) &&
              rfc::encode_hpack_string_literal(out, name, eff_huffman) else {
            return true, false;
        }
    }
    guard rfc::encode_hpack_string_literal(out, val, eff_huffman) else { return true, false; }
    if is_inc {
        hpack_insert_logged(dt, undo, name, val, false);
    }
    committed = true;
    return true, true;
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
    let entry_size = goose_core::add_sat_i64(goose_core::add_sat_i64(name.len, val.len), 32);
    let q_size = max(0, max_table_size) >> 2;
    let threshold = goose_core::add_sat_i64(goose_core::add_sat_i64(q_size, q_size), q_size);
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

checkfree fn reset_pooled_hpack_state_inplace(s: PooledHpackState&) {
    reset_dynamic_table_inplace(s.enc, 4096);
    reset_dynamic_table_inplace(s.dec, 4096);
}

// Allocates a pooled HPACK dynamic table slot in O(1) without copying 230 KiB on the stack.
fn alloc_hpack_slot() -> i32, bool {
    let h, ok = core::nest_arena_acquire_with(
        g_hpack_slots, g_hpack_free, MAX_POOLED_HPACK_SLOTS as i32,
    ) { s =>
        reset_pooled_hpack_state_inplace(s);
    };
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
    let ok_rel = core::nest_release_with(g_hpack_slots[..], g_hpack_free, h) { s =>
        reset_pooled_hpack_state_inplace(s);
    };
    guard ok_rel else { return; }
    if g_hpack_free.live_count == 0 {
        let _ = core::nest_arena_trim(g_hpack_slots, g_hpack_free, 1);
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
    reset_pooled_hpack_state_inplace(slot);
}

fn hpack_enc_slot(slot_idx: i32) -> DynamicTable& {
    let slot .= ensure_and_get_hpack_slot(slot_idx);
    return slot.enc;
}

fn hpack_dec_slot(slot_idx: i32) -> DynamicTable& {
    let slot .= ensure_and_get_hpack_slot(slot_idx);
    return slot.dec;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Wing Spar HPACK Codec (spar/hpack.goose) ===
//
// Module map:
//   wire bytes -> hpack_decode_int / hpack_huff_decode -> HpackDynTable -> Quill
//   QuillView  -> hpack_encode_pseudos / hpack_encode_pair -> wire bytes (inline dt + rollback)
//
// Dynamic table ring & arena layout (5.0 KiB fixed, zero globals, zero dynamic arrays):
//   entries[128]: FIFO ring [head .. (head + count - 1) & 127], index 62 = newest
//   arena[4096]:  [hole | oldest ... newest | free space at write_pos .. 4096]
//
// Usage:
//   let err = hpack_decode_block(dt, src, q, scratch, H2_MAX_HEADER_LIST_SIZE, kind);
//   let n, enc_err = hpack_encode_block(dt, view, Role.Client, out[..]);
//
// Non-goals: direct-mapped hash index, dynamic resizing past 4096 B, QPACK (RFC 9204).
namespace wing_spar;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import rfc.huffman_tables_internal;
import .quill;
import .effect;

namespace core = wing_core;
namespace rfc_internal = wing_rfc_internal;

const HPACK_ENTRY_OVERHEAD:   u32 = 32;   // RFC 7541 Section 4.1
const HPACK_MAX_DYN_ENTRIES:  i64 = 128;  // 4096 / 32 max live entries
const HPACK_MAX_DYN_ARENA:    i64 = 4096; // Default SETTINGS_HEADER_TABLE_SIZE
const HPACK_DYN_MASK:         u16 = 127;  // HPACK_MAX_DYN_ENTRIES - 1
const HPACK_MAX_SIZE_UPDATES: u32 = 16;   // Per-block cap on 001xxxxx updates
const HPACK_MAX_INT_VALUE:    u64 = 0x7FFFFFFF;
const HPACK_MAX_INT_SHIFT:    u32 = 28;   // RFC 7541 integer shift cap (FIND-401)
const HPACK_PREFIX_INDEXED:   u8  = 0x80; // 1xxxxxxx (7-bit prefix)
const HPACK_PREFIX_INC:       u8  = 0x40; // 01xxxxxx (6-bit prefix)
const HPACK_PREFIX_SIZE_UPD:  u8  = 0x20; // 001xxxxx (5-bit prefix)
const HPACK_PREFIX_NEVER_IDX: u8  = 0x10; // 0001xxxx (4-bit prefix)
const HPACK_PREFIX_NO_IDX:    u8  = 0x00; // 0000xxxx (4-bit prefix)
const HPACK_STR_HUFF_FLAG:    u8  = 0x80; // RFC 7541 Section 5.2 H bit

const HPACK_PSEUDO_METHOD:    u8 = 1 << 0;
const HPACK_PSEUDO_SCHEME:    u8 = 1 << 1;
const HPACK_PSEUDO_AUTHORITY: u8 = 1 << 2;
const HPACK_PSEUDO_PATH:      u8 = 1 << 3;
const HPACK_PSEUDO_STATUS:    u8 = 1 << 4;
const HPACK_PSEUDO_PROTOCOL:  u8 = 1 << 5;

struct HpackDynEntry {
    name_off: u16 = 0,
    name_len: u16 = 0,
    val_off:  u16 = 0,
    val_len:  u16 = 0,
}

// Invariant(HPACK Dynamic Table): count <= 128, head < 128, write_pos <= 4096,
//   used_bytes <= current_max <= max_allowed <= 4096; count == 0 implies head, write_pos,
//   and used_bytes are all 0. size_upd_pend implies min_pending <= max_allowed <= 4096.
struct HpackDynTable {
    entries:       HpackDynEntry[128] = [HpackDynEntry { .. }; 128],
    arena:         u8[4096]           = [0; 4096],
    head:          u16                = 0,
    count:         u16                = 0,
    write_pos:     u16                = 0,
    used_bytes:    u32                = 0,
    max_allowed:   u32                = 4096,
    current_max:   u32                = 4096,
    min_pending:   u32                = 4096,
    size_upd_pend: bool               = false,
}

// Distinguishes pseudo-header validation rules for RFC 9113 Sections 8.1 and 8.3 when calling
// `hpack_decode_block`. Defaults to `RequestHeaders` inside `HpackBlockState`.
enum HpackBlockKind {
    // Requires `:method`, plus `:scheme` and `:path` (or `:authority` alone for plain CONNECT,
    // or all four for extended CONNECT with `:protocol`). Forbids `:status`.
    RequestHeaders,
    // Requires `:status` (100..599, excluding 101) and forbids all request pseudo-headers.
    ResponseHeaders,
    // Trailing header block: forbids all pseudo-headers and marks `QUILL_MSG_IS_TRAILER`.
    Trailers,
}

struct HpackBlockState {
    pseudo_mask:     u8             = 0,
    seen_regular:    bool           = false,
    seen_connect:    bool           = false,
    seen_options:    bool           = false,
    seen_path_star:  bool           = false,
    had_sensitive:   bool           = false,
    kind:            HpackBlockKind = HpackBlockKind.RequestHeaders,
    updates_allowed: bool           = true,
    update_count:    u32            = 0,
    list_size:       u64            = 0,
    first_err:       ProtoError     = ProtoError.None,
}

struct HpackEncState {
    pos:     i64 = 0,
    skip_lo: u64 = 0,
    skip_hi: u64 = 0,
}

abortfree fn hpack_zeroize_slice(s: u8[:]) {
    for i in s.len {
        s[i] = core::ct_barrier_u32(0) as u8;
    }
}

abortfree fn hpack_ct_eq_bytes(a: const u8[:], b: const u8[:]) -> bool {
    guard a.len == b.len else { return false; }
    var diff: u32 = 0;
    for i in a.len {
        diff |= a[i] ^ b[i];
    }
    return core::ct_barrier_u32(diff) == 0;
}

abortfree inline fn hpack_dyn_clear(dt: HpackDynTable&) {
    dt.head = 0;
    dt.count = 0;
    dt.write_pos = 0;
    dt.used_bytes = 0;
}

abortfree fn hpack_dyn_evict_oldest(dt: HpackDynTable&) {
    guard dt.count > 0 else { return; }
    let slot = (dt.head & HPACK_DYN_MASK) as i64;
    guard slot >= 0 && slot < HPACK_MAX_DYN_ENTRIES else {
        hpack_dyn_clear(dt);
        return;
    }
    let e = dt.entries[slot];
    let weight = goose_core::add_sat_u32(
        goose_core::add_sat_u32(e.name_len, e.val_len), HPACK_ENTRY_OVERHEAD,
    );
    dt.used_bytes = goose_core::sub_sat_u32(dt.used_bytes, weight);
    dt.head = (dt.head + 1) & HPACK_DYN_MASK;
    dt.count = dt.count - 1;
    if dt.count == 0 { hpack_dyn_clear(dt); }
}

abortfree fn hpack_dyn_evict_until(dt: HpackDynTable&, target_bytes: u32) {
    while dt.count > 0 && dt.used_bytes > target_bytes { hpack_dyn_evict_oldest(dt); }
}

// RFC 7541 Section 4.2: Maximum Table Size - Clamps encoder limit and queues 001xxxxx update.
abortfree fn hpack_dyn_set_max(dt: HpackDynTable&, new_max: u32) {
    let eff = min(new_max, HPACK_MAX_DYN_ARENA as u32);
    if eff < dt.max_allowed || eff < dt.current_max {
        if !dt.size_upd_pend || eff < dt.min_pending { dt.min_pending = eff; }
        dt.size_upd_pend = true;
    }
    dt.max_allowed = eff;
    if dt.current_max > eff {
        dt.current_max = eff;
        hpack_dyn_evict_until(dt, eff);
    }
}

abortfree fn hpack_dyn_compact(dt: HpackDynTable&) {
    var dst: i64 = 0;
    let live = min(dt.count as i64, HPACK_MAX_DYN_ENTRIES);
    for k in live {
        let slot = (dt.head + k) & 127;
        let old_n = dt.entries[slot].name_off as i64;
        let n_len = dt.entries[slot].name_len as i64;
        let old_v = dt.entries[slot].val_off as i64;
        let v_len = dt.entries[slot].val_len as i64;
        let ok = old_n >= dst && old_n + n_len <= HPACK_MAX_DYN_ARENA &&
            old_v >= old_n + n_len && old_v + v_len <= HPACK_MAX_DYN_ARENA &&
            dst + n_len + v_len <= HPACK_MAX_DYN_ARENA;
        guard ok else {
            hpack_dyn_clear(dt);
            return;
        }
        if dst < old_n {
            for j in n_len {
                let di = dst + j;
                let si = old_n + j;
                guard di >= 0 && di < HPACK_MAX_DYN_ARENA &&
                    si >= 0 && si < HPACK_MAX_DYN_ARENA else {
                    hpack_dyn_clear(dt);
                    return;
                }
                dt.arena[di] = dt.arena[si];
            }
        }
        dt.entries[slot].name_off = dst as u16;
        dst += n_len;
        if dst < old_v {
            for j in v_len {
                let di = dst + j;
                let si = old_v + j;
                guard di >= 0 && di < HPACK_MAX_DYN_ARENA &&
                    si >= 0 && si < HPACK_MAX_DYN_ARENA else {
                    hpack_dyn_clear(dt);
                    return;
                }
                dt.arena[di] = dt.arena[si];
            }
        }
        dt.entries[slot].val_off = dst as u16;
        dst += v_len;
    }
    dt.write_pos = dst as u16;
}

// RFC 7541 Section 4.4: Entry Eviction When Adding New Entries - Inserts (name, val) at
// the newest slot; empties the table if the entry exceeds current_max.
// Callers must not pass slices aliasing `dt.arena`.
abortfree fn hpack_dyn_insert(dt: HpackDynTable&, name: const u8[:], val: const u8[:]) {
    let raw_len = goose_core::add_sat_u64(name.len as u64, val.len as u64);
    let weight = goose_core::add_sat_u64(raw_len, HPACK_ENTRY_OVERHEAD);
    let eff_max = min(dt.current_max, HPACK_MAX_DYN_ARENA as u32) as u64;
    // Invariant(RFC 7541 Section 4.4): An entry larger than current_max empties the table
    //   instead of failing, keeping encoder and decoder indices aligned.
    if weight > eff_max {
        hpack_dyn_clear(dt);
        return;
    }
    hpack_dyn_evict_until(dt, (eff_max - weight) as u32);
    while dt.count >= (HPACK_MAX_DYN_ENTRIES as u16) {
        hpack_dyn_evict_oldest(dt);
    }
    if dt.write_pos + raw_len > (HPACK_MAX_DYN_ARENA as u64) {
        hpack_dyn_compact(dt);
    }
    let n_off = dt.write_pos as i64;
    let v_off = n_off + name.len;
    let end_off = v_off + val.len;
    guard n_off >= 0 && end_off <= HPACK_MAX_DYN_ARENA else {
        hpack_dyn_clear(dt);
        return;
    }
    for i in name.len {
        let di = n_off + i;
        guard di >= 0 && di < HPACK_MAX_DYN_ARENA else {
            hpack_dyn_clear(dt);
            return;
        }
        dt.arena[di] = name[i];
    }
    for i in val.len {
        let di = v_off + i;
        guard di >= 0 && di < HPACK_MAX_DYN_ARENA else {
            hpack_dyn_clear(dt);
            return;
        }
        dt.arena[di] = val[i];
    }
    let slot = (((dt.head as u32) + dt.count) & HPACK_DYN_MASK) as i64;
    guard slot >= 0 && slot < HPACK_MAX_DYN_ENTRIES else {
        hpack_dyn_clear(dt);
        return;
    }
    dt.entries[slot] = HpackDynEntry {
        name_off: n_off as u16, name_len: name.len as u16,
        val_off:  v_off as u16, val_len: val.len as u16,
    };
    dt.write_pos = end_off as u16;
    dt.count += 1;
    dt.used_bytes = goose_core::add_sat_u32(dt.used_bytes, weight as u32);
}

abortfree fn hpack_dyn_get(
    dt:      const HpackDynTable&,
    ext_idx: u64,
) -> const u8[:], const u8[:], bool {
    let ok_h = ext_idx > (HPACK_STATIC_COUNT as u64) &&
        dt.count <= (HPACK_MAX_DYN_ENTRIES as u16) && dt.head <= HPACK_DYN_MASK;
    guard ok_h else { return "", "", false; }
    let off = goose_core::sub_sat_u64(ext_idx, (HPACK_STATIC_COUNT + 1) as u64);
    guard off < dt.count else { return "", "", false; }
    let tail = (dt.head as u32) + dt.count - 1;
    let slot = ((tail - (off as u32)) & HPACK_DYN_MASK) as i64;
    guard slot >= 0 && slot < HPACK_MAX_DYN_ENTRIES else { return "", "", false; }
    let e = dt.entries[slot];
    let n_off = e.name_off as i64;
    let n_end = n_off + e.name_len;
    let v_off = e.val_off as i64;
    let v_end = v_off + e.val_len;
    guard n_off >= 0 && n_end >= n_off && n_end <= dt.arena.len else { return "", "", false; }
    guard v_off >= 0 && v_end >= v_off && v_end <= dt.arena.len else { return "", "", false; }
    return dt.arena[n_off..n_end], dt.arena[v_off..v_end], true;
}

abortfree fn hpack_dyn_find(
    dt:   const HpackDynTable&,
    name: const u8[:],
    val:  const u8[:],
) -> u64, bool {
    var name_hit: u64 = 0;
    let live = min(dt.count as i64, HPACK_MAX_DYN_ENTRIES);
    for i in live {
        let ext_idx = ((HPACK_STATIC_COUNT + 1) as u64) + (i as u64);
        let dn, dv, ok = hpack_dyn_get(dt, ext_idx);
        guard ok && hpack_ct_eq_bytes(dn, name) else { continue; }
        if hpack_ct_eq_bytes(dv, val) { return ext_idx, true; }
        if name_hit == 0 { name_hit = ext_idx; }
    }
    return name_hit, false;
}

// RFC 7541 Section 5.1: Integer Representation - Decodes an N-bit prefixed integer.
// Transactional: `idx` is unchanged when returning `ok = false`.
//
// Example:
//   src = [0x1F, 0x9A, 0x0A], idx = 0, prefix_bits = 5
//   returns: val = 1337, ok = true, idx = 3
abortfree fn hpack_decode_int(src: const u8[:], idx: i64&, prefix_bits: u8) -> u64, bool {
    let start = idx;
    guard start >= 0 && start < src.len && prefix_bits >= 1 && prefix_bits <= 8 else {
        return 0, false;
    }
    let mask = (((1 as u32) << prefix_bits) - 1) as u8;
    var val = (src[start] & mask) as u64;
    var cur = start + 1;
    if val < mask {
        idx = cur;
        return val, true;
    }
    var shift: u32 = 0;
    while cur >= 0 && cur < src.len {
        let b = src[cur];
        cur += 1;
        let payload = (b & 0x7F) as u64;
        // Defense(Integer Shift Overflow / FIND-401): Reject continuation bytes past shift 28
        //   or payload > 0x0F at shift 28 before shifting or adding.
        if shift >= HPACK_MAX_INT_SHIFT && (shift > HPACK_MAX_INT_SHIFT || payload > 0x0F) {
            return 0, false;
        }
        let term = payload << shift;
        guard term <= HPACK_MAX_INT_VALUE - val else { return 0, false; }
        val += term;
        if (b & 0x80) == 0 {
            idx = cur;
            return val, true;
        }
        shift += 7;
    }
    return 0, false;
}

// RFC 7541 Section 5.1: Integer Representation - Encodes an N-bit prefixed integer.
// Transactional: `pos` is unchanged when returning `false`.
//
// Example:
//   val = 1337, prefix_bits = 5, prefix_mask = 0x00, pos = 0
//   writes: [0x1F, 0x9A, 0x0A], returns: true, pos = 3
abortfree fn hpack_encode_int(
    out:         u8[:],
    pos:         i64&,
    val:         u64,
    prefix_bits: u8,
    prefix_mask: u8,
) -> bool {
    let saved = pos;
    guard saved >= 0 && saved < out.len && prefix_bits >= 1 && prefix_bits <= 8 else { return false; }
    let max_p = ((1 as u64) << prefix_bits) - 1;
    if val < max_p {
        out[saved] = prefix_mask | (val as u8);
        pos = saved + 1;
        return true;
    }
    out[saved] = prefix_mask | (max_p as u8);
    var cur = saved + 1;
    var rem = val - max_p;
    while rem >= 128 {
        guard cur >= 0 && cur < out.len else {
            pos = saved;
            return false;
        }
        out[cur] = (0x80 | (rem & 0x7F)) as u8;
        cur += 1;
        rem = rem >> 7;
    }
    guard cur >= 0 && cur < out.len else {
        pos = saved;
        return false;
    }
    out[cur] = (rem & 0x7F) as u8;
    pos = cur + 1;
    return true;
}

// RFC 7541 Section 5.2: String Literal Representation - Decodes Appendix B Huffman bytes.
// Returns decoded byte count (>= 0) on success, or -1 on EOS, bad padding, or overflow.
//
// Example:
//   src = [0xF1, 0xE3, 0xC2, 0xE5, 0xF2, 0x3A, 0x6B, 0xA0, 0xAB, 0x90, 0xF4, 0xFF]
//   returns: 15 (with dst[..15] = "www.example.com")
abortfree fn hpack_huff_decode(src: const u8[:], dst: u8[:]) -> i64 {
    guard src.len > 0 else { return 0; }
    var out_idx:      i64 = 0;
    var last_sym_end: i64 = 0;
    var state:        u32 = 0;
    var flags:        u32 = rfc_internal::HUFF_ACCEPTED;
    for i in src.len {
        let b = src[i] as u32;
        var nib = b >> 4;
        for step in 2 {
            let d = rfc_internal::HUFF_DECODE_TABLE_PACKED[((state << 4) | nib) & 0x0FFF];
            let f = (d >> 8) & 0xFF;
            guard (f & rfc_internal::HUFF_FAIL) == 0 else { return -1; }
            if (f & rfc_internal::HUFF_SYM) != 0 {
                guard out_idx >= 0 && out_idx < dst.len else { return -1; }
                dst[out_idx] = ((d >> 16) & 0xFF) as u8;
                out_idx += 1;
                last_sym_end = i + 1;
            }
            state = d & 0xFF;
            flags = f;
            nib = b & 0x0F;
        }
    }
    // Defense(RFC 7541 Section 5.2 EOS & Padding): Final state must accept EOS-prefix padding
    //   and last symbol must finish in the final byte (strictly <= 7 padding bits).
    let ok = (flags & rfc_internal::HUFF_ACCEPTED) != 0 && last_sym_end == src.len;
    return if ok { out_idx } else { -1 };
}

abortfree fn hpack_huff_encode(out: u8[:], pos: i64&, src: const u8[:]) -> bool {
    let saved = pos;
    var cur = pos;
    var acc:   u64 = 0;
    var nbits: u32 = 0;
    for b in src {
        acc = (acc << rfc_internal::HUFF_SYM_LENS[b]) |
            rfc_internal::HUFF_SYM_CODES[b];
        nbits += rfc_internal::HUFF_SYM_LENS[b];
        while nbits >= 8 {
            guard cur >= 0 && cur < out.len else {
                pos = saved;
                return false;
            }
            nbits -= 8;
            out[cur] = ((acc >> nbits) & 0xFF) as u8;
            cur += 1;
        }
    }
    if nbits > 0 {
        guard cur >= 0 && cur < out.len else {
            pos = saved;
            return false;
        }
        let pad_bits = (8 - nbits) as u64;
        out[cur] = (((acc << pad_bits) | (((1 as u64) << pad_bits) - 1)) & 0xFF) as u8;
        cur += 1;
    }
    pos = cur;
    return true;
}

// RFC 7541 Section 5.2: String Literal Representation - Decodes raw or Huffman string into
// `scratch`. Transactional: `idx` and `scratch` are unchanged on `false`.
//
// Example:
//   src = [0x03, 'a', 'b', 'c'], idx = 0
//   returns: off = 0, len = 3, ok = true, idx = 4
fn hpack_decode_string(src: const u8[:], idx: i64&, scratch: u8[..16384]&) -> u16, u16, bool {
    let saved_idx = idx;
    guard saved_idx >= 0 && saved_idx < src.len else { return 0, 0, false; }
    let is_huff = (src[saved_idx] & HPACK_STR_HUFF_FLAG) != 0;
    var cur = saved_idx;
    let str_len, ok_len = hpack_decode_int(src, cur, 7);
    guard ok_len && str_len <= (MAX_QUILL_SCRATCH_BYTES as u64) else { return 0, 0, false; }
    let end = goose_core::add_sat_i64(cur, str_len as i64);
    guard cur >= 0 && end >= cur && end <= src.len else { return 0, 0, false; }
    let raw = src[cur..end];
    if !is_huff {
        let off, len, ok_app = quill_scratch_append(scratch, raw);
        guard ok_app else { return 0, 0, false; }
        idx = end;
        return off, len, true;
    }
    let mark = scratch.len;
    guard raw.len > 0 else { idx = end; return mark as u16, 0, true; }
    let max_out = min(goose_core::sub_sat_i64(scratch.cap, mark), goose_core::add_sat_i64(raw.len, raw.len));
    guard mark >= 0 && max_out >= 0 && max_out <= scratch.cap - mark else {
        return 0, 0, false;
    }
    scratch.resize(mark + max_out, 0);
    guard mark <= scratch.len else {
        scratch.resize(mark);
        idx = saved_idx;
        return 0, 0, false;
    }
    let n = hpack_huff_decode(raw, scratch[mark..]);
    if n < 0 {
        if mark <= scratch.len { hpack_zeroize_slice(scratch[mark..]); }
        scratch.resize(mark);
        idx = saved_idx;
        return 0, 0, false;
    }
    scratch.resize(mark + n);
    idx = end;
    return mark as u16, n as u16, true;
}

abortfree fn hpack_encode_str(out: u8[:], pos: i64&, raw: const u8[:], use_huff: bool) -> bool {
    let saved = pos;
    if use_huff {
        var bits: u64 = 0;
        for b in raw { bits = goose_core::add_sat_u64(bits, rfc_internal::HUFF_SYM_LENS[b]); }
        let hlen = goose_core::add_sat_u64(bits, 7) >> 3;
        if hlen < (raw.len as u64) {
            if hpack_encode_int(out, pos, hlen, 7, HPACK_STR_HUFF_FLAG) &&
                hpack_huff_encode(out, pos, raw) {
                return true;
            }
            pos = saved;
            return false;
        }
    }
    guard hpack_encode_int(out, pos, raw.len as u64, 7, 0x00) else {
        pos = saved;
        return false;
    }
    let base = pos;
    let end = base + raw.len;
    guard base >= 0 && end >= base && end <= out.len else {
        pos = saved;
        return false;
    }
    out[base..end].copy_from(raw);
    pos = end;
    return true;
}

// RFC 9113 Section 8.2.1: Field Validity - Lowercase tchar names and CTL/OWS-free values.
abortfree fn hpack_valid_field(name: const u8[:], val: const u8[:], check_name: bool) -> bool {
    if check_name {
        guard name.len > 0 else { return false; }
        let start: i64 = if name[0] == ':' { 1 } else { 0 };
        guard start < name.len else { return false; }
        for b in name[start..] {
            if (b >= 'A' && b <= 'Z') || !goose_core::is_tchar(b) { return false; }
        }
    }
    guard val.len > 0 else { return true; }
    let head = val[0];
    let tail = val[val.len - 1];
    if head == ' ' || head == '\t' || tail == ' ' || tail == '\t' { return false; }
    for b in val {
        if (b < 0x20 && b != '\t') || b == 0x7F { return false; }
    }
    return true;
}

fn hpack_pseudo_syntax_ok(bit: u8, val: const u8[:]) -> bool {
    if bit == HPACK_PSEUDO_STATUS {
        guard val.len == 3 && val[0] >= '0' && val[0] <= '9' &&
              val[1] >= '0' && val[1] <= '9' && val[2] >= '0' && val[2] <= '9' else {
            return false;
        }
        let code = ((val[0] - 48) as i32) * 100 +
            ((val[1] - 48) as i32) * 10 + (val[2] - 48);
        return code >= 100 && code <= 599 && code != 101;
    }
    if bit == HPACK_PSEUDO_METHOD { return is_valid_h2_method(val); }
    if bit == HPACK_PSEUDO_SCHEME { return is_valid_h2_scheme(val); }
    if bit == HPACK_PSEUDO_PATH { return is_valid_h2_path(val); }
    return true;
}

fn hpack_record_pseudo(st: HpackBlockState&, name: const u8[:], val: const u8[:]) -> ProtoError {
    // RFC 9113 Section 8.1: HTTP Message Framing - Trailers MUST NOT contain pseudo-header fields.
    guard st.kind != HpackBlockKind.Trailers && !st.seen_regular && val.len > 0 else {
        return ProtoError.ProtocolError;
    }
    let bit: u8 = if name == ":method" { HPACK_PSEUDO_METHOD }
        else if name == ":scheme" { HPACK_PSEUDO_SCHEME }
        else if name == ":authority" { HPACK_PSEUDO_AUTHORITY }
        else if name == ":path" { HPACK_PSEUDO_PATH }
        else if name == ":status" { HPACK_PSEUDO_STATUS }
        else if name == ":protocol" { HPACK_PSEUDO_PROTOCOL }
        else { 0 };
    guard bit != 0 && (st.pseudo_mask & bit) == 0 else { return ProtoError.ProtocolError; }
    guard hpack_pseudo_syntax_ok(bit, val) else { return ProtoError.ProtocolError; }
    st.pseudo_mask |= bit;
    if bit == HPACK_PSEUDO_METHOD {
        st.seen_connect = val == "CONNECT";
        st.seen_options = val == "OPTIONS";
    } else if bit == HPACK_PSEUDO_PATH {
        st.seen_path_star = val == "*";
    }
    return ProtoError.None;
}

// RFC 9113 Section 8.3: HTTP Control Data - Checks mandatory and role-valid pseudo-headers.
abortfree fn hpack_check_mandatory_pseudos(st: const HpackBlockState&) -> ProtoError {
    let m = st.pseudo_mask;
    if st.kind == HpackBlockKind.Trailers {
        return if m == 0 { ProtoError.None } else { ProtoError.ProtocolError };
    }
    if st.kind == HpackBlockKind.ResponseHeaders {
        return if m == HPACK_PSEUDO_STATUS { ProtoError.None } else { ProtoError.ProtocolError };
    }
    guard (m & HPACK_PSEUDO_STATUS) == 0 else { return ProtoError.ProtocolError; }
    let req_base = HPACK_PSEUDO_METHOD | HPACK_PSEUDO_SCHEME | HPACK_PSEUDO_PATH;
    guard (m & HPACK_PSEUDO_METHOD) != 0 else { return ProtoError.ProtocolError; }
    if st.seen_path_star && !st.seen_options { return ProtoError.ProtocolError; }
    if st.seen_connect && (m & HPACK_PSEUDO_PROTOCOL) == 0 {
        let ok = (m & HPACK_PSEUDO_AUTHORITY) != 0 &&
            (m & (HPACK_PSEUDO_SCHEME | HPACK_PSEUDO_PATH)) == 0;
        return if ok { ProtoError.None } else { ProtoError.ProtocolError };
    }
    guard (m & req_base) == req_base else { return ProtoError.ProtocolError; }
    if (m & HPACK_PSEUDO_PROTOCOL) != 0 &&
        (!st.seen_connect || (m & HPACK_PSEUDO_AUTHORITY) == 0) {
        return ProtoError.ProtocolError;
    }
    return ProtoError.None;
}

fn hpack_commit_decoded_field(
    st:            HpackBlockState&,
    quill:         Quill&,
    scratch:       const u8[:],
    entry:         QuillEntry,
    name:          const u8[:],
    max_list_size: u32,
) -> ProtoError {
    if (entry.flags & QUILL_FLAG_NEVER_INDEX) != 0 { st.had_sensitive = true; }
    let val = if entry.src_kind == QUILL_SRC_STATIC_BOTH {
        let si = entry.static_idx as i64;
        guard si >= 1 && si < 62 else { return ProtoError.CompressionError; }
        HPACK_STATIC_VALS[si]
    } else {
        let v_off = entry.val_off as i64;
        let v_end = v_off + entry.val_len;
        guard v_off >= 0 && v_end >= v_off && v_end <= scratch.len else {
            return ProtoError.CompressionError;
        }
        scratch[v_off..v_end]
    };
    let field_sz = goose_core::add_sat_u64(
        goose_core::add_sat_u64(name.len as u64, val.len as u64), HPACK_ENTRY_OVERHEAD,
    );
    st.list_size = goose_core::add_sat_u64(st.list_size, field_sz);
    guard st.list_size <= max_list_size else { return ProtoError.HeadersTooLarge; }
    let check_name = entry.src_kind != QUILL_SRC_STATIC_NAME;
    var err = if entry.src_kind != QUILL_SRC_STATIC_BOTH &&
        !hpack_valid_field(name, val, check_name) {
        ProtoError.InvalidHeader
    } else {
        ProtoError.None
    };
    if err == ProtoError.None && name.len > 0 && name[0] == ':' {
        err = hpack_record_pseudo(st, name, val);
    } else if err == ProtoError.None {
        st.seen_regular = true;
    }
    if err == ProtoError.None {
        err = quill_push_validated(quill, entry, name, val, true, scratch);
    }
    if err != ProtoError.None && st.first_err == ProtoError.None { st.first_err = err; }
    return ProtoError.None;
}

// RFC 7541 Section 6.3: Dynamic Table Size Update - Allowed only at block start.
//
// Example:
//   src = [0x20], idx = 0, dt.max_allowed = 4096
//   returns: ProtoError.None, idx = 1, dt.current_max = 0
fn hpack_decode_size_update(
    dt:  HpackDynTable&,
    st:  HpackBlockState&,
    src: const u8[:],
    idx: i64&,
) -> ProtoError {
    guard st.updates_allowed && st.update_count < HPACK_MAX_SIZE_UPDATES else {
        return ProtoError.CompressionError;
    }
    st.update_count = goose_core::add_sat_u32(st.update_count, 1);
    let new_max, ok = hpack_decode_int(src, idx, 5);
    guard ok && new_max <= dt.max_allowed else { return ProtoError.CompressionError; }
    dt.current_max = new_max as u32;
    hpack_dyn_evict_until(dt, dt.current_max);
    return ProtoError.None;
}

// RFC 7541 Section 6.1: Indexed Header Field Representation - Zero-copy for static entries.
//
// Example:
//   src = [0x82], idx = 0
//   returns: ProtoError.None, idx = 1 (":method: GET")
fn hpack_decode_indexed(
    dt:            const HpackDynTable&,
    st:            HpackBlockState&,
    src:           const u8[:],
    idx:           i64&,
    quill:         Quill&,
    scratch:       u8[..16384]&,
    max_list_size: u32,
) -> ProtoError {
    st.updates_allowed = false;
    let h_idx, ok_int = hpack_decode_int(src, idx, 7);
    guard ok_int && h_idx > 0 else { return ProtoError.CompressionError; }
    // Quirk(HPACK Static Table): Indices 1..61 stay zero-copy in QuillView via
    //   QUILL_SRC_STATIC_BOTH; dynamic entries copy into scratch so later 01xxxxxx
    //   evictions cannot invalidate emitted slices.
    if h_idx <= HPACK_STATIC_COUNT {
        let si = h_idx as i64;
        guard si >= 1 && si < 62 else { return ProtoError.CompressionError; }
        let e = QuillEntry { static_idx: h_idx as u8, src_kind: QUILL_SRC_STATIC_BOTH, .. };
        let name = HPACK_STATIC_NAMES[si];
        return hpack_commit_decoded_field(st, quill, scratch[..], e, name, max_list_size);
    }
    let dn, dv, ok_d = hpack_dyn_get(dt, h_idx);
    guard ok_d else { return ProtoError.CompressionError; }
    let n_off, n_len, ok_n = quill_scratch_append(scratch, dn);
    let v_off, v_len, ok_v = quill_scratch_append(scratch, dv);
    guard ok_n && ok_v else { return ProtoError.HeadersTooLarge; }
    let e = QuillEntry {
        name_off: n_off, name_len: n_len, val_off: v_off, val_len: v_len,
        src_kind: QUILL_SRC_SCRATCH, ..
    };
    let no = n_off as i64;
    let ne = no + n_len;
    guard no >= 0 && ne >= no && ne <= scratch.len else { return ProtoError.CompressionError; }
    let name_s = scratch[no..ne];
    return hpack_commit_decoded_field(st, quill, scratch[..], e, name_s, max_list_size);
}

// RFC 7541 Section 6.2: Literal Header Field Representation (01, 0000, 0001).
//
// Example:
//   src = [0x10, 0x01, 'k', 0x01, 'v'], idx = 0, first_byte = 0x10
//   returns: ProtoError.None, idx = 5 (QUILL_FLAG_NEVER_INDEX set)
fn hpack_decode_literal(
    dt:            HpackDynTable&,
    st:            HpackBlockState&,
    src:           const u8[:],
    idx:           i64&,
    first_byte:    u8,
    quill:         Quill&,
    scratch:       u8[..16384]&,
    max_list_size: u32,
) -> ProtoError {
    st.updates_allowed = false;
    let is_inc = (first_byte & 0xC0) == HPACK_PREFIX_INC;
    let is_never = !is_inc && (first_byte & 0xF0) == HPACK_PREFIX_NEVER_IDX;
    let name_idx, ok_idx = hpack_decode_int(src, idx, if is_inc { 6 } else { 4 });
    guard ok_idx else { return ProtoError.CompressionError; }
    var n_off: u16 = 0;
    var n_len: u16 = 0;
    var src_kind = QUILL_SRC_SCRATCH;
    var static_i: u8 = 0;
    if name_idx == 0 {
        let off, len, ok_n = hpack_decode_string(src, idx, scratch);
        guard ok_n else { return ProtoError.CompressionError; }
        n_off = off;
        n_len = len;
    } else if name_idx <= HPACK_STATIC_COUNT {
        src_kind = QUILL_SRC_STATIC_NAME;
        static_i = name_idx as u8;
    } else {
        let dn, _, ok_d = hpack_dyn_get(dt, name_idx);
        guard ok_d else { return ProtoError.CompressionError; }
        let off, len, ok_n = quill_scratch_append(scratch, dn);
        guard ok_n else { return ProtoError.HeadersTooLarge; }
        n_off = off;
        n_len = len;
    }
    let v_off, v_len, ok_v = hpack_decode_string(src, idx, scratch);
    guard ok_v else { return ProtoError.CompressionError; }
    let e = QuillEntry {
        name_off:   n_off, name_len: n_len, val_off: v_off, val_len: v_len,
        static_idx: static_i, src_kind: src_kind,
        flags:      if is_never { QUILL_FLAG_NEVER_INDEX } else { 0 }, ..
    };
    let name_s = if src_kind == QUILL_SRC_STATIC_NAME {
        let si = static_i as i64;
        guard si >= 1 && si < 62 else { return ProtoError.CompressionError; }
        HPACK_STATIC_NAMES[si]
    } else {
        let no = n_off as i64;
        let ne = no + n_len;
        guard no >= 0 && ne >= no && ne <= scratch.len else { return ProtoError.CompressionError; }
        scratch[no..ne]
    };
    let vo = v_off as i64;
    let ve = vo + v_len;
    guard vo >= 0 && ve >= vo && ve <= scratch.len else { return ProtoError.CompressionError; }
    let val_s = scratch[vo..ve];
    if is_inc {
        let add_sz = goose_core::add_sat_u64(
            goose_core::add_sat_u64(name_s.len as u64, val_s.len as u64), HPACK_ENTRY_OVERHEAD,
        );
        guard goose_core::add_sat_u64(st.list_size, add_sz) <= max_list_size else {
            return ProtoError.HeadersTooLarge;
        }
        hpack_dyn_insert(dt, name_s, val_s);
    }
    return hpack_commit_decoded_field(st, quill, scratch[..], e, name_s, max_list_size);
}

// Decodes a complete request, response, or trailer HPACK block into `quill` and `scratch`.
// Enforces role-specific pseudo-header rules via `kind` (RFC 9113 Sections 8.1 and 8.3).
// On `HeadersTooLarge` or `CompressionError`, `dt` is NOT rolled back and the caller must
// close the connection. On stream-level errors (`InvalidHeader`, `ProtocolError`), decoding
// finishes so `dt` stays synced with the peer encoder while `quill` and `scratch` are wiped.
//
// Example:
//   src = [0x82, 0x86, 0x84], max_list_size = 8192, kind = HpackBlockKind.RequestHeaders
//   returns: ProtoError.None (GET http /)
fn hpack_decode_block(
    dt:            HpackDynTable&,
    src:           const u8[:],
    quill:         Quill&,
    scratch:       u8[..16384]&,
    max_list_size: u32,
    kind:          HpackBlockKind,
) -> ProtoError {
    quill_reset(quill, scratch);
    if kind == HpackBlockKind.Trailers { quill.msg_flags |= QUILL_MSG_IS_TRAILER; }
    var st = HpackBlockState { kind: kind, .. };
    var committed = false;
    defer if !committed {
        if st.had_sensitive || (quill.msg_flags & QUILL_MSG_HAS_SENSITIVE) != 0 {
            hpack_zeroize_slice(scratch[..]);
        }
        quill_reset(quill, scratch);
    };
    var idx: i64 = 0;
    while idx < src.len {
        let cur = idx;
        guard cur >= 0 && cur < src.len else { return ProtoError.CompressionError; }
        let b = src[cur];
        let err = if (b & 0x80) != 0 {
            hpack_decode_indexed(dt, st, src, idx, quill, scratch, max_list_size)
        } else if (b & 0xC0) == HPACK_PREFIX_INC {
            hpack_decode_literal(dt, st, src, idx, b, quill, scratch, max_list_size)
        } else if (b & 0xE0) == HPACK_PREFIX_SIZE_UPD {
            hpack_decode_size_update(dt, st, src, idx)
        } else {
            hpack_decode_literal(dt, st, src, idx, b, quill, scratch, max_list_size)
        };
        guard err == ProtoError.None else { return err; }
    }
    guard st.first_err == ProtoError.None else { return st.first_err; }
    let p_err = hpack_check_mandatory_pseudos(st);
    guard p_err == ProtoError.None else { return p_err; }
    committed = true;
    return ProtoError.None;
}

abortfree fn hpack_find_static(name: const u8[:], val: const u8[:], hint_idx: u8) -> u64, bool {
    if hint_idx >= 1 && hint_idx <= (HPACK_STATIC_COUNT as u8) {
        let hi = hint_idx as i64;
        if HPACK_STATIC_NAMES[hi] == name && HPACK_STATIC_VALS[hi] == val {
            return hi as u64, true;
        }
    }
    var name_hit: u64 = 0;
    for i in 1..62 {
        guard HPACK_STATIC_NAMES[i] == name else { continue; }
        if HPACK_STATIC_VALS[i] == val { return i as u64, true; }
        if name_hit == 0 { name_hit = i as u64; }
    }
    return name_hit, false;
}

abortfree inline fn hpack_is_volatile(name: const u8[:]) -> bool {
    return name == ":path" || name == "age" || name == "content-length" ||
        name == "etag" || name == "if-modified-since" || name == "if-none-match" ||
        name == "location" || name == "set-cookie";
}

abortfree fn hpack_norm_lower(name: const u8[:], buf: u8[..256]&) -> const u8[:], bool {
    var upper = false;
    for b in name {
        if b >= 'A' && b <= 'Z' { upper = true; break; }
    }
    if !upper { return name, true; }
    guard name.len <= buf.cap else { return "", false; }
    buf.clear();
    for b in name {
        guard buf.len < buf.cap else { return "", false; }
        buf.push(goose_core::ascii_to_lower(b));
    }
    return buf[..], true;
}

abortfree fn hpack_bit_set(lo: u64&, hi: u64&, idx: i64) {
    guard idx >= 0 && idx < 128 else { return; }
    if idx < 64 { lo |= (1 as u64) << (idx as u64); }
    else { hi |= (1 as u64) << ((idx - 64) as u64); }
}

abortfree fn hpack_bit_get(lo: u64, hi: u64, idx: i64) -> bool {
    guard idx >= 0 && idx < 128 else { return false; }
    if idx < 64 { return (lo & ((1 as u64) << (idx as u64))) != 0; }
    return (hi & ((1 as u64) << ((idx - 64) as u64))) != 0;
}

fn hpack_encode_pair(
    dt:        HpackDynTable&,
    enc:       HpackEncState&,
    out:       u8[:],
    name:      const u8[:],
    val:       const u8[:],
    hint_idx:  u8,
    flags:     u8,
    allow_inc: bool,
) -> ProtoError {
    let is_never = (flags & QUILL_FLAG_NEVER_INDEX) != 0;
    let s_idx, s_exact = hpack_find_static(name, val, hint_idx);
    if !is_never && s_exact {
        guard hpack_encode_int(out, enc.pos, s_idx, 7, HPACK_PREFIX_INDEXED) else {
            return ProtoError.OutputFull;
        }
        return ProtoError.None;
    }
    var d_idx: u64 = 0;
    if !is_never {
        let fd, d_exact = hpack_dyn_find(dt, name, val);
        d_idx = fd;
        if d_exact {
            guard hpack_encode_int(out, enc.pos, d_idx, 7, HPACK_PREFIX_INDEXED) else {
                return ProtoError.OutputFull;
            }
            return ProtoError.None;
        }
    }
    let weight = goose_core::add_sat_u64(
        goose_core::add_sat_u64(name.len as u64, val.len as u64), HPACK_ENTRY_OVERHEAD,
    );
    let q = (dt.current_max as u64) >> 2;
    let can_inc = !is_never && allow_inc && !hpack_is_volatile(name) &&
        weight <= goose_core::add_sat_u64(q, goose_core::add_sat_u64(q, q));
    let p_mask = if is_never { HPACK_PREFIX_NEVER_IDX }
        else if can_inc { HPACK_PREFIX_INC }
        else { HPACK_PREFIX_NO_IDX };
    let p_bits: u8 = if can_inc { 6 } else { 4 };
    let ref_idx = if s_idx > 0 { s_idx } else { d_idx };
    // Defense(CRIME/BREACH Compression Side Channel): Disable Huffman on NeverIndexed fields.
    let use_huff = !is_never;
    let pair_start = enc.pos;
    let ok_name = if ref_idx > 0 {
        hpack_encode_int(out, enc.pos, ref_idx, p_bits, p_mask)
    } else {
        hpack_encode_int(out, enc.pos, 0, p_bits, p_mask) &&
            hpack_encode_str(out, enc.pos, name, use_huff)
    };
    guard ok_name && hpack_encode_str(out, enc.pos, val, use_huff) else {
        if is_never && pair_start >= 0 && pair_start < out.len {
            hpack_zeroize_slice(out[pair_start..]);
        }
        return ProtoError.OutputFull;
    }
    // Invariant(RFC 7541 Section 4.4 / 6.2.1): Insert right after emitting 01xxxxxx so later
    //   fields in the same block resolve shifted or evicted dynamic table indices identically.
    if can_inc { hpack_dyn_insert(dt, name, val); }
    return ProtoError.None;
}

fn hpack_encode_client_pseudos(
    dt:   HpackDynTable&,
    enc:  HpackEncState&,
    view: const QuillView&,
    out:  u8[:],
) -> ProtoError {
    let m_idx = quill_find_id(view, KnownId.Method);
    guard m_idx >= 0 && m_idx < view.entries.len else { return ProtoError.InvalidHeader; }
    hpack_bit_set(enc.skip_lo, enc.skip_hi, m_idx);
    let m_val = quill_val(view, view.entries[m_idx]);
    let s_idx = quill_find_id(view, KnownId.Scheme);
    let a_idx = quill_find_id(view, KnownId.Authority);
    let h_idx = quill_find_id(view, KnownId.Host);
    let p_idx = quill_find_id(view, KnownId.Path);
    let pr_idx = quill_find_id(view, KnownId.Protocol);
    var err = hpack_encode_pair(dt, enc, out, ":method", m_val, 2, 0, false);
    guard err == ProtoError.None else { return err; }
    let plain_connect = m_val == "CONNECT" && pr_idx < 0;
    if !plain_connect {
        let s_val = if s_idx >= 0 && s_idx < view.entries.len {
            hpack_bit_set(enc.skip_lo, enc.skip_hi, s_idx);
            quill_val(view, view.entries[s_idx])
        } else { "http" };
        err = hpack_encode_pair(dt, enc, out, ":scheme", s_val, 6, 0, false);
        guard err == ProtoError.None else { return err; }
    }
    if a_idx >= 0 && a_idx < view.entries.len {
        hpack_bit_set(enc.skip_lo, enc.skip_hi, a_idx);
        err = hpack_encode_pair(
            dt, enc, out, ":authority", quill_val(view, view.entries[a_idx]), 1, 0, true,
        );
    } else if h_idx >= 0 && h_idx < view.entries.len {
        hpack_bit_set(enc.skip_lo, enc.skip_hi, h_idx);
        err = hpack_encode_pair(
            dt, enc, out, ":authority", quill_val(view, view.entries[h_idx]), 1, 0, true,
        );
    }
    guard err == ProtoError.None else { return err; }
    if pr_idx >= 0 && pr_idx < view.entries.len {
        hpack_bit_set(enc.skip_lo, enc.skip_hi, pr_idx);
        err = hpack_encode_pair(
            dt, enc, out, ":protocol", quill_val(view, view.entries[pr_idx]), 0, 0, false,
        );
        guard err == ProtoError.None else { return err; }
    }
    if !plain_connect {
        guard p_idx >= 0 && p_idx < view.entries.len else { return ProtoError.InvalidHeader; }
        hpack_bit_set(enc.skip_lo, enc.skip_hi, p_idx);
        err = hpack_encode_pair(
            dt, enc, out, ":path", quill_val(view, view.entries[p_idx]), 4, 0, false,
        );
    }
    return err;
}

fn hpack_encode_server_pseudos(
    dt:   HpackDynTable&,
    enc:  HpackEncState&,
    view: const QuillView&,
    out:  u8[:],
) -> ProtoError {
    let st_idx = quill_find_id(view, KnownId.Status);
    if st_idx >= 0 && st_idx < view.entries.len {
        hpack_bit_set(enc.skip_lo, enc.skip_hi, st_idx);
        return hpack_encode_pair(
            dt, enc, out, ":status", quill_val(view, view.entries[st_idx]), 8, 0, false,
        );
    }
    let code = view.status_code;
    guard code >= 100 && code <= 599 && code != 101 else { return ProtoError.InvalidHeader; }
    var buf: u8[3] = [
        (48 + (code / 100)) as u8, (48 + ((code / 10) % 10)) as u8, (48 + (code % 10)) as u8,
    ];
    return hpack_encode_pair(dt, enc, out, ":status", buf[..], 8, 0, false);
}

// Encodes `view` into `out` for the given sender `role` (RFC 7541, RFC 9113 Section 8.2).
// Emits pending 001xxxxx table-size updates (RFC 7541 Section 6.3), pseudo-headers, and
// regular headers while updating `dt` immediately after each 01xxxxxx field (RFC 7541
// Sections 4.4 and 6.2.1). On any error, rolls `dt` back and zeroizes `out[..enc.pos]`.
fn hpack_encode_block(
    dt:   HpackDynTable&,
    view: const QuillView&,
    role: Role,
    out:  u8[:],
) -> i64, ProtoError {
    let saved_dt: HpackDynTable = dt;
    var enc = HpackEncState { .. };
    var committed = false;
    defer if !committed {
        dt = saved_dt;
        let p = enc.pos;
        if p > 0 && p <= out.len { hpack_zeroize_slice(out[..p]); }
    };
    if dt.size_upd_pend {
        guard hpack_encode_int(out, enc.pos, dt.min_pending, 5, HPACK_PREFIX_SIZE_UPD) else {
            return 0, ProtoError.OutputFull;
        }
        if dt.max_allowed > dt.min_pending {
            let ok_max = hpack_encode_int(
                out, enc.pos, dt.max_allowed, 5, HPACK_PREFIX_SIZE_UPD,
            );
            guard ok_max else { return 0, ProtoError.OutputFull; }
        }
        dt.current_max = dt.max_allowed;
        dt.min_pending = dt.max_allowed;
        dt.size_upd_pend = false;
    }
    if (view.msg_flags & QUILL_MSG_IS_TRAILER) == 0 {
        let p_err = match role {
            Server => hpack_encode_server_pseudos(dt, enc, view, out),
            Client => hpack_encode_client_pseudos(dt, enc, view, out),
        };
        guard p_err == ProtoError.None else { return 0, p_err; }
    }
    var low_buf: u8[..256] = [];
    for i in view.entries.len {
        guard i >= 0 && i < view.entries.len else { break; }
        let e = view.entries[i];
        if hpack_bit_get(enc.skip_lo, enc.skip_hi, i) || (e.flags & QUILL_FLAG_HOP_BY_HOP) != 0 {
            continue;
        }
        if e.src_kind == QUILL_SRC_STATIC_BOTH && (e.flags & QUILL_FLAG_NEVER_INDEX) == 0 &&
            e.static_idx >= 1 && e.static_idx <= (HPACK_STATIC_COUNT as u8) {
            let si = e.static_idx as i64;
            guard si >= 1 && si < 62 else { continue; }
            let s_name = HPACK_STATIC_NAMES[si];
            if s_name.len > 0 && s_name[0] == ':' { continue; }
            let ok_idx = hpack_encode_int(out, enc.pos, e.static_idx, 7, HPACK_PREFIX_INDEXED);
            guard ok_idx else { return 0, ProtoError.OutputFull; }
            continue;
        }
        let raw_name = quill_name(view, e);
        if raw_name.len == 0 || raw_name[0] == ':' { continue; }
        let name, ok_n = hpack_norm_lower(raw_name, low_buf);
        guard ok_n else { return 0, ProtoError.InvalidHeader; }
        if name == "transfer-encoding" { continue; }
        let err = hpack_encode_pair(dt, enc, out, name, quill_val(view, e), e.static_idx, e.flags, true);
        guard err == ProtoError.None else { return 0, err; }
    }
    committed = true;
    return enc.pos, ProtoError.None;
}

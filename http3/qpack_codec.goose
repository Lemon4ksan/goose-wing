// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === QPACK Primitive Codecs, Static Table & Field Validators (RFC 9204) ===
//
// Module map:
//   static  -> get_qpack_static_field / find_qpack_static_field
//   prefix  -> qpack_decode_int / {decode,encode}_ric / {decode,encode}_base / decode_qpack_string
//   checked -> validate_qpack_field_{name,val} / emit_field_checked
//
// Usage:
//   let entry, ok = http3::get_qpack_static_field(0);
//   let val, consumed, valid = http3::qpack_decode_int(src, 0, 7);

// Leaf QPACK primitive codecs, static/dynamic lookups, and syntax validators (RFC 9204).
namespace wing_http3;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.h3_quic;
import rfc.huffman;
import .internal;
import .types;

namespace core = wing_core;
namespace h3_internal = wing_h3_internal;
namespace rfc = wing_rfc;

// ---- Static Table Lookup (RFC 9204 Appendix A) -----------------------------

// Returns static table entry at 0-based index (0..98).
checkfree fn get_qpack_static_field(idx: u64) -> QpackStaticEntry, bool {
    let idx_i = idx as i64;
    guard idx < rfc::QPACK_STATIC_TABLE_SIZE && idx_i >= 0 && idx_i < 99 else {
        return QpackStaticEntry { .. }, false;
    }
    let row = h3_internal::QPACK_STATIC_TABLE[idx_i];
    return QpackStaticEntry { name: row.name, val: row.val }, true;
}

// 128-slot Minimal Perfect Hash over all 52 distinct RFC 9204 Appendix A static names.
// Entry format: (name_len << 8) | first_static_idx (0x00FF for empty slots).
const QPACK_MPH_MUL: u32 = 0x444824DD;

const QPACK_MPH_META: u16[128] = [
    0x00FF, 0x1D51, 0x00FF, 0x00FF, 0x00FF, 0x0957, 0x00FF, 0x00FF,
    0x040B, 0x00FF, 0x00FF, 0x00FF, 0x043B, 0x1E50, 0x0605, 0x00FF,
    0x00FF, 0x0F48, 0x00FF, 0x0958, 0x0D09, 0x0718, 0x00FF, 0x00FF,
    0x061D, 0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x0537, 0x00FF, 0x1108,
    0x0859, 0x00FF, 0x00FF, 0x2049, 0x00FF, 0x0A00, 0x00FF, 0x065A,
    0x00FF, 0x0C2C, 0x00FF, 0x075B, 0x00FF, 0x0D24, 0x00FF, 0x135D,
    0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x0E04, 0x00FF, 0x1303,
    0x0F1F, 0x0302, 0x00FF, 0x00FF, 0x0D0A, 0x00FF, 0x00FF, 0x070F,
    0x00FF, 0x070D, 0x0D54, 0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x00FF,
    0x0F60, 0x00FF, 0x00FF, 0x00FF, 0x0406, 0x00FF, 0x1C4C, 0x00FF,
    0x00FF, 0x103E, 0x0407, 0x1B23, 0x0A5F, 0x0A0E, 0x00FF, 0x00FF,
    0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x0753, 0x1D4F, 0x00FF, 0x163D,
    0x00FF, 0x0F61, 0x080C, 0x00FF, 0x065C, 0x1938, 0x00FF, 0x195E,
    0x00FF, 0x0501, 0x0716, 0x00FF, 0x00FF, 0x1755, 0x1C21, 0x102A,
    0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x0D20, 0x00FF,
    0x00FF, 0x0A56, 0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x00FF, 0x00FF,
];

// Number of contiguous rows starting at each name's first static table index (RFC 9204 Appendix A).
const QPACK_STATIC_CONTIG_LEN: u8[99] = [
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 7,
    0, 0, 0, 0, 0, 0, 2, 0, 5, 0, 0, 0, 0, 2, 0, 1,
    1, 2, 0, 1, 6, 0, 0, 0, 0, 0, 2, 0, 11, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 1, 3, 0, 0, 2, 0, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 3, 0, 0, 1,
    1, 2, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 2, 0,
];

// Marks RFC 9204 static indices 0..98 that are guaranteed valid regular non-trailer HTTP/3 headers
// (excludes pseudo-headers, content-length 4, and cookie 5).
const QPACK_STATIC_SAFE_REG: u8[99] = [
    0, 0, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1,
];

// Resolves exact value match among all RFC 9204 static rows sharing `first`'s header name.
checkfree fn match_qpack_static_val(first: i64, val: const u8[:]) -> u64, bool {
    guard first >= 0 && first < 99 else { return 0, false; }
    if first == 15 {
        if val == "GET" { return 17, true; }
        if val == "POST" { return 20, true; }
    } else if first == 22 {
        if val == "https" { return 23, true; }
        if val == "http" { return 22, true; }
        return 22, false;
    } else if first == 24 && val == "200" {
        return 25, true;
    }
    let run = QPACK_STATIC_CONTIG_LEN[first] as i64;
    if run == 1 {
        return first as u64, h3_internal::QPACK_STATIC_TABLE[first].val == val;
    }
    for off in run {
        let idx = first + off;
        guard idx >= 0 && idx < 99 else { break; }
        if h3_internal::QPACK_STATIC_TABLE[idx].val == val {
            return idx as u64, true;
        }
    }
    if first == 24 {
        for idx in 63..72 {
            if h3_internal::QPACK_STATIC_TABLE[idx].val == val {
                return idx as u64, true;
            }
        }
    } else if first == 33 && val == "*" {
        return 75, true;
    }
    return first as u64, false;
}

// Searches RFC 9204 static table in O(1) via 128-slot Minimal Perfect Hash.
// Returns `(0-based index, exact_value_match, name_found)`.
checkfree fn find_qpack_static_field_info(name: const u8[:], val: const u8[:]) -> u64, bool, bool {
    let nlen = name.len;
    guard nlen >= 3 && nlen <= 32 else { return 0, false, false; }
    let key = (((nlen as u32) << 24)
        | ((name[nlen >> 1] as u32) << 16)
        | ((name[nlen - 1] as u32) << 8)
        | name[0]) ^ (((name[1] as u32) << 12) | ((name[nlen - 2] as u32) << 4));
    let slot = ((key * QPACK_MPH_MUL) >> 25) as i64;
    guard slot >= 0 && slot < 128 else { return 0, false, false; }
    let meta = QPACK_MPH_META[slot];
    if (meta >> 8) != nlen {
        return 0, false, false;
    }
    let idx0 = (meta & 0xFF) as i64;
    guard idx0 >= 0 && idx0 < 99 else { return 0, false, false; }
    if h3_internal::QPACK_STATIC_TABLE[idx0].name != name {
        return 0, false, false;
    }
    let match_idx, exact = match_qpack_static_val(idx0, val);
    return match_idx, exact, true;
}

// Searches static table for matching name and optional value via O(1) 128-slot MPH dispatch.
// Returns (0-based index, exact_value_match).
checkfree fn find_qpack_static_field(name: const u8[:], val: const u8[:]) -> u64, bool {
    let idx, exact, _ = find_qpack_static_field_info(name, val);
    return idx, exact;
}

// ---- Prefix Integer, RIC, Base, and String Codecs --------------------------

// Decodes a QPACK prefixed integer up to 62 bits (RFC 9204 Section 4.1.1).
// Returns (value, next_offset, ok).
// Guarantees zero allocation, 62-bit boundary checks, and overflow detection.
//
// Example:
//   src = [0x0A], offset = 0, prefix_bits = 5
//   returns: 10, 1, true
checkfree fn qpack_decode_int(src: const u8[:], offset: u64, prefix_bits: u8) -> u64, u64, bool {
    let off_i = offset as i64;
    guard off_i >= 0 && off_i < src.len else { return 0, offset, false; }
    guard prefix_bits >= 1 && prefix_bits <= 8 else { return 0, offset, false; }

    let mask = (((1 as u32) << prefix_bits) - 1) as u8;
    var val = (src[off_i] & mask) as u64;
    if val < mask {
        return val, (off_i + 1) as u64, true;
    }

    // Multibyte continuation (RFC 7541 Section 5.1 & RFC 9204 Section 4.1.1)
    var shift: u32 = 0;
    for idx in (off_i + 1)..src.len {
        let b = src[idx];
        let payload = (b & 0x7F) as u64;

        // Up to 62 bits: maximum shift is 56
        if shift > 56 || (shift == 56 && (payload > 0x3F || (b & 0x80) != 0)) {
            return 0, idx as u64, false; // Exceeds 62 bits: RFC 9204 §4.1.1 overflow
        }

        let term = payload << shift;
        if (rfc::QUIC_VARINT_MAX - val) < term {
            return 0, idx as u64, false; // Overflow beyond 2^62 - 1
        }
        val += term;

        if (b & 0x80) == 0 {
            return val, (idx + 1) as u64, true;
        }
        shift += 7;
    }

    return 0, offset, false;
}

// Decodes Required Insert Count per RFC 9204 Section 4.5.1.1.
//
// Example:
//   enc_ric = 0, total_inserts = 0, max_cap = 4096
//   returns: 0, QpackError.None
checkfree fn decode_ric(enc_ric: u64, total_inserts: u64, max_cap: u64) -> u64, QpackError {
    if enc_ric == 0 {
        return 0, QpackError.None;
    }
    let max_entries = max_cap / rfc::QPACK_ENTRY_OVERHEAD;
    let full_range = 2 * max_entries;
    guard full_range > 0 && enc_ric <= full_range else {
        return 0, QpackError.DecompressionFailed;
    }
    guard (0xFFFFFFFFFFFFFFFF - total_inserts) >= max_entries else {
        return 0, QpackError.DecompressionFailed;
    }
    let max_value = total_inserts + max_entries;
    let max_wrapped = (max_value / full_range) * full_range;
    guard (0xFFFFFFFFFFFFFFFF - max_wrapped) >= (enc_ric - 1) else {
        return 0, QpackError.DecompressionFailed;
    }
    var ric = max_wrapped + enc_ric - 1;

    if ric > max_value {
        guard ric > full_range else {
            return 0, QpackError.DecompressionFailed;
        }
        ric -= full_range;
    }
    guard ric != 0 && ric <= 0x3FFFFFFFFFFFFFFF else {
        return 0, QpackError.DecompressionFailed;
    }
    return ric, QpackError.None;
}

// Encodes Required Insert Count per RFC 9204 Section 4.5.1.1.
checkfree fn encode_ric(ric: u64, max_cap: u64) -> u64 {
    if ric == 0 {
        return 0;
    }
    let max_entries = max_cap / rfc::QPACK_ENTRY_OVERHEAD;
    let full_range = 2 * max_entries;
    if full_range == 0 {
        return 0;
    }
    return (ric % full_range) + 1;
}

// Decodes Base index from sign bit S and DeltaBase (RFC 9204 Section 4.5.1.2).
// RFC 9204 §4.5.1.2: If Required Insert Count is 0, any non-negative Base is valid.
// Sign bit 1 is invalid when RIC is 0 since Base would be negative.
//
// Example:
//   sign_bit = 0, delta_base = 0, ric = 0
//   returns: 0, QpackError.None
// Defense(qpack-ric-base): Rejects RIC=0 with sign=1 and derives FullRange from
// max_capacity_bytes rather than shrunk capacity_bytes (RFC 9204 Section 4.5.1).
checkfree fn decode_base(sign_bit: u8, delta_base: u64, ric: u64) -> u64, QpackError {
    guard sign_bit == 0 || sign_bit == 1 else {
        return 0, QpackError.DecompressionFailed;
    }
    if ric == 0 {
        guard sign_bit == 0 else {
            return 0, QpackError.DecompressionFailed;
        }
        guard delta_base <= 0x3FFFFFFFFFFFFFFF else {
            return 0, QpackError.DecompressionFailed;
        }
        return delta_base, QpackError.None;
    }
    if sign_bit == 0 {
        guard (0xFFFFFFFFFFFFFFFF - ric) >= delta_base else {
            return 0, QpackError.DecompressionFailed;
        }
        let base = ric + delta_base;
        guard base <= 0x3FFFFFFFFFFFFFFF else {
            return 0, QpackError.DecompressionFailed;
        }
        return base, QpackError.None;
    }
    guard ric > delta_base else {
        return 0, QpackError.DecompressionFailed;
    }
    return ric - delta_base - 1, QpackError.None;
}

// Encodes Base index relative to RIC into sign bit and DeltaBase.
checkfree fn encode_base(base: u64, ric: u64) -> u8, u64 {
    if ric == 0 {
        return 0, 0;
    }
    if base >= ric {
        return 0, base - ric;
    }
    return 1, ric - base - 1;
}

// Decodes string literal with Huffman or raw octets (RFC 9204 Section 4.1.2).
//
// Example:
//   src = [0x05, 0x68, 0x65, 0x6C, 0x6C, 0x6F], offset = 0, prefix_bits = 7, out = []
//   returns: 6, true, out = "hello"
fn decode_qpack_string<B>(src: const u8[:], offset: u64, prefix_bits: u8, out: B&) -> u64, bool {
    let off_i = offset as i64;
    guard off_i >= 0 && off_i < src.len && prefix_bits >= 1 && prefix_bits <= 7 else { return offset, false; }
    let first_b = src[off_i];
    let is_huff = (first_b & ((1 as u8) << prefix_bits)) != 0;
    let pmask = (((1 as u32) << prefix_bits) - 1) as u8;
    let low = first_b & pmask;
    var str_len = low as u64;
    var next_off = offset + 1;
    if low == pmask {
        let dec_len, dec_off, ok_len = qpack_decode_int(src, offset, prefix_bits);
        guard ok_len else { return offset, false; }
        str_len = dec_len;
        next_off = dec_off;
    }

    let noff = next_off as i64;
    let slen = str_len as i64;
    guard noff >= 0 && slen >= 0 && slen <= src.len && noff <= src.len - slen else { return offset, false; }
    let end_i = noff + slen;
    guard end_i >= noff && end_i <= src.len else { return offset, false; }

    let raw_slice = src[noff..end_i];
    if is_huff {
        let ok_huff = rfc::huff_decode_bytes(raw_slice, out);
        guard ok_huff else { return offset, false; }
    } else {
        guard out.try_append(raw_slice) else { return offset, false; }
    }
    return next_off + str_len, true;
}

// ---- Field Syntax Validation & Dynamic Table Zero-Copy Lookup --------------

// RFC 9110/9114: Single-pass 8-byte SWAR field value validator rejecting leading/trailing OWS,
// 0x7F (DEL), and 0x00..0x1F except HTAB (0x09).
checkfree fn validate_qpack_field_val(val: const u8[:]) -> bool {
    let n = val.len;
    guard n > 0 else { return true; }
    let first = val[0];
    let last = val[n - 1];
    if first == ' ' || first == '\t' || last == ' ' || last == '\t' {
        return false;
    }
    var i: i64 = 0;
    while i >= 0 && i + 8 <= n {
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

// RFC 9114 Section 4.2: 8-byte SWAR fast-accept for lowercase ASCII letters ('a'..'z') and '-',
// falling back to `is_qpack_token_char` on digits/special token bytes.
checkfree fn validate_qpack_field_name(name: const u8[:]) -> bool {
    let n = name.len;
    guard n > 0 && (n > 1 || name[0] != ':') else { return false; }
    var i: i64 = if name[0] == ':' { 1 } else { 0 };
    while i >= 0 && i + 8 <= n {
        let w = goose_core::read_le_u64(name, i);
        // Borrow-free SWAR check for 'a'..'z' and '-': `lo7` (bit 7 = 0) guarantees zero
        // carry/borrow between lanes so `'-'` in lane k cannot mask `','` (0x2C) in lane k+1.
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
            if !h3_internal::is_qpack_token_char(name[hit]) {
                return false;
            }
            i = hit + 1;
            continue;
        }
        i += 8;
    }
    while i >= 0 && i < n {
        if !h3_internal::is_qpack_token_char(name[i]) {
            return false;
        }
        i += 1;
    }
    return true;
}

// Looks up an entry by absolute index in dynamic table in O(1), returning zero-copy slices into `tbl.arena`.
checkfree fn qpack_lookup_absolute(tbl: const QpackTable&, abs_idx: u64) -> const u8[:], const u8[:], bool {
    let n = tbl.entries.len;
    guard n > 0 else { return "", "", false; }
    let first_abs = tbl.entries[0].abs_index;
    guard abs_idx >= first_abs else { return "", "", false; }
    let diff = abs_idx - first_abs;
    guard diff < (n as u64) else { return "", "", false; }
    let pos = diff as i64;
    guard pos >= 0 && pos < n else { return "", "", false; }
    let e .= tbl.entries[pos];
    guard e.abs_index == abs_idx else { return "", "", false; }
    let n_start = e.name_off as i64;
    let n_end = n_start + e.name_len;
    let v_start = e.val_off as i64;
    let v_end = v_start + e.val_len;
    guard n_start >= 0 && n_start <= n_end && n_end <= 16384 else { return "", "", false; }
    guard v_start >= 0 && v_start <= v_end && v_end <= 16384 else { return "", "", false; }
    return tbl.arena[n_start..n_end], tbl.arena[v_start..v_end], true;
}

inline fn try_push_header_field<F>(out_fields: F&, field: const HeaderField&) -> bool {
    return out_fields.try_push(field);
}

inline fn try_push_header_field(out_fields: HeaderField[>..]&, field: const HeaderField&) -> bool {
    guard out_fields.len < 128 else { return false; }
    out_fields.push(field);
    return true;
}

// Emits a parsed field line, enforcing SETTINGS_MAX_FIELD_SECTION_SIZE + 32-byte overhead.
fn emit_field_checked<F>(
    out_fields:  F&,
    budget_left: u64&,
    name:        const u8[:],
    val:         const u8[:],
    never_index: bool = false,
) -> QpackError {
    guard validate_qpack_field_name(name) && validate_qpack_field_val(val) else {
        return QpackError.DecompressionFailed;
    }
    let cost = h3_internal::qpack_entry_cost(name.len as u64, val.len as u64);
    guard out_fields.len < 128 && budget_left >= cost else { return QpackError.HeaderListTooLarge; }
    var field = HeaderField { never_index: never_index, .. };
    guard field.name.try_set(name) &&
          field.value.try_set(val) &&
          try_push_header_field(out_fields, field) else {
        return QpackError.HeaderListTooLarge;
    }
    budget_left -= cost;
    return QpackError.None;
}

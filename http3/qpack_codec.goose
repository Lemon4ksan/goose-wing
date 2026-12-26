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

// Searches static table for matching name and optional value via O(1) name-length bucket dispatch.
// Returns (0-based index, exact_value_match).
fn find_qpack_static_field(name: const u8[:], val: const u8[:]) -> u64, bool {
    let start, end = h3_internal::qpack_candidate_range(name.len);
    guard start >= 0 && end >= start && end <= 99 else { return 0, false; }
    var matched_name_idx: i64 = 0;
    var name_found = false;
    for i in start..end {
        let idx: i64 = min(h3_internal::QPACK_LENGTH_CANDIDATES[i] as i64, 98);
        let entry = h3_internal::QPACK_STATIC_TABLE[idx];
        if entry.name == name {
            if entry.val == val {
                return idx as u64, true;
            }
            if !name_found {
                matched_name_idx = idx;
                name_found = true;
            }
        }
    }
    return matched_name_idx as u64, false;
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
    guard off_i >= 0 && off_i < src.len else { return offset, false; }
    let is_huff = (src[off_i] & ((1 as u8) << prefix_bits)) != 0;
    let str_len, next_off, ok_len = qpack_decode_int(src, offset, prefix_bits);
    guard ok_len else { return offset, false; }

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

checkfree fn validate_qpack_field_val(val: const u8[:]) -> bool {
    let n = val.len;
    guard n > 0 else { return true; }
    let first = val[0];
    let last = val[n - 1];
    if first == ' ' || first == '\t' || last == ' ' || last == '\t' {
        return false;
    }
    guard !val.contains_byte(0x7F) else { return false; }
    let ctl_idx = core::swar_find_ctl(val);
    if ctl_idx >= 0 && ctl_idx < n {
        for b in val[ctl_idx..] {
            if b < 0x20 && b != '\t' {
                return false;
            }
        }
    }
    return true;
}

fn validate_qpack_field_name(name: const u8[:]) -> bool {
    guard name.len > 0 && (name.len > 1 || name[0] != ':') else { return false; }
    for i in name.len {
        let c = name[i];
        if i == 0 && c == ':' {
            continue;
        }
        if !h3_internal::is_qpack_token_char(c) {
            return false;
        }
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

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === HPACK/QPACK Prefix-Integer & Huffman Codec (RFC 7541, RFC 9204) ===
//
// Module map:
//   huffman_tables_internal.goose        -> huff_decode_lookup (16 KiB LUT)
//   huff_decode_step / _packed / _bytes  -> nibble-driven decoder + EOS check
//   huff_encoded_byte_len / _encode_bytes -> Appendix B encoder
//   hpack_decode_int / hpack_encode_int  -> Section 5.1 prefix-integer codec
//   encode_hpack_string_literal          -> raw or Huffman string wire writer
//
// Usage:
//   var out: u8[..64] = [];
//   let ok = wing_rfc::encode_hpack_string_literal(out, "www.example.com", true);

// RFC 7541 Section 5.1 prefix-integer codec and Appendix B 256-state Huffman codec.
// Shared zero-allocation primitives used by both HTTP/2 HPACK and HTTP/3 QPACK (RFC 9204).
namespace wing_rfc;

import std;
import core.math.arithmetic;
import core.ufcs_base;
import .h2;
import .huffman_tables_internal;

namespace core = wing_core;
namespace rfc_internal = wing_rfc_internal;

// RFC 7541 / DoS cap on cumulative decoded Huffman bytes appended into a `u8[>..]` sink.
const HPACK_MAX_HUFF_OUT_BYTES: i64 = 65536;

// ---- huffman codec primitives --------------------------------------------

struct HuffContext {
    fstate: u8 = 0,
    flags:  u8 = 0x01, // HUFF_ACCEPTED at root
}

checkfree fn new_huff_context() -> HuffContext {
    return HuffContext { fstate: 0, flags: rfc_internal::HUFF_ACCEPTED };
}

// Decodes a slice of Huffman-encoded bytes into preallocated dst.
// Processes two 4-bit nibbles per byte without dynamic allocations or branches.
//
// Example:
//   src = [0x9C, 0xC5], dst_len = 0, is_final = true
//   returns: written = 3, ok = true
checkfree fn huff_decode_step(
    ctx:      HuffContext&,
    dst:      u8[:],
    dst_len:  u64,
    src:      const u8[:],
    is_final: bool,
) -> u64, bool {
    var state = ctx.fstate;
    var flags = ctx.flags;
    var out_idx = dst_len;
    var last_sym_byte: i64 = -1;
    let dst_cap = dst.len as u64;

    for c, i in src {
        // Step 1: High nibble (bits 7..4)
        let t1 = rfc_internal::huff_decode_lookup(state, c >> 4);
        if (t1.flags & rfc_internal::HUFF_FAIL) != 0 {
            return out_idx, false;
        }
        if (t1.flags & rfc_internal::HUFF_SYM) != 0 {
            let w1 = out_idx as i64;
            if out_idx >= dst_cap || w1 < 0 || w1 >= dst.len {
                return out_idx, false;
            }
            dst[w1] = t1.sym;
            out_idx++;
            last_sym_byte = i;
        }

        // Step 2: Low nibble (bits 3..0)
        let t2 = rfc_internal::huff_decode_lookup(t1.fstate, c & 0x0F);
        if (t2.flags & rfc_internal::HUFF_FAIL) != 0 {
            return out_idx, false;
        }
        if (t2.flags & rfc_internal::HUFF_SYM) != 0 {
            let w2 = out_idx as i64;
            if out_idx >= dst_cap || w2 < 0 || w2 >= dst.len {
                return out_idx, false;
            }
            dst[w2] = t2.sym;
            out_idx++;
            last_sym_byte = i;
        }

        state = t2.fstate;
        flags = t2.flags;
    }
    ctx.fstate = state;
    ctx.flags = flags;

    // EOS & Padding check (RFC 7541 Section 5.2 & RFC 9204 Section 4.1.2):
    // If final, state must be one of the accepted states (all '1' padding bits)
    // and padding MUST NOT exceed 7 bits (cannot consume a full byte after last symbol).
    if is_final {
        if (flags & rfc_internal::HUFF_ACCEPTED) == 0 {
            return out_idx, false;
        }
        if src.len > 0 && last_sym_byte != (src.len - 1) {
            return out_idx, false;
        }
    }
    return out_idx, true;
}

// Decodes RFC 7541 Appendix B Huffman-encoded `src` into `dst` using the 4096-entry
// nibble state transition table without scratch allocations.
// Returns decoded byte count (>= 0) on success, or -1 on invalid encoding or overflow.
//
// Example:
//   src = [0x9C, 0xC5], dst = [0; 4]
//   returns: 3 (with dst[..3] = "www")
checkfree fn huff_decode_packed(src: const u8[:], dst: u8[:]) -> i64 {
    let s_len = src.len;
    let d_len = dst.len;
    guard s_len >= 0 && d_len >= 0 else { return -1; }
    guard s_len > 0 else { return 0; }

    var out_idx:       i64 = 0;
    var last_sym_byte: i64 = 0;
    var state:         u32 = 0;
    var flags:         u32 = 0x01;

    for i in s_len {
        let c = src[i] as u32;
        let next_i = i + 1;

        let idx1 = ((state << 4) | (c >> 4)) as i64;
        guard idx1 >= 0 && idx1 < 4096 else { return -1; }
        let d1 = rfc_internal::HUFF_DECODE_TABLE_PACKED[idx1];
        let f1 = (d1 >> 8) & 0xFF;
        if (f1 & 0x04) != 0 { return -1; }
        if (f1 & 0x02) != 0 {
            guard out_idx >= 0 && out_idx < d_len else { return -1; }
            dst[out_idx] = ((d1 >> 16) & 0xFF) as u8;
            out_idx += 1;
            last_sym_byte = next_i;
        }
        state = d1 & 0xFF;

        let idx2 = ((state << 4) | (c & 0x0F)) as i64;
        guard idx2 >= 0 && idx2 < 4096 else { return -1; }
        let d2 = rfc_internal::HUFF_DECODE_TABLE_PACKED[idx2];
        let f2 = (d2 >> 8) & 0xFF;
        if (f2 & 0x04) != 0 { return -1; }
        if (f2 & 0x02) != 0 {
            guard out_idx >= 0 && out_idx < d_len else { return -1; }
            dst[out_idx] = ((d2 >> 16) & 0xFF) as u8;
            out_idx += 1;
            last_sym_byte = next_i;
        }
        state = d2 & 0xFF;
        flags = f2;
    }

    guard (flags & 0x01) != 0 && last_sym_byte == s_len else { return -1; }
    return out_idx;
}

// Decodes a Huffman-encoded byte slice into any bounded appendable buffer without scratch zeroing.
//
// Example:
//   src = [0x9C, 0xC5], out = []
//   returns: ok = true, out = "www"
// Defense(huff-out-cap): Fails closed when decoded bytes exceed output cap to prevent truncation
// or abort (RFC 7541 Section 5.2).
fn huff_decode_bytes<B>(src: const u8[:], out: B&) -> bool {
    if src.len == 0 {
        return true;
    }
    let start_len = out.len;
    if start_len < 0 || start_len >= out.cap {
        return false;
    }
    let avail = core::sub_sat_i64(out.cap, start_len);
    let max_out = core::add_sat_i64(src.len, src.len);
    let probe = min(avail, max_out);
    out.resize(core::add_sat_i64(start_len, probe), 0);
    guard start_len >= 0 && start_len <= out.len else {
        out.resize(start_len);
        return false;
    }
    let n = huff_decode_packed(src, out[start_len..]);
    if n < 0 {
        out.resize(start_len);
        return false;
    }
    out.resize(core::add_sat_i64(start_len, n));
    return true;
}

// Decodes a Huffman-encoded byte slice into a resizable `u8[>..]` buffer.
//
// Example:
//   src = [0x9C, 0xC5], out = []
//   returns: ok = true, out = "www"
fn huff_decode_bytes(src: const u8[:], out: u8[>..]&) -> bool {
    if src.len == 0 {
        return true;
    }
    let start_len = out.len;
    let max_out = core::add_sat_i64(src.len, src.len);
    guard src.len <= HPACK_MAX_HUFF_OUT_BYTES &&
        start_len >= 0 && start_len < HPACK_MAX_HUFF_OUT_BYTES else {
        return false;
    }
    let target_len = min(core::add_sat_i64(start_len, max_out), HPACK_MAX_HUFF_OUT_BYTES);
    out.resize(target_len, 0);
    guard start_len >= 0 && start_len <= out.len else {
        out.resize(start_len);
        return false;
    }
    let n = huff_decode_packed(src, out[start_len..]);
    if n < 0 {
        out.resize(start_len);
        return false;
    }
    out.resize(core::add_sat_i64(start_len, n));
    return true;
}

// Calculates the exact Huffman-encoded byte length of an uncompressed string.
checkfree fn huff_encoded_byte_len(src: const u8[:]) -> u64 {
    var total_bits: i64 = 0;
    for b in src {
        total_bits += rfc_internal::HUFF_SYM_LENS[b];
    }
    return ((total_bits + 7) / 8) as u64;
}

// Encodes uncompressed bytes using canonical RFC 7541 Huffman code into out.
fn huff_encode_bytes<B>(src: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var acc = 0 as u64;
    var nbits: u32 = 0;

    for b in src {
        let code = rfc_internal::HUFF_SYM_CODES[b] as u64;
        let clen = rfc_internal::HUFF_SYM_LENS[b] as u32;
        acc = (acc << clen) | code;
        nbits += clen;

        while nbits >= 8 {
            nbits -= 8;
            guard out.try_push(((acc >> nbits) & 0xFF) as u8) else { return false; }
        }
    }

    // RFC 7541 Section 5.2: pad remaining bits with 1s (EOS prefix)
    if nbits > 0 {
        let pad_bits = 8 - nbits;
        acc = (acc << pad_bits) | (((1 as u64) << pad_bits) - 1);
        guard out.try_push((acc & 0xFF) as u8) else { return false; }
    }
    committed = true;
    return true;
}

// ---- integer codec with shift overflow protection -----------------------

// Decodes an HPACK integer with N-bit prefix (RFC 7541 Section 5.1).
// Guards against shift overflow (shift >= 28) and integer overflow (Trail of Bits FIND-401).
// Returns (value, next_offset, ok).
//
// Example:
//   src = [0x0A], offset = 0, prefix_bits = 5
//   returns: val = 10, next_offset = 1, ok = true
checkfree fn hpack_decode_int(src: const u8[:], offset: u64, prefix_bits: u8) -> u64, u64, bool {
    let off_i = offset as i64;
    guard off_i >= 0 && off_i < src.len else { return 0, offset, false; }
    guard prefix_bits >= 1 && prefix_bits <= 8 else { return 0, offset, false; }

    let mask = (((1 as u32) << prefix_bits) - 1) as u8;
    var val = (src[off_i] & mask) as u64;
    let start_idx = off_i + 1;

    if val < mask {
        return val, start_idx as u64, true;
    }

    // Multibyte continuation
    guard start_idx >= 0 && start_idx <= src.len else { return 0, offset, false; }
    let tail = src[start_idx..];
    var shift: u32 = 0;
    for b, rel in tail {
        let idx = start_idx + rel;
        let payload = (b & 0x7F) as u64;

        if shift >= rfc_internal::HPACK_MAX_INT_SHIFT {
            if shift > 28 || payload > 0x0F {
                return 0, idx as u64, false;
            }
        }

        let term = payload << shift;
        if (H2_MAX_WINDOW_SIZE - val) < term {
            return 0, idx as u64, false;
        }
        val += term;

        if (b & 0x80) == 0 {
            return val, (idx + 1) as u64, true;
        }
        shift += 7;
    }

    return 0, offset, false;
}

// Encodes an integer with an N-bit prefix into out.
fn hpack_encode_int<B>(out: B&, val: u64, prefix_bits: u8, prefix_mask: u8) -> bool {
    guard prefix_bits >= 1 && prefix_bits <= 8 else { return false; }
    let max_prefix = (((1 as u64) << prefix_bits) - 1);

    if val < max_prefix {
        return out.try_push(prefix_mask | (val as u8));
    }

    var tmp: u8[..12] = [];
    tmp.push(prefix_mask | (max_prefix as u8));
    var rem = val - max_prefix;
    while rem >= 128 {
        guard tmp.try_push((0x80 | (rem & 0x7F)) as u8) else { return false; }
        rem = rem >> 7;
    }
    guard tmp.try_push((rem & 0x7F) as u8) else { return false; }
    return out.try_append(tmp[..]);
}

fn encode_hpack_string_literal<B>(out: B&, raw: const u8[:], use_huffman: bool) -> bool {
    let saved_len = out.len;
    if use_huffman {
        let huff_len = huff_encoded_byte_len(raw);
        if huff_len < (raw.len as u64) {
            if hpack_encode_int(out, huff_len, 7, 0x80) && huff_encode_bytes(raw, out) {
                return true;
            }
            out.resize(saved_len);
            return false;
        }
    }
    if hpack_encode_int(out, raw.len as u64, 7, 0x00) && out.try_append(raw) {
        return true;
    }
    out.resize(saved_len);
    return false;
}

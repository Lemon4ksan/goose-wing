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
import core.math.bits;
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

struct HuffBitState {
    pos:     i64 = 0,
    out_idx: i64 = 0,
    bitbuf:  u64 = 0,
    nbits:   i64 = 0,
}

// Decodes one RFC 7541 Appendix B symbol from MSB-aligned `st.bitbuf` via canonical length tables.
// Handles >= 13-bit codes and short EOF tails; rejects EOS (0x3FFFFFFF) and truncated prefixes.
checkfree fn huff_decode_canon_one(
    src: const u8[:],
    dst: u8[:],
    st:  HuffBitState&,
) -> bool {
    let s_len = src.len;
    var pos = st.pos;
    var bitbuf = st.bitbuf;
    var nbits = st.nbits;
    while nbits <= 56 && pos >= 0 && pos < s_len {
        bitbuf |= (src[pos] as u64) << ((56 - nbits) as u32);
        nbits += 8;
        pos += 1;
    }
    st.pos = pos;
    st.bitbuf = bitbuf;
    st.nbits = nbits;

    let top32 = (bitbuf >> 32) as u32;
    for l in 5..31 {
        let lim = rfc_internal::HUFF_CANON_LIMIT32[l];
        if lim == 0 || top32 >= lim {
            continue;
        }
        let oi = st.out_idx;
        guard l <= nbits && oi >= 0 && oi < dst.len else {
            return false;
        }
        let lu = l as u32;
        let code = top32 >> (32 - lu);
        let sym_idx = (rfc_internal::HUFF_CANON_OFF[l] as i64) +
            (code - rfc_internal::HUFF_CANON_BASE[l]);
        guard sym_idx >= 0 && sym_idx < 256 else { return false; }
        dst[oi] = rfc_internal::HUFF_CANON_SYMS[sym_idx];
        st.out_idx = oi + 1;
        st.bitbuf = bitbuf << lu;
        st.nbits = nbits - l;
        return true;
    }
    return false;
}

// Finishes decoding remaining input bytes and validates RFC 7541 Section 5.2 all-1s <= 7-bit padding.
checkfree fn huff_decode_packed_tail(
    src: const u8[:],
    dst: u8[:],
    st:  HuffBitState&,
) -> i64 {
    let s_len = src.len;
    let d_len = dst.len;
    while true {
        var pos = st.pos;
        var bitbuf = st.bitbuf;
        var nbits = st.nbits;
        while nbits <= 56 && pos >= 0 && pos < s_len {
            bitbuf |= (src[pos] as u64) << ((56 - nbits) as u32);
            nbits += 8;
            pos += 1;
        }
        st.pos = pos;
        st.bitbuf = bitbuf;
        st.nbits = nbits;
        if nbits == 0 {
            return st.out_idx;
        }
        let oi = st.out_idx;
        if nbits >= 12 && oi >= 0 && oi < d_len - 1 {
            let e = rfc_internal::HUFF_FAST12[((bitbuf >> 52) & 0x0FFF) as i64];
            let b = (e & 0x1F) as i64;
            if b != 0 {
                dst[oi] = ((e >> 8) & 0xFF) as u8;
                dst[oi + 1] = ((e >> 16) & 0xFF) as u8;
                st.out_idx = oi + 1 + ((e >> 5) & 1);
                st.bitbuf = bitbuf << (b as u32);
                st.nbits = nbits - b;
                continue;
            }
        }
        if pos == s_len && nbits <= 7 {
            let nb_u = nbits as u32;
            let pad_mask = ((1 as u64) << nb_u) - 1;
            if (bitbuf >> (64 - nb_u)) == pad_mask {
                return st.out_idx;
            }
            guard nbits >= 5 else { return -1; }
        }
        guard huff_decode_canon_one(src, dst, st) else {
            return -1;
        }
    }
    return -1;
}

// Decodes RFC 7541 Appendix B Huffman-encoded `src` into `dst` using a 64-bit MSB bit-buffer
// and 12-bit 2-symbol LUT (`HUFF_FAST12`) with canonical fallback for >= 13-bit codes and EOF.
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

    var pos:     i64 = 0;
    var out_idx: i64 = 0;
    var bitbuf = 0 as u64;
    var nbits: i64 = 0;

    while pos >= 0 && pos < s_len - 3 && out_idx >= 0 && out_idx < d_len - 3 {
        if nbits <= 32 {
            let w = core::read_be_u32(src, pos) as u64;
            bitbuf |= w << ((32 - nbits) as u32);
            nbits += 32;
            pos += 4;
        }
        let e1 = rfc_internal::HUFF_FAST12[((bitbuf >> 52) & 0x0FFF) as i64];
        let b1 = (e1 & 0x1F) as i64;
        if b1 == 0 {
            var st = HuffBitState { pos: pos, out_idx: out_idx, bitbuf: bitbuf, nbits: nbits };
            guard huff_decode_canon_one(src, dst, st) else { return -1; }
            pos = st.pos;
            out_idx = st.out_idx;
            bitbuf = st.bitbuf;
            nbits = st.nbits;
            continue;
        }
        dst[out_idx] = ((e1 >> 8) & 0xFF) as u8;
        dst[out_idx + 1] = ((e1 >> 16) & 0xFF) as u8;
        let step1 = 1 + (((e1 >> 5) & 1) as i64);
        let oi2 = out_idx + step1;
        out_idx = oi2;
        bitbuf <<= (b1 as u32);
        nbits -= b1;

        let e2 = rfc_internal::HUFF_FAST12[((bitbuf >> 52) & 0x0FFF) as i64];
        let b2 = (e2 & 0x1F) as i64;
        if b2 != 0 && oi2 >= 0 && oi2 < d_len - 1 {
            dst[oi2] = ((e2 >> 8) & 0xFF) as u8;
            dst[oi2 + 1] = ((e2 >> 16) & 0xFF) as u8;
            out_idx = oi2 + 1 + ((e2 >> 5) & 1);
            bitbuf <<= (b2 as u32);
            nbits -= b2;
        }
    }

    var tail_st = HuffBitState { pos: pos, out_idx: out_idx, bitbuf: bitbuf, nbits: nbits };
    return huff_decode_packed_tail(src, dst, tail_st);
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
    let n = src.len;
    var s0: i64 = 0;
    var s1: i64 = 0;
    var s2: i64 = 0;
    var s3: i64 = 0;
    var i:  i64 = 0;
    while i + 4 <= n {
        s0 += rfc_internal::HUFF_SYM_LENS[src[i]];
        s1 += rfc_internal::HUFF_SYM_LENS[src[i + 1]];
        s2 += rfc_internal::HUFF_SYM_LENS[src[i + 2]];
        s3 += rfc_internal::HUFF_SYM_LENS[src[i + 3]];
        i += 4;
    }
    var total_bits = (s0 + s1) + (s2 + s3);
    while i < n {
        total_bits += rfc_internal::HUFF_SYM_LENS[src[i]];
        i += 1;
    }
    return ((total_bits + 7) >> 3) as u64;
}

// Encodes uncompressed bytes using canonical RFC 7541 Huffman code into out,
// batching 32-bit big-endian writes into a 64-byte stack stage before appending.
fn huff_encode_bytes<B>(src: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    var stage: u8[64] = [0; 64];
    var slen:  i64    = 0;
    var acc = 0 as u64;
    var nbits: i64 = 0;

    for b in src {
        let code = rfc_internal::HUFF_SYM_CODES[b] as u64;
        let clen = rfc_internal::HUFF_SYM_LENS[b] as i64;
        acc = (acc << (clen as u32)) | code;
        nbits += clen;
        if nbits >= 32 {
            nbits -= 32;
            core::write_be_u32_at(stage[..], slen, ((acc >> (nbits as u32)) & 0xFFFFFFFF) as u32);
            slen += 4;
        }
        if slen == 60 {
            guard out.try_append(stage[..60]) else { return false; }
            slen = 0;
        }
    }

    while nbits >= 8 {
        nbits -= 8;
        guard slen >= 0 && slen < 64 else { return false; }
        stage[slen] = ((acc >> (nbits as u32)) & 0xFF) as u8;
        slen += 1;
    }

    // RFC 7541 Section 5.2: pad remaining bits with 1s (EOS prefix)
    if nbits > 0 {
        let pad_bits = (8 - nbits) as u32;
        acc = (acc << pad_bits) | (((1 as u64) << pad_bits) - 1);
        guard slen >= 0 && slen < 64 else { return false; }
        stage[slen] = (acc & 0xFF) as u8;
        slen += 1;
    }
    if slen > 0 {
        guard slen <= 64 && out.try_append(stage[..slen]) else { return false; }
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

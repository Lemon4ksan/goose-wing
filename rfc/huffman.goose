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
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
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

// Decodes up to 4 `HUFF_FAST12` lookups (4..8 output bytes) from a 64-bit MSB bit-reservoir.
// Requires `bitbuf` to hold >= 48 valid MSB bits and `out_idx <= dst.len - 8`.
// Advances `out_idx` and `bitpos`; returns true if a >= 13-bit canonical symbol was reached.
checkfree inline fn huff_decode_4x_fast12(
    dst:     u8[:],
    out_idx: i64&,
    bitpos:  i64&,
    bitbuf:  u64,
) -> bool {
    let base_oi = out_idx;
    let d_len = dst.len;
    guard base_oi >= 0 && base_oi <= d_len - 8 else { return true; }
    let d = dst[base_oi..base_oi + 8];
    var bb = bitbuf;
    var k:        i64 = 0;
    var consumed: i64 = 0;

    let e1 = rfc_internal::HUFF_FAST12[((bb >> 52) & 0x0FFF) as i64];
    let b1 = (e1 & 0x1F) as i64;
    if b1 == 0 { return true; }
    d[0] = ((e1 >> 8) & 0xFF) as u8;
    d[1] = ((e1 >> 16) & 0xFF) as u8;
    k = 1 + (((e1 >> 5) & 1) as i64);
    bb <<= (b1 as u32);
    consumed = b1;

    let e2 = rfc_internal::HUFF_FAST12[((bb >> 52) & 0x0FFF) as i64];
    let b2 = (e2 & 0x1F) as i64;
    if b2 == 0 || k < 1 || k > 2 {
        out_idx = base_oi + k;
        bitpos += consumed;
        return true;
    }
    d[k] = ((e2 >> 8) & 0xFF) as u8;
    d[k + 1] = ((e2 >> 16) & 0xFF) as u8;
    k += 1 + (((e2 >> 5) & 1) as i64);
    bb <<= (b2 as u32);
    consumed += b2;

    let e3 = rfc_internal::HUFF_FAST12[((bb >> 52) & 0x0FFF) as i64];
    let b3 = (e3 & 0x1F) as i64;
    if b3 == 0 || k < 2 || k > 4 {
        out_idx = base_oi + k;
        bitpos += consumed;
        return true;
    }
    d[k] = ((e3 >> 8) & 0xFF) as u8;
    d[k + 1] = ((e3 >> 16) & 0xFF) as u8;
    k += 1 + (((e3 >> 5) & 1) as i64);
    bb <<= (b3 as u32);
    consumed += b3;

    let e4 = rfc_internal::HUFF_FAST12[((bb >> 52) & 0x0FFF) as i64];
    let b4 = (e4 & 0x1F) as i64;
    if b4 == 0 || k < 3 || k > 6 {
        out_idx = base_oi + k;
        bitpos += consumed;
        return true;
    }
    d[k] = ((e4 >> 8) & 0xFF) as u8;
    d[k + 1] = ((e4 >> 16) & 0xFF) as u8;
    k += 1 + (((e4 >> 5) & 1) as i64);
    consumed += b4;
    out_idx = base_oi + k;
    bitpos += consumed;
    return false;
}

// Cold canonical fallback for >= 13-bit codes encountered during the 64-bit fast decode loop.
checkfree fn huff_decode_canon_at(
    src:     const u8[:],
    dst:     u8[:],
    bitpos:  i64,
    out_idx: i64,
) -> i64, i64, bool {
    let s_len = src.len;
    let p0 = bitpos >> 3;
    let rem_sh = bitpos & 7;
    var st = HuffBitState { pos: p0, out_idx: out_idx, bitbuf: 0, nbits: 0 };
    if p0 >= 0 && p0 <= s_len - 8 {
        st.bitbuf = goose_core::read_be_u64(src, p0) << (rem_sh as u32);
        st.nbits = 64 - rem_sh;
        st.pos = p0 + 8;
    } else if rem_sh != 0 && p0 >= 0 && p0 < s_len {
        st.bitbuf = (src[p0] as u64) << ((56 + rem_sh) as u32);
        st.nbits = 8 - rem_sh;
        st.pos = p0 + 1;
    }
    guard huff_decode_canon_one(src, dst, st) else { return 0, 0, false; }
    return (st.pos << 3) - st.nbits, st.out_idx, true;
}

// Cold tail entry used only when the output buffer nears capacity with > 64 unread wire bits.
checkfree fn huff_decode_tail_from_bitpos(
    src:     const u8[:],
    dst:     u8[:],
    bitpos:  i64,
    out_idx: i64,
) -> i64 {
    let p0 = bitpos >> 3;
    let rem_sh = bitpos & 7;
    var st = HuffBitState { pos: p0, out_idx: out_idx, bitbuf: 0, nbits: 0 };
    if rem_sh != 0 && p0 >= 0 && p0 < src.len {
        st.bitbuf = (src[p0] as u64) << ((56 + rem_sh) as u32);
        st.nbits = 8 - rem_sh;
        st.pos = p0 + 1;
    }
    return huff_decode_packed_tail(src, dst, st);
}

// Drains the final <= 64 bits via 1-padded `HUFF_FAST12` lookups (RFC 7541 Appendix B has no
// all-1s prefix shorter than 30-bit EOS, so 1-padding low unused bits is exact for all <= 12-bit codes).
checkfree inline fn huff_decode_fast_eof(
    src:     const u8[:],
    dst:     u8[:],
    out_idx: i64,
    bitbuf:  u64,
    nbits:   i64,
) -> i64 {
    let d_len = dst.len;
    var oi = out_idx;
    var bb = bitbuf;
    var nb = nbits;
    while nb > 0 {
        if nb <= 7 {
            let nb_u = nb as u32;
            if (bb >> (64 - nb_u)) == (((1 as u64) << nb_u) - 1) {
                return oi;
            }
            guard nb >= 5 else { return -1; }
        }
        let padded = if nb < 12 { bb | (0xFFFFFFFFFFFFFFFF >> (nb as u32)) } else { bb };
        let e = rfc_internal::HUFF_FAST12[((padded >> 52) & 0x0FFF) as i64];
        let b = (e & 0x1F) as i64;
        if b != 0 && b <= nb && oi >= 0 && oi < d_len - 1 {
            dst[oi] = ((e >> 8) & 0xFF) as u8;
            dst[oi + 1] = ((e >> 16) & 0xFF) as u8;
            oi += 1 + (((e >> 5) & 1) as i64);
            bb <<= (b as u32);
            nb -= b;
            continue;
        }
        var tail_st = HuffBitState { pos: src.len, out_idx: oi, bitbuf: bb, nbits: nb };
        return huff_decode_packed_tail(src, dst, tail_st);
    }
    return oi;
}

// Decodes RFC 7541 Appendix B Huffman-encoded `src` into `dst` using a Fabian Giesen Variant-4
// 64-bit MSB bit-reservoir (4x unrolled 12-bit 2-symbol `HUFF_FAST12` lookups per 64-bit load)
// and 1-padded EOF draining with canonical fallback for >= 13-bit codes.
// Returns decoded byte count (>= 0) on success, or -1 on invalid encoding or overflow.
//
// Example:
//   src = [0x9C, 0xC5], dst = [0; 4]
//   returns: 3 (with dst[..3] = "www")
checkfree fn huff_decode_packed(src: const u8[:], dst: u8[:]) -> i64 {
    let s_len = src.len;
    let d_len = dst.len;
    guard s_len >= 0 && d_len >= 0 && s_len <= 0x0FFFFFFFFFFFFFFF else { return -1; }
    guard s_len > 0 else { return 0; }

    let total_bits = s_len << 3;
    var bitpos:  i64 = 0;
    var out_idx: i64 = 0;

    while bitpos >= 0 && (bitpos >> 3) <= s_len - 8 && out_idx >= 0 && out_idx <= d_len - 8 {
        let byte_off = bitpos >> 3;
        let bitbuf = goose_core::read_be_u64(src, byte_off) << ((bitpos & 7) as u32);
        let hit_canon = huff_decode_4x_fast12(dst, out_idx, bitpos, bitbuf);
        if hit_canon {
            let next_bp, canon_oi, ok_c = huff_decode_canon_at(src, dst, bitpos, out_idx);
            guard ok_c else { return -1; }
            bitpos = next_bp;
            out_idx = canon_oi;
        }
    }

    let rem_bits = total_bits - bitpos;
    if rem_bits == 0 {
        return out_idx;
    }
    if rem_bits > 64 {
        return huff_decode_tail_from_bitpos(src, dst, bitpos, out_idx);
    }

    var bitbuf = 0 as u64;
    if s_len >= 8 {
        bitbuf = goose_core::read_be_u64(src, s_len - 8) << ((64 - rem_bits) as u32);
    } else {
        var sh: u32 = 56;
        for i in s_len {
            bitbuf |= (src[i] as u64) << sh;
            sh -= 8;
        }
        if bitpos > 0 && bitpos < 64 {
            bitbuf <<= (bitpos as u32);
        }
    }
    return huff_decode_fast_eof(src, dst, out_idx, bitbuf, rem_bits);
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
    let avail = goose_core::sub_sat_i64(out.cap, start_len);
    let max_out = goose_core::add_sat_i64(src.len, src.len);
    let probe = min(avail, max_out);
    out.resize(goose_core::add_sat_i64(start_len, probe), 0);
    guard start_len >= 0 && start_len <= out.len else {
        out.resize(start_len);
        return false;
    }
    let n = huff_decode_packed(src, out[start_len..]);
    if n < 0 {
        out.resize(start_len);
        return false;
    }
    out.resize(goose_core::add_sat_i64(start_len, n));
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
    let max_out = goose_core::add_sat_i64(src.len, src.len);
    guard src.len <= HPACK_MAX_HUFF_OUT_BYTES &&
        start_len >= 0 && start_len < HPACK_MAX_HUFF_OUT_BYTES else {
        return false;
    }
    let target_len = min(goose_core::add_sat_i64(start_len, max_out), HPACK_MAX_HUFF_OUT_BYTES);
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
    out.resize(goose_core::add_sat_i64(start_len, n));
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
// batching inline 32-bit big-endian writes into a 64-byte stack stage before appending.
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
            let w = ((acc >> (nbits as u32)) & 0xFFFFFFFF) as u32;
            guard slen >= 0 && slen <= 60 else { return false; }
            stage[slen] = ((w >> 24) & 0xFF) as u8;
            stage[slen + 1] = ((w >> 16) & 0xFF) as u8;
            stage[slen + 2] = ((w >> 8) & 0xFF) as u8;
            stage[slen + 3] = (w & 0xFF) as u8;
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

// Single-pass speculative Huffman encoder for short literals (`1 <= raw.len <= 63`).
// Writes `[0x80 | hlen]` + Huffman payload into `hbuf[..wire_len]` when `hlen < raw.len`;
// aborts early and returns 0 when raw octets are at least as short.
checkfree fn huff_encode_short_literal(raw: const u8[:], hbuf: u8[64]&) -> i64 {
    let rlen = raw.len;
    guard rlen > 0 && rlen <= 63 else { return 0; }
    var slen: i64 = 1;
    var acc = 0 as u64;
    var nbits: i64 = 0;

    for b in raw {
        let code = rfc_internal::HUFF_SYM_CODES[b] as u64;
        let clen = rfc_internal::HUFF_SYM_LENS[b] as i64;
        acc = (acc << (clen as u32)) | code;
        nbits += clen;
        if nbits >= 32 {
            nbits -= 32;
            if slen + 4 > rlen {
                return 0;
            }
            let w = ((acc >> (nbits as u32)) & 0xFFFFFFFF) as u32;
            guard slen >= 1 && slen <= 60 else { return 0; }
            hbuf[slen] = ((w >> 24) & 0xFF) as u8;
            hbuf[slen + 1] = ((w >> 16) & 0xFF) as u8;
            hbuf[slen + 2] = ((w >> 8) & 0xFF) as u8;
            hbuf[slen + 3] = (w & 0xFF) as u8;
            slen += 4;
        }
    }
    while nbits >= 8 {
        nbits -= 8;
        if slen >= rlen { return 0; }
        guard slen >= 1 && slen < 64 else { return 0; }
        hbuf[slen] = ((acc >> (nbits as u32)) & 0xFF) as u8;
        slen += 1;
    }
    if nbits > 0 {
        if slen >= rlen { return 0; }
        let pad_bits = (8 - nbits) as u32;
        acc = (acc << pad_bits) | (((1 as u64) << pad_bits) - 1);
        guard slen >= 1 && slen < 64 else { return 0; }
        hbuf[slen] = (acc & 0xFF) as u8;
        slen += 1;
    }
    let payload_len = slen - 1;
    guard payload_len < rlen else { return 0; }
    hbuf[0] = (0x80 | (payload_len as u8));
    return slen;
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
    let rlen = raw.len;
    let saved_len = out.len;
    if use_huffman && rlen > 0 && rlen <= 63 {
        var hbuf: u8[64] = [0; 64];
        let wire_len = huff_encode_short_literal(raw, hbuf);
        if wire_len > 0 && wire_len <= 64 {
            return out.try_append(hbuf[..wire_len]);
        }
        if out.try_push(rlen as u8) && out.try_append(raw) {
            return true;
        }
        out.resize(saved_len);
        return false;
    }
    if use_huffman {
        let huff_len = huff_encoded_byte_len(raw);
        if huff_len < (rlen as u64) {
            if hpack_encode_int(out, huff_len, 7, 0x80) && huff_encode_bytes(raw, out) {
                return true;
            }
            out.resize(saved_len);
            return false;
        }
    }
    if rlen >= 0 && rlen <= 126 {
        if out.try_push(rlen as u8) && out.try_append(raw) {
            return true;
        }
        out.resize(saved_len);
        return false;
    }
    if hpack_encode_int(out, rlen as u64, 7, 0x00) && out.try_append(raw) {
        return true;
    }
    out.resize(saved_len);
    return false;
}

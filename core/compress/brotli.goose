// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Brotli compression and decompression engine (RFC 7932).
// Implementation uses no dynamic heap allocations in the inner loop.
// Features:
// 1. RFC 7932 bitstream framing and sliding window negotiation (WBITS 10..24)
// 2. Uncompressed, metadata, and compressed meta-blocks
// 3. Simple (1..4 symbols) and Complex canonical Huffman prefix code decoders
// 4. Command decoding over 704-symbol alphabet with algorithmic mapping
// 5. Context modeling (LSB6, MSB6, UTF8, Signed) and distance ring buffer (4 elements)
// 6. Sliding window LZ77 copy and RFC 7932 122 KB built-in static dictionary with 121 transforms
// 7. Fast Level 0 (Uncompressed Meta-Blocks) and Level 1 (Fast Greedy LZ77) encoders
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs;
import core.compress.deflate;
import core.compress.brotli_dict;

// ---- RFC 7932 Constants and Lookups ---------------------------------------

const BROTLI_MIN_WINDOW_BITS: u32 = 10;
const BROTLI_MAX_WINDOW_BITS: u32 = 24;

const BROTLI_CODE_LENGTH_ORDER: i32[18] = [
    1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15,
];

// RFC 7932 Section 5: Insert length base offsets and extra bits
const INSERT_LENGTH_BASE: u32[24] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98,
    130, 194, 322, 578, 1090, 2114, 6210, 22594,
];

const INSERT_LENGTH_EXTRA_BITS: u8[24] = [
    0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5,
    6, 7, 8, 9, 10, 12, 14, 24,
];

// RFC 7932 Section 5: Copy length base offsets and extra bits
const COPY_LENGTH_BASE: u32[24] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54,
    70, 102, 134, 198, 326, 582, 1094, 2118,
];

const COPY_LENGTH_EXTRA_BITS: u8[24] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4,
    5, 5, 6, 7, 8, 9, 10, 24,
];

// RFC 7932 Section 6: Block length base offsets and extra bits
const BROTLI_BLOCK_LEN_BASE: u32[26] = [
    1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113,
    145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625,
];

const BROTLI_BLOCK_LEN_EXTRA: u8[26] = [
    2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5,
    5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24,
];

// RFC 7932 Section 7.1: Context lookup tables for UTF8 (LUT_0, LUT_1) and Signed (LUT_2) modes
const BROTLI_CONTEXT_LUT_0: u8[256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12,
    44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12,
    12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48,
    52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12,
    12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56,
    60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
    2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
    2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
    2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
];

const BROTLI_CONTEXT_LUT_1: u8[256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
    1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
];

const BROTLI_CONTEXT_LUT_2: u8[256] = [
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7,
];

// RFC 7932 Section 5: Cell mappings for 704-command alphabet
const CELL_INS_BASE:  u8[11] = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16];
const CELL_COPY_BASE: u8[11] = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16];

// Decodes a 704-alphabet command code into (insert_code, copy_code, distance_is_zero).
//
// Example:
//   code = 128
//   returns: ins_code = 0, copy_code = 8, dist_zero = false
fn decode_cmd_code(code: u32) -> u32, u32, bool {
    let cell = ((code >> 6) as i64) & 15;
    guard cell < 11 else { return 0, 0, false; }
    let ins_base = CELL_INS_BASE[cell] as u32;
    let copy_base = CELL_COPY_BASE[cell] as u32;
    let copy_code = copy_base + (code & 7);
    let ins_code = ins_base + ((code >> 3) & 7);
    let dist_zero = code < 128;
    return ins_code, copy_code, dist_zero;
}

const BROTLI_REV8: u8[256] = [
    0x00, 0x80, 0x40, 0xC0, 0x20, 0xA0, 0x60, 0xE0, 0x10, 0x90, 0x50, 0xD0, 0x30, 0xB0, 0x70, 0xF0,
    0x08, 0x88, 0x48, 0xC8, 0x28, 0xA8, 0x68, 0xE8, 0x18, 0x98, 0x58, 0xD8, 0x38, 0xB8, 0x78, 0xF8,
    0x04, 0x84, 0x44, 0xC4, 0x24, 0xA4, 0x64, 0xE4, 0x14, 0x94, 0x54, 0xD4, 0x34, 0xB4, 0x74, 0xF4,
    0x0C, 0x8C, 0x4C, 0xCC, 0x2C, 0xAC, 0x6C, 0xEC, 0x1C, 0x9C, 0x5C, 0xDC, 0x3C, 0xBC, 0x7C, 0xFC,
    0x02, 0x82, 0x42, 0xC2, 0x22, 0xA2, 0x62, 0xE2, 0x12, 0x92, 0x52, 0xD2, 0x32, 0xB2, 0x72, 0xF2,
    0x0A, 0x8A, 0x4A, 0xCA, 0x2A, 0xAA, 0x6A, 0xEA, 0x1A, 0x9A, 0x5A, 0xDA, 0x3A, 0xBA, 0x7A, 0xFA,
    0x06, 0x86, 0x46, 0xC6, 0x26, 0xA6, 0x66, 0xE6, 0x16, 0x96, 0x56, 0xD6, 0x36, 0xB6, 0x76, 0xF6,
    0x0E, 0x8E, 0x4E, 0xCE, 0x2E, 0xAE, 0x6E, 0xEE, 0x1E, 0x9E, 0x5E, 0xDE, 0x3E, 0xBE, 0x7E, 0xFE,
    0x01, 0x81, 0x41, 0xC1, 0x21, 0xA1, 0x61, 0xE1, 0x11, 0x91, 0x51, 0xD1, 0x31, 0xB1, 0x71, 0xF1,
    0x09, 0x89, 0x49, 0xC9, 0x29, 0xA9, 0x69, 0xE9, 0x19, 0x99, 0x59, 0xD9, 0x39, 0xB9, 0x79, 0xF9,
    0x05, 0x85, 0x45, 0xC5, 0x25, 0xA5, 0x65, 0xE5, 0x15, 0x95, 0x55, 0xD5, 0x35, 0xB5, 0x75, 0xF5,
    0x0D, 0x8D, 0x4D, 0xCD, 0x2D, 0xAD, 0x6D, 0xED, 0x1D, 0x9D, 0x5D, 0xDD, 0x3D, 0xBD, 0x7D, 0xFD,
    0x03, 0x83, 0x43, 0xC3, 0x23, 0xA3, 0x63, 0xE3, 0x13, 0x93, 0x53, 0xD3, 0x33, 0xB3, 0x73, 0xF3,
    0x0B, 0x8B, 0x4B, 0xCB, 0x2B, 0xAB, 0x6B, 0xEB, 0x1B, 0x9B, 0x5B, 0xDB, 0x3B, 0xBB, 0x7B, 0xFB,
    0x07, 0x87, 0x47, 0xC7, 0x27, 0xA7, 0x67, 0xE7, 0x17, 0x97, 0x57, 0xD7, 0x37, 0xB7, 0x77, 0xF7,
    0x0F, 0x8F, 0x4F, 0xCF, 0x2F, 0xAF, 0x6F, 0xEF, 0x1F, 0x9F, 0x5F, 0xDF, 0x3F, 0xBF, 0x7F, 0xFF,
];

const BROTLI_INS_CODE_64: u8[64] = [
    0, 1, 2, 3, 4, 5, 6, 6, 7, 7, 8, 8, 8, 8, 9, 9,
    9, 9, 10, 10, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11,
    11, 11, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
    12, 12, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13,
];

const BROTLI_COPY_CODE_64: u8[64] = [
    0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 8, 9, 9, 10, 10,
    10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 12, 12, 12, 12, 13, 13,
    13, 13, 13, 13, 13, 13, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
    14, 14, 14, 14, 14, 14, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
];

// ---- Zero-Heap Bit Reader and Bit Writer ----------------------------------

struct BrotliBitReader {
    src:       const u8[:] = "",
    pos:       i64         = 0,
    bit_buf:   u64         = 0,
    bit_count: u32         = 0,
    underflow: bool        = false,
}

inline fn brotli_fill_bits(r: BrotliBitReader&) {
    var pos = r.pos;
    let n = r.src.len;
    guard pos >= 0 else { return; }
    while r.bit_count <= 32 && pos + 4 <= n {
        r.bit_buf |= (goose_core::read_le_u32(r.src, pos) as u64) << r.bit_count;
        pos += 4;
        r.bit_count += 32;
    }
    while r.bit_count <= 56 && pos >= 0 && pos < n {
        r.bit_buf |= (r.src[pos] as u64) << r.bit_count;
        pos += 1;
        r.bit_count += 8;
    }
    r.pos = pos;
}

inline fn brotli_read_bits(r: BrotliBitReader&, n: u32) -> u32 {
    if r.bit_count < n {
        brotli_fill_bits(r);
        if r.bit_count < n {
            r.underflow = true;
        }
    }
    let mask = if n >= 32 { 0xFFFFFFFF as u64 } else { ((1 as u64) << n) - 1 };
    let val = (r.bit_buf & mask) as u32;
    r.bit_buf >>= n;
    r.bit_count = goose_core::sub_sat_u32(r.bit_count, n);
    return val;
}

inline fn brotli_peek_bits(r: BrotliBitReader&, n: u32) -> u32 {
    if r.bit_count < n {
        brotli_fill_bits(r);
    }
    let mask = if n >= 32 { 0xFFFFFFFF as u64 } else { ((1 as u64) << n) - 1 };
    return (r.bit_buf & mask) as u32;
}

inline fn brotli_drop_bits(r: BrotliBitReader&, n: u32) {
    if r.bit_count < n {
        brotli_fill_bits(r);
        if r.bit_count < n {
            r.underflow = true;
        }
    }
    r.bit_buf >>= n;
    r.bit_count = goose_core::sub_sat_u32(r.bit_count, n);
}

struct BrotliBitWriter {
    bit_buf:   u64  = 0,
    bit_count: u32  = 0,
    overflow:  bool = false,
}

inline fn brotli_write_bits<B>(w: BrotliBitWriter&, n: u32, val: u64, out: B&) {
    let mask = if n >= 32 { 0xFFFFFFFF as u64 } else { ((1 as u64) << (n as u64)) - 1 };
    w.bit_buf |= (val & mask) << (w.bit_count as u64);
    w.bit_count += n;
    if w.bit_count >= 32 {
        if !comp_try_write_le_u32(out, (w.bit_buf & 0xFFFFFFFF) as u32) {
            w.overflow = true;
        }
        w.bit_buf >>= 32;
        w.bit_count -= 32;
    }
}

fn brotli_write_byte_align<B>(w: BrotliBitWriter&, out: B&) {
    while w.bit_count > 0 {
        if !out.try_push((w.bit_buf & 0xFF) as u8) {
            w.overflow = true;
        }
        w.bit_buf >>= 8;
        w.bit_count = if w.bit_count >= 8 { w.bit_count - 8 } else { 0 };
    }
    w.bit_buf = 0;
}

// ---- Canonical Huffman Table with Fast 10-bit Lookahead ------------------

const BROTLI_FLAT_8:   u8 = 1;  // 256 symbols, length 8
const BROTLI_FLAT_6:   u8 = 2;  // 64 symbols, length 6
const BROTLI_FLAT_704: u8 = 3;  // 320 len-9 + 384 len-10

struct BrotliTreeDesc {
    single_symbol: i32 = -1,
    flat_kind:     u8  = 0,
    max_len:       u8  = 0,
    table_idx:     i32 = -1,
}

struct BrotliHuffmanTable {
    count:         i32[16]   = [0; 16],
    symbol:        u16[704]  = [0; 704],
    fast:          u16[1024] = [0; 1024], // 10-bit lookahead: (len << 10) | symbol (0 = miss)
    total_symbols: i32       = 0,
    single_symbol: i32       = -1,        // For NSYM = 1 (0-bit codes)
    max_len:       i32       = 0,
    is_flat8:      bool      = false,
}

struct BrotliClTable {
    fast:          u16[32] = [0; 32], // 5-bit lookahead: (len << 5) | sym (0 = miss)
    single_symbol: i32     = -1,
}

inline fn bit_reverse_8(val: u32, len: i32) -> u32 {
    if len <= 8 {
        return (BROTLI_REV8[(val & 0xFF) as i64] as u32) >> ((8 - len) as u32);
    }
    let rev16 = ((BROTLI_REV8[(val & 0xFF) as i64] as u32) << 8) |
                BROTLI_REV8[((val >> 8) & 0xFF) as i64];
    return rev16 >> ((16 - len) as u32);
}

fn insert_brotli_huffman_symbol(
    table:     BrotliHuffmanTable&,
    s:         i32,
    len:       i32,
    offs:      i32[16]&,
    next_code: u32[16]&,
) {
    guard len >= 0 && len < 16 else { return; }
    if len > 10 {
        let sym_idx = offs[len];
        if sym_idx >= 0 && sym_idx < 704 {
            table.symbol[sym_idx] = s as u16;
        }
        offs[len]++;
        next_code[len]++;
        return;
    }

    let c = next_code[len];
    next_code[len]++;
    let entry = (((len as u32) << 10) | (s as u32)) as u16;
    let step = (1 as i64) << (len as u32);
    var idx = (bit_reverse_8(c, len) as i64) & 1023;
    while idx < 1024 {
        table.fast[idx & 1023] = entry;
        idx += step;
    }
}

fn populate_brotli_huffman_table(
    lengths:   const u8[:],
    n_symbols: i32,
    max_len:   i32,
    left:      i32,
    table:     BrotliHuffmanTable&,
) {
    if max_len > 10 || left != 0 {
        table.fast = [0; 1024];
    }
    var offs: i32[16] = [0; 16];
    if max_len > 10 {
        var prefix_sum: i32 = 0;
        for l in 1..16 {
            offs[l] = prefix_sum;
            prefix_sum += table.count[l];
        }
    }
    var code:      u32     = 0;
    var next_code: u32[16] = [0; 16];
    for l in 1..16 {
        code = (code + (table.count[l - 1] as u32)) << 1;
        next_code[l] = code;
    }
    for s in n_symbols {
        let len = lengths[s] as i32;
        if len != 0 && len <= 15 {
            insert_brotli_huffman_symbol(table, s, len, offs, next_code);
        }
    }
}

fn tally_brotli_code_lengths(
    lengths:   const u8[:],
    n_symbols: i32,
    count:     i32[16]&,
    non_zeros: i32&,
    last_sym:  i32&,
    max_len:   i32&,
) -> bool {
    var first_320_9 = (n_symbols == 704);
    for s in n_symbols {
        let len = lengths[s] as i32;
        if s < 320 && len != 9 { first_320_9 = false; }
        if len > 0 && len <= 15 {
            count[len]++;
            non_zeros += 1;
            last_sym = s;
            if len > max_len { max_len = len; }
        }
    }
    return first_320_9;
}

// Constructs canonical Huffman decode table from a list of code lengths.
fn construct_brotli_huffman_table(lengths: const u8[:], n_symbols: i32, table: BrotliHuffmanTable&) -> i32 {
    table.total_symbols = n_symbols;
    table.single_symbol = -1;
    table.is_flat8 = false;
    table.max_len = 0;
    table.count = [0; 16];

    var non_zeros: i32 = 0;
    var last_sym:  i32 = -1;
    var max_len:   i32 = 0;
    let _ = tally_brotli_code_lengths(lengths, n_symbols, table.count, non_zeros, last_sym, max_len);
    table.max_len = max_len;

    if non_zeros == 0 { return 0; }
    if non_zeros == 1 {
        table.single_symbol = last_sym;
        return 0;
    }
    if n_symbols == 256 && non_zeros == 256 && table.count[8] == 256 {
        table.is_flat8 = true;
        return 0;
    }

    var left: i32 = 1;
    for l in 1..16 {
        left <<= 1;
        left -= table.count[l];
        if left < 0 { return left; }
    }

    populate_brotli_huffman_table(lengths, n_symbols, max_len, left, table);
    return left;
}

// Decodes a Huffman symbol whose code length exceeds 10 bits using canonical traversal.
//
// Example:
//   table.single_symbol = -1, bit stream contains canonical 11-bit code
//   returns: sym, true
fn decode_brotli_symbol_slow(r: BrotliBitReader&, table: const BrotliHuffmanTable&) -> i32, bool {
    var code:  i32 = 0;
    var first: i32 = 0;
    var index: i32 = 0;

    for l in 1..16 {
        let b = brotli_read_bits(r, 1) as i32;
        guard !r.underflow else { return -1, false; }
        code = (code << 1) | b;
        let count = table.count[l];
        if (code - first) < count {
            let s_idx = index + (code - first);
            if s_idx >= 0 && s_idx < 704 {
                return table.symbol[s_idx], true;
            }
            return -1, false;
        }
        index += count;
        first = (first + count) << 1;
    }

    return -1, false;
}

// Decodes a single Huffman symbol from the bitstream.
//
// Example:
//   table.single_symbol = 5
//   returns: 5, true
fn decode_brotli_symbol(r: BrotliBitReader&, table: const BrotliHuffmanTable&) -> i32, bool {
    if table.single_symbol >= 0 {
        return table.single_symbol, true;
    }
    if table.is_flat8 {
        let raw_b = brotli_read_bits(r, 8);
        guard !r.underflow else { return -1, false; }
        return BROTLI_REV8[(raw_b & 0xFF) as i64], true;
    }

    if r.bit_count < 15 {
        brotli_fill_bits(r);
    }
    let entry = table.fast[(r.bit_buf & 0x3FF) as i64];
    if entry != 0 {
        let len = (entry >> 10) as u32;
        if r.bit_count < len {
            r.underflow = true;
            return -1, false;
        }
        r.bit_buf >>= (len as u64);
        r.bit_count -= len;
        return entry & 0x3FF, true;
    }

    return decode_brotli_symbol_slow(r, table);
}

// Decodes a symbol from a `BrotliTreeDesc`, handling algebraic flat trees in O(1) without table allocation.
//
// Example:
//   desc.single_symbol = 5
//   returns: 5, true
fn decode_brotli_tree_symbol(
    r:      BrotliBitReader&,
    desc:   const BrotliTreeDesc&,
    tables: const BrotliHuffmanTable[:],
) -> i32, bool {
    if desc.single_symbol >= 0 {
        return desc.single_symbol, true;
    }
    if desc.flat_kind == BROTLI_FLAT_704 {
        if r.bit_count < 10 {
            brotli_fill_bits(r);
        }
        let p10 = (r.bit_buf & 0x3FF) as u32;
        let c9 = bit_reverse_8(p10 & 0x1FF, 9);
        let len: u32 = if c9 < 320 { 9 } else { 10 };
        guard r.bit_count >= len else {
            r.underflow = true;
            return -1, false;
        }
        r.bit_buf >>= (len as u64);
        r.bit_count -= len;
        if c9 < 320 {
            return c9 as i32, true;
        }
        let c10 = (c9 << 1) | ((p10 >> 9) & 1);
        return (c10 - 320) as i32, true;
    }
    if desc.flat_kind == BROTLI_FLAT_6 {
        let b6 = brotli_read_bits(r, 6);
        guard !r.underflow else { return -1, false; }
        return (BROTLI_REV8[b6 & 0x3F] >> 2), true;
    }
    if desc.flat_kind == BROTLI_FLAT_8 {
        let raw_b = brotli_read_bits(r, 8);
        guard !r.underflow else { return -1, false; }
        return BROTLI_REV8[(raw_b & 0xFF) as i64], true;
    }
    let tidx = desc.table_idx as i64;
    guard tidx >= 0 && tidx < tables.len else { return -1, false; }
    return decode_brotli_symbol(r, tables[tidx]);
}

fn construct_brotli_cl_table(lengths: const i32[18]&, cl_table: BrotliClTable&) {
    cl_table.single_symbol = -1;
    var count:     i32[6] = [0; 6];
    var non_zeros: i32    = 0;
    var last_sym:  i32    = -1;
    for s in 18 {
        let len = lengths[s];
        if len > 0 && len <= 5 {
            count[len]++;
            non_zeros += 1;
            last_sym = s as i32;
        }
    }
    if non_zeros == 1 {
        cl_table.single_symbol = last_sym;
        return;
    }
    var code:      u32    = 0;
    var next_code: u32[6] = [0; 6];
    for l in 1..6 {
        code = (code + (count[l - 1] as u32)) << 1;
        next_code[l] = code;
    }
    for s in 18 {
        let len = lengths[s];
        if len > 0 && len <= 5 {
            let c = next_code[len];
            next_code[len]++;
            let rev = bit_reverse_8(c, len);
            let step = (1 as i64) << (len as u32);
            var idx = (rev as i64) & 31;
            let entry = (((len as u32) << 5) | (s as u32)) as u16;
            while idx < 32 {
                cl_table.fast[idx & 31] = entry;
                idx += step;
            }
        }
    }
}

// Decodes one RFC 7932 Section 3.5 code-length symbol (0..17, max 5 bits) from `cl_table`.
//
// Example:
//   cl_table.single_symbol = 8
//   returns: 8, true
fn decode_brotli_cl_symbol(r: BrotliBitReader&, cl_table: const BrotliClTable&) -> i32, bool {
    if cl_table.single_symbol >= 0 {
        return cl_table.single_symbol, true;
    }
    if r.bit_count < 5 {
        brotli_fill_bits(r);
    }
    let entry = cl_table.fast[(r.bit_buf & 0x1F) as i64];
    guard entry != 0 else { return -1, false; }
    let len = (entry >> 5) as u32;
    guard r.bit_count >= len else {
        r.underflow = true;
        return -1, false;
    }
    r.bit_buf >>= (len as u64);
    r.bit_count -= len;
    return entry & 0x1F, true;
}

fn assign_simple_prefix_lengths(
    nsym:        i32,
    tree_select: u64,
    symbols:     const i32[4]&,
    lengths:     u8[704]&,
) -> bool {
    var sym_lens: u8[4] = [1, 1, 0, 0];
    if nsym == 3 {
        sym_lens = [1, 2, 2, 0];
    } else if nsym == 4 {
        sym_lens = if tree_select == 0 { [2, 2, 2, 2] } else { [1, 2, 3, 3] };
    }
    for i in nsym {
        let sym = symbols[i];
        guard sym >= 0 && sym < 704 else { return false; }
        lengths[sym] = sym_lens[i];
    }
    return true;
}

// Builds a Simple Prefix Code (RFC 7932 Section 3.4) with 1..4 symbols.
fn build_simple_prefix_code(
    r:             BrotliBitReader&,
    alphabet_size: i32,
    table:         BrotliHuffmanTable&,
) -> bool {
    guard alphabet_size > 0 && alphabet_size <= 704 else { return false; }
    let nsym = (brotli_read_bits(r, 2) + 1) as i32;
    guard !r.underflow else { return false; }

    let alphabet_bits: u32 = if alphabet_size <= 2 {
        1
    } else {
        (64 - clz((alphabet_size - 1) as u64)) as u32
    };

    var symbols: i32[4] = [0; 4];
    for i in nsym {
        let s = brotli_read_bits(r, alphabet_bits) as i32;
        guard !r.underflow && s < alphabet_size else { return false; }
        for j in i {
            guard symbols[j] != s else { return false; }
        }
        symbols[i] = s;
    }

    if nsym == 1 {
        table.single_symbol = symbols[0];
        table.total_symbols = alphabet_size;
        table.max_len = 0;
        table.is_flat8 = false;
        return true;
    }

    let tree_select = if nsym == 4 { brotli_read_bits(r, 1) } else { 0 };
    guard !r.underflow else { return false; }
    var lengths: u8[704] = [0; 704];
    guard assign_simple_prefix_lengths(nsym, tree_select, symbols, lengths) else { return false; }
    let err = construct_brotli_huffman_table(lengths[..alphabet_size], alphabet_size, table);
    return err == 0;
}

const CODE_LENGTH_PREFIX_LENGTH: u8[16] = [
    2, 2, 2, 3, 2, 2, 2, 4, 2, 2, 2, 3, 2, 2, 2, 4,
];
const CODE_LENGTH_PREFIX_VALUE: u8[16] = [
    0, 4, 3, 2, 0, 4, 3, 1, 0, 4, 3, 2, 0, 4, 3, 5,
];

fn read_code_length_code_lengths(
    r:        BrotliBitReader&,
    hskip:    u32,
    cl_table: BrotliClTable&,
) -> bool {
    var code_lengths: i32[18] = [0; 18];
    var space:        i32     = 32;
    var num_codes:    u32     = 0;
    var idx = hskip as i64;
    while idx < 18 {
        let ix = brotli_peek_bits(r, 4);
        let v = CODE_LENGTH_PREFIX_VALUE[ix as i64] as u32;
        let l = CODE_LENGTH_PREFIX_LENGTH[ix as i64] as u32;
        brotli_drop_bits(r, l);
        guard !r.underflow else { return false; }
        let ord = (BROTLI_CODE_LENGTH_ORDER[idx] as i64) & 31;
        if ord < 18 {
            code_lengths[ord] = v as i32;
        }
        if v != 0 {
            space -= (32 >> v) as i32;
            num_codes += 1;
            if space <= 0 {
                break;
            }
        }
        idx += 1;
    }

    guard !r.underflow else { return false; }
    guard num_codes == 1 || space == 0 else { return false; }
    construct_brotli_cl_table(code_lengths, cl_table);
    return true;
}

fn apply_repeat_code(
    r:               BrotliBitReader&,
    target_len:      i32,
    extra_bits:      u32,
    alphabet_size:   i32,
    main_lengths:    u8[704]&,
    sym_idx:         i32&,
    repeat:          i32&,
    repeat_code_len: i32&,
    space_symbols:   i32&,
) -> bool {
    let count = 3 + (brotli_read_bits(r, extra_bits) as i32);
    guard !r.underflow else { return false; }
    var old_repeat = repeat;
    if repeat_code_len != target_len {
        repeat = 0;
        repeat_code_len = target_len;
        old_repeat = 0;
    }
    if repeat > 0 {
        repeat = (repeat - 2) << extra_bits;
    }
    repeat += count;
    let delta = repeat - old_repeat;
    let si = sym_idx;
    let seg_end = si + delta;
    guard si >= 0 && delta >= 0 && si <= seg_end
        && seg_end <= main_lengths.len && seg_end <= alphabet_size && alphabet_size <= 704 else {
        return false;
    }
    let rep_byte = repeat_code_len as u8;
    let seg = main_lengths[si..seg_end];
    for i in seg.len {
        seg[i] = rep_byte;
    }
    sym_idx = si + delta;
    if repeat_code_len > 0 {
        space_symbols -= delta << (15 - repeat_code_len);
    }
    return true;
}

fn step_main_alphabet_sym(
    r:               BrotliBitReader&,
    cl_table:        const BrotliClTable&,
    alphabet_size:   i32,
    main_lengths:    u8[704]&,
    sym_idx:         i32&,
    prev_len:        i32&,
    repeat:          i32&,
    repeat_code_len: i32&,
    space_symbols:   i32&,
) -> bool {
    let sym, ok = decode_brotli_cl_symbol(r, cl_table);
    guard ok else { return false; }
    if sym < 16 {
        let si = sym_idx;
        guard si >= 0 && si < 704 else { return false; }
        main_lengths[si] = sym as u8;
        if sym > 0 {
            prev_len = sym;
            space_symbols -= 1 << (15 - sym);
        }
        sym_idx = si + 1;
        repeat = 0;
        return true;
    }
    if sym == 16 || sym == 17 {
        let target_len = if sym == 16 { prev_len } else { 0 };
        let extra_bits: u32 = if sym == 16 { 2 } else { 3 };
        return apply_repeat_code(
            r, target_len, extra_bits, alphabet_size, main_lengths,
            sym_idx, repeat, repeat_code_len, space_symbols,
        );
    }
    return true;
}

fn read_main_alphabet_lengths(
    r:             BrotliBitReader&,
    cl_table:      const BrotliClTable&,
    alphabet_size: i32,
    main_lengths:  u8[704]&,
) -> bool {
    guard alphabet_size >= 0 && alphabet_size <= 704 else { return false; }
    var sym_idx:         i32 = 0;
    var prev_len:        i32 = 8;
    var repeat:          i32 = 0;
    var repeat_code_len: i32 = 0;
    var space_symbols:   i32 = 32768;

    while sym_idx < alphabet_size && space_symbols > 0 {
        guard step_main_alphabet_sym(
            r, cl_table, alphabet_size, main_lengths,
            sym_idx, prev_len, repeat, repeat_code_len, space_symbols,
        ) else {
            return false;
        }
    }

    if sym_idx >= 0 && sym_idx < alphabet_size {
        let seg = main_lengths[sym_idx..alphabet_size];
        for k in seg.len { seg[k] = 0; }
    }
    return space_symbols == 0;
}

fn read_complex_prefix_lengths(
    r:             BrotliBitReader&,
    hskip:         u32,
    alphabet_size: i32,
    lengths:       u8[704]&,
) -> bool {
    guard alphabet_size >= 0 && alphabet_size <= 704 else { return false; }
    var cl_table = BrotliClTable { .. };
    guard read_code_length_code_lengths(r, hskip, cl_table) else { return false; }
    return read_main_alphabet_lengths(r, cl_table, alphabet_size, lengths);
}

// Reads and builds a Complex Prefix Code (RFC 7932 Section 3.5).
fn read_complex_prefix_code(
    r:             BrotliBitReader&,
    hskip:         u32,
    alphabet_size: i32,
    table:         BrotliHuffmanTable&,
) -> bool {
    var main_lengths: u8[704] = [0; 704];
    guard alphabet_size >= 0 && alphabet_size <= 704 else { return false; }
    guard read_complex_prefix_lengths(r, hskip, alphabet_size, main_lengths) else { return false; }
    return construct_brotli_huffman_table(main_lengths[..alphabet_size], alphabet_size, table) == 0;
}

inline fn brotli_push_table(tables: BrotliHuffmanTable[>..]&, val: BrotliHuffmanTable) -> bool {
    tables.push(val);
    return true;
}

inline fn brotli_push_table(tables: BrotliHuffmanTable[..3]&, val: BrotliHuffmanTable) -> bool {
    return tables.try_push(val);
}

fn build_brotli_tree_from_lengths<T>(
    lengths:       const u8[:],
    alphabet_size: i32,
    desc:          BrotliTreeDesc&,
    tables:        T&,
) -> bool {
    var count:     i32[16] = [0; 16];
    var non_zeros: i32     = 0;
    var last_sym:  i32     = -1;
    var max_len:   i32     = 0;
    let first_320_9 = tally_brotli_code_lengths(lengths, alphabet_size, count, non_zeros, last_sym, max_len);
    desc = BrotliTreeDesc { max_len: max_len as u8 };
    if non_zeros == 0 { return true; }
    if non_zeros == 1 {
        desc.single_symbol = last_sym;
        return true;
    }
    if alphabet_size == 256 && non_zeros == 256 && count[8] == 256 {
        desc.flat_kind = BROTLI_FLAT_8;
        return true;
    }
    if alphabet_size == 64 && non_zeros == 64 && count[6] == 64 {
        desc.flat_kind = BROTLI_FLAT_6;
        return true;
    }
    if first_320_9 && non_zeros == 704 && count[9] == 320 && count[10] == 384 {
        desc.flat_kind = BROTLI_FLAT_704;
        return true;
    }
    let idx = tables.len;
    guard brotli_push_table(tables, BrotliHuffmanTable { .. }) else { return false; }
    guard idx >= 0 && idx < tables.len else { return false; }
    guard construct_brotli_huffman_table(lengths, alphabet_size, tables[idx]) == 0 else {
        return false;
    }
    desc.table_idx = idx as i32;
    return true;
}

fn read_brotli_tree_desc<T>(
    r:             BrotliBitReader&,
    alphabet_size: i32,
    desc:          BrotliTreeDesc&,
    tables:        T&,
    scratch_lens:  u8[704]&,
) -> bool {
    let hskip = brotli_read_bits(r, 2);
    guard !r.underflow else { return false; }
    if hskip == 1 {
        let idx = tables.len;
        guard brotli_push_table(tables, BrotliHuffmanTable { .. }) else { return false; }
        guard idx >= 0 && idx < tables.len else { return false; }
        let tbl .= tables[idx];
        guard build_simple_prefix_code(r, alphabet_size, tbl) else { return false; }
        desc = BrotliTreeDesc {
            single_symbol: tbl.single_symbol,
            max_len:       tbl.max_len as u8,
            table_idx:     idx as i32,
        };
        return true;
    }
    guard alphabet_size >= 0 && alphabet_size <= 704 else { return false; }
    guard read_complex_prefix_lengths(r, hskip, alphabet_size, scratch_lens) else { return false; }
    return build_brotli_tree_from_lengths(scratch_lens[..alphabet_size], alphabet_size, desc, tables);
}

// Parses either simple or complex prefix code (RFC 7932 Section 3.4 & 3.5).
fn read_brotli_prefix_code(
    r:             BrotliBitReader&,
    alphabet_size: i32,
    table:         BrotliHuffmanTable&,
) -> bool {
    let hskip = brotli_read_bits(r, 2);
    guard !r.underflow else { return false; }
    if hskip == 1 {
        return build_simple_prefix_code(r, alphabet_size, table);
    }
    return read_complex_prefix_code(r, hskip, alphabet_size, table);
}

// ---- Distance Calculation (RFC 7932 Section 4) ----------------------------

const BROTLI_DIST_RING_IDX:   u8[16] = [0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1];
const BROTLI_DIST_RING_DELTA: i8[16] = [0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3];

inline fn push_brotli_dist_ring(dist_ring: u32[4]&, dist: u32) {
    dist_ring[3] = dist_ring[2];
    dist_ring[2] = dist_ring[1];
    dist_ring[1] = dist_ring[0];
    dist_ring[0] = dist;
}

// Decodes a Brotli distance code using distance parameters and ring buffer.
//
// Example:
//   dcode = 0, dist_ring[0] = 4
//   returns: 4
fn decode_brotli_distance(
    r:         BrotliBitReader&,
    dcode:     u32,
    npostfix:  u32,
    ndirect:   u32,
    dist_ring: u32[4]&,
) -> u32 {
    // Special distances 0..15 (RFC 7932 Section 4)
    if dcode < 16 {
        let ridx = (BROTLI_DIST_RING_IDX[dcode as i64] as i64) & 3;
        let base = dist_ring[ridx];
        let delta = BROTLI_DIST_RING_DELTA[dcode as i64];
        let dist = if delta < 0 { goose_core::sub_sat_u32(base, (-delta) as u32) } else { base + (delta as u32) };
        if dist == 0 { return 0; }
        if dcode > 0 { push_brotli_dist_ring(dist_ring, dist); }
        return dist;
    }

    // Direct distance codes (16 .. 15 + NDIRECT)
    if ndirect > 0 && dcode < (16 + ndirect) {
        let dist = dcode - 15;
        push_brotli_dist_ring(dist_ring, dist);
        return dist;
    }

    // Extra bit distance codes
    let postfix_mask = ((1 as u32) << npostfix) - 1;
    let delta = dcode - ndirect - 16;
    let ndistbits = 1 + (delta >> (npostfix + 1));
    let dextra = brotli_read_bits(r, ndistbits);
    guard !r.underflow else { return 0; }

    let hcode = delta >> npostfix;
    let lcode = delta & postfix_mask;
    let offset = ((2 + (hcode & 1)) << ndistbits) - 4;
    let dist = ((offset + dextra) << npostfix) + lcode + ndirect + 1;
    push_brotli_dist_ring(dist_ring, dist);
    return dist;
}

// ---- Level 0 and Level 1 Brotli Encoders ----------------------------------

struct BrotliLz77Cmd {
    ins_start: u32 = 0,
    ins_len:   u32 = 0,
    copy_len:  u32 = 0,
    distance:  u32 = 0,
}

fn encode_brotli_len_code(
    len:      u32,
    code_64:  const u8[:],
    base:     const u32[:],
    extra:    const u8[:],
    hi_steps: i64,
) -> u32, u32, u32 {
    if len < 64 && len < code_64.len {
        let code: u32 = code_64[len as i64];
        let ci = (code as i64) & 31;
        guard ci < base.len && ci < extra.len else { return 0, 0, 0; }
        return code, extra[ci], goose_core::sub_sat_u32(len, base[ci]);
    }
    for i in hi_steps {
        let idx = 23 - i;
        if idx >= 0 && idx < base.len && idx < extra.len && len >= base[idx] {
            return idx as u32, extra[idx], len - base[idx];
        }
    }
    return 0, 0, 0;
}

// Maps an insert length to RFC 7932 Section 5 `(ins_code, extra_bits, extra_val)`.
//
// Example:
//   ins_len = 7
//   returns: code = 6, extra_bits = 1, extra_val = 1
fn encode_brotli_insert_len(ins_len: u32) -> u32, u32, u32 {
    return encode_brotli_len_code(
        ins_len, BROTLI_INS_CODE_64[..], INSERT_LENGTH_BASE[..], INSERT_LENGTH_EXTRA_BITS[..], 11,
    );
}

// Maps a copy length (>= 2) to RFC 7932 Section 5 `(copy_code, extra_bits, extra_val)`.
//
// Example:
//   copy_len = 4
//   returns: code = 2, extra_bits = 0, extra_val = 0
fn encode_brotli_copy_len(copy_len: u32) -> u32, u32, u32 {
    return encode_brotli_len_code(
        copy_len, BROTLI_COPY_CODE_64[..], COPY_LENGTH_BASE[..], COPY_LENGTH_EXTRA_BITS[..], 9,
    );
}

const BROTLI_CMD_CELLS: u8[9] = [2, 3, 6, 4, 5, 8, 7, 9, 10];

// Encodes `(ins_code, copy_code, dist_zero)` into the 704-symbol command alphabet (RFC 7932 Section 5).
//
// Example:
//   ins_code = 0, copy_code = 2, dist_zero = false
//   returns: 130
fn encode_brotli_cmd_code(ins_code: u32, copy_code: u32, dist_zero: bool) -> u32 {
    let ins_hi = ins_code >> 3;
    let copy_hi = copy_code >> 3;
    let cell: u32 = if dist_zero && ins_hi == 0 && copy_hi < 2 {
        copy_hi
    } else {
        let cell_idx = (min(ins_hi, 2) * 3 + min(copy_hi, 2)) as i64;
        guard cell_idx >= 0 && cell_idx < 9 else { return 0; }
        BROTLI_CMD_CELLS[cell_idx]
    };
    return (cell << 6) | ((ins_code & 7) << 3) | (copy_code & 7);
}

// Encodes a positive backward distance (with NPOSTFIX = 0, NDIRECT = 0) into `(dcode, extra_bits, extra_val)`.
//
// Example:
//   dist = 4, dist_ring = [4, 11, 15, 16]
//   returns: dcode = 0, extra_bits = 0, extra_val = 0
fn encode_brotli_distance_code(dist: u32, dist_ring: u32[4]&) -> u32, u32, u32 {
    if dist == dist_ring[0] {
        return 0, 0, 0;
    }
    for k in 1..4 {
        if dist == dist_ring[k] {
            push_brotli_dist_ring(dist_ring, dist);
            return k as u32, 0, 0;
        }
    }
    let d = dist + 3;
    let nbits = max(62 - clz(d), 1) as u32;
    let hbit = (d >> nbits) & 1;
    let dcode = 16 + ((nbits - 1) << 1) + hbit;
    push_brotli_dist_ring(dist_ring, dist);
    return dcode, nbits, d - ((2 + hbit) << nbits);
}

const CL_VLC_BITS: u8[6] = [0, 7, 3, 2, 1, 15];
const CL_VLC_LEN:  u8[6] = [2, 4, 3, 2, 2, 4];

struct BrotliClToken {
    sym: u8 = 0,
    eb:  u8 = 0,
    ev:  u8 = 0,
}

fn assign_canonical_brotli_codes(
    tmp_lens:  const i32[:],
    num_codes: const i32[33]&,
    max_len:   i32,
    n_syms:    i64,
    lens:      u8[:],
    codes:     u16[:],
) {
    var next_code: u32[33] = [0; 33];
    var running:   u32     = 0;
    let max_cs = (max_len as! u32) + 1;
    for l in 1..max_cs {
        running = (running + (num_codes[(l - 1) as i64] as! u32)) << 1;
        next_code[l as i64] = running;
    }
    for i in n_syms {
        let l = tmp_lens[i];
        if l > 0 {
            let li = (l as! u32) & 31;
            let c = next_code[li as i64];
            next_code[li as i64] = c + 1;
            lens[i] = l as u8;
            codes[i] = bit_reverse_8(c, l) as u16;
        }
    }
}

fn build_brotli_huffman_codes(
    counts:  const i32[:],
    max_len: i32,
    lens:    u8[:],
    codes:   u16[:],
) -> i32 {
    var syms: SymFreq[..704] = [];
    for i in counts.len {
        lens[i] = 0;
        codes[i] = 0;
        if counts[i] > 0 {
            syms.push(SymFreq { key: counts[i], sym: i as! i32 });
        }
    }
    if syms.len == 0 { return 0; }
    if syms.len == 1 {
        let s = syms[0].sym as i64;
        guard s >= 0 && s < lens.len && s < codes.len else { return 0; }
        lens[s] = 1;
        codes[s] = 0;
        return 1;
    }
    sort(syms) { x, y => x.key < y.key };
    calculate_minimum_redundancy(syms[..], syms.len as! i32);

    var num_codes: i32[33] = [0; 33];
    for &s in syms {
        let depth = min(s.key, 32);
        if depth >= 0 && depth <= 32 {
            num_codes[depth] += 1;
        }
    }
    enforce_max_code_size(num_codes, syms.len as! i32, max_len);

    var tmp_lens: i32[704] = [0; 704];
    guard counts.len <= 704 else { return 0; }
    assign_huffman_code_lens(syms[..], num_codes[..], max_len, tmp_lens[..counts.len]);
    assign_canonical_brotli_codes(tmp_lens[..], num_codes, max_len, counts.len, lens, codes);
    return syms.len as i32;
}

fn append_cl_zero_run(run: i64, out: BrotliClToken[..704]&) {
    if run <= 0 { return; }
    if run < 3 {
        for _ in run { let _ = out.try_push(BrotliClToken { sym: 0, .. }); }
        return;
    }
    if run <= 10 {
        let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: (run - 3) as u8 });
        return;
    }
    if run <= 74 {
        let n = run - 11;
        let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: (n >> 3) as u8 });
        let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: (n & 7) as u8 });
        return;
    }
    if run <= 586 {
        let n = run - 75;
        let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: (n >> 6) as u8 });
        let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: ((n >> 3) & 7) as u8 });
        let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: (n & 7) as u8 });
        return;
    }
    let n = min(run, 704) - 587;
    let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: (n >> 9) as u8 });
    let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: ((n >> 6) & 7) as u8 });
    let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: ((n >> 3) & 7) as u8 });
    let _ = out.try_push(BrotliClToken { sym: 17, eb: 3, ev: (n & 7) as u8 });
}

fn append_cl_nonzero_run(cur: u8, run: i64, out: BrotliClToken[..704]&) {
    var rem = run;
    while rem > 0 {
        let _ = out.try_push(BrotliClToken { sym: cur, .. });
        rem -= 1;
        if rem < 3 {
            for _ in rem { let _ = out.try_push(BrotliClToken { sym: cur, .. }); }
            return;
        }
        let take = min(rem, 86);
        if take <= 6 {
            let _ = out.try_push(BrotliClToken { sym: 16, eb: 2, ev: (take - 3) as u8 });
        } else if take <= 22 {
            let n = take - 7;
            let _ = out.try_push(BrotliClToken { sym: 16, eb: 2, ev: (n >> 2) as u8 });
            let _ = out.try_push(BrotliClToken { sym: 16, eb: 2, ev: (n & 3) as u8 });
        } else {
            let n = take - 23;
            let _ = out.try_push(BrotliClToken { sym: 16, eb: 2, ev: (n >> 4) as u8 });
            let _ = out.try_push(BrotliClToken { sym: 16, eb: 2, ev: ((n >> 2) & 3) as u8 });
            let _ = out.try_push(BrotliClToken { sym: 16, eb: 2, ev: (n & 3) as u8 });
        }
        rem -= take;
    }
}

fn rle_encode_brotli_lengths(lens: const u8[:], out: BrotliClToken[..704]&) {
    out.clear();
    var last_nz = lens.len - 1;
    while last_nz >= 0 && lens[last_nz] == 0 {
        last_nz -= 1;
    }
    let end = min(last_nz + 1, lens.len);
    var i: i64 = 0;
    while i >= 0 && i < end {
        let cur = lens[i];
        var j = i + 1;
        while j >= 0 && j < end && lens[j] == cur {
            j += 1;
        }
        let run = j - i;
        if cur == 0 {
            append_cl_zero_run(run, out);
        } else {
            append_cl_nonzero_run(cur, run, out);
        }
        i += run;
    }
}

inline fn set_simple_sym(lens: u8[:], codes: u16[:], sym: i32, l: u8, c: u16) {
    let s = sym as i64;
    guard s >= 0 && s < lens.len && s < codes.len else { return; }
    lens[s] = l;
    codes[s] = c;
}

inline fn sort_brotli_simple_3(counts: const i32[:], syms: i32[4]&) -> bool {
    let s0 = syms[0] as i64;
    let s1 = syms[1] as i64;
    let s2 = syms[2] as i64;
    guard s0 >= 0 && s0 < counts.len && s1 >= 0 && s1 < counts.len && s2 >= 0 && s2 < counts.len else {
        return false;
    }
    if counts[s1] > counts[s0] && counts[s1] >= counts[s2] {
        syms[0] = s1 as i32;
        syms[1] = s0 as i32;
    } else if counts[s2] > counts[s0] && counts[s2] > counts[s1] {
        syms[0] = s2 as i32;
        syms[2] = s1 as i32;
        syms[1] = s0 as i32;
    }
    return true;
}

fn emit_brotli_simple_prefix<B>(
    w:             BrotliBitWriter&,
    counts:        const i32[:],
    alphabet_bits: u32,
    lens:          u8[:],
    codes:         u16[:],
    out:           B&,
) {
    var syms: i32[4] = [0; 4];
    var nsym: i64    = 0;
    let n = min(counts.len, min(lens.len, codes.len));
    guard n >= 0 && n <= counts.len && n <= lens.len && n <= codes.len else { return; }
    for i in n {
        lens[i] = 0;
        codes[i] = 0;
        if counts[i] > 0 && nsym < 4 {
            syms[nsym] = i as i32;
            nsym += 1;
        }
    }
    guard nsym >= 0 && nsym <= 4 else { return; }
    if nsym == 0 {
        brotli_write_bits(w, 4, 1, out); // hskip=1, nsym-1=0
        brotli_write_bits(w, alphabet_bits, 0, out);
        return;
    }
    if nsym == 3 {
        guard sort_brotli_simple_3(counts, syms) else { return; }
    }
    brotli_write_bits(w, 2, 1, out);
    brotli_write_bits(w, 2, (nsym - 1) as u64, out);
    for i in nsym {
        brotli_write_bits(w, alphabet_bits, syms[i] as u64, out);
    }
    if nsym == 1 { return; }
    if nsym == 2 {
        set_simple_sym(lens, codes, syms[0], 1, 0);
        set_simple_sym(lens, codes, syms[1], 1, 1);
        return;
    }
    if nsym == 3 {
        let lo = min(syms[1], syms[2]);
        let hi = max(syms[1], syms[2]);
        set_simple_sym(lens, codes, syms[0], 1, 0);
        set_simple_sym(lens, codes, lo, 2, 1);
        set_simple_sym(lens, codes, hi, 2, 3);
        return;
    }
    brotli_write_bits(w, 1, 0, out); // tree_select = 0: [2, 2, 2, 2]
    let c4: u16[4] = [0, 2, 1, 3];
    for i in 4 {
        set_simple_sym(lens, codes, syms[i], 2, c4[i]);
    }
}

fn emit_brotli_complex_prefix<B>(
    w:    BrotliBitWriter&,
    lens: const u8[:],
    out:  B&,
) {
    var tokens: BrotliClToken[..704] = [];
    rle_encode_brotli_lengths(lens, tokens);

    var cl_counts: i32[18] = [0; 18];
    for &tk in tokens {
        let s = tk.sym as i64;
        if s >= 0 && s < 18 {
            cl_counts[s] += 1;
        }
    }
    var cl_lens:  u8[18]  = [0; 18];
    var cl_codes: u16[18] = [0; 18];
    let num_cl = build_brotli_huffman_codes(cl_counts[..], 5, cl_lens[..], cl_codes[..]);

    brotli_write_bits(w, 2, 0, out); // hskip = 0
    var space: i32 = 32;
    for idx in 18 {
        let ord = BROTLI_CODE_LENGTH_ORDER[idx] as i64;
        guard ord >= 0 && ord < 18 else { return; }
        let v = cl_lens[ord] as i64;
        guard v >= 0 && v < 6 else { return; }
        brotli_write_bits(w, CL_VLC_LEN[v] as u32, CL_VLC_BITS[v] as u64, out);
        if v != 0 {
            space -= (32 >> (v as u32)) as i32;
            if space <= 0 { break; }
        }
    }
    for &tk in tokens {
        let s = tk.sym as i64;
        if num_cl > 1 && s >= 0 && s < 18 {
            brotli_write_bits(w, cl_lens[s] as u32, cl_codes[s] as u64, out);
        }
        if tk.eb > 0 {
            brotli_write_bits(w, tk.eb as u32, tk.ev as u64, out);
        }
    }
}

fn emit_brotli_prefix_code<B>(
    w:             BrotliBitWriter&,
    counts:        const i32[:],
    alphabet_size: i32,
    alphabet_bits: u32,
    lens:          u8[:],
    codes:         u16[:],
    out:           B&,
) {
    var active: i32 = 0;
    for c in counts {
        if c > 0 { active += 1; }
    }
    if active <= 4 {
        emit_brotli_simple_prefix(w, counts, alphabet_bits, lens, codes, out);
        return;
    }
    let nsym = build_brotli_huffman_codes(counts, 15, lens, codes);
    if nsym <= 4 {
        emit_brotli_simple_prefix(w, counts, alphabet_bits, lens, codes, out);
        return;
    }
    emit_brotli_complex_prefix(w, lens[..alphabet_size], out);
}

// Emits a flat RFC 7932 prefix code covering `alphabet_size` symbols (`256`, `704`, or `64`).
fn emit_brotli_flat_prefix_code<B>(w: BrotliBitWriter&, alphabet_size: i32, out: B&) {
    brotli_write_bits(w, 2, 0, out);
    if alphabet_size == 256 {
        brotli_write_bits(w, 26, 0x01C70000, out);
        brotli_write_bits(w, 13, 0x06DA, out);
    } else if alphabet_size == 704 {
        brotli_write_bits(w, 30, 0x1B070000, out);
        brotli_write_bits(w, 14, 0x0499, out);
        brotli_write_bits(w, 25, 0x0082F6DB, out);
    } else {
        brotli_write_bits(w, 22, 0x001DC000, out);
        brotli_write_bits(w, 10, 0x00DA, out);
    }
}

struct BrotliDictIndex {
    slots:      u16[32768] = [0; 32768],
    first_mask: u64[4]     = [0; 4],
    is_init:    bool       = false,
}

var G_BROTLI_DICT_IDX: BrotliDictIndex = BrotliDictIndex {};

// Branchless SWAR lowercase for 4 ASCII bytes (verified exact across all 256 byte values).
inline fn lower4_le(buf: const u8[:], pos: i64) -> u32 {
    guard pos >= 0 && pos <= buf.len - 4 else { return 0; }
    let v = goose_core::read_le_u32(buf, pos);
    let m = v & 0x7F7F7F7F;
    let is_hi = (m + 0x3F3F3F3F) & (~(m + 0x25252525)) & 0x80808080 & (~v);
    return v | (is_hi >> 2);
}

fn insert_dict_word_slot(word_len: i64, idx: i64, off: i64) {
    guard off >= 0 && off < BROTLI_DICTIONARY.len else { return; }
    let b0 = BROTLI_DICTIONARY[off];
    G_BROTLI_DICT_IDX.first_mask[(b0 >> 6) as i64] |= (1 as u64) << (b0 & 63);
    if b0 >= 'a' && b0 <= 'z' {
        let up = b0 ^ 32;
        G_BROTLI_DICT_IDX.first_mask[(up >> 6) as i64] |= (1 as u64) << (up & 63);
    }
    let v4 = lower4_le(BROTLI_DICTIONARY, off);
    let h = ((v4 * 0x1E35A7BD) >> 17) & 32767;
    let entry = (((word_len as u32) << 11) | (idx as u32)) as u16;
    for p in 4 {
        let s = (h + p) & 32767;
        if G_BROTLI_DICT_IDX.slots[s] == 0 {
            G_BROTLI_DICT_IDX.slots[s] = entry;
            return;
        }
    }
}

fn init_brotli_dict_index() {
    if G_BROTLI_DICT_IDX.is_init { return; }
    for l in 4..25 {
        let n_words = (1 as i64) << BROTLI_DICT_NDBITS[l];
        let base_off = BROTLI_DICT_DOFFSET[l] as i64;
        for idx in n_words {
            let off = base_off + idx * l;
            if off + l > BROTLI_DICTIONARY.len { break; }
            insert_dict_word_slot(l, idx, off);
        }
    }
    G_BROTLI_DICT_IDX.is_init = true;
}

const SUFFIX_DICT_TRANSFORMS: u8[20] = [
    1, 5, 8, 10, 14, 16, 17, 19, 20, 22, 25, 31, 35, 51, 53, 61, 76, 82, 84, 0,
];
const SPACE_PREFIX_DICT_TRANSFORMS: u8[6] = [2, 33, 52, 71, 103, 6];
const TITLE_DICT_TRANSFORMS:        u8[2] = [4, 9];

fn match_dict_suffix_list(
    src:      const u8[:],
    after:    i64,
    limit:    i64,
    base_len: i64,
    tids:     const u8[:],
) -> u32, i64 {
    var best_tid: u32 = 0;
    var best_len: i64 = 0;
    for tid in tids {
        let tidx = tid as i64;
        guard tidx >= 0 && tidx < BROTLI_TRANSFORMS.len else { continue; }
        let tr = BROTLI_TRANSFORMS[tidx];
        let sfx = tr.suffix;
        let total = base_len + sfx.len;
        if after + sfx.len <= limit && total > best_len && goose_core::starts_with(src[after..limit], sfx) {
            best_len = total;
            best_tid = tid;
        }
    }
    return best_tid, best_len;
}

fn eval_dict_candidate_at(
    src:   const u8[:],
    pos:   i64,
    limit: i64,
    word:  const u8[:],
    lead:  i64,
) -> u32, i64 {
    let wl = word.len;
    let wpos = pos + lead;
    let wend = wpos + wl;
    guard wl >= 1 && wpos >= 0 && wpos <= wend && wend <= limit && limit <= src.len else { return 0, 0; }
    let seg = src[wpos..wend];
    if lead == 1 {
        guard goose_core::equal_short(seg, word) else { return 0, 0; }
        return match_dict_suffix_list(src, wend, limit, 1 + wl, SPACE_PREFIX_DICT_TRANSFORMS[..]);
    }
    if goose_core::equal_short(seg, word) {
        return match_dict_suffix_list(src, wend, limit, wl, SUFFIX_DICT_TRANSFORMS[..]);
    }
    guard word.len >= 1 && seg.len >= 1 else { return 0, 0; }
    let b0 = word[0];
    if b0 >= 'a' && b0 <= 'z' && seg[0] == (b0 ^ 32) && goose_core::equal_short(seg[1..], word[1..]) {
        return match_dict_suffix_list(src, wend, limit, wl, TITLE_DICT_TRANSFORMS[..]);
    }
    return 0, 0;
}

fn probe_dict_bucket(
    src:      const u8[:],
    pos:      i64,
    limit:    i64,
    lead:     i64,
    best_cl:  u32&,
    best_tid: u32&,
    best_idx: u32&,
    best_out: i64&,
) {
    let p = pos + lead;
    guard p >= 0 && p < src.len && p + 4 <= limit && limit <= src.len else { return; }
    let c0 = src[p];
    let mask_idx = (c0 >> 6) as i64;
    guard mask_idx >= 0 && mask_idx < G_BROTLI_DICT_IDX.first_mask.len else { return; }
    if ((G_BROTLI_DICT_IDX.first_mask[mask_idx] >> (c0 & 63)) & 1) == 0 {
        return;
    }
    let v4 = lower4_le(src, p);
    let h = ((v4 * 0x1E35A7BD) >> 17) & 32767;
    for k in 4 {
        let entry = G_BROTLI_DICT_IDX.slots[(h + k) & 32767];
        if entry == 0 { break; }
        let wl = ((entry >> 11) as i64) & 31;
        let idx = (entry & 2047) as i64;
        guard wl >= 4 && wl <= 24 else { continue; }
        let off = BROTLI_DICT_DOFFSET[wl] + idx * wl;
        let end_off = off + wl;
        guard off >= 0 && off <= end_off && end_off <= BROTLI_DICTIONARY.len else { continue; }
        let tid, olen = eval_dict_candidate_at(src, pos, limit, BROTLI_DICTIONARY[off..end_off], lead);
        if olen > best_out {
            best_cl = wl as u32;
            best_tid = tid;
            best_idx = idx as u32;
            best_out = olen;
        }
    }
}

fn find_brotli_dict_match(src: const u8[:], pos: i64, limit: i64) -> u32, u32, u32, i64 {
    var best_cl:  u32 = 0;
    var best_tid: u32 = 0;
    var best_idx: u32 = 0;
    var best_out: i64 = 0;
    guard pos >= 0 && pos < limit && limit <= src.len else { return 0, 0, 0, 0; }
    let c0 = src[pos];
    if ((G_BROTLI_DICT_IDX.first_mask[(c0 >> 6) as i64] >> (c0 & 63)) & 1) != 0 {
        probe_dict_bucket(src, pos, limit, 0, best_cl, best_tid, best_idx, best_out);
    }
    if c0 == ' ' {
        probe_dict_bucket(src, pos, limit, 1, best_cl, best_tid, best_idx, best_out);
    }
    return best_cl, best_tid, best_idx, best_out;
}

inline fn hash4_brotli(chunk: const u8[:], pos: i64, shift: u32 = 20) -> i64 {
    let v = goose_core::read_le_u32(chunk, pos);
    return (v * 0x1E35A7BD) >> shift;
}

checkfree fn measure_lz77_match(chunk: const u8[:], cand: i64, pos: i64, limit_end: i64 = -1) -> i64 {
    let bound = if limit_end >= 0 && limit_end <= chunk.len { limit_end } else { chunk.len };
    guard cand >= 0 && pos > cand && (pos - cand) <= 65520 && pos <= bound else { return 0; }
    let max_m = min(bound - pos, 2048);
    let c_end = cand + max_m;
    let p_end = pos + max_m;
    guard max_m >= 0 && c_end >= cand && p_end >= pos && c_end <= chunk.len && p_end <= bound else {
        return 0;
    }
    let cs = chunk[cand..c_end];
    let ps = chunk[pos..p_end];
    let limit = min(cs.len, ps.len);
    guard limit >= 0 && limit <= cs.len && limit <= ps.len else { return 0; }
    var mlen: i64 = 0;
    while mlen >= 0 && mlen + 32 <= limit {
        let d0 = goose_core::read_le_u64(cs, mlen) ^ goose_core::read_le_u64(ps, mlen);
        if d0 != 0 { return mlen + (ctz(d0) >> 3); }
        let d1 = goose_core::read_le_u64(cs, mlen + 8) ^ goose_core::read_le_u64(ps, mlen + 8);
        if d1 != 0 { return mlen + 8 + (ctz(d1) >> 3); }
        let d2 = goose_core::read_le_u64(cs, mlen + 16) ^ goose_core::read_le_u64(ps, mlen + 16);
        if d2 != 0 { return mlen + 16 + (ctz(d2) >> 3); }
        let d3 = goose_core::read_le_u64(cs, mlen + 24) ^ goose_core::read_le_u64(ps, mlen + 24);
        if d3 != 0 { return mlen + 24 + (ctz(d3) >> 3); }
        mlen += 32;
    }
    while mlen >= 0 && mlen + 8 <= limit {
        let diff = goose_core::read_le_u64(cs, mlen) ^ goose_core::read_le_u64(ps, mlen);
        if diff != 0 {
            return mlen + (ctz(diff) >> 3);
        }
        mlen += 8;
    }
    guard mlen >= 0 else { return 0; }
    for i in mlen..limit {
        if cs[i] != ps[i] { return i; }
    }
    return limit;
}

fn push_brotli_lz77_cmd(
    cmds:      BrotliLz77Cmd[..4096]&,
    lit_start: i64,
    pos:       i64,
    copy_len:  i64,
    distance:  u32,
) -> bool {
    return cmds.try_push(BrotliLz77Cmd {
        ins_start: lit_start as u32,
        ins_len:   (pos - lit_start) as u32,
        copy_len:  copy_len as u32,
        distance:  distance,
    });
}

fn append_brotli_lz77_tail(chunk_len: i64, lit_start: i64, cmds: BrotliLz77Cmd[..4096]&) -> bool {
    if lit_start >= chunk_len {
        return true;
    }
    return cmds.try_push(BrotliLz77Cmd {
        ins_start: lit_start as u32,
        ins_len:   (chunk_len - lit_start) as u32,
        copy_len:  2,
        distance:  1,
    });
}

fn eval_brotli_step_match(
    src:      const u8[:],
    pos:      i64,
    limit:    i64,
    htable:   i32[16384]&,
    copy_len: i64&,
    distance: u32&,
) -> i64 {
    let v4 = goose_core::read_le_u32(src, pos);
    let h = (((v4 * 0x1E35A7BD) >> 18) & 16383) as i64;
    let cand = htable[h] as i64;
    htable[h] = pos as i32;
    var mlen: i64 = 0;
    if cand >= 0 && pos > cand && (pos - cand) <= 65520 && goose_core::read_le_u32(src, cand) == v4 {
        mlen = 4 + measure_lz77_match(src, cand + 4, pos + 4, limit);
    }
    if mlen >= 8 {
        copy_len = mlen;
        distance = (pos - cand) as u32;
        return mlen;
    }
    let d_cl, d_tid, d_idx, d_out = find_brotli_dict_match(src, pos, limit);
    let d_cl_i = d_cl as i64;
    if d_out > mlen && d_out >= 5 && d_cl_i >= 0 && d_cl_i < BROTLI_DICT_NDBITS.len {
        let max_back = min(pos, 65520) as u32;
        let nbits = BROTLI_DICT_NDBITS[d_cl_i] as u32;
        let word_id = (d_tid << nbits) | d_idx;
        copy_len = d_cl;
        distance = max_back + 1 + word_id;
        return d_out;
    }
    if mlen >= 4 {
        copy_len = mlen;
        distance = (pos - cand) as u32;
        return mlen;
    }
    if d_out >= 4 && d_cl_i >= 0 && d_cl_i < BROTLI_DICT_NDBITS.len {
        let max_back = min(pos, 65520) as u32;
        let nbits = BROTLI_DICT_NDBITS[d_cl_i] as u32;
        copy_len = d_cl;
        distance = max_back + 1 + ((d_tid << nbits) | d_idx);
        return d_out;
    }
    return 0;
}

fn eval_brotli_step_match_u16(
    src:      const u8[:],
    pos:      i64,
    limit:    i64,
    htable:   u16[16384]&,
    copy_len: i64&,
    distance: u32&,
) -> i64 {
    let v4 = goose_core::read_le_u32(src, pos);
    let h = (((v4 * 0x1E35A7BD) >> 18) & 16383) as i64;
    let stored = htable[h] as i64;
    htable[h] = (pos + 1) as u16;
    let cand = stored - 1;
    var mlen: i64 = 0;
    if stored > 0 && cand < pos && goose_core::read_le_u32(src, cand) == v4 {
        mlen = 4 + measure_lz77_match(src, cand + 4, pos + 4, limit);
    }
    if mlen >= 8 {
        copy_len = mlen;
        distance = (pos - cand) as u32;
        return mlen;
    }
    let d_cl, d_tid, d_idx, d_out = find_brotli_dict_match(src, pos, limit);
    let d_cl_i = d_cl as i64;
    if d_out > mlen && d_out >= 5 && d_cl_i >= 0 && d_cl_i < BROTLI_DICT_NDBITS.len {
        let max_back = min(pos, 65520) as u32;
        let nbits = BROTLI_DICT_NDBITS[d_cl_i] as u32;
        let word_id = (d_tid << nbits) | d_idx;
        copy_len = d_cl;
        distance = max_back + 1 + word_id;
        return d_out;
    }
    if mlen >= 4 {
        copy_len = mlen;
        distance = (pos - cand) as u32;
        return mlen;
    }
    if d_out >= 4 && d_cl_i >= 0 && d_cl_i < BROTLI_DICT_NDBITS.len {
        let max_back = min(pos, 65520) as u32;
        let nbits = BROTLI_DICT_NDBITS[d_cl_i] as u32;
        copy_len = d_cl;
        distance = max_back + 1 + ((d_tid << nbits) | d_idx);
        return d_out;
    }
    return 0;
}

// Scans `src[0..target_end]` (`target_end <= 65500`) using a 32 KiB zero-init `u16[16384]` table.
//
// Example:
//   src = "AAAAAAAA", target_end = 8
//   returns: 8, actual_end = 8
fn scan_brotli_lz77_single_u16(
    src:        const u8[:],
    target_end: i64,
    htable:     u16[16384]&,
    cmds:       BrotliLz77Cmd[..4096]&,
    actual_end: i64&,
) -> i64 {
    cmds.clear();
    var pos:           i64 = 0;
    var lit_start:     i64 = 0;
    var matched_bytes: i64 = 0;

    while pos + 4 <= target_end {
        if cmds.len >= 4094 { break; }
        var cl:   i64 = 0;
        var dist: u32 = 0;
        let adv = eval_brotli_step_match_u16(src, pos, target_end, htable, cl, dist);
        if adv > 0 {
            guard push_brotli_lz77_cmd(cmds, lit_start, pos, cl, dist) else { break; }
            matched_bytes += adv;
            pos += adv;
            lit_start = pos;
        } else {
            pos += 1;
        }
    }

    let end_pos = if cmds.len >= 4094 { pos } else { target_end };
    guard append_brotli_lz77_tail(end_pos, lit_start, cmds) else {
        actual_end = 0;
        return 0;
    }
    actual_end = end_pos;
    return matched_bytes;
}

// Scans `src[start..target_end]` with cross-chunk history and static dict matching.
//
// Example:
//   src = "AAAAAAAA", start = 0, target_end = 8
//   returns: 8, actual_end = 8
fn scan_brotli_lz77_windowed(
    src:        const u8[:],
    start:      i64,
    target_end: i64,
    htable:     i32[16384]&,
    cmds:       BrotliLz77Cmd[..4096]&,
    actual_end: i64&,
) -> i64 {
    cmds.clear();
    var pos = start;
    var lit_start = start;
    var matched_bytes: i64 = 0;

    while pos + 4 <= target_end {
        if cmds.len >= 4094 { break; }
        var cl:   i64 = 0;
        var dist: u32 = 0;
        let adv = eval_brotli_step_match(src, pos, target_end, htable, cl, dist);
        if adv > 0 {
            guard push_brotli_lz77_cmd(cmds, lit_start - start, pos - start, cl, dist) else { break; }
            matched_bytes += adv;
            pos += adv;
            lit_start = pos;
        } else {
            pos += 1;
        }
    }

    let end_pos = if cmds.len >= 4094 { pos } else { target_end };
    guard append_brotli_lz77_tail(end_pos - start, lit_start - start, cmds) else {
        actual_end = start;
        return 0;
    }
    actual_end = end_pos;
    return matched_bytes;
}

fn encode_brotli_dist_maybe_dict(
    distance:  u32,
    is_dict:   bool,
    dist_ring: u32[4]&,
) -> u32, u32, u32 {
    if is_dict {
        var tmp_ring = dist_ring;
        return encode_brotli_distance_code(distance, tmp_ring);
    }
    return encode_brotli_distance_code(distance, dist_ring);
}

fn tally_brotli_chunk_freqs(
    chunk:       const u8[:],
    base_offset: i64,
    cmds:        const BrotliLz77Cmd[:],
    dist_ring:   u32[4],
    lit_counts:  i32[256]&,
    cmd_counts:  i32[704]&,
    dist_counts: i32[64]&,
) {
    var ring = dist_ring;
    for &cmd in cmds {
        let ins_code, _, _ = encode_brotli_insert_len(cmd.ins_len);
        let copy_code, _, _ = encode_brotli_copy_len(cmd.copy_len);
        let s_idx = cmd.ins_start as i64;
        let s_end = s_idx + cmd.ins_len;
        guard s_idx >= 0 && s_end >= s_idx && s_end <= chunk.len else { break; }
        let produced = base_offset + s_end;
        let max_back = min(produced, 65520) as u32;
        let is_dict = cmd.distance > max_back;
        let dist_zero = !is_dict && (cmd.distance == ring[0]) && (ins_code < 8) && (copy_code < 16);
        let cmd_sym = encode_brotli_cmd_code(ins_code, copy_code, dist_zero) as i64;
        if cmd_sym >= 0 && cmd_sym < 704 {
            cmd_counts[cmd_sym] += 1;
        }
        for b in chunk[s_idx..s_end] {
            lit_counts[b as i64] += 1;
        }
        if s_end >= chunk.len { break; }
        if !dist_zero {
            let dcode, _, _ = encode_brotli_dist_maybe_dict(cmd.distance, is_dict, ring);
            let dc = dcode as i64;
            if dc >= 0 && dc < 64 {
                dist_counts[dc] += 1;
            }
        }
    }
}

inline fn brotli_sb_bits<B>(sb: StageBitWriter&, n: u32, val: u64, out: B&) {
    let mask = if n >= 32 { 0xFFFFFFFF as u64 } else { ((1 as u64) << (n as u64)) - 1 };
    sb_put_bits(sb, val & mask, n, out);
}

inline fn brotli_sb_sync<B>(sb: StageBitWriter&, w: BrotliBitWriter&, out: B&) {
    sb_flush_stage(sb, out);
    w.bit_buf = sb.bits;
    w.bit_count = sb.bc;
    if sb.overflow {
        w.overflow = true;
    }
}

fn emit_brotli_lit_span_sb<B>(
    sb:        StageBitWriter&,
    lit_seg:   const u8[:],
    lit_lens:  const u8[256]&,
    lit_codes: const u16[256]&,
    out:       B&,
) {
    var i: i64 = 0;
    let n = lit_seg.len;
    while i + 1 < n {
        let b0 = lit_seg[i] as i64;
        let b1 = lit_seg[i + 1] as i64;
        let l0 = lit_lens[b0] as u32;
        let l1 = lit_lens[b1] as u32;
        let comb = (lit_codes[b0] as u64) | ((lit_codes[b1] as u64) << (l0 & 63));
        sb_put_bits(sb, comb, l0 + l1, out);
        i += 2;
    }
    if i < n {
        let b0 = lit_seg[i] as i64;
        let l0 = lit_lens[b0] as u32;
        if l0 > 0 {
            sb_put_bits(sb, lit_codes[b0] as u64, l0, out);
        }
    }
}

fn emit_brotli_huffman_cmd_step<B>(
    sb:          StageBitWriter&,
    chunk:       const u8[:],
    base_offset: i64,
    cmd:         const BrotliLz77Cmd&,
    lit_lens:    const u8[256]&,
    lit_codes:   const u16[256]&,
    cmd_lens:    const u8[704]&,
    cmd_codes:   const u16[704]&,
    dist_lens:   const u8[64]&,
    dist_codes:  const u16[64]&,
    dist_ring:   u32[4]&,
    out:         B&,
) -> bool {
    let ins_code, ins_eb, ins_ev = encode_brotli_insert_len(cmd.ins_len);
    let copy_code, copy_eb, copy_ev = encode_brotli_copy_len(cmd.copy_len);
    let s_idx = cmd.ins_start as i64;
    let s_end = s_idx + cmd.ins_len;
    guard s_idx >= 0 && s_end >= s_idx && s_end <= chunk.len else { return false; }
    let produced = base_offset + s_end;
    let is_dict = cmd.distance > (min(produced, 65520) as u32);
    let dist_zero = !is_dict && (cmd.distance == dist_ring[0]) && (ins_code < 8) && (copy_code < 16);
    let cmd_sym = encode_brotli_cmd_code(ins_code, copy_code, dist_zero) as i64;
    guard cmd_sym >= 0 && cmd_sym < 704 else { return false; }

    let cl = cmd_lens[cmd_sym] as u32;
    if cl > 0 {
        if ins_eb > 0 && cl + ins_eb <= 31 {
            sb_put_bits(sb, (cmd_codes[cmd_sym] as u64) | ((ins_ev as u64) << (cl & 63)), cl + ins_eb, out);
        } else {
            sb_put_bits(sb, cmd_codes[cmd_sym] as u64, cl, out);
            if ins_eb > 0 { brotli_sb_bits(sb, ins_eb, ins_ev as u64, out); }
        }
    } else if ins_eb > 0 {
        brotli_sb_bits(sb, ins_eb, ins_ev as u64, out);
    }
    if copy_eb > 0 { brotli_sb_bits(sb, copy_eb, copy_ev as u64, out); }
    emit_brotli_lit_span_sb(sb, chunk[s_idx..s_end], lit_lens, lit_codes, out);
    guard s_end < chunk.len else { return false; }
    if !dist_zero {
        let dcode, deb, dev = encode_brotli_dist_maybe_dict(cmd.distance, is_dict, dist_ring);
        let dc = (dcode as i64) & 63;
        let dl = dist_lens[dc] as u32;
        if dl > 0 {
            if deb > 0 && dl + deb <= 31 {
                sb_put_bits(sb, (dist_codes[dc] as u64) | ((dev as u64) << (dl & 63)), dl + deb, out);
            } else {
                sb_put_bits(sb, dist_codes[dc] as u64, dl, out);
                if deb > 0 { brotli_sb_bits(sb, deb, dev as u64, out); }
            }
        } else if deb > 0 {
            brotli_sb_bits(sb, deb, dev as u64, out);
        }
    }
    return true;
}

fn emit_brotli_huffman_chunk<B>(
    w:           BrotliBitWriter&,
    chunk:       const u8[:],
    base_offset: i64,
    cmds:        const BrotliLz77Cmd[:],
    dist_ring:   u32[4]&,
    out:         B&,
) {
    var lit_counts:  i32[256] = [0; 256];
    var cmd_counts:  i32[704] = [0; 704];
    var dist_counts: i32[64]  = [0; 64];
    tally_brotli_chunk_freqs(chunk, base_offset, cmds, dist_ring, lit_counts, cmd_counts, dist_counts);

    var lit_lens:   u8[256]  = [0; 256];
    var lit_codes:  u16[256] = [0; 256];
    var cmd_lens:   u8[704]  = [0; 704];
    var cmd_codes:  u16[704] = [0; 704];
    var dist_lens:  u8[64]   = [0; 64];
    var dist_codes: u16[64]  = [0; 64];

    brotli_write_bits(w, 20, ((chunk.len - 1) as u64) << 3, out);
    brotli_write_bits(w, 13, 0, out);

    emit_brotli_prefix_code(w, lit_counts[..], 256, 8, lit_lens[..], lit_codes[..], out);
    emit_brotli_prefix_code(w, cmd_counts[..], 704, 10, cmd_lens[..], cmd_codes[..], out);
    emit_brotli_prefix_code(w, dist_counts[..], 64, 6, dist_lens[..], dist_codes[..], out);

    var sb = StageBitWriter { bits: w.bit_buf, bc: w.bit_count, overflow: w.overflow, .. };
    for &cmd in cmds {
        if !emit_brotli_huffman_cmd_step(
            sb, chunk, base_offset, cmd, lit_lens, lit_codes,
            cmd_lens, cmd_codes, dist_lens, dist_codes, dist_ring, out,
        ) {
            break;
        }
    }
    brotli_sb_sync(sb, w, out);
}

inline fn write_canonical_sym_sb<B>(sb: StageBitWriter&, sym: u32, alphabet_size: i32, out: B&) {
    if alphabet_size == 64 {
        sb_put_bits(sb, bit_reverse_8(sym, 6) as u64, 6, out);
    } else if sym < 320 {
        sb_put_bits(sb, bit_reverse_8(sym, 9) as u64, 9, out);
    } else {
        sb_put_bits(sb, bit_reverse_8(640 + (sym - 320), 10) as u64, 10, out);
    }
}

fn emit_brotli_compressed_chunk<B>(
    w:         BrotliBitWriter&,
    chunk:     const u8[:],
    cmds:      const BrotliLz77Cmd[:],
    dist_ring: u32[4]&,
    out:       B&,
) {
    brotli_write_bits(w, 20, ((chunk.len - 1) as u64) << 3, out); // ISLAST=0, MNIBBLES=0, MLEN-1, ISUNCOMPRESSED=0

    // 3x num_block_types = 1 (3 zero bits), dist_params = 0 (6 zero bits),
    // context_mode = 0 (2 zero bits), num_lit_htrees = 1 (1 zero bit), num_dist_htrees = 1 (1 zero bit)
    brotli_write_bits(w, 13, 0, out);

    emit_brotli_flat_prefix_code(w, 256, out);
    emit_brotli_flat_prefix_code(w, 704, out);
    emit_brotli_flat_prefix_code(w, 64, out);

    var sb = StageBitWriter { bits: w.bit_buf, bc: w.bit_count, overflow: w.overflow, .. };
    for &cmd in cmds {
        let ins_code, ins_eb, ins_ev = encode_brotli_insert_len(cmd.ins_len);
        let copy_code, copy_eb, copy_ev = encode_brotli_copy_len(cmd.copy_len);
        let dist_zero = (cmd.distance == dist_ring[0]) && (ins_code < 8) && (copy_code < 16);
        let cmd_sym = encode_brotli_cmd_code(ins_code, copy_code, dist_zero);

        write_canonical_sym_sb(sb, cmd_sym, 704, out);
        if ins_eb > 0 {
            sb_put_bits(sb, ins_ev as u64, ins_eb, out);
        }
        if copy_eb > 0 {
            sb_put_bits(sb, copy_ev as u64, copy_eb, out);
        }
        let s_idx = cmd.ins_start as i64;
        let ins_end = cmd.ins_len as i64;
        let s_end = s_idx + ins_end;
        guard s_idx >= 0 && s_end >= s_idx && s_end <= chunk.len else { break; }
        let lit_seg = chunk[s_idx..s_end];
        let l_len = lit_seg.len;
        var k: i64 = 0;
        while k + 4 <= l_len {
            let b0 = BROTLI_REV8[lit_seg[k] as i64] as u64;
            let b1 = BROTLI_REV8[lit_seg[k + 1] as i64] as u64;
            let b2 = BROTLI_REV8[lit_seg[k + 2] as i64] as u64;
            let b3 = BROTLI_REV8[lit_seg[k + 3] as i64] as u64;
            sb_put_bits(sb, b0 | (b1 << 8) | (b2 << 16) | (b3 << 24), 32, out);
            k += 4;
        }
        while k < l_len {
            sb_put_bits(sb, BROTLI_REV8[lit_seg[k] as i64] as u64, 8, out);
            k += 1;
        }
        if s_end >= chunk.len {
            break;
        }
        if !dist_zero {
            let dcode, deb, dev = encode_brotli_distance_code(cmd.distance, dist_ring);
            write_canonical_sym_sb(sb, dcode, 64, out);
            if deb > 0 {
                sb_put_bits(sb, dev as u64, deb, out);
            }
        }
    }
    brotli_sb_sync(sb, w, out);
}

// Emits an authentic RFC 7932 stream header bit (`WBITS = 16`).
fn emit_brotli_stream_header<B>(w: BrotliBitWriter&, out: B&) {
    brotli_write_bits(w, 1, 0, out);
}

fn emit_brotli_uncompressed_chunk<B>(w: BrotliBitWriter&, chunk: const u8[:], out: B&) {
    brotli_write_bits(w, 20, (((chunk.len - 1) as u64) << 3) | (1 << 19), out);
    brotli_write_byte_align(w, out);
    if !out.try_append(chunk) {
        w.overflow = true;
    }
}

fn emit_brotli_final_empty_metablock<B>(w: BrotliBitWriter&, out: B&) {
    brotli_write_bits(w, 2, 3, out);
    brotli_write_byte_align(w, out);
}

fn write_brotli_best_chunk<B>(
    w:           BrotliBitWriter&,
    chunk:       const u8[:],
    base_offset: i64,
    cmds:        const BrotliLz77Cmd[:],
    dist_ring:   u32[4]&,
    out:         B&,
) {
    let saved_out = out.len;
    let saved_w = w;
    let saved_ring = dist_ring;
    emit_brotli_huffman_chunk(w, chunk, base_offset, cmds, dist_ring, out);
    let saved_bits = saved_out * 8 + (saved_w.bit_count as i64);
    let comp_bits = out.len * 8 + (w.bit_count as i64) - saved_bits;
    let uncomp_align = (8 - (((saved_w.bit_count as i64) + 20) & 7)) & 7;
    let uncomp_bits = 20 + uncomp_align + chunk.len * 8;
    if !w.overflow && comp_bits < uncomp_bits {
        return;
    }
    out.resize(saved_out);
    w = saved_w;
    dist_ring = saved_ring;
    emit_brotli_uncompressed_chunk(w, chunk, out);
}

// Scans `chunk` (`<= 4096` bytes) with a caller-sized `u16` L1 hash table into `cmds`.
//
// Example:
//   chunk = "AAAAAAAA", htable = [0; 1024], cmds = []
//   returns: 4 (`cmds` holds 1 match command)
fn scan_brotli_lz77_l1_u16<C>(
    chunk:    const u8[:],
    htable:   u16[:],
    h_shift:  u32,
    h_mask:   u32,
    max_cmds: i64,
    cmds:     C&,
) -> i64 {
    cmds.clear();
    var pos:           i64 = 0;
    var lit_start:     i64 = 0;
    var matched_bytes: i64 = 0;
    let h_len = htable.len;

    while pos + 4 <= chunk.len {
        if cmds.len >= max_cmds { break; }
        let v4 = goose_core::read_le_u32(chunk, pos);
        let h = (((v4 * 0x1E35A7BD) >> (h_shift & 31)) & h_mask) as i64;
        guard h >= 0 && h < h_len else { break; }
        let stored = htable[h];
        htable[h] = (pos + 1) as u16;
        let cand = (stored as i64) - 1;
        if stored > 0 && cand < pos && goose_core::read_le_u32(chunk, cand) == v4 {
            let mlen = 4 + measure_lz77_match(chunk, cand + 4, pos + 4);
            let cmd = BrotliLz77Cmd {
                ins_start: lit_start as u32,
                ins_len:   (pos - lit_start) as u32,
                copy_len:  mlen as u32,
                distance:  (pos - cand) as u32,
            };
            guard cmds.try_push(cmd) else { break; }
            matched_bytes += mlen;
            pos += mlen;
            lit_start = pos;
            continue;
        }
        pos += 1;
    }

    if lit_start < chunk.len && cmds.len > 0 {
        let tail_cmd = BrotliLz77Cmd {
            ins_start: lit_start as u32,
            ins_len:   (chunk.len - lit_start) as u32,
            copy_len:  2,
            distance:  1,
        };
        guard cmds.try_push(tail_cmd) else { return 0; }
    }
    return matched_bytes;
}

// Scans `chunk` (`4096 < len <= 65500`) with a fixed 8 KiB `u16[4096]` L1 hash table (no slice guard).
//
// Example:
//   chunk = "abcdabcdabcd", htable = [0; 4096], cmds = []
//   returns: matched_bytes > 0 with LZ77 copy commands appended to `cmds`
fn scan_brotli_lz77_l1_4k(
    chunk:  const u8[:],
    htable: u16[4096]&,
    cmds:   BrotliLz77Cmd[..4096]&,
) -> i64 {
    cmds.clear();
    var pos:           i64 = 0;
    var lit_start:     i64 = 0;
    var matched_bytes: i64 = 0;
    let n = chunk.len;

    while pos + 4 <= n {
        if cmds.len >= 4094 { break; }
        let v4 = goose_core::read_le_u32(chunk, pos);
        let h = (((v4 * 0x1E35A7BD) >> 20) & 4095) as i64;
        let stored = htable[h] as i64;
        htable[h] = (pos + 1) as u16;
        let cand = stored - 1;
        if stored > 0 && cand < pos && goose_core::read_le_u32(chunk, cand) == v4 {
            let mlen = 4 + measure_lz77_match(chunk, cand + 4, pos + 4);
            let cmd = BrotliLz77Cmd {
                ins_start: lit_start as u32,
                ins_len:   (pos - lit_start) as u32,
                copy_len:  mlen as u32,
                distance:  (pos - cand) as u32,
            };
            guard cmds.try_push(cmd) else { break; }
            matched_bytes += mlen;
            pos += mlen;
            lit_start = pos;
            continue;
        }
        pos += 1;
    }

    if lit_start < n && cmds.len > 0 {
        let tail_cmd = BrotliLz77Cmd {
            ins_start: lit_start as u32,
            ins_len:   (n - lit_start) as u32,
            copy_len:  2,
            distance:  1,
        };
        guard cmds.try_push(tail_cmd) else { return 0; }
    }
    return matched_bytes;
}

// Scans `chunk` (`> 4096` bytes) with a 16 KiB L1 hash table into `cmds`.
//
// Example:
//   chunk = "AAAAAAAA...", htable = [-1; 4096], cmds = []
//   returns: matched byte count (`cmds` populated with LZ77 commands)
fn scan_brotli_lz77_l1_large(
    chunk:  const u8[:],
    htable: i32[4096]&,
    cmds:   BrotliLz77Cmd[..4096]&,
) -> i64 {
    cmds.clear();
    var pos:           i64 = 0;
    var lit_start:     i64 = 0;
    var matched_bytes: i64 = 0;

    while pos + 4 <= chunk.len {
        if cmds.len >= 4094 { break; }
        let v4 = goose_core::read_le_u32(chunk, pos);
        let h = (((v4 * 0x1E35A7BD) >> 20) & 4095) as i64;
        let cand = htable[h] as i64;
        htable[h] = pos as i32;
        if cand >= 0 && cand < pos && (pos - cand) <= 65520 && goose_core::read_le_u32(chunk, cand) == v4 {
            let mlen = 4 + measure_lz77_match(chunk, cand + 4, pos + 4);
            let cmd = BrotliLz77Cmd {
                ins_start: lit_start as u32,
                ins_len:   (pos - lit_start) as u32,
                copy_len:  mlen as u32,
                distance:  (pos - cand) as u32,
            };
            guard cmds.try_push(cmd) else { break; }
            matched_bytes += mlen;
            pos += mlen;
            lit_start = pos;
            continue;
        }
        pos += 1;
    }

    if lit_start < chunk.len && cmds.len > 0 {
        let tail_cmd = BrotliLz77Cmd {
            ins_start: lit_start as u32,
            ins_len:   (chunk.len - lit_start) as u32,
            copy_len:  2,
            distance:  1,
        };
        guard cmds.try_push(tail_cmd) else { return 0; }
    }
    return matched_bytes;
}

fn emit_brotli_l1_best_chunk<B>(
    w:         BrotliBitWriter&,
    chunk:     const u8[:],
    cmds:      const BrotliLz77Cmd[:],
    matched:   i64,
    dist_ring: u32[4]&,
    out:       B&,
) {
    if cmds.len > 0 && matched > (cmds.len * 3 + 64) {
        let saved_out = out.len;
        let saved_w = w;
        let saved_ring = dist_ring;
        emit_brotli_compressed_chunk(w, chunk, cmds, dist_ring, out);
        let saved_bits = saved_out * 8 + (saved_w.bit_count as i64);
        let comp_bits = out.len * 8 + (w.bit_count as i64) - saved_bits;
        let uncomp_align = (8 - (((saved_w.bit_count as i64) + 20) & 7)) & 7;
        let uncomp_bits = 20 + uncomp_align + chunk.len * 8;
        if !w.overflow && comp_bits < uncomp_bits {
            return;
        }
        out.resize(saved_out);
        w = saved_w;
        dist_ring = saved_ring;
    }
    emit_brotli_uncompressed_chunk(w, chunk, out);
}

fn encode_brotli_raw_stream<B>(src: const u8[:], w: BrotliBitWriter&, out: B&) -> bool {
    let total = src.len;
    var offset: i64 = 0;
    while offset >= 0 && offset < total {
        let chunk_sz = min(total - offset, 65536);
        let next_off = offset + chunk_sz;
        guard next_off > offset && next_off <= total else { return false; }
        emit_brotli_uncompressed_chunk(w, src[offset..next_off], out);
        guard !w.overflow else { return false; }
        offset = next_off;
    }
    return !w.overflow;
}

fn encode_brotli_level1_stream<B>(
    src:       const u8[:],
    w:         BrotliBitWriter&,
    dist_ring: u32[4]&,
    out:       B&,
) -> bool {
    let total = src.len;
    if total <= 2048 {
        if total < 16 {
            emit_brotli_uncompressed_chunk(w, src, out);
            return !w.overflow;
        }
        var htable_2k: u16[1024]            = [0; 1024];
        var cmds_s:    BrotliLz77Cmd[..512] = [];
        let matched = scan_brotli_lz77_l1_u16(src, htable_2k[..], 22, 1023, 510, cmds_s);
        emit_brotli_l1_best_chunk(w, src, cmds_s[..], matched, dist_ring, out);
        return !w.overflow;
    }
    if total <= 4096 {
        var htable_4k: u16[2048]             = [0; 2048];
        var cmds_4k:   BrotliLz77Cmd[..1024] = [];
        let matched = scan_brotli_lz77_l1_u16(src, htable_4k[..], 21, 2047, 1022, cmds_4k);
        emit_brotli_l1_best_chunk(w, src, cmds_4k[..], matched, dist_ring, out);
        return !w.overflow;
    }
    if total <= 65500 {
        var htable_u16: u16[4096]             = [0; 4096];
        var cmds_u16:   BrotliLz77Cmd[..4096] = [];
        let matched = scan_brotli_lz77_l1_4k(src, htable_u16, cmds_u16);
        emit_brotli_l1_best_chunk(w, src, cmds_u16[..], matched, dist_ring, out);
        return !w.overflow;
    }
    var htable: i32[4096]             = [-1; 4096];
    var cmds:   BrotliLz77Cmd[..4096] = [];
    var offset: i64                   = 0;
    while offset >= 0 && offset < total {
        let chunk_len = min(total - offset, 65500);
        let next_off = offset + chunk_len;
        guard next_off > offset && next_off <= total else { return false; }
        let chunk = src[offset..next_off];
        if offset > 0 {
            for k in 4096 { htable[k] = -1; }
        }
        let matched = scan_brotli_lz77_l1_large(chunk, htable, cmds);
        emit_brotli_l1_best_chunk(w, chunk, cmds[..], matched, dist_ring, out);
        guard !w.overflow else { return false; }
        offset = next_off;
    }
    return !w.overflow;
}

fn encode_brotli_l2_windowed<B>(
    src:       const u8[:],
    start_off: i64,
    w:         BrotliBitWriter&,
    dist_ring: u32[4]&,
    out:       B&,
) -> bool {
    var htable: i32[16384]            = [-1; 16384];
    var cmds:   BrotliLz77Cmd[..4096] = [];
    let total = src.len;
    var offset = start_off;
    while offset >= 0 && offset < total {
        let target_end = min(total, offset + 65500);
        var actual_end: i64 = 0;
        let _ = scan_brotli_lz77_windowed(src, offset, target_end, htable, cmds, actual_end);
        guard actual_end > offset && actual_end <= total else { return false; }
        write_brotli_best_chunk(w, src[offset..actual_end], offset, cmds[..], dist_ring, out);
        guard !w.overflow else { return false; }
        offset = actual_end;
    }
    emit_brotli_final_empty_metablock(w, out);
    return !w.overflow;
}

fn encode_brotli_l2_small<B>(
    src:       const u8[:],
    w:         BrotliBitWriter&,
    dist_ring: u32[4]&,
    out:       B&,
) -> bool {
    // 32 KiB zero-init u16 table preserves all 16384 hash slots (exact same ratio as i32[16384]).
    var htable_u16: u16[16384]            = [0; 16384];
    var cmds_u16:   BrotliLz77Cmd[..4096] = [];
    var actual_end: i64                   = 0;
    let total = src.len;
    let _ = scan_brotli_lz77_single_u16(src, total, htable_u16, cmds_u16, actual_end);
    guard actual_end > 0 && actual_end <= total else { return false; }
    write_brotli_best_chunk(w, src[..actual_end], 0, cmds_u16[..], dist_ring, out);
    guard !w.overflow else { return false; }
    if actual_end == total {
        emit_brotli_final_empty_metablock(w, out);
        return !w.overflow;
    }
    return encode_brotli_l2_windowed(src, actual_end, w, dist_ring, out);
}

fn brotli_compress_stream<B>(src: const u8[:], level: i32, out: B&) -> bool {
    if src.len == 0 {
        return out.try_push(6 as u8);
    }

    var w = BrotliBitWriter { .. };
    emit_brotli_stream_header(w, out);
    if level <= 0 {
        guard encode_brotli_raw_stream(src, w, out) else { return false; }
        emit_brotli_final_empty_metablock(w, out);
        return !w.overflow;
    }

    var dist_ring: u32[4] = [4, 11, 15, 16];
    if level == 1 {
        guard encode_brotli_level1_stream(src, w, dist_ring, out) else { return false; }
        emit_brotli_final_empty_metablock(w, out);
        return !w.overflow;
    }

    init_brotli_dict_index();
    if src.len <= 65500 {
        return encode_brotli_l2_small(src, w, dist_ring, out);
    }
    return encode_brotli_l2_windowed(src, 0, w, dist_ring, out);
}

// Universal Brotli compression entry point.
fn brotli_compress<B>(src: const u8[:], out: B&, level: i32 = 0) -> bool {
    let saved_len = out.len;
    let ok = brotli_compress_stream(src, if level <= 0 { 0 } else { level }, out);
    if !ok {
        out.resize(saved_len);
    }
    return ok;
}

// ---- Main RFC 7932 Brotli Decompressor -----------------------------------

// Decodes a variable-length unsigned 8-bit integer from the bitstream.
//
// Example:
//   r = bit 0
//   returns: 0
fn decode_varlen_uint8(r: BrotliBitReader&) -> u32 {
    let b = brotli_read_bits(r, 1);
    if r.underflow || b == 0 {
        return 0;
    }
    let b3 = brotli_read_bits(r, 3);
    if r.underflow {
        return 0;
    }
    if b3 == 0 {
        return 1;
    }
    let bits = brotli_read_bits(r, b3);
    if r.underflow {
        return 0;
    }
    return ((1 as u32) << b3) + bits;
}

// Decodes Brotli sliding window size bits (RFC 7932 Section 9.1).
//
// Example:
//   r = bit 0
//   returns: CompressError.None, out_wbits = 16
fn decode_brotli_window_bits(r: BrotliBitReader&, out_wbits: u32&) -> CompressError {
    let wbit0 = brotli_read_bits(r, 1);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    if wbit0 == 0 {
        out_wbits = 16;
        return CompressError.None;
    }
    let n = brotli_read_bits(r, 3);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    if n != 0 {
        out_wbits = 17 + n;
        return CompressError.None;
    }
    let m = brotli_read_bits(r, 3);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    if m != 0 {
        let wbits = 8 + m;
        guard wbits >= BROTLI_MIN_WINDOW_BITS && wbits <= BROTLI_MAX_WINDOW_BITS else {
            return CompressError.InvalidHeader;
        }
        out_wbits = wbits;
        return CompressError.None;
    }
    out_wbits = 17;
    return CompressError.None;
}

struct BrotliBlockState {
    num_block_types: u32[3]                  = [1, 1, 1],
    block_type:      u32[3]                  = [0, 0, 0],
    prev_type0:      u32[3]                  = [1, 1, 1],
    prev_type1:      u32[3]                  = [0, 0, 0],
    block_len:       u32[3]                  = [0, 0, 0],
    context_modes:   u8[256]                 = [0; 256],
    num_lit_htrees:  u32                     = 1,
    num_dist_htrees: u32                     = 1,
    lit0_desc:       BrotliTreeDesc          = BrotliTreeDesc { .. },
    cmd0_desc:       BrotliTreeDesc          = BrotliTreeDesc { .. },
    dist0_desc:      BrotliTreeDesc          = BrotliTreeDesc { .. },
    bt_tables:       BrotliHuffmanTable[..3] = [],
    bl_tables:       BrotliHuffmanTable[..3] = [],
    c_map_lit:       u8[..16384]             = [],
    c_map_dist:      u8[..1024]              = [],
    lit_descs:       BrotliTreeDesc[..255]   = [],
    cmd_descs:       BrotliTreeDesc[..255]   = [],
    dist_descs:      BrotliTreeDesc[..255]   = [],
    tables:          BrotliHuffmanTable[>..] = [],
}

// Decodes a block length from `bl_table` and extra bits (RFC 7932 Section 6).
//
// Example:
//   bl_table.single_symbol = 0, extra = 0
//   returns: len = 1, ok = true
fn decode_brotli_block_len(
    r:        BrotliBitReader&,
    bl_table: const BrotliHuffmanTable&,
) -> u32, bool {
    let code, ok = decode_brotli_symbol(r, bl_table);
    guard ok && code >= 0 && code < 26 else { return 0, false; }
    let eb = BROTLI_BLOCK_LEN_EXTRA[code as i64] as u32;
    let extra = if eb > 0 { brotli_read_bits(r, eb) } else { 0 };
    return goose_core::add_sat_u32(BROTLI_BLOCK_LEN_BASE[code as i64], extra), !r.underflow;
}

// Switches to the next block of category `cat` (`0` = literal, `1` = command, `2` = distance)
// when `bs.block_len[cat]` reaches 0 (RFC 7932 Section 6).
//
// Example:
//   cat = 0, bs.num_block_types[0] = 2
//   returns: true
fn switch_brotli_block(
    r:   BrotliBitReader&,
    bs:  BrotliBlockState&,
    cat: i64,
) -> bool {
    let nbt = bs.num_block_types[cat];
    guard nbt >= 2 else {
        bs.block_len[cat] = 0x10000000;
        return true;
    }
    guard cat < bs.bt_tables.len && cat < bs.bl_tables.len else { return false; }
    let tcode, ok_t = decode_brotli_symbol(r, bs.bt_tables[cat]);
    guard ok_t && tcode >= 0 else { return false; }
    let tc = tcode as u32;
    var next_type: u32 = 0;
    if tc == 0 {
        next_type = bs.prev_type0[cat];
    } else if tc == 1 {
        let inc = goose_core::add_sat_u32(bs.block_type[cat], 1);
        next_type = if inc >= nbt { 0 } else { inc };
    } else {
        next_type = goose_core::sub_sat_u32(tc, 2);
        guard next_type < nbt else { return false; }
    }
    bs.prev_type0[cat] = bs.prev_type1[cat];
    bs.prev_type1[cat] = next_type;
    bs.block_type[cat] = next_type;

    let blen, ok_l = decode_brotli_block_len(r, bs.bl_tables[cat]);
    guard ok_l else { return false; }
    bs.block_len[cat] = blen;
    return true;
}

fn read_brotli_block_category(
    r:   BrotliBitReader&,
    bs:  BrotliBlockState&,
    cat: i64,
) -> CompressError {
    let nbt = decode_varlen_uint8(r) + 1;
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    // RFC 7932 Section 6: Encoding of Block-Switch Commands - previous and current block types initialize to 1 and 0.
    bs.num_block_types[cat] = nbt;
    bs.block_type[cat] = 0;
    bs.prev_type0[cat] = 1;
    bs.prev_type1[cat] = 0;
    if nbt < 2 {
        bs.block_len[cat] = 0x10000000;
        return CompressError.None;
    }
    if bs.bt_tables.len < 3 {
        bs.bt_tables.resize(3, BrotliHuffmanTable { .. });
        bs.bl_tables.resize(3, BrotliHuffmanTable { .. });
    }
    guard cat >= 0 && cat < 3 && bs.bt_tables.len >= 3 && bs.bl_tables.len >= 3 else {
        return CompressError.CorruptedBitstream;
    }
    guard read_brotli_prefix_code(r, (nbt + 2) as i32, bs.bt_tables[cat]) else {
        if r.underflow { return CompressError.InputBufferTruncated; }
        return CompressError.InvalidHuffmanCode;
    }
    guard read_brotli_prefix_code(r, 26, bs.bl_tables[cat]) else {
        if r.underflow { return CompressError.InputBufferTruncated; }
        return CompressError.InvalidHuffmanCode;
    }
    let blen, ok_len = decode_brotli_block_len(r, bs.bl_tables[cat]);
    guard ok_len else {
        if r.underflow { return CompressError.InputBufferTruncated; }
        return CompressError.CorruptedBitstream;
    }
    bs.block_len[cat] = blen;
    return CompressError.None;
}

fn read_literal_context_modes(r: BrotliBitReader&, bs: BrotliBlockState&) {
    let count = bs.num_block_types[0];
    for i in count {
        let mode = brotli_read_bits(r, 2) as u8;
        if r.underflow { return; }
        if (i as i64) < 256 {
            bs.context_modes[i as i64] = mode;
        }
    }
}

fn inverse_move_to_front_transform(v: u8[:]) {
    var mtf: u8[256] = [0; 256];
    for i in 256 {
        mtf[i] = i as u8;
    }
    for i in v.len {
        let idx = v[i] as i64;
        let val = mtf[idx];
        v[i] = val;
        var dst = idx;
        while dst > 0 {
            mtf[dst] = mtf[dst - 1];
            dst -= 1;
        }
        mtf[0] = val;
    }
}

// Decodes RLE-encoded context map entries using `cmap_table` (RFC 7932 Section 7.3).
//
// Example:
//   rlemax = 2, map_size = 4, symbols = [1 (0 bits), 3, 4]
//   returns: true, out_map = [0, 0, 1, 2]
fn decode_context_map_entries(
    r:          BrotliBitReader&,
    cmap_table: const BrotliHuffmanTable&,
    rlemax:     u32,
    map_size:   i64,
    out_map:    u8[:],
) -> bool {
    guard map_size >= 0 && map_size <= out_map.len else { return false; }
    var i: i64 = 0;
    while i < map_size {
        let code, ok = decode_brotli_symbol(r, cmap_table);
        guard ok && code >= 0 else { return false; }
        let c = code as u32;
        if c == 0 {
            out_map[i] = 0;
            i += 1;
        } else if c <= rlemax {
            let reps = (((1 as u32) << c) + brotli_read_bits(r, c)) as i64;
            let rep_end = i + reps;
            guard !r.underflow && i >= 0 && reps >= 0 && i <= rep_end && rep_end <= map_size else {
                return false;
            }
            let seg = out_map[i..rep_end];
            for k in seg.len {
                seg[k] = 0;
            }
            i = rep_end;
        } else {
            out_map[i] = (c - rlemax) as u8;
            i += 1;
        }
    }
    return true;
}

// Decodes a context map of size `map_size` mapping contexts to `0..num_trees - 1` (RFC 7932 Section 7.3).
//
// Example:
//   num_trees = 1, map_size = 64
//   returns: true
fn decode_brotli_context_map<M>(
    r:         BrotliBitReader&,
    num_trees: u32,
    map_size:  i64,
    out_map:   M&,
) -> bool {
    if num_trees <= 1 {
        return true;
    }
    guard map_size >= 0 && map_size <= out_map.cap else { return false; }
    if out_map.len < map_size {
        out_map.resize(map_size, 0);
    }
    guard map_size <= out_map.len else { return false; }

    let use_rle = brotli_read_bits(r, 1) != 0;
    guard !r.underflow else { return false; }
    let rlemax = if use_rle { goose_core::add_sat_u32(brotli_read_bits(r, 4), 1) } else { 0 };
    guard !r.underflow else { return false; }
    let alphabet_size = goose_core::add_sat_u32(num_trees, rlemax) as i32;

    var cmap_table = BrotliHuffmanTable { .. };
    guard read_brotli_prefix_code(r, alphabet_size, cmap_table) else { return false; }
    guard decode_context_map_entries(r, cmap_table, rlemax, map_size, out_map[..]) else { return false; }

    let imtf_bit = brotli_read_bits(r, 1);
    if imtf_bit != 0 {
        inverse_move_to_front_transform(out_map[..map_size]);
    }
    return !r.underflow;
}

// Computes the 6-bit literal context ID (0..63) from the previous two uncompressed bytes `p1` and `p2`
// under `mode` (`0` = LSB6, `1` = MSB6, `2` = UTF8, `3` = Signed) per RFC 7932 Section 7.1.
//
// Example:
//   p1 = 0x41, p2 = 0x20, mode = 0
//   returns: 1
inline fn compute_brotli_literal_context(p1: u8, p2: u8, mode: u8) -> i64 {
    if mode == 0 {
        return p1 & 0x3F;
    }
    if mode == 1 {
        return p1 >> 2;
    }
    if mode == 2 {
        return (BROTLI_CONTEXT_LUT_0[p1 as i64] | BROTLI_CONTEXT_LUT_1[p2]);
    }
    return ((BROTLI_CONTEXT_LUT_2[p1 as i64] << 3) | BROTLI_CONTEXT_LUT_2[p2]);
}

inline fn resolve_literal_htree_idx(bs: const BrotliBlockState&, p1: u8, p2: u8) -> i64 {
    if bs.num_lit_htrees <= 1 {
        return 0;
    }
    let btype = bs.block_type[0] as i64;
    guard btype >= 0 && btype < 256 else { return -1; }
    let mode = bs.context_modes[btype];
    let ctx = compute_brotli_literal_context(p1, p2, mode) & 63;
    let map_idx = (btype << 6) | ctx;
    guard map_idx >= 0 && map_idx < bs.c_map_lit.len else { return -1; }
    let htree_idx = bs.c_map_lit[map_idx] as i64;
    guard htree_idx == 0 || (htree_idx - 1) < bs.lit_descs.len else { return -1; }
    return htree_idx;
}

inline fn resolve_distance_htree_idx(bs: const BrotliBlockState&, copy_len: u32) -> i64 {
    if bs.num_dist_htrees <= 1 {
        return 0;
    }
    let dctx = if copy_len > 4 { 3 } else { (goose_core::sub_sat_u32(copy_len, 2) & 3) as i64 };
    let btype = bs.block_type[2] as i64;
    guard btype >= 0 && btype < 256 else { return -1; }
    let map_idx = (btype << 2) | dctx;
    guard map_idx >= 0 && map_idx < bs.c_map_dist.len else { return -1; }
    let htree_idx = bs.c_map_dist[map_idx] as i64;
    guard htree_idx == 0 || (htree_idx - 1) < bs.dist_descs.len else { return -1; }
    return htree_idx;
}

fn read_brotli_tree_group(
    r:             BrotliBitReader&,
    alphabet_size: i32,
    count:         u32,
    first_desc:    BrotliTreeDesc&,
    extra_descs:   BrotliTreeDesc[..255]&,
    tables:        BrotliHuffmanTable[>..]&,
    scratch_lens:  u8[704]&,
) -> bool {
    guard read_brotli_tree_desc(r, alphabet_size, first_desc, tables, scratch_lens) else { return false; }
    if count > 1 {
        let need = goose_core::sub_sat_u32(count, 1) as i64;
        guard need >= 0 && need <= extra_descs.cap else { return false; }
        if extra_descs.len < need {
            extra_descs.resize(need, BrotliTreeDesc { .. });
        }
        guard extra_descs.len >= need else { return false; }
        for &ed in extra_descs[..need] {
            guard read_brotli_tree_desc(r, alphabet_size, ed, tables, scratch_lens) else {
                return false;
            }
        }
    }
    return true;
}

fn read_brotli_tree_arrays(
    r:        BrotliBitReader&,
    ndirect:  u32,
    npostfix: u32,
    bs:       BrotliBlockState&,
) -> bool {
    // RFC 7932 Section 7.3: Encoding of the Context Map - prefix tree counts range from 1 to 256.
    guard bs.num_lit_htrees <= 256 && bs.num_block_types[1] <= 256 && bs.num_dist_htrees <= 256 else {
        return false;
    }
    var scratch_lens: u8[704] = [0; 704];
    let dist_alpha = (16 + ndirect + ((48 as u32) << (npostfix & 3))) as i32;
    return read_brotli_tree_group(
        r, 256, bs.num_lit_htrees, bs.lit0_desc, bs.lit_descs, bs.tables, scratch_lens,
    ) && read_brotli_tree_group(
        r, 704, bs.num_block_types[1], bs.cmd0_desc, bs.cmd_descs, bs.tables, scratch_lens,
    ) && read_brotli_tree_group(
        r, dist_alpha, bs.num_dist_htrees, bs.dist0_desc, bs.dist_descs, bs.tables, scratch_lens,
    );
}

// Decodes an RFC 7932 Section 9.2 metadata meta-block.
//
// Example:
//   r = reserved bit 0
//   returns: CompressError.None
fn align_brotli_bit_reader(r: BrotliBitReader&) -> CompressError {
    let rem_bits = r.bit_count & 7;
    if rem_bits > 0 {
        let fill = brotli_read_bits(r, rem_bits);
        guard !r.underflow else { return CompressError.InputBufferTruncated; }
        guard fill == 0 else { return CompressError.CorruptedBitstream; }
    }
    return CompressError.None;
}

fn decode_brotli_metadata_block(r: BrotliBitReader&) -> CompressError {
    let reserved = brotli_read_bits(r, 1);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard reserved == 0 else { return CompressError.CorruptedBitstream; }

    let mskipbytes = brotli_read_bits(r, 2);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    var mskiplen: u32 = 0;
    if mskipbytes > 0 {
        var last_byte: u32 = 0;
        for i in mskipbytes {
            let b = brotli_read_bits(r, 8);
            mskiplen |= b << (8 * i);
            last_byte = b;
        }
        guard !r.underflow else { return CompressError.InputBufferTruncated; }
        guard mskipbytes == 1 || last_byte != 0 else {
            return CompressError.CorruptedBitstream;
        }
        mskiplen += 1;
    }

    let align_err = align_brotli_bit_reader(r);
    guard align_err == CompressError.None else { return align_err; }

    for i in mskiplen {
        if r.bit_count < 8 && r.pos >= r.src.len {
            return CompressError.InputBufferTruncated;
        }
        let _ = brotli_read_bits(r, 8);
    }
    return CompressError.None;
}

fn update_brotli_prev_bytes(tail: const u8[:], written: i64, prev_p1: u8&, prev_p2: u8&) {
    let n = tail.len;
    if written >= 2 && n >= 2 {
        prev_p1 = tail[n - 1];
        prev_p2 = tail[n - 2];
    } else if written == 1 && n >= 1 {
        prev_p2 = prev_p1;
        prev_p1 = tail[n - 1];
    }
}

// Decodes an RFC 7932 Section 9.2 uncompressed meta-block.
//
// Example:
//   mlen = 0
//   returns: CompressError.None
fn decode_brotli_uncompressed_block<B>(
    r:       BrotliBitReader&,
    mlen:    u32,
    out:     B&,
    prev_p1: u8&,
    prev_p2: u8&,
) -> CompressError {
    let align_err = align_brotli_bit_reader(r);
    guard align_err == CompressError.None else { return align_err; }
    let buffered_bytes = (r.bit_count >> 3) as i64;
    let pos = r.pos - buffered_bytes;
    r.bit_buf = 0;
    r.bit_count = 0;

    let need = mlen as i64;
    let src_end = pos + need;
    guard pos >= 0 && pos <= r.src.len && need >= 0 && pos <= src_end && src_end <= r.src.len else {
        r.pos = r.src.len;
        r.underflow = true;
        return CompressError.InputBufferTruncated;
    }
    let slice = r.src[pos..src_end];
    guard out.try_append(slice) else { return CompressError.OutputBufferOverflow; }
    r.pos = src_end;
    update_brotli_prev_bytes(slice, need, prev_p1, prev_p2);
    brotli_fill_bits(r);
    return CompressError.None;
}

// Decodes meta-block uncompressed length from nibbles (RFC 7932 Section 9.2).
//
// Example:
//   mnibbles = 0
//   returns: mlen = 1, ok = true
fn decode_meta_block_length(r: BrotliBitReader&, mnibbles: u32) -> u32, bool {
    let num_nibbles = if mnibbles == 0 { 4 } else if mnibbles == 1 { 5 } else { 6 };
    var mlen:     u32 = 0;
    var last_nib: u32 = 0;
    for i in num_nibbles {
        let nib = brotli_read_bits(r, 4);
        if r.underflow { return 0, false; }
        mlen |= nib << (4 * i);
        last_nib = nib;
    }
    guard num_nibbles <= 4 || last_nib != 0 else {
        return 0, false;
    }
    return mlen + 1, true;
}

inline fn brotli_read_backward_byte<B>(
    out:           const B&,
    out_start_pos: i64,
    dict:          const u8[:],
    dist_offset:   i64,
) -> u8 {
    let n = out.len;
    guard out_start_pos >= 0 && out_start_pos <= n && dist_offset > 0 else { return 0; }
    let produced = n - out_start_pos;
    if dist_offset <= produced {
        let idx = n - dist_offset;
        guard idx >= 0 && idx < n else { return 0; }
        return out[idx];
    }
    let dict_back = dist_offset - produced;
    let d_idx = dict.len - dict_back;
    guard dict_back > 0 && d_idx >= 0 && d_idx < dict.len else { return 0; }
    return dict[d_idx];
}

fn apply_brotli_dict_copy<B>(
    out:                  B&,
    out_start_pos:        i64,
    distance:             u32,
    copy_len:             u32,
    max_allowed_backward: u32,
    max_output_bytes:     i64,
    meta_block_remaining: u32&,
    dist_ring:            u32[4]&,
    dist_ring_prev:       const u32[4]&,
    prev_p1:              u8&,
    prev_p2:              u8&,
) -> CompressError {
    guard is_valid_brotli_dict_word(distance, max_allowed_backward, copy_len) else {
        return CompressError.DistanceOutOfBounds;
    }
    dist_ring = dist_ring_prev;
    let len_before = out.len;
    guard brotli_lookup_dictionary_word(distance, max_allowed_backward, copy_len, out) else {
        return CompressError.OutputBufferOverflow;
    }
    let dict_len = goose_core::sub_sat_i64(out.len, len_before) as u32;
    guard meta_block_remaining >= dict_len else {
        return CompressError.CorruptedBitstream;
    }
    if max_output_bytes >= 0 && goose_core::sub_sat_i64(out.len, out_start_pos) > max_output_bytes {
        return CompressError.OutputBufferOverflow;
    }
    meta_block_remaining = goose_core::sub_sat_u32(meta_block_remaining, dict_len);
    update_brotli_prev_bytes(out[..], dict_len as i64, prev_p1, prev_p2);
    return CompressError.None;
}

fn apply_brotli_in_frame_copy<B>(
    out:         B&,
    dist_offset: i64,
    copy_len:    u32,
    prev_p1:     u8&,
    prev_p2:     u8&,
) -> CompressError {
    let out_len = out.len;
    let c_len = copy_len as i64;
    let src_idx = out_len - dist_offset;
    guard dist_offset > 0 && dist_offset <= out_len && c_len >= 0 && src_idx >= 0 && src_idx < out_len else {
        return CompressError.DistanceOutOfBounds;
    }
    if dist_offset >= c_len {
        let src_end = src_idx + c_len;
        guard src_idx <= src_end && src_end <= out_len else { return CompressError.DistanceOutOfBounds; }
        guard out.try_append(out[src_idx..src_end]) else {
            return CompressError.OutputBufferOverflow;
        }
    } else if dist_offset == 1 {
        guard comp_try_fill(out, c_len, out[src_idx]) else {
            return CompressError.OutputBufferOverflow;
        }
    } else {
        var curr: i64 = 0;
        while curr >= 0 && curr < c_len {
            let cur_len = out.len;
            let step = min(curr + dist_offset, c_len - curr);
            let src_end = src_idx + step;
            guard step >= 0 && src_idx <= src_end && src_end <= cur_len else {
                return CompressError.OutputBufferOverflow;
            }
            guard out.try_append(out[src_idx..src_end]) else {
                return CompressError.OutputBufferOverflow;
            }
            curr += step;
        }
    }
    update_brotli_prev_bytes(out[..], c_len, prev_p1, prev_p2);
    return CompressError.None;
}

fn apply_brotli_copy<B>(
    out:                  B&,
    out_start_pos:        i64,
    dict:                 const u8[:],
    distance:             u32,
    copy_len:             u32,
    max_allowed_backward: u32,
    max_output_bytes:     i64,
    meta_block_remaining: u32&,
    dist_ring:            u32[4]&,
    dist_ring_prev:       const u32[4]&,
    prev_p1:              u8&,
    prev_p2:              u8&,
) -> CompressError {
    if distance > max_allowed_backward {
        return apply_brotli_dict_copy(
            out, out_start_pos, distance, copy_len, max_allowed_backward,
            max_output_bytes, meta_block_remaining, dist_ring, dist_ring_prev,
            prev_p1, prev_p2,
        );
    }
    guard meta_block_remaining >= copy_len else {
        return CompressError.CorruptedBitstream;
    }
    let produced = goose_core::sub_sat_i64(out.len, out_start_pos);
    if max_output_bytes >= 0 && goose_core::add_sat_i64(produced, copy_len as i64) > max_output_bytes {
        return CompressError.OutputBufferOverflow;
    }
    let dist_offset = distance as i64;
    guard dist_offset <= goose_core::add_sat_i64(produced, dict.len) else { return CompressError.DistanceOutOfBounds; }

    if dist_offset <= produced {
        let err = apply_brotli_in_frame_copy(out, dist_offset, copy_len, prev_p1, prev_p2);
        guard err == CompressError.None else { return err; }
    } else {
        for k in copy_len {
            let b = brotli_read_backward_byte(out, out_start_pos, dict, dist_offset);
            guard out.try_push(b) else { return CompressError.OutputBufferOverflow; }
            prev_p2 = prev_p1;
            prev_p1 = b;
        }
    }
    meta_block_remaining = goose_core::sub_sat_u32(meta_block_remaining, copy_len);
    return CompressError.None;
}

// Decodes a prefix-tree symbol by index (`0` -> `desc0`, `idx > 0` -> `descs[idx - 1]`).
//
// Example:
//   idx = 0, desc0.single_symbol = 7
//   returns: sym = 7, err = CompressError.None
fn decode_brotli_indexed_symbol(
    r:      BrotliBitReader&,
    idx:    i64,
    desc0:  const BrotliTreeDesc&,
    descs:  const BrotliTreeDesc[:],
    tables: const BrotliHuffmanTable[:],
) -> i32, CompressError {
    if idx == 0 {
        let sym, ok = decode_brotli_tree_symbol(r, desc0, tables);
        if !ok || sym < 0 {
            let err = if r.underflow { CompressError.InputBufferTruncated } else { CompressError.CorruptedBitstream };
            return -1, err;
        }
        return sym, CompressError.None;
    }
    guard idx > 0 && (idx - 1) < descs.len else { return -1, CompressError.CorruptedBitstream; }
    let sym, ok = decode_brotli_tree_symbol(r, descs[idx - 1], tables);
    if !ok || sym < 0 {
        let err = if r.underflow { CompressError.InputBufferTruncated } else { CompressError.CorruptedBitstream };
        return -1, err;
    }
    return sym, CompressError.None;
}

fn insert_brotli_literals_ctx<B>(
    r:       BrotliBitReader&,
    ins_len: u32,
    bs:      BrotliBlockState&,
    prev_p1: u8&,
    prev_p2: u8&,
    out:     B&,
) -> CompressError {
    for _ in ins_len {
        if bs.block_len[0] == 0 && !switch_brotli_block(r, bs, 0) {
            if r.underflow { return CompressError.InputBufferTruncated; }
            return CompressError.CorruptedBitstream;
        }
        bs.block_len[0] -= 1;

        let htree_idx = resolve_literal_htree_idx(bs, prev_p1, prev_p2);
        guard htree_idx >= 0 else { return CompressError.CorruptedBitstream; }
        let lit, err_l = decode_brotli_indexed_symbol(
            r, htree_idx, bs.lit0_desc, bs.lit_descs[..], bs.tables[..],
        );
        guard err_l == CompressError.None else { return err_l; }
        let lit_byte = lit as u8;
        guard out.try_push(lit_byte) else { return CompressError.OutputBufferOverflow; }
        prev_p2 = prev_p1;
        prev_p1 = lit_byte;
    }
    return CompressError.None;
}

fn insert_brotli_flat8_literals<B>(r: BrotliBitReader&, ins_len: u32, out: B&) -> CompressError {
    var i: i64 = 0;
    let n = ins_len as i64;
    guard comp_has_room(out, n) else { return CompressError.OutputBufferOverflow; }
    while i + 4 <= n && r.pos + 4 <= r.src.len {
        if r.bit_count < 32 {
            let w = goose_core::read_le_u32(r.src, r.pos) as u64;
            r.bit_buf |= w << r.bit_count;
            r.pos += 4;
            r.bit_count += 32;
        }
        let w32 = (r.bit_buf & 0xFFFFFFFF) as u32;
        r.bit_buf >>= 32;
        r.bit_count -= 32;
        let b0: u32 = BROTLI_REV8[(w32 & 0xFF) as i64];
        let b1: u32 = BROTLI_REV8[((w32 >> 8) & 0xFF) as i64];
        let b2: u32 = BROTLI_REV8[((w32 >> 16) & 0xFF) as i64];
        let b3: u32 = BROTLI_REV8[((w32 >> 24) & 0xFF) as i64];
        let packed = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
        guard comp_try_write_le_u32(out, packed) else { return CompressError.OutputBufferOverflow; }
        i += 4;
    }
    while i < n {
        let b_code = brotli_read_bits(r, 8);
        guard !r.underflow else { return CompressError.InputBufferTruncated; }
        guard out.try_push(BROTLI_REV8[(b_code & 0xFF) as i64]) else {
            return CompressError.OutputBufferOverflow;
        }
        i += 1;
    }
    return CompressError.None;
}

fn insert_brotli_fast_literals<B>(
    r:       BrotliBitReader&,
    ins_len: u32,
    desc:    const BrotliTreeDesc&,
    tables:  const BrotliHuffmanTable[:],
    out:     B&,
) -> CompressError {
    if desc.single_symbol >= 0 {
        guard comp_try_fill(out, ins_len as i64, desc.single_symbol as u8) else {
            return CompressError.OutputBufferOverflow;
        }
        return CompressError.None;
    }
    if desc.flat_kind == BROTLI_FLAT_8 {
        return insert_brotli_flat8_literals(r, ins_len, out);
    }
    let tidx = desc.table_idx as i64;
    guard tidx >= 0 && tidx < tables.len else {
        return CompressError.CorruptedBitstream;
    }
    let lit_table .= tables[tidx];
    var i: i64 = 0;
    let n = ins_len as i64;
    if lit_table.max_len <= 10 {
        while i + 2 <= n && r.pos + 8 <= r.src.len {
            if r.bit_count < 32 {
                brotli_fill_bits(r);
            }
            let e0 = lit_table.fast[(r.bit_buf & 0x3FF) as i64];
            let l0 = (e0 >> 10) as u32;
            r.bit_buf >>= l0;
            r.bit_count -= l0;

            let e1 = lit_table.fast[(r.bit_buf & 0x3FF) as i64];
            guard e0 != 0 && e1 != 0 else { return CompressError.CorruptedBitstream; }
            let l1 = (e1 >> 10) as u32;
            r.bit_buf >>= l1;
            r.bit_count -= l1;

            let pair: u8[2] = [(e0 & 0xFF) as u8, (e1 & 0xFF) as u8];
            guard out.try_append(pair[..]) else { return CompressError.OutputBufferOverflow; }
            i += 2;
        }
    }
    while i < n {
        let lit, ok_l = decode_brotli_symbol(r, lit_table);
        if !ok_l || lit < 0 {
            if r.underflow { return CompressError.InputBufferTruncated; }
            return CompressError.CorruptedBitstream;
        }
        guard out.try_push(lit as u8) else { return CompressError.OutputBufferOverflow; }
        i += 1;
    }
    return CompressError.None;
}

fn insert_brotli_literals<B>(
    r:                BrotliBitReader&,
    ins_len:          u32,
    bs:               BrotliBlockState&,
    max_output_bytes: i64,
    prev_p1:          u8&,
    prev_p2:          u8&,
    out:              B&,
    out_start_pos:    i64,
) -> CompressError {
    guard ins_len > 0 else { return CompressError.None; }
    let produced = goose_core::sub_sat_i64(out.len, out_start_pos);
    if max_output_bytes >= 0 && goose_core::add_sat_i64(produced, ins_len as i64) > max_output_bytes {
        return CompressError.OutputBufferOverflow;
    }
    let err = if bs.num_lit_htrees > 1 || bs.num_block_types[0] > 1 {
        insert_brotli_literals_ctx(r, ins_len, bs, prev_p1, prev_p2, out)
    } else {
        insert_brotli_fast_literals(r, ins_len, bs.lit0_desc, bs.tables[..], out)
    };
    guard err == CompressError.None else { return err; }
    if ins_len >= 2 || (bs.num_lit_htrees <= 1 && bs.num_block_types[0] <= 1) {
        update_brotli_prev_bytes(out[..], ins_len as i64, prev_p1, prev_p2);
    }
    return CompressError.None;
}

fn read_brotli_command_distance(
    r:         BrotliBitReader&,
    dist_zero: bool,
    copy_len:  u32,
    bs:        BrotliBlockState&,
    npostfix:  u32,
    ndirect:   u32,
    dist_ring: u32[4]&,
) -> u32, CompressError {
    if dist_zero {
        return dist_ring[0], CompressError.None;
    }
    if bs.num_block_types[2] > 1 {
        if bs.block_len[2] == 0 && !switch_brotli_block(r, bs, 2) {
            if r.underflow { return 0, CompressError.InputBufferTruncated; }
            return 0, CompressError.CorruptedBitstream;
        }
        bs.block_len[2] = goose_core::sub_sat_u32(bs.block_len[2], 1);
    }

    let htree_idx = resolve_distance_htree_idx(bs, copy_len);
    guard htree_idx >= 0 else { return 0, CompressError.CorruptedBitstream; }
    let dcode, err_d = decode_brotli_indexed_symbol(
        r, htree_idx, bs.dist0_desc, bs.dist_descs[..], bs.tables[..],
    );
    guard err_d == CompressError.None else { return 0, err_d; }
    let distance = decode_brotli_distance(r, dcode as u32, npostfix, ndirect, dist_ring);
    guard !r.underflow else { return 0, CompressError.InputBufferTruncated; }
    guard distance > 0 else { return 0, CompressError.DistanceOutOfBounds; }
    return distance, CompressError.None;
}

fn read_brotli_cmd_lengths(r: BrotliBitReader&, cmd_code: u32) -> u32, u32, bool {
    let ins_code, copy_code, dist_zero = decode_cmd_code(cmd_code);
    let ic = (ins_code as i64) & 31;
    let cc = (copy_code as i64) & 31;
    guard ic < 24 && cc < 24 else { return 0, 0, false; }
    let ins_extra = INSERT_LENGTH_EXTRA_BITS[ic] as u32;
    let ins_extra_val = if ins_extra > 0 { brotli_read_bits(r, ins_extra) } else { 0 };
    guard !r.underflow else { return 0, 0, false; }
    let ins_len = INSERT_LENGTH_BASE[ic] + ins_extra_val;

    let copy_extra = COPY_LENGTH_EXTRA_BITS[cc] as u32;
    let copy_extra_val = if copy_extra > 0 { brotli_read_bits(r, copy_extra) } else { 0 };
    guard !r.underflow else { return 0, 0, false; }
    let copy_len = COPY_LENGTH_BASE[cc] + copy_extra_val;
    return ins_len, copy_len, dist_zero;
}

fn read_next_brotli_cmd_code(r: BrotliBitReader&, bs: BrotliBlockState&) -> u32, bool {
    if bs.num_block_types[1] > 1 {
        if bs.block_len[1] == 0 {
            guard switch_brotli_block(r, bs, 1) else { return 0, false; }
        }
        bs.block_len[1] = goose_core::sub_sat_u32(bs.block_len[1], 1);
    }

    let cmd_code, err_c = decode_brotli_indexed_symbol(
        r, bs.block_type[1], bs.cmd0_desc, bs.cmd_descs[..], bs.tables[..],
    );
    guard err_c == CompressError.None && cmd_code < 704 else {
        return 0, false;
    }
    return cmd_code as u32, true;
}

fn execute_brotli_command_step<B>(
    r:                    BrotliBitReader&,
    bs:                   BrotliBlockState&,
    npostfix:             u32,
    ndirect:              u32,
    max_window_distance:  u32,
    max_output_bytes:     i64,
    dist_ring:            u32[4]&,
    prev_p1:              u8&,
    prev_p2:              u8&,
    out:                  B&,
    dict:                 const u8[:],
    out_start_pos:        i64,
    meta_block_remaining: u32&,
) -> CompressError {
    let rem_before = meta_block_remaining;
    let cmd_code, ok_c = read_next_brotli_cmd_code(r, bs);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard ok_c else { return CompressError.CorruptedBitstream; }

    let ins_len, copy_len, dist_zero = read_brotli_cmd_lengths(r, cmd_code);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }

    guard meta_block_remaining >= ins_len else {
        return CompressError.CorruptedBitstream;
    }
    let ins_err = insert_brotli_literals(
        r, ins_len, bs, max_output_bytes, prev_p1, prev_p2, out, out_start_pos,
    );
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard ins_err == CompressError.None else { return ins_err; }

    meta_block_remaining = goose_core::sub_sat_u32(meta_block_remaining, ins_len);
    if meta_block_remaining == 0 {
        return CompressError.None;
    }

    var dist_ring_prev = dist_ring;
    let distance, dist_err = read_brotli_command_distance(
        r, dist_zero, copy_len, bs, npostfix, ndirect, dist_ring,
    );
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard dist_err == CompressError.None else { return dist_err; }

    let produced = out.len - out_start_pos;
    let total_hist = min(produced + dict.len, max_window_distance as i64);
    let max_allowed_backward = total_hist as u32;

    let copy_err = apply_brotli_copy(
        out, out_start_pos, dict, distance, copy_len, max_allowed_backward,
        max_output_bytes, meta_block_remaining, dist_ring, dist_ring_prev,
        prev_p1, prev_p2,
    );
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard copy_err == CompressError.None else { return copy_err; }
    guard meta_block_remaining < rem_before else { return CompressError.CorruptedBitstream; }
    return CompressError.None;
}

// Decodes a compressed Brotli meta-block after block header parsing (RFC 7932 Section 9.2).

fn read_brotli_htree_context_map<M>(
    r:               BrotliBitReader&,
    num_block_types: u32,
    ctx_stride:      i64,
    num_htrees:      u32&,
    c_map:           M&,
) -> CompressError {
    num_htrees = goose_core::add_sat_u32(decode_varlen_uint8(r), 1);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard num_block_types >= 1 && num_block_types <= 256 else {
        return CompressError.CorruptedBitstream;
    }
    let map_size = num_block_types * ctx_stride;
    guard decode_brotli_context_map(r, num_htrees, map_size, c_map) else {
        if r.underflow { return CompressError.InputBufferTruncated; }
        return CompressError.CorruptedBitstream;
    }
    return CompressError.None;
}

fn read_brotli_meta_block_header(
    r:            BrotliBitReader&,
    bs:           BrotliBlockState&,
    out_npostfix: u32&,
    out_ndirect:  u32&,
) -> CompressError {
    for i in 3 {
        let bt_err = read_brotli_block_category(r, bs, i);
        guard bt_err == CompressError.None else { return bt_err; }
    }
    guard !r.underflow else { return CompressError.InputBufferTruncated; }

    let dist_params = brotli_read_bits(r, 6);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    let npostfix = dist_params & 3;
    let ndirect = (goose_core::shl_sat_u64(dist_params >> 2, npostfix) as u32) & 0xFFFF;
    out_npostfix = npostfix;
    out_ndirect = ndirect;

    read_literal_context_modes(r, bs);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }

    let lit_err = read_brotli_htree_context_map(r, bs.num_block_types[0], 64, bs.num_lit_htrees, bs.c_map_lit);
    guard lit_err == CompressError.None else { return lit_err; }

    let dist_err = read_brotli_htree_context_map(r, bs.num_block_types[2], 4, bs.num_dist_htrees, bs.c_map_dist);
    guard dist_err == CompressError.None else { return dist_err; }

    guard read_brotli_tree_arrays(r, ndirect, npostfix, bs) else {
        if r.underflow { return CompressError.InputBufferTruncated; }
        return CompressError.InvalidHuffmanCode;
    }
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    return CompressError.None;
}

fn execute_brotli_simple_step<B>(
    r:                    BrotliBitReader&,
    lit_desc:             const BrotliTreeDesc&,
    cmd_desc:             const BrotliTreeDesc&,
    dist_desc:            const BrotliTreeDesc&,
    tables:               const BrotliHuffmanTable[:],
    npostfix:             u32,
    ndirect:              u32,
    max_window_distance:  u32,
    max_output_bytes:     i64,
    dist_ring:            u32[4]&,
    prev_p1:              u8&,
    prev_p2:              u8&,
    out:                  B&,
    dict:                 const u8[:],
    out_start_pos:        i64,
    meta_block_remaining: u32&,
) -> CompressError {
    let rem_before = meta_block_remaining;
    let cmd_code, ok_c = decode_brotli_tree_symbol(r, cmd_desc, tables);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard ok_c && cmd_code >= 0 && cmd_code < 704 else { return CompressError.CorruptedBitstream; }

    let ins_len, copy_len, dist_zero = read_brotli_cmd_lengths(r, cmd_code as u32);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard meta_block_remaining >= ins_len else { return CompressError.CorruptedBitstream; }

    if ins_len > 0 {
        let produced = goose_core::sub_sat_i64(out.len, out_start_pos);
        if max_output_bytes >= 0 && goose_core::add_sat_i64(produced, ins_len as i64) > max_output_bytes {
            return CompressError.OutputBufferOverflow;
        }
        let ins_err = insert_brotli_fast_literals(r, ins_len, lit_desc, tables, out);
        guard !r.underflow else { return CompressError.InputBufferTruncated; }
        guard ins_err == CompressError.None else { return ins_err; }
        update_brotli_prev_bytes(out[..], ins_len as i64, prev_p1, prev_p2);
    }

    meta_block_remaining = goose_core::sub_sat_u32(meta_block_remaining, ins_len);
    if meta_block_remaining == 0 {
        return CompressError.None;
    }

    var dist_ring_prev = dist_ring;
    var distance = dist_ring[0];
    if !dist_zero {
        let dcode, ok_d = decode_brotli_tree_symbol(r, dist_desc, tables);
        guard !r.underflow else { return CompressError.InputBufferTruncated; }
        guard ok_d && dcode >= 0 else { return CompressError.CorruptedBitstream; }
        distance = decode_brotli_distance(r, dcode as u32, npostfix, ndirect, dist_ring);
        guard !r.underflow else { return CompressError.InputBufferTruncated; }
        guard distance > 0 else { return CompressError.DistanceOutOfBounds; }
    }

    let produced = out.len - out_start_pos;
    let total_hist = min(produced + dict.len, max_window_distance as i64);
    let copy_err = apply_brotli_copy(
        out, out_start_pos, dict, distance, copy_len, total_hist as u32,
        max_output_bytes, meta_block_remaining, dist_ring, dist_ring_prev,
        prev_p1, prev_p2,
    );
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard copy_err == CompressError.None else { return copy_err; }
    guard meta_block_remaining < rem_before else { return CompressError.CorruptedBitstream; }
    return CompressError.None;
}

// Fast zero-data-stack path for single-block-type, single-htree Brotli meta-blocks.
//
// Example:
//   hdr13 = 0 (nbt=[1,1,1], dist_params=0, ctx_mode=0, lit_htrees=1, dist_htrees=1)
//   returns: CompressError.None
fn decode_brotli_simple_metablock<B>(
    r:                   BrotliBitReader&,
    hdr13:               u32,
    mlen:                u32,
    max_window_distance: u32,
    max_output_bytes:    i64,
    dist_ring:           u32[4]&,
    prev_p1:             u8&,
    prev_p2:             u8&,
    out:                 B&,
    dict:                const u8[:],
    out_start_pos:       i64,
) -> CompressError {
    let npostfix = (hdr13 >> 3) & 3;
    let ndirect = (goose_core::shl_sat_u64((hdr13 >> 5) & 15, npostfix) as u32) & 0xFFFF;
    let dist_alpha = (16 + ndirect + ((48 as u32) << (npostfix & 3))) as i32;

    var lit_desc = BrotliTreeDesc { .. };
    var cmd_desc = BrotliTreeDesc { .. };
    var dist_desc = BrotliTreeDesc { .. };
    var tables:       BrotliHuffmanTable[..3] = [];
    var scratch_lens: u8[704]                 = [0; 704];
    guard read_brotli_tree_desc(r, 256, lit_desc, tables, scratch_lens)
        && read_brotli_tree_desc(r, 704, cmd_desc, tables, scratch_lens)
        && read_brotli_tree_desc(r, dist_alpha, dist_desc, tables, scratch_lens) else {
        if r.underflow { return CompressError.InputBufferTruncated; }
        return CompressError.InvalidHuffmanCode;
    }
    guard !r.underflow else { return CompressError.InputBufferTruncated; }

    var meta_block_remaining = mlen;
    while meta_block_remaining > 0 {
        let step_err = execute_brotli_simple_step(
            r, lit_desc, cmd_desc, dist_desc, tables[..], npostfix, ndirect,
            max_window_distance, max_output_bytes, dist_ring, prev_p1, prev_p2,
            out, dict, out_start_pos, meta_block_remaining,
        );
        guard step_err == CompressError.None else { return step_err; }
    }
    return CompressError.None;
}

// Decodes a compressed Brotli meta-block after block header parsing (RFC 7932 Section 9.2).
//
// Example:
//   mlen = 5, max_window_distance = 65520
//   returns: CompressError.None
fn decode_brotli_compressed_metablock<B>(
    r:                   BrotliBitReader&,
    mlen:                u32,
    max_window_distance: u32,
    max_output_bytes:    i64,
    dist_ring:           u32[4]&,
    prev_p1:             u8&,
    prev_p2:             u8&,
    out:                 B&,
    dict:                const u8[:],
    out_start_pos:       i64,
) -> CompressError {
    if r.bit_count < 13 {
        brotli_fill_bits(r);
    }
    if r.bit_count >= 13 {
        let hdr13 = (r.bit_buf & 0x1FFF) as u32;
        if (hdr13 & 0x1807) == 0 {
            r.bit_buf >>= 13;
            r.bit_count -= 13;
            return decode_brotli_simple_metablock(
                r, hdr13, mlen, max_window_distance, max_output_bytes,
                dist_ring, prev_p1, prev_p2, out, dict, out_start_pos,
            );
        }
    }

    var bs = BrotliBlockState { .. };
    var npostfix: u32 = 0;
    var ndirect:  u32 = 0;
    let hdr_err = read_brotli_meta_block_header(r, bs, npostfix, ndirect);
    guard hdr_err == CompressError.None else { return hdr_err; }
    guard !r.underflow else { return CompressError.InputBufferTruncated; }

    var meta_block_remaining = mlen;
    while meta_block_remaining > 0 {
        let step_err = execute_brotli_command_step(
            r, bs, npostfix, ndirect, max_window_distance, max_output_bytes,
            dist_ring, prev_p1, prev_p2, out, dict, out_start_pos, meta_block_remaining,
        );
        guard step_err == CompressError.None else { return step_err; }
    }
    return CompressError.None;
}

// Decodes a single Brotli meta-block (RFC 7932 Section 9.2).
//
// Example:
//   r = bit 1, is_last = true
//   returns: CompressError.None
fn decode_brotli_meta_block<B>(
    r:                   BrotliBitReader&,
    max_window_distance: u32,
    max_output_bytes:    i64,
    dist_ring:           u32[4]&,
    prev_p1:             u8&,
    prev_p2:             u8&,
    out:                 B&,
    is_last:             bool&,
    dict:                const u8[:] = "",
    out_start_pos:       i64         = 0,
) -> CompressError {
    is_last = brotli_read_bits(r, 1) != 0;
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    if is_last {
        let is_last_empty = brotli_read_bits(r, 1) != 0;
        guard !r.underflow else { return CompressError.InputBufferTruncated; }
        if is_last_empty {
            return CompressError.None;
        }
    }

    let mnibbles = brotli_read_bits(r, 2);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    if mnibbles == 3 {
        return decode_brotli_metadata_block(r);
    }

    let mlen, ok_len = decode_meta_block_length(r, mnibbles);
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    guard ok_len else { return CompressError.CorruptedBitstream; }

    let produced_so_far = goose_core::sub_sat_i64(out.len, out_start_pos);
    if max_output_bytes >= 0 && goose_core::add_sat_i64(produced_so_far, mlen as i64) > max_output_bytes {
        return CompressError.OutputBufferOverflow;
    }

    let is_uncompressed = if !is_last { brotli_read_bits(r, 1) != 0 } else { false };
    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    if is_uncompressed {
        return decode_brotli_uncompressed_block(r, mlen, out, prev_p1, prev_p2);
    }

    return decode_brotli_compressed_metablock(
        r, mlen, max_window_distance, max_output_bytes, dist_ring,
        prev_p1, prev_p2, out, dict, out_start_pos,
    );
}

// Internal Brotli decompressor (RFC 7932) with optional shared dictionary and max output limit protection.
fn brotli_decompress_with_limit_impl<B>(
    src:              const u8[:],
    out:              B&,
    max_output_bytes: i64         = -1,
    dict:             const u8[:] = "",
) -> CompressError {
    guard src.len > 0 else {
        return CompressError.InputBufferTruncated;
    }

    let out_start_pos = out.len;
    var committed = false;
    defer if !committed { out.resize(out_start_pos); };

    var r = BrotliBitReader { src: src, .. };
    brotli_fill_bits(r);

    var wbits: u32 = 16;
    let header_err = decode_brotli_window_bits(r, wbits);
    guard header_err == CompressError.None else { return header_err; }

    let max_window_distance = ((1 as u32) << wbits) - 16;
    var dist_ring: u32[4] = [4, 11, 15, 16];
    var prev_p1:   u8     = if dict.len > 0 { dict[dict.len - 1] } else { 0 };
    var prev_p2:   u8     = if dict.len > 1 { dict[dict.len - 2] } else { 0 };

    var is_last = false;
    while !is_last {
        let meta_err = decode_brotli_meta_block(
            r,
            max_window_distance,
            max_output_bytes,
            dist_ring,
            prev_p1,
            prev_p2,
            out,
            is_last,
            dict,
            out_start_pos,
        );
        guard meta_err == CompressError.None else { return meta_err; }
        guard !r.underflow else { return CompressError.InputBufferTruncated; }
    }

    guard !r.underflow else { return CompressError.InputBufferTruncated; }
    let align_err = align_brotli_bit_reader(r);
    guard align_err == CompressError.None else { return align_err; }
    if r.bit_count > 0 || r.pos < r.src.len {
        return CompressError.CorruptedBitstream;
    }

    committed = true;
    return CompressError.None;
}

// Decompresses an RFC 7932 Brotli stream with max output limit protection.
fn brotli_decompress_with_limit<B>(
    src:              const u8[:],
    out:              B&,
    max_output_bytes: i64,
) -> bool, CompressError {
    guard max_output_bytes >= 0 else { return false, CompressError.OutputBufferOverflow; }
    let err = brotli_decompress_with_limit_impl(src, out, max_output_bytes, "");
    return err == CompressError.None, err;
}

// Decompresses an RFC 7932 Brotli stream using a shared dictionary (RFC 9842 `dcb`).
fn brotli_decompress_with_dict<B>(
    src:  const u8[:],
    dict: const u8[:],
    out:  B&,
) -> bool, CompressError {
    let err = brotli_decompress_with_limit_impl(src, out, -1, dict);
    return err == CompressError.None, err;
}

// Decompresses an RFC 7932 Brotli stream using a shared dictionary with max output limit protection.
fn brotli_decompress_with_dict_limit<B>(
    src:              const u8[:],
    dict:             const u8[:],
    out:              B&,
    max_output_bytes: i64,
) -> bool, CompressError {
    guard max_output_bytes >= 0 else { return false, CompressError.OutputBufferOverflow; }
    let err = brotli_decompress_with_limit_impl(src, out, max_output_bytes, dict);
    return err == CompressError.None, err;
}

// Decompresses an RFC 7932 Brotli stream from src into out.
fn brotli_decompress<B>(src: const u8[:], out: B&) -> bool, CompressError {
    let err = brotli_decompress_with_limit_impl(src, out, -1, "");
    return err == CompressError.None, err;
}

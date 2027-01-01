// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zstandard (zstd) decompression engine (RFC 8878).
// Implementation uses no dynamic heap allocations in the inner loop.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs;
import core.compress.checksum;
import core.compress.deflate;

// ---- rfc 8878 constants ---------------------------------------------------

const ZSTD_MAGIC:                 u32 = 0xFD2FB528;
const ZSTD_MAGIC_DICTIONARY:      u32 = 0xEC30A437; // RFC 8878 §5 Formatted Dictionary Magic
const ZSTD_MAGIC_SKIPPABLE_START: u32 = 0x184D2A50;
const ZSTD_MAGIC_SKIPPABLE_END:   u32 = 0x184D2A5F;
const ZSTD_BLOCKSIZE_MAX:         i64 = 131072; // 128 KB
const ZSTD_MAX_WINDOW_SIZE:       i64 = 8388608; // 8 MiB (RFC 8878 Section 3.1.1.1.2)

const ZSTD_BLOCK_TYPE_RAW:        u32 = 0;
const ZSTD_BLOCK_TYPE_RLE:        u32 = 1;
const ZSTD_BLOCK_TYPE_COMPRESSED: u32 = 2;
const ZSTD_BLOCK_TYPE_RESERVED:   u32 = 3;

// ---- sequence codes lookup tables (rfc 8878 tables 16 & 17) ---------------

const LL_BASE: u32[64] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024,
    2048, 4096, 8192, 16384, 32768, 65536,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

const LL_EXTRA_BITS: u8[64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10,
    11, 12, 13, 14, 15, 16,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

const ML_BASE: u32[64] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515,
    1027, 2051, 4099, 8195, 16387, 32771, 65539,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

const ML_EXTRA_BITS: u8[64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9,
    10, 11, 12, 13, 14, 15, 16,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

// ---- helper bit functions --------------------------------------------------

checkfree fn zstd_high_bit(v: u32) -> i32 {
    return (63 - clz(v)) as i32;
}

// Extraction of nb bits (0 <= nb <= 32) from bit_container at bits_consumed.
// Completely branchless: eliminates 19,200+ branches per 256KB block.
// Defense(zstd-rle-shift): Shifts a zero-extended u64 by (32 - nb) & 63 so nb == 0 (RLE_Mode
// table_log == 0) yields 0 instead of triggering a shift-by-64 UB.
checkfree fn zstd_extract_bits(bit_container: u64, bits_consumed: u32, nb: u32) -> u32 {
    let top32 = (bit_container << (bits_consumed & 63)) >> 32;
    return (top32 >> ((32 - nb) & 63)) as u32;
}

// ---- reverse bit reader (rfc 8878 section 4.2.2) -----------

struct ZstdBitReader {
    src:          const u8[:] = "",
    bit_pos:      i64         = 0,
    underflow:    bool        = false,
    cache_offset: i64         = -1,
    cache_chunk:  u64         = 0,
}

fn new_zstd_bit_reader(src: const u8[:]) -> ZstdBitReader {
    guard src.len > 0 else {
        return ZstdBitReader { src: src, underflow: true, .. };
    }
    let last_byte = src[src.len - 1];
    guard last_byte != 0 else {
        return ZstdBitReader { src: src, underflow: true, .. };
    }
    let sentinel = zstd_high_bit(last_byte);
    return ZstdBitReader { src: src, bit_pos: (src.len - 1) * 8 + sentinel, .. };
}

fn read_le_u64_partial(src: const u8[:], offset: i64, len: i64) -> u64 {
    let end = offset + len;
    guard offset >= 0 && len >= 0 && offset <= end && end <= src.len else { return 0; }
    if len >= 8 { return goose_core::read_le_u64(src, offset); }
    var chunk = 0 as u64;
    let seg = src[offset..end];
    for i in seg.len {
        chunk |= (seg[i] as u64) << ((i * 8) as u64);
    }
    return chunk;
}

inline fn zstd_peek_bits(r: ZstdBitReader&, n: i32) -> u32 {
    if n <= 0 || r.bit_pos <= 0 { return 0; }
    if r.bit_pos < n {
        let rem_bits = r.bit_pos;
        let chunk = read_le_u64_partial(r.src, 0, r.src.len);
        let mask = ((1 as u64) << (rem_bits as u64)) - 1;
        let val = (chunk & mask) << ((n - rem_bits) as u64);
        return val as u32;
    }
    let start_bit = r.bit_pos - n;
    let byte_offset = start_bit >> 3;
    let bit_end = start_bit + n;

    if r.cache_offset < 0 || start_bit < (r.cache_offset * 8) || bit_end > ((r.cache_offset + 8) * 8) {
        let new_offset = min(max(0, byte_offset - 4), max(0, r.src.len - 8));
        r.cache_offset = new_offset;
        r.cache_chunk = read_le_u64_partial(r.src, new_offset, r.src.len - new_offset);
    }
    let bit_offset = (start_bit - (r.cache_offset * 8)) as u64;
    let shifted = r.cache_chunk >> bit_offset;
    let mask = if n == 32 { 0xFFFFFFFF as u64 } else { ((1 as u64) << (n as u64)) - 1 };
    return (shifted & mask) as u32;
}

inline fn zstd_consume_bits(r: ZstdBitReader&, n: i32) {
    if n <= 0 { return; }
    if r.bit_pos < n {
        r.underflow = true;
        r.bit_pos = 0;
    } else {
        r.bit_pos -= n;
    }
}

inline fn zstd_read_bits(r: ZstdBitReader&, n: i32) -> u32 {
    let val = zstd_peek_bits(r, n);
    zstd_consume_bits(r, n);
    return val;
}

// ---- forward bit reader (for fse headers) ----------------------------------

struct ForwardBitReader {
    src:       const u8[:] = "",
    byte_idx:  i64         = 0,
    bit_count: i32         = 0,
    bit_buf:   u64         = 0,
    underflow: bool        = false,
}

fn fwd_refill(r: ForwardBitReader&) {
    var bidx = r.byte_idx;
    let n = r.src.len;
    guard bidx >= 0 else { return; }
    while r.bit_count >= 0 && r.bit_count <= 56 && bidx < n {
        r.bit_buf |= (r.src[bidx] as u64) << (r.bit_count as u64);
        bidx += 1;
        r.bit_count += 8;
    }
    r.byte_idx = bidx;
}

fn new_forward_bit_reader(src: const u8[:], start_offset: i64) -> ForwardBitReader {
    if start_offset < 0 || start_offset > src.len {
        return ForwardBitReader { src: src, byte_idx: src.len, underflow: true, .. };
    }
    var r = ForwardBitReader { src: src, byte_idx: start_offset, .. };
    fwd_refill(r);
    return r;
}

fn fwd_peek(r: ForwardBitReader&, n: i32) -> u32 {
    guard n > 0 && n <= 32 else { return 0; }
    if r.bit_count < n { fwd_refill(r); }
    let mask = ((1 as u64) << (n as u64)) - 1;
    return (r.bit_buf & mask) as u32;
}

fn fwd_consume(r: ForwardBitReader&, n: i32) {
    guard n > 0 else { return; }
    if r.bit_count < n { fwd_refill(r); }
    if r.bit_count < n {
        r.underflow = true;
        r.bit_count = 0;
        r.bit_buf = 0;
        return;
    }
    if n >= 64 {
        r.bit_buf = 0;
        r.bit_count = 0;
        return;
    }
    r.bit_buf >>= ((n & 63) as u64);
    r.bit_count = (goose_core::sub_sat_i64(r.bit_count, n) & 63) as i32;
}

fn fwd_read(r: ForwardBitReader&, n: i32) -> u32 {
    let val = fwd_peek(r, n);
    fwd_consume(r, n);
    return val;
}

fn fwd_bytes_consumed(r: const ForwardBitReader&) -> i64 {
    let bits_used = (r.byte_idx * 8) - r.bit_count;
    return (bits_used + 7) / 8;
}

// ---- fse structures & algorithms (rfc 8878 section 4.1) --------------------

struct FseEntry {
    base_val:   u32 = 0,
    new_state:  u16 = 0,
    nb_bits:    u8  = 0,
    extra_bits: u8  = 0,
}

const ZSTD_TBL_UNSET:   u8 = 0;
const ZSTD_TBL_DEFAULT: u8 = 1;
const ZSTD_TBL_RLE:     u8 = 2;
const ZSTD_TBL_CUSTOM:  u8 = 3;

struct FseTable {
    entries:    FseEntry[512] = [FseEntry {}; 512],
    table_log:  i32           = 0,
    is_defined: bool          = false,
}

root struct ZstdEntropyState {
    rep:        u32[3]        = [1, 4, 8],
    ll_kind:    u8            = 0,
    of_kind:    u8            = 0,
    ml_kind:    u8            = 0,
    huf_loaded: bool          = false,
    rle_ll:     FseEntry[1]   = [FseEntry {}; 1],
    rle_of:     FseEntry[1]   = [FseEntry {}; 1],
    rle_ml:     FseEntry[1]   = [FseEntry {}; 1],
    huf_tabs:   HufTable[>..] = [],
    ll_tabs:    FseTable[>..] = [],
    of_tabs:    FseTable[>..] = [],
    ml_tabs:    FseTable[>..] = [],
}

struct HufWeightEntry {
    symbol:    u8  = 0,
    nb_bits:   u8  = 0,
    new_state: u16 = 0,
}

struct HufWeightTable {
    entries:    HufWeightEntry[128] = [HufWeightEntry {}; 128],
    table_log:  i32                 = 0,
    is_defined: bool                = false,
}

const DEFAULT_LL_ENTRIES: FseEntry[64] = [
    FseEntry { base_val: 0, new_state: 0, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 0, new_state: 16, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 1, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 3, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 4, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 6, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 7, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 9, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 10, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 12, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 14, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 16, new_state: 0, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 20, new_state: 0, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 22, new_state: 0, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 28, new_state: 0, nb_bits: 5, extra_bits: 2 },
    FseEntry { base_val: 32, new_state: 0, nb_bits: 5, extra_bits: 3 },
    FseEntry { base_val: 48, new_state: 0, nb_bits: 5, extra_bits: 4 },
    FseEntry { base_val: 64, new_state: 32, nb_bits: 5, extra_bits: 6 },
    FseEntry { base_val: 128, new_state: 0, nb_bits: 5, extra_bits: 7 },
    FseEntry { base_val: 256, new_state: 0, nb_bits: 6, extra_bits: 8 },
    FseEntry { base_val: 1024, new_state: 0, nb_bits: 6, extra_bits: 10 },
    FseEntry { base_val: 4096, new_state: 0, nb_bits: 6, extra_bits: 12 },
    FseEntry { base_val: 0, new_state: 32, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 1, new_state: 0, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 2, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 4, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 5, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 7, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 8, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 10, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 11, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 13, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 16, new_state: 32, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 18, new_state: 0, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 22, new_state: 32, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 24, new_state: 0, nb_bits: 5, extra_bits: 2 },
    FseEntry { base_val: 32, new_state: 32, nb_bits: 5, extra_bits: 3 },
    FseEntry { base_val: 40, new_state: 0, nb_bits: 5, extra_bits: 3 },
    FseEntry { base_val: 64, new_state: 0, nb_bits: 4, extra_bits: 6 },
    FseEntry { base_val: 64, new_state: 16, nb_bits: 4, extra_bits: 6 },
    FseEntry { base_val: 128, new_state: 32, nb_bits: 5, extra_bits: 7 },
    FseEntry { base_val: 512, new_state: 0, nb_bits: 6, extra_bits: 9 },
    FseEntry { base_val: 2048, new_state: 0, nb_bits: 6, extra_bits: 11 },
    FseEntry { base_val: 0, new_state: 48, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 1, new_state: 16, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 2, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 3, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 5, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 6, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 8, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 9, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 11, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 12, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 15, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 18, new_state: 32, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 20, new_state: 32, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 24, new_state: 32, nb_bits: 5, extra_bits: 2 },
    FseEntry { base_val: 28, new_state: 32, nb_bits: 5, extra_bits: 2 },
    FseEntry { base_val: 40, new_state: 32, nb_bits: 5, extra_bits: 3 },
    FseEntry { base_val: 48, new_state: 32, nb_bits: 5, extra_bits: 4 },
    FseEntry { base_val: 65536, new_state: 0, nb_bits: 6, extra_bits: 16 },
    FseEntry { base_val: 32768, new_state: 0, nb_bits: 6, extra_bits: 15 },
    FseEntry { base_val: 16384, new_state: 0, nb_bits: 6, extra_bits: 14 },
    FseEntry { base_val: 8192, new_state: 0, nb_bits: 6, extra_bits: 13 },
];
const DEFAULT_OF_ENTRIES: FseEntry[32] = [
    FseEntry { base_val: 1, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 64, new_state: 0, nb_bits: 4, extra_bits: 6 },
    FseEntry { base_val: 512, new_state: 0, nb_bits: 5, extra_bits: 9 },
    FseEntry { base_val: 32768, new_state: 0, nb_bits: 5, extra_bits: 15 },
    FseEntry { base_val: 2097152, new_state: 0, nb_bits: 5, extra_bits: 21 },
    FseEntry { base_val: 8, new_state: 0, nb_bits: 5, extra_bits: 3 },
    FseEntry { base_val: 128, new_state: 0, nb_bits: 4, extra_bits: 7 },
    FseEntry { base_val: 4096, new_state: 0, nb_bits: 5, extra_bits: 12 },
    FseEntry { base_val: 262144, new_state: 0, nb_bits: 5, extra_bits: 18 },
    FseEntry { base_val: 8388608, new_state: 0, nb_bits: 5, extra_bits: 23 },
    FseEntry { base_val: 32, new_state: 0, nb_bits: 5, extra_bits: 5 },
    FseEntry { base_val: 256, new_state: 0, nb_bits: 4, extra_bits: 8 },
    FseEntry { base_val: 16384, new_state: 0, nb_bits: 5, extra_bits: 14 },
    FseEntry { base_val: 1048576, new_state: 0, nb_bits: 5, extra_bits: 20 },
    FseEntry { base_val: 4, new_state: 0, nb_bits: 5, extra_bits: 2 },
    FseEntry { base_val: 128, new_state: 16, nb_bits: 4, extra_bits: 7 },
    FseEntry { base_val: 2048, new_state: 0, nb_bits: 5, extra_bits: 11 },
    FseEntry { base_val: 131072, new_state: 0, nb_bits: 5, extra_bits: 17 },
    FseEntry { base_val: 4194304, new_state: 0, nb_bits: 5, extra_bits: 22 },
    FseEntry { base_val: 16, new_state: 0, nb_bits: 5, extra_bits: 4 },
    FseEntry { base_val: 256, new_state: 16, nb_bits: 4, extra_bits: 8 },
    FseEntry { base_val: 8192, new_state: 0, nb_bits: 5, extra_bits: 13 },
    FseEntry { base_val: 524288, new_state: 0, nb_bits: 5, extra_bits: 19 },
    FseEntry { base_val: 2, new_state: 0, nb_bits: 5, extra_bits: 1 },
    FseEntry { base_val: 64, new_state: 16, nb_bits: 4, extra_bits: 6 },
    FseEntry { base_val: 1024, new_state: 0, nb_bits: 5, extra_bits: 10 },
    FseEntry { base_val: 65536, new_state: 0, nb_bits: 5, extra_bits: 16 },
    FseEntry { base_val: 268435456, new_state: 0, nb_bits: 5, extra_bits: 28 },
    FseEntry { base_val: 134217728, new_state: 0, nb_bits: 5, extra_bits: 27 },
    FseEntry { base_val: 67108864, new_state: 0, nb_bits: 5, extra_bits: 26 },
    FseEntry { base_val: 33554432, new_state: 0, nb_bits: 5, extra_bits: 25 },
    FseEntry { base_val: 16777216, new_state: 0, nb_bits: 5, extra_bits: 24 },
];
const DEFAULT_ML_ENTRIES: FseEntry[64] = [
    FseEntry { base_val: 3, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 4, new_state: 0, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 5, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 6, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 8, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 9, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 11, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 13, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 16, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 19, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 22, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 25, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 28, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 31, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 34, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 37, new_state: 0, nb_bits: 6, extra_bits: 1 },
    FseEntry { base_val: 41, new_state: 0, nb_bits: 6, extra_bits: 1 },
    FseEntry { base_val: 47, new_state: 0, nb_bits: 6, extra_bits: 2 },
    FseEntry { base_val: 59, new_state: 0, nb_bits: 6, extra_bits: 3 },
    FseEntry { base_val: 83, new_state: 0, nb_bits: 6, extra_bits: 4 },
    FseEntry { base_val: 131, new_state: 0, nb_bits: 6, extra_bits: 7 },
    FseEntry { base_val: 515, new_state: 0, nb_bits: 6, extra_bits: 9 },
    FseEntry { base_val: 4, new_state: 16, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 5, new_state: 0, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 6, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 7, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 9, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 10, new_state: 0, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 12, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 15, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 18, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 21, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 24, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 27, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 30, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 33, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 35, new_state: 0, nb_bits: 6, extra_bits: 1 },
    FseEntry { base_val: 39, new_state: 0, nb_bits: 6, extra_bits: 1 },
    FseEntry { base_val: 43, new_state: 0, nb_bits: 6, extra_bits: 2 },
    FseEntry { base_val: 51, new_state: 0, nb_bits: 6, extra_bits: 3 },
    FseEntry { base_val: 67, new_state: 0, nb_bits: 6, extra_bits: 4 },
    FseEntry { base_val: 99, new_state: 0, nb_bits: 6, extra_bits: 5 },
    FseEntry { base_val: 259, new_state: 0, nb_bits: 6, extra_bits: 8 },
    FseEntry { base_val: 4, new_state: 32, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 4, new_state: 48, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 5, new_state: 16, nb_bits: 4, extra_bits: 0 },
    FseEntry { base_val: 7, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 8, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 10, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 11, new_state: 32, nb_bits: 5, extra_bits: 0 },
    FseEntry { base_val: 14, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 17, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 20, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 23, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 26, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 29, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 32, new_state: 0, nb_bits: 6, extra_bits: 0 },
    FseEntry { base_val: 65539, new_state: 0, nb_bits: 6, extra_bits: 16 },
    FseEntry { base_val: 32771, new_state: 0, nb_bits: 6, extra_bits: 15 },
    FseEntry { base_val: 16387, new_state: 0, nb_bits: 6, extra_bits: 14 },
    FseEntry { base_val: 8195, new_state: 0, nb_bits: 6, extra_bits: 13 },
    FseEntry { base_val: 4099, new_state: 0, nb_bits: 6, extra_bits: 12 },
    FseEntry { base_val: 2051, new_state: 0, nb_bits: 6, extra_bits: 11 },
    FseEntry { base_val: 1027, new_state: 0, nb_bits: 6, extra_bits: 10 },
];
inline fn next_fse_pos(pos: i32, step: i32, mask: i32, high_threshold: i32) -> i32 {
    var p = (pos + step) & mask;
    while p > high_threshold {
        p = (p + step) & mask;
    }
    return p;
}

fn prepare_fse_dtable_layout(
    counts:         const i16[:],
    max_symbol:     i32,
    table_log:      i32,
    max_table_size: i32,
    symbol_next:    u16[256]&,
    table_symbols:  u8[512]&,
) -> i32, bool {
    let table_size: i32 = (1 as i32) << table_log;
    guard table_log >= 1 && table_size <= max_table_size else { return 0, false; }
    var high_threshold: i32 = table_size - 1;
    fse_place_low_probability_symbols(counts, max_symbol, table_symbols, symbol_next, high_threshold);
    guard fse_spread_symbols(counts, max_symbol, table_size, high_threshold, table_symbols) else {
        return 0, false;
    }
    return table_size, true;
}

fn fse_build_weight_dtable(counts: const i16[:], max_symbol: i32, table_log: i32, out_table: HufWeightTable&) -> bool {
    var symbol_next:   u16[256] = [0; 256];
    var table_symbols: u8[512]  = [0; 512];
    let table_size, ok = prepare_fse_dtable_layout(counts, max_symbol, table_log, 128, symbol_next, table_symbols);
    guard ok && table_size >= 0 && table_size <= 128 else { return false; }
    out_table.table_log = table_log;
    out_table.is_defined = true;

    for u in table_size {
        let sym = table_symbols[u];
        let next_state = symbol_next[sym as i64];
        symbol_next[sym as i64]++;
        let nb_bits = table_log - zstd_high_bit(next_state);
        out_table.entries[u] = HufWeightEntry {
            symbol:    sym,
            nb_bits:   nb_bits as u8,
            new_state: (((next_state as u32) << (nb_bits as u32)) - (table_size as u32)) as u16,
        };
    }

    return true;
}

fn fse_place_low_probability_symbols(
    counts:         const i16[:],
    max_symbol:     i32,
    table_symbols:  u8[512]&,
    symbol_next:    u16[256]&,
    high_threshold: i32&,
) {
    guard max_symbol >= 0 && max_symbol < counts.len && max_symbol < 256 else { return; }
    var ht = high_threshold;
    for s in max_symbol + 1 {
        if counts[s] == -1 {
            guard ht >= 0 && ht < 512 else { return; }
            table_symbols[ht] = s as u8;
            ht--;
            symbol_next[s] = 1;
        } else if counts[s] > 0 {
            symbol_next[s] = counts[s] as u16;
        }
    }
    high_threshold = ht;
}

fn fse_spread_symbols(
    counts:         const i16[:],
    max_symbol:     i32,
    table_size:     i32,
    high_threshold: i32,
    table_symbols:  u8[512]&,
) -> bool {
    guard max_symbol >= 0 && max_symbol < counts.len && table_size > 0 && table_size <= 512 else {
        return false;
    }
    let step: i32 = (table_size >> 1) + (table_size >> 3) + 3;
    let mask: i32 = table_size - 1;
    var pos: i32 = 0;

    for s in max_symbol + 1 {
        if counts[s] > 0 {
            for i in counts[s] {
                guard pos >= 0 && pos < 512 else { return false; }
                table_symbols[pos] = s as u8;
                pos = next_fse_pos(pos, step, mask, high_threshold);
            }
        }
    }
    return pos == 0;
}

fn fse_build_dtable(
    counts:     const i16[:],
    max_symbol: i32,
    table_log:  i32,
    out_table:  FseTable&,
    table_kind: i32 = 0,
) -> bool {
    var symbol_next:   u16[256] = [0; 256];
    var table_symbols: u8[512]  = [0; 512];
    let table_size, ok = prepare_fse_dtable_layout(counts, max_symbol, table_log, 512, symbol_next, table_symbols);
    guard ok && table_size >= 0 && table_size <= 512 else { return false; }
    out_table.table_log = table_log;
    out_table.is_defined = true;

    for u in table_size {
        let sym = table_symbols[u] as i32;
        let next_state = symbol_next[sym];
        symbol_next[sym]++;
        let nb_bits = table_log - zstd_high_bit(next_state);
        out_table.entries[u].nb_bits = nb_bits as u8;
        out_table.entries[u].new_state = (((next_state as u32) << (nb_bits as u32)) - (table_size as u32)) as u16;
        if table_kind == 1 {
            let idx = (sym & 63) as i64;
            out_table.entries[u].extra_bits = LL_EXTRA_BITS[idx];
            out_table.entries[u].base_val = LL_BASE[idx];
        } else if table_kind == 2 {
            let sc = (sym & 31) as u32;
            out_table.entries[u].extra_bits = sc as u8;
            out_table.entries[u].base_val = (1 as u32) << sc;
        } else if table_kind == 3 {
            let idx = (sym & 63) as i64;
            out_table.entries[u].extra_bits = ML_EXTRA_BITS[idx];
            out_table.entries[u].base_val = ML_BASE[idx];
        }
    }

    return true;
}

fn read_fse_zero_repeats(r: ForwardBitReader&) -> i32 {
    var repeats: i32 = 0;
    while !r.underflow {
        let code = fwd_peek(r, 2);
        fwd_consume(r, 2);
        if r.underflow {
            break;
        }
        if code == 3 {
            repeats += 3;
        } else {
            repeats += code as i32;
            break;
        }
    }
    return repeats;
}

fn fill_zero_counts(counts: i16[:], char_num: i32&, repeats: i32) {
    let c = char_num as i64;
    let r = repeats as i64;
    let limit = min(256, counts.len);
    guard c >= 0 && r > 0 && c < limit && limit <= counts.len else { return; }
    let end = min(c + r, limit);
    guard c <= end && end <= counts.len else { return; }
    let seg = counts[c..end];
    for k in seg.len {
        seg[k] = 0;
    }
    char_num = end as! i32;
}

fn read_fse_symbol_count(r: ForwardBitReader&, threshold: i32, max_val: i32, nb_bits: i32) -> i32 {
    let peek_val = fwd_peek(r, nb_bits);
    let peek_short = peek_val & ((threshold - 1) as u32);
    if peek_short < (max_val as u32) {
        fwd_consume(r, nb_bits - 1);
        return peek_short as i32;
    }
    var count = (peek_val & ((2 * threshold - 1) as u32)) as i32;
    if count >= threshold {
        count -= max_val;
    }
    fwd_consume(r, nb_bits);
    return count;
}

fn shrink_fse_threshold(remaining: i32, threshold: i32&, nb_bits: i32&) {
    if threshold > remaining && remaining > 1 {
        let hb = zstd_high_bit((remaining & 1023) as u32);
        nb_bits = (hb + 1) & 15;
        threshold = ((1 as i32) << (hb & 15)) & 1023;
    }
}

fn record_fse_symbol_count(
    raw_count: i32,
    remaining: i32&,
    counts:    i16[:],
    char_num:  i32&,
    previous0: bool&,
) {
    let count = goose_core::sub_sat_i64(raw_count, 1);
    let rem_next = if count >= 0 {
        goose_core::sub_sat_i64(remaining, count)
    } else {
        goose_core::add_sat_i64(remaining, count)
    };
    remaining = if rem_next <= 0 { 0 } else { (rem_next & 1023) as i32 };
    counts[(char_num & 255) as i64] = if count < 0 { -1 as i16 } else { (count & 1023) as i16 };
    char_num = (goose_core::add_sat_i64(char_num, 1) & 511) as i32;
    previous0 = (count == 0);
}

// Reads FSE normalized counts from src and advances offset (RFC 8878 Section 4.1.1).
// Leaves `offset` unchanged when returning `false`.
//
// Example:
//   src = [0x22, 0x01, ...], offset = 0
//   returns: true, max_symbol = 20, table_log = 6, offset = 4
fn fse_read_ncount(
    src:        const u8[:],
    offset:     i64&,
    counts:     i16[:],
    max_symbol: i32&,
    table_log:  i32&,
) -> bool {
    var r = new_forward_bit_reader(src, offset);
    let low4 = fwd_read(r, 4);
    let log_u = goose_core::add_sat_u32(low4, 5);
    guard log_u <= 9 else { return false; }

    let init_thr = (1 as i32) << log_u;
    var remaining: i32  = (goose_core::add_sat_i64(init_thr, 1) & 1023) as i32;
    var threshold: i32  = init_thr;
    var nb_bits:   i32  = (goose_core::add_sat_u32(log_u, 1) & 15) as i32;
    var char_num:  i32  = 0;
    var previous0: bool = false;

    while remaining > 1 && char_num <= 255 {
        if previous0 {
            let repeats = read_fse_zero_repeats(r);
            fill_zero_counts(counts, char_num, repeats);
            if char_num > 255 {
                break;
            }
        }

        let max_val = (threshold * 2 - 1 - remaining) & 1023;
        let raw_count = read_fse_symbol_count(r, threshold, max_val, nb_bits);
        record_fse_symbol_count(raw_count, remaining, counts, char_num, previous0);
        shrink_fse_threshold(remaining, threshold, nb_bits);
    }

    let consumed = fwd_bytes_consumed(r);
    guard !r.underflow && remaining == 1 && consumed <= src.len else {
        return false;
    }
    table_log = (log_u & 15) as i32;
    max_symbol = (goose_core::sub_sat_i64(char_num, 1) & 255) as i32;
    offset = consumed;
    return true;
}

// ---- huffman structures & decoding (rfc 8878 section 4.2) ------------------

struct HufEntry {
    symbol:  u8 = 0,
    nb_bits: u8 = 0,
}

struct HufTable {
    entries:    HufEntry[2048] = [HufEntry {}; 2048],
    table_log:  i32            = 0,
    is_defined: bool           = false,
}

fn huf_build_dtable(weights: const u8[:], num_symbols: i32, max_table_log: i32, out_table: HufTable&) -> bool {
    guard num_symbols >= 0 && num_symbols <= weights.len else { return false; }
    var rank_val:     u32[13] = [0; 13];
    var weight_total: u32     = 0;

    for s in num_symbols {
        let w = weights[s] as i32;
        if w > 11 { return false; }
        rank_val[w]++;
        if w > 0 {
            weight_total += (1 as u32) << ((w - 1) as u32);
        }
    }
    if weight_total == 0 { return false; }

    let table_log = zstd_high_bit(weight_total);
    if ((1 as u32) << (table_log as u32)) != weight_total {
        return false; // Total weight is not a power of 2
    }
    if table_log > 11 || table_log > max_table_log {
        return false;
    }
    out_table.table_log = table_log;
    out_table.is_defined = true;

    var sorted_symbols: u8[256] = [0; 256];
    build_huf_sorted_symbols(weights, num_symbols, table_log, rank_val[..], sorted_symbols);
    populate_huf_dtable(table_log, rank_val[..], sorted_symbols[..], out_table);
    return true;
}

fn build_huf_sorted_symbols(
    weights:        const u8[:],
    num_symbols:    i32,
    table_log:      i32,
    rank_val:       const u32[:],
    sorted_symbols: u8[256]&,
) {
    guard table_log >= 0 && table_log < rank_val.len && num_symbols >= 0 && num_symbols <= weights.len else {
        return;
    }
    var rank_start: u32[13] = [0; 13];
    var next_rank:  u32     = 0;
    var w:          i32     = 1;
    while w <= table_log {
        rank_start[w] = next_rank;
        next_rank += rank_val[w];
        w++;
    }
    for s in num_symbols {
        let wt = weights[s] as i32;
        if wt <= 0 || wt > 11 { continue; }
        let rs = rank_start[wt] as i64;
        if rs < 256 {
            sorted_symbols[rs] = s as u8;
            rank_start[wt] += 1;
        }
    }
}

fn replicate_huf_symbol(
    out_table: HufTable&,
    entry_idx: i32&,
    sym:       u8,
    nb_bits:   u8,
    rep_len:   i32,
) {
    let base_idx = entry_idx;
    let end_idx = base_idx + rep_len;
    guard base_idx >= 0 && rep_len >= 0 && base_idx <= end_idx && end_idx <= 2048 else { return; }
    let seg = out_table.entries[base_idx..end_idx];
    for k in seg.len {
        seg[k] = HufEntry { symbol: sym, nb_bits: nb_bits };
    }
    entry_idx = end_idx;
}

fn populate_huf_dtable(
    table_log:      i32,
    rank_val:       const u32[:],
    sorted_symbols: const u8[:],
    out_table:      HufTable&,
) {
    guard table_log >= 0 && table_log < rank_val.len else { return; }
    var entry_idx: i32 = 0;
    var sym_pos:   i32 = 0;
    var w:         i32 = 1;
    while w <= table_log {
        let count = rank_val[w] as i32;
        let rep_len: i32 = (1 as i32) << ((w - 1) as u32);
        let nb_bits = (table_log + 1 - w) as u8;

        for i in count {
            guard sym_pos >= 0 && sym_pos < sorted_symbols.len else { return; }
            let sym = sorted_symbols[sym_pos];
            sym_pos++;
            replicate_huf_symbol(out_table, entry_idx, sym, nb_bits, rep_len);
        }
        w++;
    }
}

// Decodes direct 4-bit Huffman weights and advances offset.
//
// Example:
//   src = [0x12, 0x34], offset = 0, header_byte = 131
//   returns: num_symbols = 4, ok = true, offset = 2
fn read_direct_huf_weights(
    src:         const u8[:],
    offset:      i64&,
    header_byte: u8,
    weights:     u8[256]&,
) -> i32, bool {
    let p = offset;
    let num_symbols = (header_byte as i32) - 127;
    let num_bytes = (num_symbols + 1) / 2;
    let end_p = p + num_bytes;
    guard p >= 0 && num_bytes >= 0 && p <= end_p && end_p <= src.len else { return 0, false; }
    let seg = src[p..end_p];
    for k in seg.len {
        let b = seg[k];
        let n = k * 2;
        if n < 256 { weights[n] = (b >> 4) & 0x0F; }
        if n + 1 < num_symbols && n + 1 < 256 {
            weights[n + 1] = b & 0x0F;
        }
    }
    offset = end_p;
    return num_symbols, true;
}

fn step_huf_weight_state(
    weight_fse_table: const HufWeightTable&,
    state:            i64,
    weights:          u8[256]&,
    num_symbols:      i32&,
) -> HufWeightEntry, bool {
    let ns = num_symbols;
    guard state >= 0 && state < 128 && ns >= 0 && ns < 256 else {
        return HufWeightEntry {}, false;
    }
    let entry = weight_fse_table.entries[state];
    weights[ns] = entry.symbol;
    num_symbols = ns + 1;
    return entry, true;
}

// Decodes FSE compressed Huffman weights into the weights buffer.
//
// Example:
//   weights = [0; 256], num_symbols = 0
//   returns: true, num_symbols = 12
// Defense(zstd-huf-weight-cap): Stops FSE weight decoding at 255 symbols before setting
// tail_state so room remains for the implicit last weight without overflowing weights[256].
fn decode_fse_huf_weights(
    weight_fse_table: const HufWeightTable&,
    r:                ZstdBitReader&,
    weights:          u8[256]&,
    num_symbols:      i32&,
) -> bool {
    var state1 = zstd_read_bits(r, weight_fse_table.table_log) as i64;
    var state2 = zstd_read_bits(r, weight_fse_table.table_log) as i64;
    guard !r.underflow else { return false; }

    var tail_state: i64 = -1;
    while num_symbols < 255 {
        let e1, ok1 = step_huf_weight_state(weight_fse_table, state1, weights, num_symbols);
        guard ok1 else { return false; }
        if num_symbols >= 255 { break; }
        state1 = (e1.new_state as i64) + zstd_read_bits(r, e1.nb_bits);
        if r.underflow {
            tail_state = state2;
            break;
        }
        let tmp = state1;
        state1 = state2;
        state2 = tmp;
    }
    if tail_state >= 0 {
        let _, ok_f = step_huf_weight_state(weight_fse_table, tail_state, weights, num_symbols);
        guard ok_f else { return false; }
    }
    return r.bit_pos == 0;
}

// Reads FSE compressed Huffman weights header and decompresses weights.
// Leaves `offset` unchanged when returning `false`.
//
// Example:
//   src = [0x10, ...], offset = 0, header_byte = 16
//   returns: num_symbols = 25, ok = true, offset = 17
fn read_fse_huf_weights(
    src:         const u8[:],
    offset:      i64&,
    header_byte: u8,
    weights:     u8[256]&,
) -> i32, bool {
    let p = offset;
    let fse_size = header_byte as i64;
    let fse_end = p + fse_size;
    guard p >= 0 && fse_size > 0 && p <= fse_end && fse_end <= src.len else { return 0, false; }
    let fse_slice = src[p..fse_end];

    var fse_counts:  i16[256] = [0; 256];
    var fse_max_sym: i32      = 0;
    var fse_log:     i32      = 0;
    var fse_offset:  i64      = 0;
    guard fse_read_ncount(fse_slice, fse_offset, fse_counts[..], fse_max_sym, fse_log) else {
        return 0, false;
    }
    let fo = fse_offset;
    guard fse_max_sym <= 12 && fse_log <= 6 && fo >= 0 && fo < fse_slice.len else { return 0, false; }

    var weight_fse_table = HufWeightTable {};
    guard fse_build_weight_dtable(fse_counts[..], fse_max_sym, fse_log, weight_fse_table) else {
        return 0, false;
    }

    let bit_slice = fse_slice[fo..];
    var r = new_zstd_bit_reader(bit_slice);
    guard !r.underflow else { return 0, false; }

    var num_symbols: i32 = 0;
    guard decode_fse_huf_weights(weight_fse_table, r, weights, num_symbols) else {
        return 0, false;
    }
    offset += fse_size;
    return num_symbols, true;
}

// Reads a Huffman table header and weights from src and advances offset.
// Leaves `offset` unchanged when returning `false`.
//
// Example:
//   src = [0x85, 0x12, 0x34], offset = 0
//   returns: true, offset = 4
// Defense(zstd-huf-kraft): Requires weight_total > 0, table_log <= 11, and power-of-two remainder
// rest so malformed Huffman weight tables fail before building HufTable.
fn huf_read_table(src: const u8[:], offset: i64&, table: HufTable&) -> bool {
    let start = offset;
    guard start >= 0 && start < src.len else { return false; }
    let header_byte = src[start];
    var pos = start + 1;

    var weights:     u8[256] = [0; 256];
    var num_symbols: i32     = 0;
    var w_ok = false;
    if header_byte >= 128 {
        num_symbols, w_ok = read_direct_huf_weights(src, pos, header_byte, weights);
    } else {
        num_symbols, w_ok = read_fse_huf_weights(src, pos, header_byte, weights);
    }
    guard w_ok && num_symbols >= 0 && num_symbols < 256 else { return false; }

    var weight_total: u32 = 0;
    for i in num_symbols {
        let w = weights[i] as i32;
        guard w <= 11 else { return false; }
        if w > 0 {
            weight_total += (1 as u32) << ((w - 1) as u32);
        }
    }
    guard weight_total > 0 else { return false; }
    let table_log = zstd_high_bit(weight_total) + 1;
    guard table_log <= 11 else { return false; }
    let total: u32 = (1 as u32) << (table_log as u32);
    let rest:  u32 = total - weight_total;
    guard rest > 0 && (rest & (rest - 1)) == 0 else { return false; }
    let last_weight = (zstd_high_bit(rest) + 1) as u8;
    weights[num_symbols] = last_weight;
    num_symbols++;

    guard huf_build_dtable(weights[..num_symbols], num_symbols, 11, table) else { return false; }
    offset = pos;
    return true;
}

inline fn refill_huf_stream_container(
    src:  const u8[:],
    ptr:  i64&,
    bits: u32&,
    cont: u64&,
) {
    guard bits >= 8 && ptr > 0 else { return; }
    let avail = (bits >> 3) as i64;
    let s = min(ptr, avail);
    ptr -= s;
    bits -= (s * 8) as u32;
    if ptr >= 0 && ptr <= src.len - 8 {
        cont = goose_core::read_le_u64(src, ptr);
    }
}

// Initializes a backward Huffman bitstream reader from src.
//
// Example:
//   src = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x80]
//   returns: ok = true, ptr = 0, bits = 0, cont = 0x8007060504030201
inline fn init_huf_stream_reader(
    src:  const u8[:],
    ptr:  i64&,
    bits: u32&,
    cont: u64&,
) -> bool {
    guard src.len > 0 else { return false; }
    let last_b = src[src.len - 1];
    guard last_b != 0 else { return false; }
    let stop = (8 - zstd_high_bit(last_b)) as u32;
    var p = src.len - 8;
    var b = stop;
    if stop == 8 && p > 0 { p--; b = 0; }
    ptr = p;
    bits = b;
    cont = if p >= 0 && p <= src.len - 8 { goose_core::read_le_u64(src, p) } else { 0 };
    return true;
}

fn huf_decode_fast_4x(
    table:         const HufTable&,
    src:           const u8[:],
    dst:           u8[:],
    count:         i64,
    rshift:        u64,
    decoded:       i64&,
    ptr:           i64&,
    bits_consumed: u32&,
    bit_container: u64&,
) {
    while decoded + 4 <= count && ptr >= 8 {
        let b0 = (((bit_container << bits_consumed) >> rshift) as! i64) & 2047;
        let e0 = table.entries[b0];
        bits_consumed += e0.nb_bits;

        let b1 = (((bit_container << bits_consumed) >> rshift) as! i64) & 2047;
        let e1 = table.entries[b1];
        bits_consumed += e1.nb_bits;

        let b2 = (((bit_container << bits_consumed) >> rshift) as! i64) & 2047;
        let e2 = table.entries[b2];
        bits_consumed += e2.nb_bits;

        let b3 = (((bit_container << bits_consumed) >> rshift) as! i64) & 2047;
        let e3 = table.entries[b3];
        bits_consumed += e3.nb_bits;

        let s0 = e0.symbol as u32;
        let s1 = (e1.symbol as u32) << 8;
        let s2 = (e2.symbol as u32) << 16;
        let s3 = (e3.symbol as u32) << 24;
        let sym32: u32 = s0 | s1 | s2 | s3;
        goose_core::write_le_u32_at(dst, decoded, sym32);
        decoded += 4;

        ptr -= bits_consumed >> 3;
        bits_consumed &= 7;
        bit_container = goose_core::read_le_u64(src, ptr);
    }
}

fn huf_decode_stream_bits(
    r:      ZstdBitReader&,
    table:  const HufTable&,
    dst:    u8[:],
    d_init: i64,
    count:  i64,
) -> bool {
    let t_log = table.table_log;
    let mask = ((1 << t_log) - 1) & 2047;
    var d = d_init;
    guard d >= 0 && count <= dst.len else { return false; }
    while d < count && !r.underflow {
        let bits = zstd_peek_bits(r, t_log) & mask;
        let entry = table.entries[bits];
        dst[d] = entry.symbol;
        zstd_consume_bits(r, entry.nb_bits);
        d++;
    }
    return d == count && !r.underflow && r.bit_pos == 0;
}

fn huf_decode_stream_slice(r: ZstdBitReader&, table: const HufTable&, dst: u8[:]) -> bool {
    guard !r.underflow && r.src.len > 0 && table.is_defined && table.table_log > 0 else {
        return false;
    }
    var decoded: i64 = 0;
    let count = dst.len;
    let t_log_u32 = table.table_log as u32;
    let rshift = (64 - t_log_u32) as u64;

    if r.src.len >= 8 {
        var ptr:           i64 = 0;
        var bits_consumed: u32 = 0;
        var bit_container = 0 as u64;
        guard init_huf_stream_reader(r.src, ptr, bits_consumed, bit_container) else {
            return false;
        }

        huf_decode_fast_4x(
            table, r.src, dst, count, rshift,
            decoded, ptr, bits_consumed, bit_container,
        );
        var d = decoded;
        guard d >= 0 else { return false; }

        while d < count {
            refill_huf_stream_container(r.src, ptr, bits_consumed, bit_container);
            if bits_consumed + t_log_u32 > 64 {
                break;
            }
            let bits = (((bit_container << bits_consumed) >> rshift) as! i64) & 2047;
            let entry = table.entries[bits];
            dst[d] = entry.symbol;
            bits_consumed += entry.nb_bits;
            d++;
        }

        if d == count {
            return ptr == 0 && bits_consumed == 64;
        }

        let remaining_bits = ptr * 8 + (64 - (bits_consumed as i64));
        guard remaining_bits >= 0 else { return false; }
        r.bit_pos = remaining_bits;
        r.cache_offset = -1;
        return huf_decode_stream_bits(r, table, dst, d, count);
    }

    return huf_decode_stream_bits(r, table, dst, 0, count);
}

struct HufLane {
    src:  const u8[:] = "",
    dst:  u8[:]       = "",
    ptr:  i64         = 0,
    cont: u64         = 0,
    dec:  i64         = 0,
    bits: u32         = 0,
}

fn huf_decode_4lanes_pass(lanes: HufLane[4]&, rshift: u64, table: const HufTable&) -> bool {
    for k in 4 {
        let l .= lanes[k];
        let b = (((l.cont << l.bits) >> rshift) as! i64) & 2047;
        let e = table.entries[b];
        let dec = l.dec;
        guard dec >= 0 && dec < l.dst.len else { return false; }
        l.dst[dec] = e.symbol;
        l.dec = dec + 1;
        l.bits += e.nb_bits;
    }
    return true;
}

fn huf_decode_4streams_step(
    lanes:     HufLane[4]&,
    t_log_u32: u32,
    rshift:    u64,
    table:     const HufTable&,
) -> bool {
    for k in 4 {
        let l .= lanes[k];
        refill_huf_stream_container(l.src, l.ptr, l.bits, l.cont);
        if l.bits + t_log_u32 > 64 {
            return false;
        }
    }
    guard huf_decode_4lanes_pass(lanes, rshift, table) else { return false; }
    var can_second = true;
    for k in 4 {
        let l .= lanes[k];
        if l.dec >= l.dst.len || l.bits + t_log_u32 > 64 {
            can_second = false;
        }
    }
    if can_second {
        guard huf_decode_4lanes_pass(lanes, rshift, table) else { return false; }
    }
    return true;
}

fn huf_decode_stream_tail(
    src:   const u8[:],
    ptr:   i64,
    bits:  u32,
    t_log: i32,
    table: const HufTable&,
    dst:   u8[:],
    dec:   i64&,
    cnt:   i64,
) -> bool {
    var d = dec;
    guard d >= 0 && cnt <= dst.len else { return false; }
    if d == cnt {
        return ptr == 0 && bits == 64;
    }
    var r = new_zstd_bit_reader(src);
    guard !r.underflow else { return false; }
    let rem = ptr * 8 + (64 - (bits as i64));
    guard rem >= 0 else { return false; }
    r.bit_pos = rem;
    let mask = ((1 << t_log) - 1) & 2047;
    while d < cnt && !r.underflow {
        let bits_val = zstd_peek_bits(r, t_log) & mask;
        let entry = table.entries[bits_val];
        dst[d] = entry.symbol;
        zstd_consume_bits(r, entry.nb_bits);
        d++;
    }
    dec = d;
    return d == cnt && !r.underflow && r.bit_pos == 0;
}

fn huf_decode_4streams(
    src1:  const u8[:], src2: const u8[:], src3: const u8[:], src4: const u8[:],
    dst1:  u8[:], dst2: u8[:], dst3: u8[:], dst4: u8[:],
    table: const HufTable&,
) -> bool {
    let t_log = table.table_log;
    let t_log_u32 = t_log as u32;
    let rshift = (64 - t_log_u32) as u64;

    var lanes: HufLane[4] = [
        HufLane { src: src1, dst: dst1, .. },
        HufLane { src: src2, dst: dst2, .. },
        HufLane { src: src3, dst: dst3, .. },
        HufLane { src: src4, dst: dst4, .. },
    ];

    if src1.len < 8 || src2.len < 8 || src3.len < 8 || src4.len < 8 || t_log == 0 {
        for k in 4 {
            var r = new_zstd_bit_reader(lanes[k].src);
            guard huf_decode_stream_slice(r, table, lanes[k].dst) else { return false; }
        }
        return true;
    }

    for k in 4 {
        let l .= lanes[k];
        guard init_huf_stream_reader(l.src, l.ptr, l.bits, l.cont) else { return false; }
    }

    let d0_len = lanes[0].dst.len;
    let d1_len = lanes[1].dst.len;
    let d2_len = lanes[2].dst.len;
    let d3_len = lanes[3].dst.len;
    while lanes[0].dec < d0_len
        && lanes[1].dec < d1_len
        && lanes[2].dec < d2_len
        && lanes[3].dec < d3_len {
        guard huf_decode_4streams_step(lanes, t_log_u32, rshift, table) else { break; }
    }

    for k in 4 {
        let l .= lanes[k];
        guard huf_decode_stream_tail(l.src, l.ptr, l.bits, t_log, table, l.dst, l.dec, l.dst.len) else {
            return false;
        }
    }
    return true;
}

// ---- literals section decoder (rfc 8878 section 3.1.1.3.1) ----------------

struct DecodedLiterals {
    ok:    bool        = false,
    slice: const u8[:] = "",
}

// Parses raw or RLE literals header bytes and advances offset.
//
// Example:
//   src = [0x00, 0x05], offset = 0, block_end = 2, header_byte = 0, size_format = 0
//   returns: true, regenerated_size = 0, offset = 1
fn parse_raw_rle_literals_header(
    src:              const u8[:],
    offset:           i64&,
    block_end:        i64,
    header_byte:      u8,
    size_format:      i32,
    regenerated_size: i64&,
) -> bool {
    let p = offset;
    guard p >= 0 && block_end <= src.len else { return false; }
    var lh_size: i64 = 1;
    if size_format == 0 || size_format == 2 {
        regenerated_size = header_byte >> 3;
    } else if size_format == 1 {
        lh_size = 2;
        guard p + 2 <= block_end else { return false; }
        regenerated_size = goose_core::read_le_u16(src, p) >> 4;
    } else {
        lh_size = 3;
        guard p + 3 <= block_end else { return false; }
        regenerated_size = goose_core::read_le_u24(src, p) >> 4;
    }
    offset = p + lh_size;
    return true;
}

// Parses compressed literals header bytes and advances offset.
//
// Example:
//   src = [0x14, 0x00, 0x00], offset = 0, block_end = 3, size_format = 0
//   returns: true, single_stream = true, regenerated_size = 1, compressed_size = 0, offset = 3
fn parse_compressed_literals_header(
    src:              const u8[:],
    offset:           i64&,
    block_end:        i64,
    size_format:      i32,
    single_stream:    bool&,
    regenerated_size: i64&,
    compressed_size:  i64&,
) -> bool {
    let p = offset;
    guard p >= 0 && block_end <= src.len else { return false; }
    single_stream = size_format == 0;
    var lh_size: i64 = 3;
    if size_format <= 1 {
        guard p + 3 <= block_end else { return false; }
        let val = goose_core::read_le_u24(src, p);
        regenerated_size = (val >> 4) & 0x3FF;
        compressed_size = (val >> 14) & 0x3FF;
    } else if size_format == 2 {
        lh_size = 4;
        guard p + 4 <= block_end else { return false; }
        let val = goose_core::read_le_u32(src, p);
        regenerated_size = (val >> 4) & 0x3FFF;
        compressed_size = (val >> 18) & 0x3FFF;
    } else {
        lh_size = 5;
        let b4_idx = p + 4;
        guard p + 5 <= block_end && b4_idx >= 0 && b4_idx < src.len else { return false; }
        let val = goose_core::read_le_u32(src, p);
        let b4 = src[b4_idx] as u32;
        regenerated_size = (val >> 4) & 0x3FFFF;
        compressed_size = ((val >> 22) & 0x3FF) | (b4 << 10);
    }
    let min_c: i64 = if single_stream { 1 } else { 10 };
    let min_r: i64 = if single_stream { 0 } else { 6 };
    guard compressed_size >= min_c && regenerated_size >= min_r else { return false; }
    offset = p + lh_size;
    return true;
}

// Decodes 4 Huffman streams into lit_buf and advances offset.
//
// Example:
//   src = [0x01, 0x00, ...], offset = 0, c_end = 10, regenerated_size = 8
//   returns: true
fn decode_huf_4streams_literals(
    src:              const u8[:],
    offset:           i64&,
    c_end:            i64,
    regenerated_size: i64,
    lit_buf:          u8[>..]&,
    huf_table:        const HufTable&,
) -> bool {
    guard offset + 6 <= c_end else { return false; }
    let s1 = goose_core::read_le_u16(src, offset) as i64;
    let s2 = goose_core::read_le_u16(src, offset + 2) as i64;
    let s3 = goose_core::read_le_u16(src, offset + 4) as i64;
    offset += 6;

    let total_streams = c_end - offset;
    let s4 = total_streams - s1 - s2 - s3;
    guard s1 >= 1 && s2 >= 1 && s3 >= 1 && s4 >= 1 else { return false; }

    // RFC 8878 Section 4.2.2: 4-Streams Format - first 3 streams each decode (regenerated_size + 3) / 4 bytes.
    let c1 = (regenerated_size + 3) / 4;
    let c2 = c1 * 2;
    let c3 = c1 * 3;

    let o1 = offset;
    let o2 = o1 + s1;
    let o3 = o2 + s2;
    let o4 = o3 + s3;
    let o5 = o4 + s4;

    guard c1 >= 0 && c2 >= c1 && c3 >= c2 && regenerated_size >= c3 else { return false; }
    guard regenerated_size <= lit_buf.len else { return false; }
    guard o1 >= 0 && o2 >= o1 && o3 >= o2 && o4 >= o3 && o5 >= o4 && o5 <= src.len else {
        return false;
    }

    let dst1 = lit_buf[0..c1];
    let dst2 = lit_buf[c1..c2];
    let dst3 = lit_buf[c2..c3];
    let dst4 = lit_buf[c3..regenerated_size];

    let src1 = src[o1..o2];
    let src2 = src[o2..o3];
    let src3 = src[o3..o4];
    let src4 = src[o4..o5];

    return huf_decode_4streams(src1, src2, src3, src4, dst1, dst2, dst3, dst4, huf_table);
}

// Decodes raw (type 0) or RLE (type 1) literals from src into lit_buf and advances offset.
// Leaves `offset` unchanged when returning `ok: false`.
//
// Example:
//   src = [0x00, 0x05, ...], offset = 0, block_end = 7, lit_type = 0
//   returns: DecodedLiterals { ok: true }, offset = 7
fn decode_raw_or_rle_literals(
    src:            const u8[:],
    offset:         i64&,
    block_end:      i64,
    header_byte:    u8,
    lit_type:       i32,
    size_format:    i32,
    lit_buf:        u8[>..]&,
    block_max_size: i64,
) -> DecodedLiterals {
    var p = offset;
    var regenerated_size: i64 = 0;
    guard parse_raw_rle_literals_header(src, p, block_end, header_byte, size_format, regenerated_size) else {
        return DecodedLiterals { ok: false };
    }
    guard regenerated_size >= 0 && regenerated_size <= block_max_size else {
        return DecodedLiterals { ok: false };
    }
    let p0 = p;
    if lit_type == 0 {
        let end_p = p0 + regenerated_size;
        guard p0 >= 0 && p0 <= end_p && end_p <= block_end && end_p <= src.len else {
            return DecodedLiterals { ok: false };
        }
        offset = end_p;
        return DecodedLiterals { ok: true, slice: src[p0..end_p] };
    }
    guard p0 >= 0 && p0 < block_end && p0 < src.len else { return DecodedLiterals { ok: false }; }
    let b = src[p0];
    offset = p0 + 1;
    lit_buf.clear();
    lit_buf.resize(regenerated_size, b);
    return DecodedLiterals { ok: true, slice: lit_buf[..] };
}

// Decodes single-stream or 4-stream Huffman literal bytes into `lit_buf`.
//
// Example:
//   src = [0x01, ...], offset = 0, c_end = 10, regenerated_size = 5
//   returns: true
fn decode_huf_literals_payload(
    src:              const u8[:],
    offset:           i64,
    c_end:            i64,
    single_stream:    bool,
    regenerated_size: i64,
    lit_buf:          u8[>..]&,
    ht:               const HufTable&,
) -> bool {
    if lit_buf.len < regenerated_size { lit_buf.resize(regenerated_size, 0); }
    guard regenerated_size >= 0 && regenerated_size <= lit_buf.len
        && offset >= 0 && offset <= c_end && c_end <= src.len else {
        return false;
    }
    if single_stream {
        var r = new_zstd_bit_reader(src[offset..c_end]);
        return huf_decode_stream_slice(r, ht, lit_buf[0..regenerated_size]);
    }
    return decode_huf_4streams_literals(src, offset, c_end, regenerated_size, lit_buf, ht);
}

// Decodes Huffman-compressed Zstd literals (types 2 and 3) into `lit_buf` and advances `offset`.
//
// Example:
//   src = [0x22, ...], offset = 0, block_end = 10, lit_type = 2, size_format = 0
//   returns: DecodedLiterals { ok: true }, offset = 10
fn decode_compressed_literals(
    src:            const u8[:],
    offset:         i64&,
    block_end:      i64,
    lit_type:       i32,
    size_format:    i32,
    lit_buf:        u8[>..]&,
    state:          ZstdEntropyState&,
    block_max_size: i64,
) -> DecodedLiterals {
    if lit_type == 3 {
        guard state.huf_loaded && state.huf_tabs.len > 0 && state.huf_tabs[0].is_defined else {
            return DecodedLiterals { ok: false };
        }
    }
    var single_stream = false;
    var regenerated_size: i64 = 0;
    var compressed_size:  i64 = 0;
    guard parse_compressed_literals_header(
        src, offset, block_end, size_format,
        single_stream, regenerated_size, compressed_size,
    ) else {
        return DecodedLiterals { ok: false };
    }
    let cur_off0 = offset;
    let c_end = cur_off0 + compressed_size;
    guard regenerated_size >= 0 && regenerated_size <= block_max_size && compressed_size > 0
        && cur_off0 >= 0 && cur_off0 <= c_end && c_end <= block_end && c_end <= src.len else {
        return DecodedLiterals { ok: false };
    }
    if state.huf_tabs.len == 0 { state.huf_tabs.push(HufTable {}); }
    guard state.huf_tabs.len > 0 else { return DecodedLiterals { ok: false }; }
    let ht .= state.huf_tabs[0];
    if lit_type == 2 {
        guard huf_read_table(src[..c_end], offset, ht) && offset < c_end else {
            return DecodedLiterals { ok: false };
        }
        state.huf_loaded = true;
    }
    guard decode_huf_literals_payload(
        src, offset, c_end, single_stream, regenerated_size, lit_buf, ht,
    ) else {
        return DecodedLiterals { ok: false };
    }
    offset = c_end;
    guard regenerated_size >= 0 && regenerated_size <= lit_buf.len else {
        return DecodedLiterals { ok: false };
    }
    return DecodedLiterals { ok: true, slice: lit_buf[0..regenerated_size] };
}

// Decodes a Zstd literals section from src into lit_buf and advances offset.
// Leaves `offset` unchanged when returning `ok: false`.
//
// Example:
//   src = [0x00, 0x05, 0x68, 0x65, 0x6C, 0x6C, 0x6F], offset = 0, block_end = 7
//   returns: DecodedLiterals { ok: true, slice: "hello" }, offset = 7
fn decode_literals(
    src:            const u8[:],
    offset:         i64&,
    block_end:      i64,
    lit_buf:        u8[>..]&,
    state:          ZstdEntropyState&,
    block_max_size: i64 = ZSTD_BLOCKSIZE_MAX,
) -> DecodedLiterals {
    let start = offset;
    guard start >= 0 && start < block_end && block_end <= src.len else {
        return DecodedLiterals { ok: false };
    }
    let saved_offset = start;
    var committed = false;
    defer if !committed { offset = saved_offset; };

    let header_byte = src[start];
    let lit_type = (header_byte & 3) as i32;
    let size_format = ((header_byte >> 2) & 3) as i32;

    let res = if lit_type == 0 || lit_type == 1 {
        decode_raw_or_rle_literals(
            src, offset, block_end, header_byte, lit_type, size_format, lit_buf, block_max_size,
        )
    } else {
        decode_compressed_literals(
            src, offset, block_end, lit_type, size_format, lit_buf, state, block_max_size,
        )
    };
    committed = res.ok;
    return res;
}

// ---- sequences decoder & execution (rfc 8878 section 3.1.1.3.2) ------------

inline fn compute_repeat_offset(
    offset_val: u32,
    lit_len:    u32,
    rep0:       u32&,
    rep1:       u32&,
    rep2:       u32&,
) -> u32 {
    if offset_val > 3 {
        let off = offset_val - 3;
        rep2 = rep1;
        rep1 = rep0;
        rep0 = off;
        return off;
    }
    if offset_val == 1 && lit_len > 0 {
        return rep0;
    }
    let idx = if lit_len == 0 { offset_val + 1 } else { offset_val };
    var off: u32 = 0;
    if idx == 2 {
        off = rep1;
        rep1 = rep0;
    } else if idx == 3 {
        off = rep2;
        rep2 = rep1;
        rep1 = rep0;
    } else {
        guard rep0 > 1 else { return 0; }
        off = rep0 - 1;
        rep2 = rep1;
        rep1 = rep0;
    }
    rep0 = off;
    return off;
}

inline fn apply_sequence_literals<B>(
    lit_buf: const u8[:],
    lit_ptr: i64&,
    lit_len: u32,
    out_buf: B&,
) -> CompressError {
    guard lit_len > 0 else { return CompressError.None; }
    let lp = lit_ptr;
    let next_lit = lp + (lit_len as i64);
    guard lp >= 0 && lp < next_lit && next_lit <= lit_buf.len && lp < lit_buf.len else {
        return CompressError.CorruptedBitstream;
    }
    if lit_len == 1 {
        guard out_buf.try_push(lit_buf[lp]) else {
            return CompressError.OutputBufferOverflow;
        }
    } else {
        guard out_buf.try_append(lit_buf[lp..next_lit]) else {
            return CompressError.OutputBufferOverflow;
        }
    }
    lit_ptr = next_lit;
    return CompressError.None;
}

inline fn copy_in_frame_match<B>(
    off:             i64,
    m_len:           i64,
    out_buf:         B&,
    frame_start_out: i64,
) -> CompressError {
    let out_len = out_buf.len;
    let src_idx = out_len - off;
    guard src_idx >= 0 && off > 0 && m_len >= 0 && src_idx < out_len && off <= out_len - frame_start_out else {
        return CompressError.DistanceOutOfBounds;
    }
    if off >= m_len {
        let src_end = src_idx + m_len;
        guard src_end >= src_idx && src_end <= out_len else { return CompressError.OutputBufferOverflow; }
        guard out_buf.try_append(out_buf[src_idx..src_end]) else {
            return CompressError.OutputBufferOverflow;
        }
        return CompressError.None;
    }
    if off == 1 {
        guard comp_try_fill(out_buf, m_len, out_buf[src_idx]) else {
            return CompressError.OutputBufferOverflow;
        }
        return CompressError.None;
    }
    var curr: i64 = 0;
    while curr >= 0 && curr < m_len {
        let cur_len = out_buf.len;
        let step = min(curr + off, m_len - curr);
        let src_end = src_idx + step;
        guard step >= 0 && src_idx <= src_end && src_end <= cur_len else {
            return CompressError.OutputBufferOverflow;
        }
        guard out_buf.try_append(out_buf[src_idx..src_end]) else {
            return CompressError.OutputBufferOverflow;
        }
        curr += step;
    }
    return CompressError.None;
}

inline fn apply_sequence_match<B>(
    offset:          u32,
    match_len:       u32,
    out_buf:         B&,
    frame_start_out: i64,
    window_size:     i64,
    dict_content:    const u8[:] = "",
) -> CompressError {
    guard match_len > 0 else { return CompressError.None; }
    let off = offset as i64;
    let m_len = match_len as i64;
    let out_len = out_buf.len;
    let current_decoded = out_len - frame_start_out;
    guard off > 0 else { return CompressError.DistanceOutOfBounds; }

    if off <= current_decoded {
        guard window_size <= 0 || off <= window_size else { return CompressError.DistanceOutOfBounds; }
        return copy_in_frame_match(off, m_len, out_buf, frame_start_out);
    }

    guard dict_content.len > 0 && (window_size <= 0 || current_decoded <= window_size) else {
        return CompressError.DistanceOutOfBounds;
    }
    let dict_back = off - current_decoded;
    guard dict_back <= dict_content.len else { return CompressError.DistanceOutOfBounds; }
    let dict_start = dict_content.len - dict_back;
    let dict_end = dict_start + min(m_len, dict_back);
    guard dict_start >= 0 && dict_end >= dict_start && dict_end <= dict_content.len else {
        return CompressError.DistanceOutOfBounds;
    }
    guard out_buf.try_append(dict_content[dict_start..dict_end]) else {
        return CompressError.OutputBufferOverflow;
    }
    let rem_len = m_len - (dict_end - dict_start);
    if rem_len > 0 {
        return copy_in_frame_match(off, rem_len, out_buf, frame_start_out);
    }
    return CompressError.None;
}

inline fn execute_single_sequence<B>(
    lit_len:          u32,
    match_len:        u32,
    offset_val:       u32,
    lit_buf:          const u8[:],
    lit_ptr:          i64&,
    out_buf:          B&,
    rep0:             u32&,
    rep1:             u32&,
    rep2:             u32&,
    max_output_bytes: i64,
    initial_out_len:  i64,
    frame_start_out:  i64,
    window_size:      i64,
    dict_content:     const u8[:] = "",
    block_out_limit:  i64         = -1,
) -> CompressError {
    let offset = compute_repeat_offset(offset_val, lit_len, rep0, rep1, rep2);
    guard offset != 0 else { return CompressError.CorruptedBitstream; }

    let step_len = goose_core::add_sat_i64(lit_len as i64, match_len as i64);
    if max_output_bytes >= 0 {
        let cur_out = goose_core::sub_sat_i64(out_buf.len, initial_out_len);
        guard goose_core::add_sat_i64(cur_out, step_len) <= max_output_bytes else {
            return CompressError.OutputBufferOverflow;
        }
    }
    if block_out_limit >= 0 {
        guard goose_core::add_sat_i64(out_buf.len, step_len) <= block_out_limit else {
            return CompressError.CorruptedBitstream;
        }
    }

    let lit_err = apply_sequence_literals(lit_buf, lit_ptr, lit_len, out_buf);
    guard lit_err == CompressError.None else { return lit_err; }

    return apply_sequence_match(offset, match_len, out_buf, frame_start_out, window_size, dict_content);
}

inline fn read_fast_extra_bits(
    seq_bitstream: const u8[:],
    ptr:           i64&,
    bit_container: u64&,
    bits_consumed: u32&,
    eb:            u32,
    out_val:       u32&,
) -> bool {
    guard eb > 0 else {
        out_val = 0;
        return true;
    }
    if bits_consumed + eb > 64 {
        refill_huf_stream_container(seq_bitstream, ptr, bits_consumed, bit_container);
        guard bits_consumed + eb <= 64 else { return false; }
    }
    out_val = zstd_extract_bits(bit_container, bits_consumed, eb);
    bits_consumed += eb;
    return true;
}

// Decodes fast sequence parameters from bit container.
//
// Example:
//   seq_bitstream = [0x12, 0x34], ptr = 0, bit_container = 0x1234, bits_consumed = 0
//   returns: lit_len = 0, match_len = 3, offset_val = 1, ok = true
fn decode_fast_seq_params(
    seq_bitstream: const u8[:],
    ptr:           i64&,
    bit_container: u64&,
    bits_consumed: u32&,
    ll_entry:      FseEntry,
    ml_entry:      FseEntry,
    of_entry:      FseEntry,
) -> u32, u32, u32, bool {
    let of_eb = of_entry.extra_bits as u32;
    let ml_eb = ml_entry.extra_bits as u32;
    let ll_eb = ll_entry.extra_bits as u32;
    if bits_consumed + of_eb + ml_eb + ll_eb > 64 {
        refill_huf_stream_container(seq_bitstream, ptr, bits_consumed, bit_container);
    }

    var of_extra: u32 = 0;
    var ml_extra: u32 = 0;
    var ll_extra: u32 = 0;
    guard read_fast_extra_bits(seq_bitstream, ptr, bit_container, bits_consumed, of_eb, of_extra)
        && read_fast_extra_bits(seq_bitstream, ptr, bit_container, bits_consumed, ml_eb, ml_extra)
        && read_fast_extra_bits(seq_bitstream, ptr, bit_container, bits_consumed, ll_eb, ll_extra) else {
        return 0, 0, 0, false;
    }

    let lit_len = goose_core::add_sat_u32(ll_entry.base_val, ll_extra);
    let match_len = goose_core::add_sat_u32(ml_entry.base_val, ml_extra);
    let offset_val = goose_core::add_sat_u32(of_entry.base_val, of_extra);
    return lit_len, match_len, offset_val, true;
}

fn update_fast_fse_states(
    seq_bitstream: const u8[:],
    ptr:           i64&,
    bit_container: u64&,
    bits_consumed: u32&,
    ll_entry:      FseEntry,
    ml_entry:      FseEntry,
    of_entry:      FseEntry,
    state_ll:      i64&,
    state_ml:      i64&,
    state_of:      i64&,
) -> bool {
    let ll_nb = ll_entry.nb_bits as u32;
    let ml_nb = ml_entry.nb_bits as u32;
    let of_nb = of_entry.nb_bits as u32;
    refill_huf_stream_container(seq_bitstream, ptr, bits_consumed, bit_container);
    guard bits_consumed + ll_nb + ml_nb + of_nb <= 64 else { return false; }

    let ll_bits = zstd_extract_bits(bit_container, bits_consumed, ll_nb);
    bits_consumed += ll_nb;
    state_ll = ll_entry.new_state + ll_bits;

    let ml_bits = zstd_extract_bits(bit_container, bits_consumed, ml_nb);
    bits_consumed += ml_nb;
    state_ml = ml_entry.new_state + ml_bits;

    let of_bits = zstd_extract_bits(bit_container, bits_consumed, of_nb);
    bits_consumed += of_nb;
    state_of = of_entry.new_state + of_bits;
    return true;
}

// Decodes slow sequence parameters using bit reader.
//
// Example:
//   r = bit_reader, of_entry = e1, ml_entry = e2, ll_entry = e3
//   returns: lit_len = 0, match_len = 3, offset_val = 1
fn decode_slow_seq_params(
    r:        ZstdBitReader&,
    of_entry: FseEntry,
    ml_entry: FseEntry,
    ll_entry: FseEntry,
) -> u32, u32, u32 {
    let of_eb = of_entry.extra_bits as u32;
    let ml_eb = ml_entry.extra_bits as u32;
    let ll_eb = ll_entry.extra_bits as u32;

    let of_extra = if of_eb > 0 { zstd_read_bits(r, of_eb as i32) } else { 0 };
    let ml_extra = if ml_eb > 0 { zstd_read_bits(r, ml_eb as i32) } else { 0 };
    let ll_extra = if ll_eb > 0 { zstd_read_bits(r, ll_eb as i32) } else { 0 };

    let lit_len = ll_entry.base_val + ll_extra;
    let match_len = ml_entry.base_val + ml_extra;
    let offset_val = of_entry.base_val + of_extra;
    return lit_len, match_len, offset_val;
}

fn update_slow_fse_states(
    r:        ZstdBitReader&,
    of_entry: FseEntry,
    ml_entry: FseEntry,
    ll_entry: FseEntry,
    state_ll: i64&,
    state_ml: i64&,
    state_of: i64&,
) {
    let ll_bits = if ll_entry.nb_bits > 0 { zstd_read_bits(r, ll_entry.nb_bits) } else { 0 };
    state_ll = (ll_entry.new_state as i64) + ll_bits;

    let ml_bits = if ml_entry.nb_bits > 0 { zstd_read_bits(r, ml_entry.nb_bits) } else { 0 };
    state_ml = (ml_entry.new_state as i64) + ml_bits;

    let of_bits = if of_entry.nb_bits > 0 { zstd_read_bits(r, of_entry.nb_bits) } else { 0 };
    state_of = (of_entry.new_state as i64) + of_bits;
}

// Parses number of sequences header from src and advances offset.
//
// Example:
//   src = [0x05], offset = 0, block_end = 1
//   returns: nb_seq = 5, ok = true, offset = 1
fn parse_number_of_sequences(
    src:       const u8[:],
    offset:    i64&,
    block_end: i64,
) -> i64, bool {
    let p = offset;
    guard p >= 0 && block_end <= src.len && p < block_end else { return 0, false; }
    let b0 = src[p];
    offset = p + 1;

    if b0 == 0 {
        return 0, true;
    }
    if b0 < 128 {
        return b0, true;
    }
    if b0 < 255 {
        guard p + 1 < block_end else { return 0, false; }
        let b1 = src[p + 1] as i64;
        offset = p + 2;
        return (((b0 as i64) - 128) << 8) + b1, true;
    }
    guard p + 3 <= block_end else { return 0, false; }
    let b1 = src[p + 1] as i64;
    let b2 = src[p + 2] as i64;
    offset = p + 3;
    return b1 + (b2 << 8) + 0x7F00, true;
}

struct SeqExecCtx {
    lit_buf:          const u8[:] = "",
    max_output_bytes: i64         = -1,
    initial_out_len:  i64         = 0,
    frame_start_out:  i64         = 0,
    window_size:      i64         = 0,
    dict_content:     const u8[:] = "",
    block_out_limit:  i64         = -1,
}

// Configures an FSE sequence table state (LL/OF/ML) for mode 0..3 (RFC 8878 §3.1.1.3.2.1.1).
// Leaves `offset` unchanged on error.
//
// Example:
//   src = [0x01], offset = 0, block_end = 1, mode = 1, table_type = 1
//   returns: true, offset = 1
fn build_sequence_table_state(
    src:         const u8[:],
    offset:      i64&,
    block_end:   i64,
    mode:        i32,
    table_type:  i32,
    max_allowed: u8,
    max_log:     i32,
    kind:        u8&,
    rle_entry:   FseEntry&,
    tabs:        FseTable[>..]&,
) -> bool {
    if mode == 0 {
        kind = ZSTD_TBL_DEFAULT;
        return true;
    }
    if mode == 1 {
        let p = offset;
        guard p >= 0 && p < block_end && p < src.len else { return false; }
        let sym = src[p];
        guard sym <= max_allowed else { return false; }
        offset = p + 1;
        let idx = sym as i64;
        rle_entry = if table_type == 1 {
            FseEntry { base_val: LL_BASE[idx], extra_bits: LL_EXTRA_BITS[idx], .. }
        } else if table_type == 2 {
            FseEntry { base_val: (1 as u32) << sym, extra_bits: sym, .. }
        } else {
            FseEntry { base_val: ML_BASE[idx], extra_bits: ML_EXTRA_BITS[idx], .. }
        };
        kind = ZSTD_TBL_RLE;
        return true;
    }
    if mode == 2 {
        guard block_end >= 0 && block_end <= src.len else { return false; }
        guard read_zstd_fse_slot(
            src[..block_end], offset, max_allowed, max_log, table_type, tabs,
        ) else {
            return false;
        }
        kind = ZSTD_TBL_CUSTOM;
        return true;
    }
    return kind != ZSTD_TBL_UNSET;
}

fn resolve_seq_table_view(
    kind:       u8,
    def_slices: const FseEntry[:],
    def_log:    i32,
    rle_slice:  const FseEntry[:],
    customs:    const FseTable[:],
) -> const FseEntry[:], i32, i64 {
    if kind == ZSTD_TBL_DEFAULT {
        return def_slices, def_log, ((1 as i64) << (def_log as u32)) - 1;
    }
    if kind == ZSTD_TBL_RLE {
        return rle_slice, 0, 0;
    }
    guard customs.len > 0 else { return def_slices, def_log, 0; }
    let c .= customs[0];
    return c.entries[..], c.table_log, ((1 as i64) << (c.table_log as u32)) - 1;
}

// Decodes fast sequence streams from backward bit container.
//
// Example:
//   seq_bitstream = [0, 0, 0, 0, 0, 0, 0, 0x80], nb_seq = 1
//   returns: CompressError.None
fn decode_fast_sequence_streams<B>(
    seq_bitstream: const u8[:],
    nb_seq:        i64,
    ll_entries:    const FseEntry[:],
    ll_mask:       i64,
    ml_entries:    const FseEntry[:],
    ml_mask:       i64,
    of_entries:    const FseEntry[:],
    of_mask:       i64,
    state_ll:      i64&,
    state_ml:      i64&,
    state_of:      i64&,
    ptr:           i64&,
    bit_container: u64&,
    bits_consumed: u32&,
    ctx:           const SeqExecCtx&,
    lit_ptr:       i64&,
    out_buf:       B&,
    rep0:          u32&,
    rep1:          u32&,
    rep2:          u32&,
) -> CompressError {
    guard ll_mask >= 0 && ml_mask >= 0 && of_mask >= 0
        && ll_mask < ll_entries.len && ml_mask < ml_entries.len && of_mask < of_entries.len else {
        return CompressError.CorruptedBitstream;
    }
    var of_entry = of_entries[state_of & of_mask];
    var ml_entry = ml_entries[state_ml & ml_mask];
    var ll_entry = ll_entries[state_ll & ll_mask];

    var seq_i: i64 = 0;
    while seq_i < nb_seq {
        let lit_val, mat_val, off_val, ok_p = decode_fast_seq_params(
            seq_bitstream, ptr, bit_container, bits_consumed,
            ll_entry, ml_entry, of_entry,
        );
        guard ok_p else { return CompressError.CorruptedBitstream; }
        if seq_i + 1 < nb_seq {
            guard update_fast_fse_states(
                seq_bitstream, ptr, bit_container, bits_consumed,
                ll_entry, ml_entry, of_entry,
                state_ll, state_ml, state_of,
            ) else {
                return CompressError.CorruptedBitstream;
            }
            of_entry = of_entries[state_of & of_mask];
            ml_entry = ml_entries[state_ml & ml_mask];
            ll_entry = ll_entries[state_ll & ll_mask];
        }
        let err = execute_single_sequence(
            lit_val, mat_val, off_val, ctx.lit_buf, lit_ptr, out_buf,
            rep0, rep1, rep2, ctx.max_output_bytes, ctx.initial_out_len,
            ctx.frame_start_out, ctx.window_size, ctx.dict_content, ctx.block_out_limit,
        );
        guard err == CompressError.None else { return err; }
        seq_i++;
    }

    refill_huf_stream_container(seq_bitstream, ptr, bits_consumed, bit_container);
    guard ptr == 0 && bits_consumed == 64 else { return CompressError.CorruptedBitstream; }
    return CompressError.None;
}

// Decodes sequence streams using fallback bit reader.
//
// Example:
//   r = bit_reader, nb_seq = 1, lit_ptr = 0
//   returns: CompressError.None
fn decode_slow_sequence_streams<B>(
    r:          ZstdBitReader&,
    nb_seq:     i64,
    ll_entries: const FseEntry[:],
    ll_mask:    i64,
    ml_entries: const FseEntry[:],
    ml_mask:    i64,
    of_entries: const FseEntry[:],
    of_mask:    i64,
    state_ll:   i64&,
    state_ml:   i64&,
    state_of:   i64&,
    ctx:        const SeqExecCtx&,
    lit_ptr:    i64&,
    out_buf:    B&,
    rep0:       u32&,
    rep1:       u32&,
    rep2:       u32&,
) -> CompressError {
    guard ll_mask >= 0 && ml_mask >= 0 && of_mask >= 0
        && ll_mask < ll_entries.len && ml_mask < ml_entries.len && of_mask < of_entries.len else {
        return CompressError.CorruptedBitstream;
    }
    var of_entry = of_entries[state_of & of_mask];
    var ml_entry = ml_entries[state_ml & ml_mask];
    var ll_entry = ll_entries[state_ll & ll_mask];

    var seq_i: i64 = 0;
    while seq_i < nb_seq {
        let lit_len, match_len, offset_val = decode_slow_seq_params(
            r, of_entry, ml_entry, ll_entry,
        );
        guard !r.underflow else { return CompressError.CorruptedBitstream; }

        if seq_i + 1 < nb_seq {
            update_slow_fse_states(r, of_entry, ml_entry, ll_entry, state_ll, state_ml, state_of);
            guard !r.underflow else { return CompressError.CorruptedBitstream; }
            of_entry = of_entries[state_of & of_mask];
            ml_entry = ml_entries[state_ml & ml_mask];
            ll_entry = ll_entries[state_ll & ll_mask];
        }

        let err = execute_single_sequence(
            lit_len, match_len, offset_val, ctx.lit_buf, lit_ptr, out_buf,
            rep0, rep1, rep2, ctx.max_output_bytes, ctx.initial_out_len,
            ctx.frame_start_out, ctx.window_size, ctx.dict_content, ctx.block_out_limit,
        );
        guard err == CompressError.None else { return err; }
        seq_i++;
    }

    guard !r.underflow && r.bit_pos == 0 else { return CompressError.CorruptedBitstream; }
    return CompressError.None;
}

fn append_trailing_literals<B>(
    lit_buf:          const u8[:],
    lit_ptr:          i64,
    out_buf:          B&,
    initial_out_len:  i64,
    max_output_bytes: i64,
    block_out_limit:  i64 = -1,
) -> CompressError {
    guard lit_ptr >= 0 && lit_ptr <= lit_buf.len else { return CompressError.None; }
    let rem_lit = lit_buf.len - lit_ptr;
    guard rem_lit > 0 else { return CompressError.None; }
    if max_output_bytes >= 0 {
        let total = goose_core::add_sat_i64(goose_core::sub_sat_i64(out_buf.len, initial_out_len), rem_lit);
        guard total <= max_output_bytes else { return CompressError.OutputBufferOverflow; }
    }
    if block_out_limit >= 0 {
        guard goose_core::add_sat_i64(out_buf.len, rem_lit) <= block_out_limit else {
            return CompressError.CorruptedBitstream;
        }
    }
    guard out_buf.try_append(lit_buf[lit_ptr..lit_buf.len]) else {
        return CompressError.OutputBufferOverflow;
    }
    return CompressError.None;
}

fn init_fast_seq_reader(
    seq_bitstream: const u8[:],
    ll_log:        i32,
    of_log:        i32,
    ml_log:        i32,
    ptr:           i64&,
    bit_container: u64&,
    bits_consumed: u32&,
    state_ll:      i64&,
    state_of:      i64&,
    state_ml:      i64&,
) -> bool {
    guard init_huf_stream_reader(seq_bitstream, ptr, bits_consumed, bit_container) else {
        return false;
    }
    refill_huf_stream_container(seq_bitstream, ptr, bits_consumed, bit_container);
    let ll_u = (ll_log & 15) as u32;
    let of_u = (of_log & 15) as u32;
    let ml_u = (ml_log & 15) as u32;
    guard bits_consumed + ll_u + of_u + ml_u <= 64 else { return false; }

    state_ll = zstd_extract_bits(bit_container, bits_consumed, ll_u);
    bits_consumed += ll_u;
    state_of = zstd_extract_bits(bit_container, bits_consumed, of_u);
    bits_consumed += of_u;
    state_ml = zstd_extract_bits(bit_container, bits_consumed, ml_u);
    bits_consumed += ml_u;
    return true;
}

fn run_seq_streams<B>(
    seq_bitstream: const u8[:],
    nb_seq:        i64,
    state:         const ZstdEntropyState&,
    ctx:           const SeqExecCtx&,
    lit_ptr:       i64&,
    out_buf:       B&,
    rep0:          u32&,
    rep1:          u32&,
    rep2:          u32&,
) -> CompressError {
    let ll_entries, ll_log, ll_mask = resolve_seq_table_view(
        state.ll_kind, DEFAULT_LL_ENTRIES[..], 6, state.rle_ll[..], state.ll_tabs[..],
    );
    let of_entries, of_log, of_mask = resolve_seq_table_view(
        state.of_kind, DEFAULT_OF_ENTRIES[..], 5, state.rle_of[..], state.of_tabs[..],
    );
    let ml_entries, ml_log, ml_mask = resolve_seq_table_view(
        state.ml_kind, DEFAULT_ML_ENTRIES[..], 6, state.rle_ml[..], state.ml_tabs[..],
    );

    if seq_bitstream.len >= 8 {
        var ptr: i64 = 0;
        var bit_container = 0 as u64;
        var bits_consumed: u32 = 0;
        var state_ll:      i64 = 0;
        var state_of:      i64 = 0;
        var state_ml:      i64 = 0;
        guard init_fast_seq_reader(
            seq_bitstream, ll_log, of_log, ml_log,
            ptr, bit_container, bits_consumed, state_ll, state_of, state_ml,
        ) else {
            return CompressError.CorruptedBitstream;
        }
        return decode_fast_sequence_streams(
            seq_bitstream, nb_seq,
            ll_entries, ll_mask, ml_entries, ml_mask, of_entries, of_mask,
            state_ll, state_ml, state_of, ptr, bit_container, bits_consumed,
            ctx, lit_ptr, out_buf, rep0, rep1, rep2,
        );
    }
    var r = new_zstd_bit_reader(seq_bitstream);
    guard !r.underflow else { return CompressError.CorruptedBitstream; }
    var state_ll = zstd_read_bits(r, ll_log) as i64;
    var state_of = zstd_read_bits(r, of_log) as i64;
    var state_ml = zstd_read_bits(r, ml_log) as i64;
    guard !r.underflow else { return CompressError.CorruptedBitstream; }
    return decode_slow_sequence_streams(
        r, nb_seq,
        ll_entries, ll_mask, ml_entries, ml_mask, of_entries, of_mask,
        state_ll, state_ml, state_of, ctx, lit_ptr, out_buf, rep0, rep1, rep2,
    );
}

// Decodes a Zstd sequences section and emits match and literal streams.
// Leaves `offset` unchanged when returning an error.
//
// Example:
//   src = [0x01, 0x00], offset = 0, block_end = 2
//   returns: CompressError.None, offset = 2
fn decode_sequences<B>(
    src:              const u8[:],
    offset:           i64&,
    block_end:        i64,
    lit_buf:          const u8[:],
    out_buf:          B&,
    state:            ZstdEntropyState&,
    max_output_bytes: i64,
    frame_start_out:  i64         = 0,
    window_size:      i64         = 0,
    initial_out_len:  i64         = 0,
    dict_content:     const u8[:] = "",
    block_out_limit:  i64         = -1,
) -> CompressError {
    // RFC 8878 Section 3.1.1.3.2: Sequences Section - every compressed block must start with Number_of_Sequences.
    guard offset < block_end else { return CompressError.CorruptedBitstream; }

    let saved_offset = offset;
    var committed = false;
    defer if !committed { offset = saved_offset; };

    // Defense(zstd-block-complete): Callers verify p + block_size <= src.len before entering
    // decode_sequences, so short Number_of_Sequences or missing Symbol_Compression_Modes is a
    // malformed block, not an incomplete stream frame (returning InputBufferTruncated stalls
    // zstream_decompress_zstd_step indefinitely).
    let nb_seq, ok_seq = parse_number_of_sequences(src, offset, block_end);
    guard ok_seq else { return CompressError.CorruptedBitstream; }

    if nb_seq == 0 {
        guard offset == block_end else { return CompressError.CorruptedBitstream; }
        let err0 = append_trailing_literals(
            lit_buf, 0, out_buf, initial_out_len, max_output_bytes, block_out_limit,
        );
        guard err0 == CompressError.None else { return err0; }
        committed = true;
        return CompressError.None;
    }

    let p = offset;
    guard p >= 0 && p < block_end && p < src.len else { return CompressError.CorruptedBitstream; }
    let comp_modes = src[p];
    // RFC 8878 Section 3.1.1.3.2.1: Symbol_Compression_Modes - reserved low 2 bits must be zero.
    guard (comp_modes & 3) == 0 else { return CompressError.CorruptedBitstream; }
    offset = p + 1;

    let ll_mode = ((comp_modes >> 6) & 3) as i32;
    let of_mode = ((comp_modes >> 4) & 3) as i32;
    let ml_mode = ((comp_modes >> 2) & 3) as i32;

    guard build_sequence_table_state(
        src, offset, block_end, ll_mode, 1, 35, 9, state.ll_kind, state.rle_ll[0], state.ll_tabs,
    ) && build_sequence_table_state(
        src, offset, block_end, of_mode, 2, 31, 8, state.of_kind, state.rle_of[0], state.of_tabs,
    ) && build_sequence_table_state(
        src, offset, block_end, ml_mode, 3, 52, 9, state.ml_kind, state.rle_ml[0], state.ml_tabs,
    ) else {
        return CompressError.CorruptedBitstream;
    }

    let seq_off = offset;
    guard seq_off >= 0 && seq_off < block_end && block_end <= src.len else {
        return CompressError.CorruptedBitstream;
    }
    let seq_bitstream = src[seq_off..block_end];
    let ctx = SeqExecCtx {
        lit_buf:          lit_buf,
        max_output_bytes: max_output_bytes,
        initial_out_len:  initial_out_len,
        frame_start_out:  frame_start_out,
        window_size:      window_size,
        dict_content:     dict_content,
        block_out_limit:  block_out_limit,
    };
    var lit_ptr: i64 = 0;
    var rep0 = state.rep[0];
    var rep1 = state.rep[1];
    var rep2 = state.rep[2];
    let err = run_seq_streams(
        seq_bitstream, nb_seq, state, ctx, lit_ptr, out_buf, rep0, rep1, rep2,
    );
    guard err == CompressError.None else { return err; }

    state.rep[0] = rep0;
    state.rep[1] = rep1;
    state.rep[2] = rep2;

    let trail_err = append_trailing_literals(
        lit_buf, lit_ptr, out_buf, initial_out_len, max_output_bytes, block_out_limit,
    );
    guard trail_err == CompressError.None else { return trail_err; }

    offset = block_end;
    committed = true;
    return CompressError.None;
}

// ---- frame decompressor (rfc 8878 section 3.1.1) ---------------------------

root struct ParsedZstdDict {
    is_formatted:   bool          = false,
    dict_id:        u32           = 0,
    content_offset: i64           = 0,
    rep:            u32[3]        = [1, 4, 8],
    huf_tabs:       HufTable[>..] = [],
    ll_tabs:        FseTable[>..] = [],
    ml_tabs:        FseTable[>..] = [],
    of_tabs:        FseTable[>..] = [],
}

fn reset_zstd_entropy_state(state: ZstdEntropyState&) {
    state.rep = [1, 4, 8];
    state.ll_kind = ZSTD_TBL_UNSET;
    state.of_kind = ZSTD_TBL_UNSET;
    state.ml_kind = ZSTD_TBL_UNSET;
    state.huf_loaded = false;
}

fn copy_dict_fse_slot(dst: FseTable[>..]&, src: const FseTable[:], kind: u8&) {
    if src.len > 0 && src[0].is_defined {
        if dst.len == 0 { dst.push(src[0]); } else { dst[0] = src[0]; }
        kind = ZSTD_TBL_CUSTOM;
    }
}

fn init_zstd_state_from_dict(state: ZstdEntropyState&, parsed_dict: const ParsedZstdDict&) {
    reset_zstd_entropy_state(state);
    if !parsed_dict.is_formatted { return; }
    state.rep = parsed_dict.rep;
    if parsed_dict.huf_tabs.len > 0 && parsed_dict.huf_tabs[0].is_defined {
        let ht = parsed_dict.huf_tabs[0];
        if state.huf_tabs.len == 0 { state.huf_tabs.push(ht); } else { state.huf_tabs[0] = ht; }
        state.huf_loaded = true;
    }
    copy_dict_fse_slot(state.ll_tabs, parsed_dict.ll_tabs[..], state.ll_kind);
    copy_dict_fse_slot(state.of_tabs, parsed_dict.of_tabs[..], state.of_kind);
    copy_dict_fse_slot(state.ml_tabs, parsed_dict.ml_tabs[..], state.ml_kind);
}

fn read_zstd_fse_slot(
    src:             const u8[:],
    pos:             i64&,
    max_allowed_sym: i32,
    max_allowed_log: i32,
    kind:            i32,
    out_tabs:        FseTable[>..]&,
) -> bool {
    var counts:    i16[256] = [0; 256];
    var max_sym:   i32      = 0;
    var table_log: i32      = 0;
    if out_tabs.len == 0 { out_tabs.push(FseTable {}); }
    guard out_tabs.len > 0 else { return false; }
    let tbl .= out_tabs[0];
    let saved = pos;
    guard fse_read_ncount(src, pos, counts[..], max_sym, table_log)
        && max_sym <= max_allowed_sym && table_log <= max_allowed_log
        && fse_build_dtable(counts[..], max_sym, table_log, tbl, kind) else {
        pos = saved;
        return false;
    }
    return true;
}

// Parses RFC 8878 Section 5 formatted dictionary entropy tables and repeat offsets.
//
// Example:
//   dict = [0x37, 0xA4, 0x30, 0xEC, 0x01, 0x00, 0x00, 0x00, ...], start_pos = 8
//   returns: true
fn parse_formatted_zstd_tables(dict: const u8[:], start_pos: i64, out_dict: ParsedZstdDict&) -> bool {
    var committed = false;
    defer if !committed {
        out_dict.huf_tabs.clear();
        out_dict.of_tabs.clear();
        out_dict.ml_tabs.clear();
        out_dict.ll_tabs.clear();
    };

    var pos = start_pos;
    if out_dict.huf_tabs.len == 0 { out_dict.huf_tabs.push(HufTable {}); }
    guard out_dict.huf_tabs.len > 0 else { return false; }
    guard huf_read_table(dict, pos, out_dict.huf_tabs[0]) else { return false; }

    guard read_zstd_fse_slot(dict, pos, 31, 8, 2, out_dict.of_tabs) &&
          read_zstd_fse_slot(dict, pos, 52, 9, 3, out_dict.ml_tabs) &&
          read_zstd_fse_slot(dict, pos, 35, 9, 1, out_dict.ll_tabs) else {
        return false;
    }

    let next_pos = goose_core::add_sat_i64(pos, 12);
    guard next_pos <= dict.len else { return false; }
    let r0 = goose_core::read_le_u32(dict, pos);
    let r1 = goose_core::read_le_u32(dict, goose_core::add_sat_i64(pos, 4));
    let r2 = goose_core::read_le_u32(dict, goose_core::add_sat_i64(pos, 8));
    let content_len = goose_core::sub_sat_i64(dict.len, next_pos);
    guard r0 > 0 && r1 > 0 && r2 > 0 else { return false; }
    guard r0 <= content_len && r1 <= content_len && r2 <= content_len else {
        return false;
    }

    out_dict.rep = [r0, r1, r2];
    out_dict.content_offset = next_pos;
    committed = true;
    return true;
}

// Parses a raw or formatted RFC 8878 Section 5 Zstandard dictionary.
//
// Example:
//   dict = "raw-dict-bytes"
//   returns: CompressError.None, out_dict.content_offset = 0
fn parse_zstd_dictionary(dict: const u8[:], out_dict: ParsedZstdDict&) -> CompressError {
    out_dict.is_formatted = false;
    out_dict.dict_id = 0;
    out_dict.content_offset = 0;
    out_dict.rep = [1, 4, 8];
    out_dict.huf_tabs.clear();
    out_dict.ll_tabs.clear();
    out_dict.ml_tabs.clear();
    out_dict.of_tabs.clear();
    if dict.len == 0 {
        return CompressError.None;
    }
    if dict.len < 4 || goose_core::read_le_u32(dict, 0) != ZSTD_MAGIC_DICTIONARY {
        return CompressError.None;
    }
    // RFC 8878 Section 5: Dictionary Format - Dictionary_ID must be non-zero after 4-byte magic.
    guard dict.len >= 8 else { return CompressError.InvalidHeader; }
    let dict_id = goose_core::read_le_u32(dict, 4);
    guard dict_id != 0 else { return CompressError.InvalidHeader; }

    guard parse_formatted_zstd_tables(dict, 8, out_dict) else {
        return CompressError.CorruptedBitstream;
    }
    out_dict.is_formatted = true;
    out_dict.dict_id = dict_id;
    return CompressError.None;
}

// Decodes a Zstandard `Window_Descriptor` byte into window size in bytes (RFC 8878 Section 3.1.1.1.2).
//
// Example:
//   wd = 0x00
//   returns: 1024
fn decode_zstd_window_descriptor(wd: u8) -> i64 {
    let exp = ((wd >> 3) as u64) + 10;
    let window_base = (1 as u64) << exp;
    return (window_base + ((window_base >> 3) * (wd & 7))) as i64;
}

// Parses the optional Zstd `Dictionary_ID` field (RFC 8878 Section 3.1.1.1.3).
// Leaves `pos` at the end of the field on `CompressError.None`.
//
// Example:
//   src = [0x01], pos = 0, dict_id_flag = 1
//   returns: CompressError.None, frame_dict_id = 1, pos = 1
fn parse_zstd_dict_id_field(
    src:           const u8[:],
    pos:           i64&,
    dict_id_flag:  u8,
    frame_dict_id: u32&,
) -> CompressError {
    frame_dict_id = 0;
    if dict_id_flag == 0 {
        return CompressError.None;
    }
    let p = pos;
    let sz: i64 = if dict_id_flag == 1 { 1 } else if dict_id_flag == 2 { 2 } else { 4 };
    guard p >= 0 && sz > 0 && p + sz <= src.len && p < src.len else {
        return CompressError.InputBufferTruncated;
    }
    if dict_id_flag == 1 {
        frame_dict_id = src[p];
    } else if dict_id_flag == 2 {
        frame_dict_id = goose_core::read_le_u16(src, p);
    } else {
        frame_dict_id = goose_core::read_le_u32(src, p);
    }
    pos = p + sz;
    return CompressError.None;
}

// Parses the optional Zstd `Frame_Content_Size` field (RFC 8878 Section 3.1.1.1.4).
// Leaves `pos` at the end of the field on `CompressError.None`.
//
// Example:
//   src = [0x05], pos = 0, fcs_flag = 0, single_segment = 1
//   returns: CompressError.None, frame_content_size = 5, pos = 1
fn parse_zstd_fcs_field(
    src:                const u8[:],
    pos:                i64&,
    fcs_flag:           u8,
    single_segment:     u8,
    frame_content_size: i64&,
) -> CompressError {
    frame_content_size = -1;
    if fcs_flag == 0 && single_segment == 0 {
        return CompressError.None;
    }
    let p = pos;
    let sz: i64 = if fcs_flag == 0 { 1 } else { 1 << fcs_flag };
    guard p >= 0 && sz > 0 && p + sz <= src.len && p < src.len else {
        return CompressError.InputBufferTruncated;
    }
    if fcs_flag == 0 {
        frame_content_size = src[p];
    } else if fcs_flag == 1 {
        frame_content_size = (goose_core::read_le_u16(src, p) as i64) + 256;
    } else if fcs_flag == 2 {
        frame_content_size = goose_core::read_le_u32(src, p);
    } else {
        let raw_fcs = goose_core::read_le_u64(src, p);
        guard raw_fcs <= 0x7FFFFFFFFFFFFFFF else { return CompressError.CorruptedBitstream; }
        frame_content_size = (raw_fcs & 0x7FFFFFFFFFFFFFFF) as i64;
    }
    pos = p + sz;
    return CompressError.None;
}

// Parses Zstandard frame header fields including `Dictionary_ID` from src at offset (RFC 8878 Section 3.1.1.1).
// Leaves `offset` unchanged when returning an error.
//
// Example:
//   src = [0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00], offset = 4
//   returns: CompressError.None, window_size = 0, frame_content_size = 0, content_checksum_flag = 0, frame_dict_id = 0
fn parse_zstd_frame_header_ex(
    src:                   const u8[:],
    offset:                i64&,
    window_size:           i64&,
    frame_content_size:    i64&,
    content_checksum_flag: u8&,
    frame_dict_id:         u32&,
    max_window_size:       i64 = ZSTD_MAX_WINDOW_SIZE,
) -> CompressError {
    let off = offset;
    guard off >= 0 && off < src.len else { return CompressError.InputBufferTruncated; }
    let fhd = src[off];
    var pos = off + 1;

    let fcs_flag = (fhd >> 6) & 3;
    let single_segment = (fhd >> 5) & 1;
    let reserved_bit = (fhd >> 3) & 1;
    content_checksum_flag = (fhd >> 2) & 1;
    let dict_id_flag = fhd & 3;
    guard reserved_bit == 0 else { return CompressError.InvalidHeader; }

    window_size = 0;
    if single_segment == 0 {
        guard pos >= 0 && pos < src.len else { return CompressError.InputBufferTruncated; }
        window_size = decode_zstd_window_descriptor(src[pos]);
        guard max_window_size < 0 || window_size <= max_window_size else {
            return CompressError.InvalidHeader;
        }
        pos += 1;
    }

    let dict_err = parse_zstd_dict_id_field(src, pos, dict_id_flag, frame_dict_id);
    guard dict_err == CompressError.None else { return dict_err; }

    let fcs_err = parse_zstd_fcs_field(src, pos, fcs_flag, single_segment, frame_content_size);
    guard fcs_err == CompressError.None else { return fcs_err; }
    if single_segment == 1 {
        window_size = frame_content_size;
        guard max_window_size < 0 || window_size <= max_window_size else {
            return CompressError.InvalidHeader;
        }
    }

    offset = pos;
    return CompressError.None;
}

// Parses Zstandard frame header fields from src at offset (RFC 8878 §3.1.1.1).
// Leaves `offset` unchanged when returning an error.
//
// Example:
//   src = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00], offset = 4
//   returns: CompressError.None, window_size = 1024, frame_content_size = -1, content_checksum_flag = 0
fn parse_zstd_frame_header(
    src:                   const u8[:],
    offset:                i64&,
    window_size:           i64&,
    frame_content_size:    i64&,
    content_checksum_flag: u8&,
    max_window_size:       i64 = ZSTD_MAX_WINDOW_SIZE,
) -> CompressError {
    var frame_dict_id: u32 = 0;
    return parse_zstd_frame_header_ex(
        src, offset, window_size, frame_content_size, content_checksum_flag,
        frame_dict_id, max_window_size,
    );
}

// Decompresses a ZSTD_BLOCK_TYPE_COMPRESSED block and advances `offset` to `block_end`.
//
// Example:
//   src = [0x00, 0x01, 0x00], offset = 0, block_end = 3
//   returns: CompressError.None
fn decompress_compressed_zstd_block<B>(
    src:              const u8[:],
    offset:           i64&,
    block_end:        i64,
    block_max_size:   i64,
    out_buf:          B&,
    lit_buf:          u8[>..]&,
    state:            ZstdEntropyState&,
    window_size:      i64,
    initial_out_len:  i64,
    frame_start_out:  i64,
    max_output_bytes: i64,
    dict_content:     const u8[:],
) -> CompressError {
    let block_out_start = out_buf.len;
    let block_out_limit = goose_core::add_sat_u64(block_out_start as u64, block_max_size as u64) as i64;
    let lits = decode_literals(src, offset, block_end, lit_buf, state, block_max_size);
    guard lits.ok else { return CompressError.CorruptedBitstream; }
    let seq_err = decode_sequences(
        src, offset, block_end, lits.slice, out_buf, state,
        max_output_bytes, frame_start_out, window_size,
        initial_out_len, dict_content, block_out_limit,
    );
    guard seq_err == CompressError.None else { return seq_err; }
    guard (out_buf.len - block_out_start) <= block_max_size else {
        return CompressError.CorruptedBitstream;
    }
    return CompressError.None;
}

// Decompresses a single Zstandard block and updates entropy state and output buffer (RFC 8878 §3.1.1.2).
// Leaves `offset` unchanged when returning an error.
//
// Example:
//   src = [0x01, 0x00, 0x00], offset = 0
//   returns: CompressError.None, last_block = true, offset = 3
fn decompress_zstd_block<B>(
    src:              const u8[:],
    offset:           i64&,
    last_block:       bool&,
    out_buf:          B&,
    lit_buf:          u8[>..]&,
    state:            ZstdEntropyState&,
    window_size:      i64,
    initial_out_len:  i64,
    frame_start_out:  i64,
    max_output_bytes: i64,
    dict_content:     const u8[:] = "",
) -> CompressError {
    let saved_offset = offset;
    var committed = false;
    defer if !committed { offset = saved_offset; };

    if offset + 3 > src.len { return CompressError.InputBufferTruncated; }
    let header_val = goose_core::read_le_u24(src, offset);
    offset += 3;
    last_block = (header_val & 1) != 0;
    let block_type = (header_val >> 1) & 3;
    let block_size = (header_val >> 3) as i64;
    if block_type == ZSTD_BLOCK_TYPE_RESERVED { return CompressError.InvalidBlockType; }

    var block_max_size: i64 = ZSTD_BLOCKSIZE_MAX;
    if window_size >= 0 && window_size < ZSTD_BLOCKSIZE_MAX { block_max_size = window_size; }
    if block_size > block_max_size { return CompressError.CorruptedBitstream; }
    let produced_so_far = goose_core::sub_sat_i64(out_buf.len, initial_out_len);
    let need = if block_type == ZSTD_BLOCK_TYPE_RLE { 1 } else { block_size };
    let p = offset;
    guard p >= 0 && block_size >= 0 && p + need <= src.len else {
        return CompressError.InputBufferTruncated;
    }
    if block_type <= ZSTD_BLOCK_TYPE_RLE && max_output_bytes >= 0 &&
       goose_core::add_sat_i64(produced_so_far, block_size) > max_output_bytes {
        return CompressError.OutputBufferOverflow;
    }

    if block_type == ZSTD_BLOCK_TYPE_RLE {
        guard p < src.len else { return CompressError.InputBufferTruncated; }
        let rle_byte = src[p];
        offset = p + 1;
        guard comp_try_fill(out_buf, block_size, rle_byte) else {
            return CompressError.OutputBufferOverflow;
        }
        committed = true;
        return CompressError.None;
    }

    let block_end = p + block_size;
    offset = p;
    if block_type == ZSTD_BLOCK_TYPE_RAW {
        guard p <= block_end && block_end <= src.len else {
            return CompressError.InputBufferTruncated;
        }
        guard out_buf.try_append(src[p..block_end]) else {
            return CompressError.OutputBufferOverflow;
        }
        offset = block_end;
        committed = true;
        return CompressError.None;
    }

    if block_type == ZSTD_BLOCK_TYPE_COMPRESSED {
        let err = decompress_compressed_zstd_block(
            src, offset, block_end, block_max_size, out_buf, lit_buf, state,
            window_size, initial_out_len, frame_start_out, max_output_bytes, dict_content,
        );
        guard err == CompressError.None else { return err; }
    }

    committed = true;
    return CompressError.None;
}

// Decompresses all consecutive blocks within a Zstandard frame (RFC 8878 §3.1.1.2).
//
// Example:
//   src = [0x01, 0x00, 0x00], offset = 0
//   returns: CompressError.None
fn zstd_decompress_frame_blocks<B>(
    src:                const u8[:],
    offset:             i64&,
    out_buf:            B&,
    lit_buf:            u8[>..]&,
    state:              ZstdEntropyState&,
    window_size:        i64,
    frame_content_size: i64,
    initial_out_len:    i64,
    max_output_bytes:   i64,
    dict_content:       const u8[:] = "",
) -> CompressError {
    let frame_start_out = out_buf.len;
    var last_block = false;

    while !last_block {
        let err = decompress_zstd_block(
            src,
            offset,
            last_block,
            out_buf,
            lit_buf,
            state,
            window_size,
            initial_out_len,
            frame_start_out,
            max_output_bytes,
            dict_content,
        );
        if err != CompressError.None {
            return err;
        }
    }

    if frame_content_size >= 0 && (out_buf.len - frame_start_out) != frame_content_size {
        return CompressError.SizeMismatch;
    }
    return CompressError.None;
}

// Skips an RFC 8878 §3.1.2 skippable frame body and advances `offset`.
//
// Example:
//   src = [0x02, 0x00, 0x00, 0x00, 0xAA, 0xBB], offset = 0
//   returns: CompressError.None, offset = 6
fn skip_zstd_skippable_frame(src: const u8[:], offset: i64&) -> CompressError {
    if offset + 4 > src.len { return CompressError.InputBufferTruncated; }
    let skip_len = goose_core::read_le_u32(src, offset) as i64;
    if skip_len < 0 || goose_core::add_sat_i64(offset + 4, skip_len) > src.len {
        return CompressError.InputBufferTruncated;
    }
    offset += 4 + skip_len;
    return CompressError.None;
}

// Decompresses a single Zstandard frame or skippable frame from src at offset (RFC 8878 §3.1.1).
//
// Example:
//   src = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00], offset = 0
//   returns: CompressError.None, offset = 6
fn decompress_single_zstd_frame<B>(
    src:               const u8[:],
    offset:            i64&,
    out_buf:           B&,
    lit_buf:           u8[>..]&,
    state:             ZstdEntropyState&,
    initial_out_len:   i64,
    max_output_bytes:  i64,
    dict_is_formatted: bool        = false,
    dict_id:           u32         = 0,
    dict_content:      const u8[:] = "",
    max_window_size:   i64         = ZSTD_MAX_WINDOW_SIZE,
) -> CompressError {
    if offset + 4 > src.len { return CompressError.InputBufferTruncated; }
    let magic = goose_core::read_le_u32(src, offset);
    offset += 4;

    if magic >= ZSTD_MAGIC_SKIPPABLE_START && magic <= ZSTD_MAGIC_SKIPPABLE_END {
        return skip_zstd_skippable_frame(src, offset);
    }
    if magic != ZSTD_MAGIC { return CompressError.InvalidHeader; }

    var window_size:           i64 = 0;
    var frame_content_size:    i64 = -1;
    var content_checksum_flag: u8  = 0;
    var frame_dict_id:         u32 = 0;
    let hdr_err = parse_zstd_frame_header_ex(
        src, offset, window_size, frame_content_size, content_checksum_flag,
        frame_dict_id, max_window_size,
    );
    if hdr_err != CompressError.None { return hdr_err; }

    if frame_dict_id != 0 {
        if !dict_is_formatted && dict_content.len == 0 {
            return CompressError.NeedDictionary;
        }
        if !dict_is_formatted || dict_id != frame_dict_id {
            return CompressError.DictionaryMismatch;
        }
    }

    let total_decoded = goose_core::sub_sat_i64(out_buf.len, initial_out_len);
    if frame_content_size >= 0 && max_output_bytes >= 0 &&
       goose_core::add_sat_i64(total_decoded, frame_content_size) > max_output_bytes {
        return CompressError.OutputBufferOverflow;
    }

    let frame_start_out = out_buf.len;
    lit_buf.clear();
    let blk_err = zstd_decompress_frame_blocks(
        src,
        offset,
        out_buf,
        lit_buf,
        state,
        window_size,
        frame_content_size,
        initial_out_len,
        max_output_bytes,
        dict_content,
    );
    if blk_err != CompressError.None { return blk_err; }

    if content_checksum_flag != 0 {
        if offset + 4 > src.len { return CompressError.InputBufferTruncated; }
        let expected_chk = goose_core::read_le_u32(src, offset);
        offset += 4;
        guard frame_start_out >= 0 && frame_start_out <= out_buf.len else {
            return CompressError.OutputBufferOverflow;
        }
        let decoded_slice = out_buf[frame_start_out..out_buf.len];
        let actual_chk = xxh64_digest_32(decoded_slice);
        if actual_chk != expected_chk { return CompressError.ChecksumMismatch; }
    }

    return CompressError.None;
}

fn prepare_zstd_dict_context(dict: const u8[:], parsed_dict: ParsedZstdDict&) -> const u8[:], CompressError {
    if dict.len == 0 {
        return "", CompressError.None;
    }
    let dict_err = parse_zstd_dictionary(dict, parsed_dict);
    if dict_err != CompressError.None {
        return "", dict_err;
    }
    let off = parsed_dict.content_offset;
    if off >= 0 && off < dict.len {
        return dict[off..], CompressError.None;
    }
    return "", CompressError.None;
}

fn zstd_decompress_frames_with_dict_core<B>(
    src:                    const u8[:],
    out_buf:                B&,
    max_output_bytes:       i64,
    dict:                   const u8[:],
    max_window_size:        i64,
    stop_on_truncated_tail: bool,
) -> i64, CompressError {
    var parsed_dict = ParsedZstdDict {};
    let dict_content, dict_err = prepare_zstd_dict_context(dict, parsed_dict);
    if dict_err != CompressError.None {
        return 0, dict_err;
    }

    let initial_out_len = out_buf.len;
    var offset:  i64     = 0;
    var lit_buf: u8[>..] = [];
    var state = ZstdEntropyState {};

    let src_len = src.len;
    while offset < src_len {
        if parsed_dict.is_formatted {
            init_zstd_state_from_dict(state, parsed_dict);
        } else if offset > 0 {
            reset_zstd_entropy_state(state);
        }
        let saved_offset = offset;
        let saved_out_len = out_buf.len;
        let err = decompress_single_zstd_frame(
            src,
            offset,
            out_buf,
            lit_buf,
            state,
            initial_out_len,
            max_output_bytes,
            parsed_dict.is_formatted,
            parsed_dict.dict_id,
            dict_content,
            max_window_size,
        );
        if stop_on_truncated_tail && err == CompressError.InputBufferTruncated {
            out_buf.resize(saved_out_len);
            if saved_offset > 0 { return saved_offset, CompressError.None; }
            return 0, CompressError.InputBufferTruncated;
        }
        if err != CompressError.None {
            out_buf.resize(initial_out_len);
            return saved_offset, err;
        }
    }
    return offset, CompressError.None;
}

// Defense(zstd-empty-input): Rejects 0-byte input with InputBufferTruncated instead of treating
// empty data as zero valid frames.
fn zstd_decompress_frames_core<B>(
    src:                    const u8[:],
    out_buf:                B&,
    max_output_bytes:       i64,
    dict:                   const u8[:],
    max_window_size:        i64,
    stop_on_truncated_tail: bool,
) -> i64, CompressError {
    guard src.len > 0 else { return 0, CompressError.InputBufferTruncated; }
    if dict.len > 0 {
        return zstd_decompress_frames_with_dict_core(
            src, out_buf, max_output_bytes, dict, max_window_size, stop_on_truncated_tail,
        );
    }

    let initial_out_len = out_buf.len;
    var offset:  i64     = 0;
    var lit_buf: u8[>..] = [];
    var state = ZstdEntropyState {};

    let src_len = src.len;
    while offset < src_len {
        if offset > 0 {
            reset_zstd_entropy_state(state);
        }
        let saved_offset = offset;
        let saved_out_len = out_buf.len;
        let err = decompress_single_zstd_frame(
            src,
            offset,
            out_buf,
            lit_buf,
            state,
            initial_out_len,
            max_output_bytes,
            false,
            0,
            "",
            max_window_size,
        );
        if stop_on_truncated_tail && err == CompressError.InputBufferTruncated {
            out_buf.resize(saved_out_len);
            if saved_offset > 0 { return saved_offset, CompressError.None; }
            return 0, CompressError.InputBufferTruncated;
        }
        if err != CompressError.None {
            out_buf.resize(initial_out_len);
            return saved_offset, err;
        }
    }
    return offset, CompressError.None;
}

// Internal frame decompressor (RFC 8878 section 3.1.1) with output limit and dictionary support.
fn zstd_decompress_with_limit_impl<B>(
    src:              const u8[:],
    out_buf:          B&,
    max_output_bytes: i64         = -1,
    dict:             const u8[:] = "",
    max_window_size:  i64         = ZSTD_MAX_WINDOW_SIZE,
) -> CompressError {
    let _, err = zstd_decompress_frames_core(
        src, out_buf, max_output_bytes, dict, max_window_size, false,
    );
    return err;
}

// Incrementally decompresses complete Zstandard frames from `src` and returns consumed bytes.
// Stops cleanly at frame boundaries if a trailing frame is still truncated, returning `CompressError.None`
// when at least one frame was consumed or `CompressError.InputBufferTruncated` when the first frame is incomplete.
fn zstd_decompress_frames_incremental<B>(
    src:              const u8[:],
    out_buf:          B&,
    max_output_bytes: i64         = -1,
    dict:             const u8[:] = "",
    max_window_size:  i64         = ZSTD_MAX_WINDOW_SIZE,
) -> i64, CompressError {
    return zstd_decompress_frames_core(
        src, out_buf, max_output_bytes, dict, max_window_size, true,
    );
}

// Decompresses RFC 8878 Zstandard frame with a raw or formatted prefix dictionary (RFC 8878 §5, RFC 9842 §6).
fn zstd_decompress_with_dict<B>(
    src:     const u8[:],
    dict:    const u8[:],
    out_buf: B&,
) -> bool, CompressError {
    let err = zstd_decompress_with_limit_impl(
        src, out_buf, -1, dict, ZSTD_MAX_WINDOW_SIZE,
    );
    return err == CompressError.None, err;
}

// Decompresses RFC 8878 Zstandard frame with a prefix dictionary and output limit guard.
fn zstd_decompress_with_dict_limit<B>(
    src:              const u8[:],
    dict:             const u8[:],
    out_buf:          B&,
    max_output_bytes: i64,
    max_window_size:  i64 = ZSTD_MAX_WINDOW_SIZE,
) -> bool, CompressError {
    guard max_output_bytes >= 0 else { return false, CompressError.OutputBufferOverflow; }
    let err = zstd_decompress_with_limit_impl(src, out_buf, max_output_bytes, dict, max_window_size);
    return err == CompressError.None, err;
}

// Decompresses RFC 8878 Zstandard frame from src into out_buf with output limit guard.
fn zstd_decompress_with_limit<B>(
    src:              const u8[:],
    out_buf:          B&,
    max_output_bytes: i64,
    max_window_size:  i64 = ZSTD_MAX_WINDOW_SIZE,
) -> bool, CompressError {
    guard max_output_bytes >= 0 else { return false, CompressError.OutputBufferOverflow; }
    let err = zstd_decompress_with_limit_impl(src, out_buf, max_output_bytes, "", max_window_size);
    return err == CompressError.None, err;
}

// Decompresses RFC 8878 Zstandard frame from src into out_buf.
fn zstd_decompress<B>(src: const u8[:], out_buf: B&) -> bool, CompressError {
    let err = zstd_decompress_with_limit_impl(
        src, out_buf, -1, "", ZSTD_MAX_WINDOW_SIZE,
    );
    return err == CompressError.None, err;
}

// ---- native rfc 8878 zstandard compressor (levels 1-3) ---------------------

struct FseCTableEntry {
    next_state: u16 = 0,
    nb_bits:    u8  = 0,
    bits:       u16 = 0,
}

struct ZstdCTables {
    ll_table: FseCTableEntry[2304] = [FseCTableEntry {}; 2304],
    of_table: FseCTableEntry[928]  = [FseCTableEntry {}; 928],
    ml_table: FseCTableEntry[3392] = [FseCTableEntry {}; 3392],
    ll_init:  u16[36]              = [0; 36],
    of_init:  u16[29]              = [0; 29],
    ml_init:  u16[53]              = [0; 53],
    is_init:  bool                 = false,
}

var G_CTABLES: ZstdCTables = ZstdCTables {};

fn find_fse_ctable_sym(entry: FseEntry, table_kind: i32) -> i32 {
    if table_kind == 1 {
        for sym in 36 {
            if LL_BASE[sym] == entry.base_val { return sym as i32; }
        }
        return 36;
    }
    if table_kind == 2 {
        return entry.extra_bits;
    }
    for sym in 53 {
        if ML_BASE[sym] == entry.base_val { return sym as i32; }
    }
    return 53;
}

fn build_fse_ctable(
    d_entries:   const FseEntry[:],
    table_size:  i32,
    num_syms:    i32,
    table_kind:  i32,
    c_table:     FseCTableEntry[:],
    init_states: u16[:],
) {
    var sym_seen: bool[64] = [false; 64];
    for u in table_size {
        guard u < d_entries.len else { break; }
        let entry = d_entries[u];
        let sym = find_fse_ctable_sym(entry, table_kind);
        if sym < 0 || sym >= num_syms || sym >= 64 || sym >= init_states.len { continue; }
        if !sym_seen[sym] {
            sym_seen[sym] = true;
            init_states[sym] = u as u16;
        }

        let nb_bits = entry.nb_bits as u32;
        let new_state = entry.new_state as i32;
        let num_bits_vals = (1 as i32) << nb_bits;
        for bits in num_bits_vals {
            let idx = (new_state + bits) * num_syms + sym;
            if idx >= 0 && idx < c_table.len {
                c_table[idx] = FseCTableEntry { next_state: u as u16, nb_bits: nb_bits as u8, bits: bits as u16 };
            }
        }
    }
}

fn init_global_ctables() {
    if G_CTABLES.is_init { return; }
    build_fse_ctable(DEFAULT_LL_ENTRIES[..], 64, 36, 1, G_CTABLES.ll_table[..], G_CTABLES.ll_init[..]);
    build_fse_ctable(DEFAULT_OF_ENTRIES[..], 32, 29, 2, G_CTABLES.of_table[..], G_CTABLES.of_init[..]);
    build_fse_ctable(DEFAULT_ML_ENTRIES[..], 64, 53, 3, G_CTABLES.ml_table[..], G_CTABLES.ml_init[..]);
    G_CTABLES.is_init = true;
}

struct ZstdSeq {
    lit_len:   u32 = 0,
    match_len: u32 = 0,
    offset:    u32 = 0,
}

const LL_CODE_TABLE: u8[64] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 20, 20, 21, 21, 21, 21,
    22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23, 23, 23, 23, 23,
    24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
];

const ML_CODE_TABLE: u8[128] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    32, 32, 33, 33, 34, 34, 35, 35, 36, 36, 36, 36, 37, 37, 37, 37,
    38, 38, 38, 38, 38, 38, 38, 38, 39, 39, 39, 39, 39, 39, 39, 39,
    40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
    41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41,
    42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
    42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
];

fn lit_len_to_code(lit_len: u32, code: u32&, extra: u32&, extra_bits: u32&) {
    var c: u32 = if lit_len < 64 {
        LL_CODE_TABLE[lit_len]
    } else {
        (zstd_high_bit(lit_len) + 19) as u32
    };
    if c >= 36 { c = 35; }
    code = c;
    extra = lit_len - LL_BASE[c];
    extra_bits = LL_EXTRA_BITS[c];
}

fn match_len_to_code(match_len: u32, code: u32&, extra: u32&, extra_bits: u32&) {
    let ml_m3 = match_len - 3;
    var c: u32 = if ml_m3 < 128 {
        ML_CODE_TABLE[ml_m3]
    } else {
        (zstd_high_bit(ml_m3) + 36) as u32
    };
    if c >= 53 { c = 52; }
    code = c;
    extra = match_len - ML_BASE[c];
    extra_bits = ML_EXTRA_BITS[c];
}

fn offset_to_code(
    offset:     u32,
    lit_len:    u32,
    rep:        u32[3]&,
    code:       u32&,
    extra:      u32&,
    extra_bits: u32&,
) {
    let r0 = rep[0];
    let r1 = rep[1];
    let r2 = rep[2];
    var off_val = offset + 3;
    if lit_len > 0 && offset == r0 {
        off_val = 1;
    } else if offset == r1 {
        off_val = if lit_len > 0 { 2 } else { 1 };
        rep[1] = r0;
        rep[0] = offset;
    } else {
        if offset == r2 {
            off_val = if lit_len > 0 { 3 } else { 2 };
        } else if lit_len == 0 && offset == r0 - 1 {
            off_val = 3;
        }
        rep[2] = r1;
        rep[1] = r0;
        rep[0] = offset;
    }
    let high = 63 - clz(off_val);
    code = high as u32;
    extra = off_val - ((1 as u32) << code);
    extra_bits = code;
}

struct CodedSeq {
    ll_s: u32 = 0, ll_ex: u32 = 0, ll_eb: u32 = 0,
    ml_s: u32 = 0, ml_ex: u32 = 0, ml_eb: u32 = 0,
    of_s: u32 = 0, of_ex: u32 = 0, of_eb: u32 = 0,
}

fn write_nb_seq_header<B>(nb_seq: i64, out_buf: B&) -> bool {
    if nb_seq < 128 {
        return out_buf.try_push(nb_seq as u8);
    }
    if nb_seq < 0x7F00 {
        let pair: u8[2] = [((nb_seq >> 8) + 128) as u8, (nb_seq & 0xFF) as u8];
        return out_buf.try_append(pair[..]);
    }
    let rem = nb_seq - 0x7F00;
    let triple: u8[3] = [255, (rem & 0xFF) as u8, ((rem >> 8) & 0xFF) as u8];
    return out_buf.try_append(triple[..]);
}

fn step_zstd_ctables(
    of_s:  i64,
    ml_s:  i64,
    ll_s:  i64,
    st_of: u16&,
    st_ml: u16&,
    st_ll: u16&,
    tr_of: FseCTableEntry&,
    tr_ml: FseCTableEntry&,
    tr_ll: FseCTableEntry&,
) -> bool {
    let of_idx = (st_of as i64) * 29 + of_s;
    let ml_idx = (st_ml as i64) * 53 + ml_s;
    let ll_idx = (st_ll as i64) * 36 + ll_s;
    guard of_idx >= 0 && of_idx < 928 && ml_idx >= 0 && ml_idx < 3392 && ll_idx >= 0 && ll_idx < 2304 else {
        return false;
    }
    tr_of = G_CTABLES.of_table[of_idx];
    tr_ml = G_CTABLES.ml_table[ml_idx];
    tr_ll = G_CTABLES.ll_table[ll_idx];
    st_of = tr_of.next_state;
    st_ml = tr_ml.next_state;
    st_ll = tr_ll.next_state;
    return true;
}

fn encode_sequences_backwards(
    coded:     const CodedSeq[:],
    nb_seq:    i64,
    st_ll:     u16&,
    st_ml:     u16&,
    st_of:     u16&,
    container: u64&,
    bit_count: u32&,
    out_buf:   u8[>..]&,
) {
    guard nb_seq <= coded.len else { return; }
    var i = nb_seq - 2;
    while i >= 0 {
        let prev = coded[i];
        var tr_of = FseCTableEntry {};
        var tr_ml = FseCTableEntry {};
        var tr_ll = FseCTableEntry {};
        guard step_zstd_ctables(
            prev.of_s, prev.ml_s, prev.ll_s,
            st_of, st_ml, st_ll,
            tr_of, tr_ml, tr_ll,
        ) else {
            return;
        }
        let _ = bw_put_bits(container, bit_count, tr_of.bits, tr_of.nb_bits, out_buf);
        let _ = bw_put_bits(container, bit_count, tr_ml.bits, tr_ml.nb_bits, out_buf);
        let _ = bw_put_bits(container, bit_count, tr_ll.bits, tr_ll.nb_bits, out_buf);
        let _ = bw_put_bits(container, bit_count, prev.ll_ex, prev.ll_eb, out_buf);
        let _ = bw_put_bits(container, bit_count, prev.ml_ex, prev.ml_eb, out_buf);
        let _ = bw_put_bits(container, bit_count, prev.of_ex, prev.of_eb, out_buf);
        i--;
    }
}

fn encode_sequences(seqs: const ZstdSeq[:], rep_initial: u32[3], out_buf: u8[>..]&) {
    let nb_seq = seqs.len;
    if nb_seq == 0 {
        out_buf.push(0);
        return;
    }

    var rep = rep_initial;
    var coded: CodedSeq[>..] = [];
    coded.resize(nb_seq, CodedSeq {});

    for si in nb_seq {
        let sq = seqs[si];
        var c .= coded[si];
        lit_len_to_code(sq.lit_len, c.ll_s, c.ll_ex, c.ll_eb);
        match_len_to_code(sq.match_len, c.ml_s, c.ml_ex, c.ml_eb);
        offset_to_code(sq.offset, sq.lit_len, rep, c.of_s, c.of_ex, c.of_eb);
    }

    let last = coded[nb_seq - 1];
    let ll_s = last.ll_s as i64;
    let ml_s = last.ml_s as i64;
    let of_s = last.of_s as i64;
    guard ll_s < 36 && ml_s < 53 && of_s < 29 else { return; }
    var st_ll = G_CTABLES.ll_init[ll_s];
    var st_ml = G_CTABLES.ml_init[ml_s];
    var st_of = G_CTABLES.of_init[of_s];

    let _ = write_nb_seq_header(nb_seq, out_buf);
    out_buf.push(0); // Symbol_Compression_Modes: predefined FSE distributions

    var container = 0 as u64;
    var bit_count: u32 = 0;
    let _ = bw_put_bits(container, bit_count, last.ll_ex, last.ll_eb, out_buf);
    let _ = bw_put_bits(container, bit_count, last.ml_ex, last.ml_eb, out_buf);
    let _ = bw_put_bits(container, bit_count, last.of_ex, last.of_eb, out_buf);
    encode_sequences_backwards(coded[..], nb_seq, st_ll, st_ml, st_of, container, bit_count, out_buf);
    let _ = bw_put_bits(container, bit_count, st_ml, 6, out_buf);
    let _ = bw_put_bits(container, bit_count, st_of, 5, out_buf);
    let _ = bw_put_bits(container, bit_count, st_ll, 6, out_buf);
    let _ = bw_finish_direct(container, bit_count, out_buf);
}

checkfree fn count_match_len(src: const u8[:], p: i64, curr: i64, n: i64) -> i64 {
    let avail = n - curr;
    let p_end = p + avail;
    guard p >= 0 && curr >= 0 && curr <= n && n <= src.len && p <= p_end && p_end <= src.len else {
        return 0;
    }
    let ps = src[p..p_end];
    let cs = src[curr..n];
    let limit = min(ps.len, cs.len);
    guard limit >= 0 && limit <= ps.len && limit <= cs.len else { return 0; }
    var m: i64 = 0;
    while m >= 0 && m + 32 <= limit {
        let d0 = goose_core::read_le_u64(ps, m) ^ goose_core::read_le_u64(cs, m);
        if d0 != 0 { return m + (ctz(d0) >> 3); }
        let d1 = goose_core::read_le_u64(ps, m + 8) ^ goose_core::read_le_u64(cs, m + 8);
        if d1 != 0 { return m + 8 + (ctz(d1) >> 3); }
        let d2 = goose_core::read_le_u64(ps, m + 16) ^ goose_core::read_le_u64(cs, m + 16);
        if d2 != 0 { return m + 16 + (ctz(d2) >> 3); }
        let d3 = goose_core::read_le_u64(ps, m + 24) ^ goose_core::read_le_u64(cs, m + 24);
        if d3 != 0 { return m + 24 + (ctz(d3) >> 3); }
        m += 32;
    }
    while m >= 0 && m + 8 <= limit {
        let diff = goose_core::read_le_u64(ps, m) ^ goose_core::read_le_u64(cs, m);
        if diff != 0 {
            return m + (ctz(diff) >> 3);
        }
        m += 8;
    }
    while m >= 0 && m < limit {
        if ps[m] != cs[m] { break; }
        m++;
    }
    return m;
}

fn update_match_rep(offset: u32, lit_len: u32, rep: u32[3]&) {
    if lit_len > 0 && offset == rep[0] { return; }
    if offset == rep[1] {
        rep[1] = rep[0];
    } else {
        rep[2] = rep[1];
        rep[1] = rep[0];
    }
    rep[0] = offset;
}

fn find_rep0_match(
    src:  const u8[:],
    curr: i64,
    n:    i64,
    rep0: u32,
    v4:   u32,
) -> i64, u32 {
    let rep0_i64 = rep0 as i64;
    guard rep0_i64 > 0 && curr >= rep0_i64 else { return 0, 0; }
    let p_rep = curr - rep0_i64;
    guard goose_core::read_le_u32(src, p_rep) == v4 else { return 0, 0; }
    let m = count_match_len(src, p_rep, curr, n);
    return m, rep0;
}

fn find_hash_match(
    src:       const u8[:],
    curr:      i64,
    n:         i64,
    v4:        u32,
    hash_log:  i64,
    hash_size: i64,
    table:     i32[65536]&,
) -> i64, u32 {
    let h = (((v4 * 2654435761) >> (32 - hash_log)) & ((hash_size - 1) as u32)) & 65535;
    let p = table[h as i64] as i64;
    table[h as i64] = curr as i32;

    guard p >= 0 && (curr - p) <= 131072 else { return 0, 0; }
    guard goose_core::read_le_u32(src, p) == v4 else { return 0, 0; }
    let m = count_match_len(src, p, curr, n);
    return m, (curr - p) as u32;
}

inline fn append_lit_span(src: const u8[:], start: i64, end_pos: i64, lits: u8[>..]&) {
    guard start >= 0 && start < end_pos && end_pos <= src.len else { return; }
    lits.append(src[start..end_pos]);
}

fn find_matches(src: const u8[:], rep: u32[3]&, seqs: ZstdSeq[>..]&, lits: u8[>..]&, level: i32) {
    let hash_log = if level <= 1 { 14 } else if level == 2 { 15 } else { 16 };
    let hash_size = 1 << hash_log;
    var table: i32[65536] = [-1; 65536];

    let n = src.len;
    var anchor: i64 = 0;
    var curr:   i64 = 0;

    while curr + 4 <= n {
        let v4 = goose_core::read_le_u32(src, curr);
        var match_len: i64 = 0;
        var offset:    u32 = 0;

        if level >= 3 {
            match_len, offset = find_rep0_match(src, curr, n, rep[0], v4);
        }

        if match_len == 0 {
            match_len, offset = find_hash_match(src, curr, n, v4, hash_log, hash_size, table);
        }

        if match_len >= 4 {
            let lit_len = (curr - anchor) as u32;
            append_lit_span(src, anchor, curr, lits);
            seqs.push(ZstdSeq { lit_len: lit_len, match_len: match_len as u32, offset: offset });
            update_match_rep(offset, lit_len, rep);
            anchor = curr + match_len;
            curr = anchor;
        } else {
            let step = if level <= 1 { 1 + ((curr - anchor) >> 8) } else { 1 };
            curr += step;
        }
    }

    append_lit_span(src, anchor, n, lits);
}

fn is_uniform_bytes(s: const u8[:]) -> bool {
    guard s.len > 0 else { return false; }
    let first = s[0];
    for b in s {
        if b != first { return false; }
    }
    return true;
}

fn emit_zstd_u24_le<B>(out_buf: B&, val: u32) -> bool {
    let hdr_bytes: u8[3] = [
        (val & 0xFF) as u8,
        ((val >> 8) & 0xFF) as u8,
        ((val >> 16) & 0xFF) as u8,
    ];
    return out_buf.try_append(hdr_bytes[..]);
}

fn emit_rle_zstd_block<B>(b: u8, block_len: i64, last_bit: u32, out_buf: B&) -> bool {
    let hdr = last_bit | (ZSTD_BLOCK_TYPE_RLE << 1) | ((block_len as u32) << 3);
    return emit_zstd_u24_le(out_buf, hdr) && out_buf.try_push(b);
}

fn emit_literals_header_type<B>(n_lit: i64, lit_type: u32, out_buf: B&) -> bool {
    let lt = lit_type & 3;
    if n_lit < 32 {
        return out_buf.try_push((lt | ((n_lit as u32) << 3)) as u8);
    }
    if n_lit < 4096 {
        let pair: u8[2] = [
            (lt | (1 << 2) | (((n_lit & 0xF) as u32) << 4)) as u8,
            ((n_lit >> 4) & 0xFF) as u8,
        ];
        return out_buf.try_append(pair[..]);
    }
    let triple: u8[3] = [
        (lt | (3 << 2) | (((n_lit & 0xF) as u32) << 4)) as u8,
        ((n_lit >> 4) & 0xFF) as u8,
        ((n_lit >> 12) & 0xFF) as u8,
    ];
    return out_buf.try_append(triple[..]);
}

fn emit_raw_literals_header<B>(n_lit: i64, out_buf: B&) -> bool {
    return emit_literals_header_type(n_lit, 0, out_buf);
}

fn raw_literals_encoded_size(n_lit: i64) -> i64 {
    let hdr_sz: i64 = if n_lit < 32 { 1 } else if n_lit < 4096 { 2 } else { 3 };
    return hdr_sz + n_lit;
}

fn collect_zstd_lit_huf_counts(lits: const u8[:], counts: i32[256]&, max_sym: i32&) -> i32 {
    var distinct: i32 = 0;
    var ms:       i32 = 0;
    for b in lits {
        let bi = b as i64;
        if counts[bi] == 0 {
            distinct += 1;
            if bi as i32 > ms { ms = bi as i32; }
        }
        counts[bi] += 1;
    }
    max_sym = ms;
    return distinct;
}

fn assign_zstd_huf_codes(
    weights:   const u8[256]&,
    max_sym:   i32,
    table_log: i32,
    codes:     u16[256]&,
    nbits:     u8[256]&,
) {
    var entry_idx: i32 = 0;
    var w:         i32 = 1;
    let limit = min(max_sym + 1, 256);
    while w <= table_log {
        let rep_len: i32 = (1 as i32) << ((w - 1) as u32);
        let nb = (table_log + 1 - w) as u8;
        for s in limit {
            if weights[s] == w {
                codes[s] = (entry_idx >> ((w - 1) as u32)) as u16;
                nbits[s] = nb;
                entry_idx += rep_len;
            }
        }
        w += 1;
    }
}

fn build_zstd_lit_huf_model(
    lits:     const u8[:],
    codes:    u16[256]&,
    nbits:    u8[256]&,
    weights:  u8[256]&,
    num_syms: i32&,
) -> bool {
    var counts:  i32[256] = [0; 256];
    var max_sym: i32      = 0;
    let distinct = collect_zstd_lit_huf_counts(lits, counts, max_sym);
    guard distinct >= 2 && max_sym > 0 && max_sym <= 128 else { return false; }

    var code_lens:   i32[256] = [0; 256];
    var dummy_codes: u16[256] = [0; 256];
    build_huffman_codes(counts[..], 11, code_lens[..], dummy_codes[..]);

    var table_log: i32 = 0;
    let limit = min(max_sym + 1, 256);
    for s in limit {
        if code_lens[s] > table_log { table_log = code_lens[s]; }
    }
    guard table_log >= 1 && table_log <= 11 else { return false; }
    for s in limit {
        weights[s] = if code_lens[s] > 0 { (table_log + 1 - code_lens[s]) as u8 } else { 0 };
    }
    assign_zstd_huf_codes(weights, max_sym, table_log, codes, nbits);
    num_syms = max_sym;
    return true;
}

fn write_direct_huf_weights<B>(weights: const u8[256]&, num_syms: i32, out_buf: B&) -> bool {
    guard num_syms >= 1 && num_syms <= 128 else { return false; }
    guard out_buf.try_push((127 + num_syms) as u8) else { return false; }
    let nbytes = (num_syms + 1) / 2;
    for k in nbytes {
        let i0 = k * 2;
        let i1 = i0 + 1;
        guard i0 < 256 else { return false; }
        let w0 = weights[i0] & 0x0F;
        let w1 = if i1 < num_syms && i1 < 256 { weights[i1] & 0x0F } else { 0 };
        guard out_buf.try_push(((w0 << 4) | w1) as u8) else { return false; }
    }
    return true;
}

fn encode_huf_stream_backwards<B>(
    src:     const u8[:],
    codes:   const u16[256]&,
    nbits:   const u8[256]&,
    out_buf: B&,
) -> bool {
    var container = 0 as u64;
    var bit_count: u32 = 0;
    var i = src.len - 1;
    while i >= 0 {
        let b = src[i] as i64;
        let nb = nbits[b] as u32;
        guard nb > 0 && bw_put_bits(container, bit_count, codes[b] as u32, nb, out_buf) else {
            return false;
        }
        i -= 1;
    }
    return bw_finish_direct(container, bit_count, out_buf);
}

fn encode_huf_4streams_payload<B>(
    lits:    const u8[:],
    codes:   const u16[256]&,
    nbits:   const u8[256]&,
    payload: B&,
) -> bool {
    let n = lits.len;
    let c1 = (n + 3) / 4;
    let c2 = c1 * 2;
    let c3 = c1 * 3;
    guard c1 > 0 && c1 <= c2 && c2 <= c3 && c3 < n else { return false; }

    let jt_pos = payload.len;
    let jt_zeros: u8[6] = [0; 6];
    guard payload.try_append(jt_zeros[..]) else { return false; }

    let p1 = payload.len;
    guard encode_huf_stream_backwards(lits[0..c1], codes, nbits, payload) else { return false; }
    let s1 = payload.len - p1;

    let p2 = payload.len;
    guard encode_huf_stream_backwards(lits[c1..c2], codes, nbits, payload) else { return false; }
    let s2 = payload.len - p2;

    let p3 = payload.len;
    guard encode_huf_stream_backwards(lits[c2..c3], codes, nbits, payload) else { return false; }
    let s3 = payload.len - p3;

    let p4 = payload.len;
    guard encode_huf_stream_backwards(lits[c3..n], codes, nbits, payload) else { return false; }
    let s4 = payload.len - p4;
    guard s1 >= 1 && s2 >= 1 && s3 >= 1 && s4 >= 1 && s1 <= 65535 && s2 <= 65535 && s3 <= 65535 else {
        return false;
    }
    guard jt_pos >= 0 && jt_pos + 6 <= payload.len else { return false; }
    payload[jt_pos] = (s1 & 0xFF) as u8;
    payload[jt_pos + 1] = ((s1 >> 8) & 0xFF) as u8;
    payload[jt_pos + 2] = (s2 & 0xFF) as u8;
    payload[jt_pos + 3] = ((s2 >> 8) & 0xFF) as u8;
    payload[jt_pos + 4] = (s3 & 0xFF) as u8;
    payload[jt_pos + 5] = ((s3 >> 8) & 0xFF) as u8;
    return true;
}

fn emit_compressed_literals_header<B>(size_fmt: u32, regen: i64, comp: i64, out_buf: B&) -> bool {
    let r = regen as u64;
    let c = comp as u64;
    if size_fmt <= 1 {
        let val = (2 as u64) | ((size_fmt as u64) << 2) | ((r & 0x3FF) << 4) | ((c & 0x3FF) << 14);
        return emit_zstd_u24_le(out_buf, val as u32);
    }
    if size_fmt == 2 {
        let val = (2 as u64) | (2 << 2) | ((r & 0x3FFF) << 4) | ((c & 0x3FFF) << 18);
        return comp_try_write_le_u32(out_buf, val as u32);
    }
    let lo = (2 as u64) | (3 << 2) | ((r & 0x3FFFF) << 4) | ((c & 0x3FF) << 22);
    let hi = ((c >> 10) & 0xFF) as u8;
    return comp_try_write_le_u32(out_buf, lo as u32) && out_buf.try_push(hi);
}

fn encode_huf_literals_body<B>(
    lits:     const u8[:],
    codes:    const u16[256]&,
    nbits:    const u8[256]&,
    weights:  const u8[256]&,
    num_syms: i32,
    payload:  B&,
) -> bool {
    guard write_direct_huf_weights(weights, num_syms, payload) else { return false; }
    if lits.len < 1024 {
        return encode_huf_stream_backwards(lits, codes, nbits, payload);
    }
    return encode_huf_4streams_payload(lits, codes, nbits, payload);
}

fn resolve_huf_literals_format(regen: i64, comp: i64) -> u32, i64, bool {
    if regen < 1024 {
        guard comp < 1024 else { return 0, 0, false; }
        return 0, 3, true;
    }
    if regen < 16384 && comp < 16384 {
        return 2, 4, true;
    }
    return 3, 5, true;
}

fn finish_huf_literals_section<B>(r_sz: i64, payload: const u8[:], lit_sec: B&) -> bool {
    let c_sz = payload.len;
    let sfmt, hdr_len, ok_fmt = resolve_huf_literals_format(r_sz, c_sz);
    guard ok_fmt && hdr_len + c_sz < raw_literals_encoded_size(r_sz) else { return false; }

    let mark = lit_sec.len;
    guard emit_compressed_literals_header(sfmt, r_sz, c_sz, lit_sec) &&
          lit_sec.try_append(payload) else {
        lit_sec.resize(mark);
        return false;
    }
    return true;
}

fn try_encode_huffman_literals<B>(lits: const u8[:], lit_sec: B&) -> bool {
    guard lits.len >= 32 else { return false; }
    var codes:    u16[256] = [0; 256];
    var nbits:    u8[256]  = [0; 256];
    var weights:  u8[256]  = [0; 256];
    var num_syms: i32      = 0;
    guard build_zstd_lit_huf_model(lits, codes, nbits, weights, num_syms) else { return false; }

    if lits.len <= 4096 {
        var payload_s: u8[..4224] = [];
        guard encode_huf_literals_body(lits, codes, nbits, weights, num_syms, payload_s) else {
            return false;
        }
        return finish_huf_literals_section(lits.len, payload_s[..], lit_sec);
    }

    var payload: u8[>..] = [];
    guard encode_huf_literals_body(lits, codes, nbits, weights, num_syms, payload) else {
        return false;
    }
    return finish_huf_literals_section(lits.len, payload[..], lit_sec);
}

fn encode_zstd_literals_section<B>(lits: const u8[:], lit_sec: B&) -> bool {
    if lits.len >= 2 && is_uniform_bytes(lits) {
        return emit_literals_header_type(lits.len, 1, lit_sec) && lit_sec.try_push(lits[0]);
    }
    if try_encode_huffman_literals(lits, lit_sec) {
        return true;
    }
    return emit_raw_literals_header(lits.len, lit_sec) && lit_sec.try_append(lits);
}

struct CodedSmallSeq {
    lit_start: u16 = 0,
    lit_len:   u16 = 0,
    ll_ex:     u16 = 0,
    ml_ex:     u16 = 0,
    of_ex:     u16 = 0,
    ll_s:      u8  = 0,
    ll_eb:     u8  = 0,
    ml_s:      u8  = 0,
    ml_eb:     u8  = 0,
    of_s:      u8  = 0,
    of_eb:     u8  = 0,
}

inline fn record_small_seq(
    seqs:      CodedSmallSeq[:],
    nb_seq:    i64,
    anchor:    i64,
    curr:      i64,
    match_len: i64,
    offset:    u32,
    rep:       u32[3]&,
) {
    guard nb_seq >= 0 && nb_seq < seqs.len else { return; }
    let lit_len = (curr - anchor) as u32;
    var ll_s:  u32 = 0;
    var ll_ex: u32 = 0;
    var ll_eb: u32 = 0;
    var ml_s:  u32 = 0;
    var ml_ex: u32 = 0;
    var ml_eb: u32 = 0;
    var of_s:  u32 = 0;
    var of_ex: u32 = 0;
    var of_eb: u32 = 0;
    lit_len_to_code(lit_len, ll_s, ll_ex, ll_eb);
    match_len_to_code(match_len as u32, ml_s, ml_ex, ml_eb);
    offset_to_code(offset, lit_len, rep, of_s, of_ex, of_eb);
    seqs[nb_seq] = CodedSmallSeq {
        lit_start: anchor as u16,
        lit_len:   lit_len as u16,
        ll_ex:     ll_ex as u16,
        ml_ex:     ml_ex as u16,
        of_ex:     of_ex as u16,
        ll_s:      ll_s as u8,
        ll_eb:     ll_eb as u8,
        ml_s:      ml_s as u8,
        ml_eb:     ml_eb as u8,
        of_s:      of_s as u8,
        of_eb:     of_eb as u8,
    };
}

fn probe_small_hash_match(
    src:        const u8[:],
    curr:       i64,
    n:          i64,
    v4:         u32,
    hash_shift: u32,
    hash_mask:  u32,
    table:      u16[:],
) -> i64, u32 {
    let h = (((v4 * 2654435761) >> hash_shift) & hash_mask) as i64;
    let pe = table[h];
    table[h] = (curr + 1) as u16;
    guard pe > 0 else { return 0, 0; }
    let p = (pe as i64) - 1;
    guard goose_core::read_le_u32(src, p) == v4 else { return 0, 0; }
    return count_match_len(src, p, curr, n), (curr - p) as u32;
}

fn find_matches_small(
    src:      const u8[:],
    rep:      u32[3]&,
    level:    i32,
    table:    u16[:],
    seqs:     CodedSmallSeq[:],
    n_lit:    i64&,
    tail_pos: i64&,
) -> i64 {
    let n = src.len;
    let hash_mask = (table.len - 1) as u32;
    let hash_shift: u32 = if table.len == 1024 {
        22
    } else if table.len == 2048 {
        21
    } else {
        20
    };
    var nb_seq:  i64 = 0;
    var lit_sum: i64 = 0;
    var anchor:  i64 = 0;
    var curr:    i64 = 0;
    while curr + 4 <= n {
        let v4 = goose_core::read_le_u32(src, curr);
        var match_len: i64 = 0;
        var offset:    u32 = 0;
        if level >= 3 {
            match_len, offset = find_rep0_match(src, curr, n, rep[0], v4);
        }
        if match_len == 0 {
            match_len, offset = probe_small_hash_match(src, curr, n, v4, hash_shift, hash_mask, table);
        }
        if match_len >= 4 {
            lit_sum += curr - anchor;
            record_small_seq(seqs, nb_seq, anchor, curr, match_len, offset, rep);
            nb_seq++;
            anchor = curr + match_len;
            curr = anchor;
        } else {
            let step = if level <= 1 { 1 + ((curr - anchor) >> 8) } else { 1 };
            curr += step;
        }
    }
    n_lit = lit_sum + (n - anchor);
    tail_pos = anchor;
    return nb_seq;
}

inline fn bw_put_bits<B>(
    container: u64&,
    bit_count: u32&,
    val:       u32,
    nb:        u32,
    out_buf:   B&,
) -> bool {
    container |= (val as u64) << bit_count;
    bit_count += nb;
    if bit_count >= 32 {
        guard comp_try_write_le_u32(out_buf, (container & 0xFFFFFFFF) as u32) else {
            return false;
        }
        container >>= 32;
        bit_count -= 32;
    }
    return true;
}

fn bw_finish_direct<B>(container: u64&, bit_count: u32&, out_buf: B&) -> bool {
    container |= (1 as u64) << bit_count;
    bit_count += 1;
    while bit_count >= 8 {
        guard out_buf.try_push((container & 0xFF) as u8) else { return false; }
        container >>= 8;
        bit_count -= 8;
    }
    if bit_count > 0 {
        guard out_buf.try_push((container & 0xFF) as u8) else { return false; }
    }
    return true;
}

fn encode_small_sequences_direct<B>(seqs: const CodedSmallSeq[:], nb_seq: i64, out_buf: B&) -> bool {
    guard nb_seq > 0 && nb_seq <= seqs.len else { return false; }
    let last = seqs[nb_seq - 1];
    let ll_s = last.ll_s as i64;
    let ml_s = last.ml_s as i64;
    let of_s = last.of_s as i64;
    guard ll_s < 36 && ml_s < 53 && of_s < 29 else { return false; }
    var st_ll = G_CTABLES.ll_init[ll_s];
    var st_ml = G_CTABLES.ml_init[ml_s];
    var st_of = G_CTABLES.of_init[of_s];
    var container = 0 as u64;
    var bit_count: u32 = 0;

    guard bw_put_bits(container, bit_count, last.ll_ex as u32, last.ll_eb as u32, out_buf) &&
          bw_put_bits(container, bit_count, last.ml_ex as u32, last.ml_eb as u32, out_buf) &&
          bw_put_bits(container, bit_count, last.of_ex as u32, last.of_eb as u32, out_buf) else {
        return false;
    }

    var i = nb_seq - 2;
    while i >= 0 {
        let prev = seqs[i];
        var tr_of = FseCTableEntry {};
        var tr_ml = FseCTableEntry {};
        var tr_ll = FseCTableEntry {};
        guard step_zstd_ctables(
            prev.of_s as i64, prev.ml_s as i64, prev.ll_s as i64,
            st_of, st_ml, st_ll,
            tr_of, tr_ml, tr_ll,
        ) && bw_put_bits(container, bit_count, tr_of.bits, tr_of.nb_bits, out_buf) &&
            bw_put_bits(container, bit_count, tr_ml.bits, tr_ml.nb_bits, out_buf) &&
            bw_put_bits(container, bit_count, tr_ll.bits, tr_ll.nb_bits, out_buf) &&
            bw_put_bits(container, bit_count, prev.ll_ex as u32, prev.ll_eb as u32, out_buf) &&
            bw_put_bits(container, bit_count, prev.ml_ex as u32, prev.ml_eb as u32, out_buf) &&
            bw_put_bits(container, bit_count, prev.of_ex as u32, prev.of_eb as u32, out_buf) else {
            return false;
        }
        i--;
    }

    guard bw_put_bits(container, bit_count, st_ml as u32, 6, out_buf) &&
          bw_put_bits(container, bit_count, st_of as u32, 5, out_buf) &&
          bw_put_bits(container, bit_count, st_ll as u32, 6, out_buf) else {
        return false;
    }
    return bw_finish_direct(container, bit_count, out_buf);
}

fn emit_small_literals<B>(
    chunk:    const u8[:],
    seqs:     const CodedSmallSeq[:],
    nb_seq:   i64,
    tail_pos: i64,
    out_buf:  B&,
) -> bool {
    guard nb_seq >= 0 && nb_seq <= seqs.len && tail_pos >= 0 && tail_pos <= chunk.len else {
        return false;
    }
    for si in nb_seq {
        let ll = seqs[si].lit_len as i64;
        if ll > 0 {
            let ls = seqs[si].lit_start as i64;
            let le = ls + ll;
            guard ls >= 0 && ls <= le && le <= chunk.len else { return false; }
            guard out_buf.try_append(chunk[ls..le]) else { return false; }
        }
    }
    if tail_pos < chunk.len {
        return out_buf.try_append(chunk[tail_pos..chunk.len]);
    }
    return true;
}

fn emit_raw_zstd_block<B>(chunk: const u8[:], last_bit: u32, out_buf: B&) -> bool {
    let raw_hdr = last_bit | ((chunk.len as u32) << 3);
    return emit_zstd_u24_le(out_buf, raw_hdr) && out_buf.try_append(chunk);
}

fn emit_small_literals_smart<B>(
    chunk:    const u8[:],
    seqs:     const CodedSmallSeq[:],
    nb_seq:   i64,
    tail_pos: i64,
    n_lit:    i64,
    out_buf:  B&,
) -> bool {
    if n_lit < 32 {
        return emit_raw_literals_header(n_lit, out_buf) &&
               emit_small_literals(chunk, seqs, nb_seq, tail_pos, out_buf);
    }
    if n_lit <= 4096 {
        var lits_s: u8[..4096] = [];
        guard emit_small_literals(chunk, seqs, nb_seq, tail_pos, lits_s) else { return false; }
        return encode_zstd_literals_section(lits_s[..], out_buf);
    }
    var lits: u8[>..] = [];
    guard emit_small_literals(chunk, seqs, nb_seq, tail_pos, lits) else { return false; }
    return encode_zstd_literals_section(lits[..], out_buf);
}

fn compress_block_with_scratch<B>(
    chunk:   const u8[:],
    rep:     u32[3]&,
    is_last: bool,
    level:   i32,
    out_buf: B&,
    table:   u16[:],
    seqs:    CodedSmallSeq[:],
) -> bool {
    let hdr_pos = out_buf.len;
    let saved_rep = rep;
    var committed = false;
    defer if !committed {
        out_buf.resize(hdr_pos);
        rep = saved_rep;
    };

    var n_lit:    i64 = 0;
    var tail_pos: i64 = 0;
    let nb_seq = find_matches_small(chunk, rep, level, table, seqs, n_lit, tail_pos);
    let last_bit = if is_last { 1 as u32 } else { 0 as u32 };

    if nb_seq == 0 {
        let ok_blk = if chunk.len >= 4 && is_uniform_bytes(chunk) {
            emit_rle_zstd_block(chunk[0], chunk.len, last_bit, out_buf)
        } else {
            emit_raw_zstd_block(chunk, last_bit, out_buf)
        };
        guard ok_blk else { return false; }
        committed = true;
        return true;
    }

    guard emit_zstd_u24_le(out_buf, 0) &&
          emit_small_literals_smart(chunk, seqs, nb_seq, tail_pos, n_lit, out_buf) &&
          write_nb_seq_header(nb_seq, out_buf) &&
          out_buf.try_push(0 as u8) &&
          encode_small_sequences_direct(seqs, nb_seq, out_buf) else {
        return false;
    }

    let b_size = out_buf.len - (hdr_pos + 3);
    if b_size >= chunk.len {
        out_buf.resize(hdr_pos);
        rep = saved_rep;
        guard emit_raw_zstd_block(chunk, last_bit, out_buf) else { return false; }
        committed = true;
        return true;
    }

    let cmp_hdr = last_bit | (2 << 1) | ((b_size as u32) << 3);
    guard hdr_pos >= 0 && hdr_pos + 3 <= out_buf.len else { return false; }
    out_buf[hdr_pos] = (cmp_hdr & 0xFF) as u8;
    out_buf[hdr_pos + 1] = ((cmp_hdr >> 8) & 0xFF) as u8;
    out_buf[hdr_pos + 2] = ((cmp_hdr >> 16) & 0xFF) as u8;
    committed = true;
    return true;
}

fn compress_block_tiny<B>(
    chunk:   const u8[:],
    rep:     u32[3]&,
    is_last: bool,
    level:   i32,
    out_buf: B&,
) -> bool {
    var table: u16[1024]          = [0; 1024];
    var seqs:  CodedSmallSeq[512] = [CodedSmallSeq {}; 512];
    return compress_block_with_scratch(chunk, rep, is_last, level, out_buf, table[..], seqs[..]);
}

fn compress_block_small4k<B>(
    chunk:   const u8[:],
    rep:     u32[3]&,
    is_last: bool,
    level:   i32,
    out_buf: B&,
) -> bool {
    var table: u16[2048]           = [0; 2048];
    var seqs:  CodedSmallSeq[1024] = [CodedSmallSeq {}; 1024];
    return compress_block_with_scratch(chunk, rep, is_last, level, out_buf, table[..], seqs[..]);
}

fn compress_block_medium<B>(
    chunk:   const u8[:],
    rep:     u32[3]&,
    is_last: bool,
    level:   i32,
    out_buf: B&,
) -> bool {
    var table: u16[4096]           = [0; 4096];
    var seqs:  CodedSmallSeq[4096] = [CodedSmallSeq {}; 4096];
    return compress_block_with_scratch(chunk, rep, is_last, level, out_buf, table[..], seqs[..]);
}

fn finalize_zstd_block<B>(
    chunk:     const u8[:],
    lit_sec:   const u8[:],
    seq_sec:   const u8[:],
    seqs_len:  i64,
    saved_rep: u32[3],
    rep:       u32[3]&,
    is_last:   bool,
    out_buf:   B&,
) -> bool {
    let last_bit = if is_last { 1 as u32 } else { 0 as u32 };
    if seqs_len == 0 && chunk.len >= 4 && is_uniform_bytes(chunk) {
        rep = saved_rep;
        return emit_rle_zstd_block(chunk[0], chunk.len, last_bit, out_buf);
    }
    let b_size = lit_sec.len + seq_sec.len;
    if b_size >= chunk.len {
        rep = saved_rep;
        return emit_raw_zstd_block(chunk, last_bit, out_buf);
    }
    let hdr_val = last_bit | (2 << 1) | ((b_size as u32) << 3);
    return emit_zstd_u24_le(out_buf, hdr_val) &&
           out_buf.try_append(lit_sec) &&
           out_buf.try_append(seq_sec);
}

fn compress_block<B>(
    chunk:   const u8[:],
    rep:     u32[3]&,
    is_last: bool,
    level:   i32,
    out_buf: B&,
) -> bool {
    if chunk.len <= 2048 {
        return compress_block_tiny(chunk, rep, is_last, level, out_buf);
    }
    if chunk.len <= 4096 {
        return compress_block_small4k(chunk, rep, is_last, level, out_buf);
    }
    if chunk.len <= 16384 {
        return compress_block_medium(chunk, rep, is_last, level, out_buf);
    }
    let saved_rep = rep;
    var seqs: ZstdSeq[>..] = [];
    var lits: u8[>..]      = [];
    find_matches(chunk, rep, seqs, lits, level);

    var lit_sec: u8[>..] = [];
    guard encode_zstd_literals_section(lits[..], lit_sec) else { return false; }

    var seq_sec: u8[>..] = [];
    encode_sequences(seqs[..], saved_rep, seq_sec);
    return finalize_zstd_block(chunk, lit_sec[..], seq_sec[..], seqs.len, saved_rep, rep, is_last, out_buf);
}

fn preindex_zstd_dict(
    buf:       const u8[:],
    dict_len:  i64,
    hash_log:  i64,
    hash_mask: u32,
    table:     i32[65536]&,
) {
    var i: i64 = 0;
    let limit = min(dict_len, buf.len);
    while i + 4 <= limit {
        let v4 = goose_core::read_le_u32(buf, i);
        let h = (((v4 * 2654435761) >> (32 - hash_log)) & hash_mask) & 65535;
        table[h as i64] = i as i32;
        i += 1;
    }
}

inline fn is_valid_windowed_match(p: i64, curr: i64, src_base: i64, window_size: i64) -> bool {
    guard p >= 0 && p < curr else { return false; }
    if p >= src_base {
        return (curr - p) <= window_size;
    }
    return (curr - src_base) <= window_size;
}

fn find_windowed_rep0_match(
    buf:         const u8[:],
    curr:        i64,
    block_end:   i64,
    src_base:    i64,
    window_size: i64,
    rep0:        u32,
    v4:          u32,
) -> i64, u32 {
    let r0 = rep0 as i64;
    guard r0 > 0 else { return 0, 0; }
    let p_rep = curr - r0;
    guard is_valid_windowed_match(p_rep, curr, src_base, window_size) else { return 0, 0; }
    guard goose_core::read_le_u32(buf, p_rep) == v4 else { return 0, 0; }
    return count_match_len(buf, p_rep, curr, block_end), rep0;
}

fn find_windowed_hash_match(
    buf:         const u8[:],
    curr:        i64,
    block_end:   i64,
    src_base:    i64,
    window_size: i64,
    v4:          u32,
    hash_log:    i64,
    hash_mask:   u32,
    table:       i32[65536]&,
) -> i64, u32 {
    let h = (((v4 * 2654435761) >> (32 - hash_log)) & hash_mask) & 65535;
    let p = table[h as i64] as i64;
    table[h as i64] = curr as i32;
    guard is_valid_windowed_match(p, curr, src_base, window_size) else { return 0, 0; }
    guard goose_core::read_le_u32(buf, p) == v4 else { return 0, 0; }
    return count_match_len(buf, p, curr, block_end), (curr - p) as u32;
}

fn find_matches_windowed(
    buf:         const u8[:],
    block_start: i64,
    block_end:   i64,
    src_base:    i64,
    window_size: i64,
    rep:         u32[3]&,
    table:       i32[65536]&,
    seqs:        ZstdSeq[>..]&,
    lits:        u8[>..]&,
    level:       i32,
) {
    seqs.clear();
    lits.clear();
    let hash_log = if level <= 1 { 14 } else if level == 2 { 15 } else { 16 };
    let hash_mask = ((1 << hash_log) - 1) as u32;
    var anchor = block_start;
    var curr = block_start;

    while curr + 4 <= block_end {
        let v4 = goose_core::read_le_u32(buf, curr);
        var match_len: i64 = 0;
        var offset:    u32 = 0;
        if level >= 3 {
            match_len, offset = find_windowed_rep0_match(
                buf, curr, block_end, src_base, window_size, rep[0], v4,
            );
        }
        if match_len == 0 {
            match_len, offset = find_windowed_hash_match(
                buf, curr, block_end, src_base, window_size, v4, hash_log, hash_mask, table,
            );
        }
        if match_len >= 4 {
            let lit_len = (curr - anchor) as u32;
            append_lit_span(buf, anchor, curr, lits);
            seqs.push(ZstdSeq { lit_len: lit_len, match_len: match_len as u32, offset: offset });
            update_match_rep(offset, lit_len, rep);
            anchor = curr + match_len;
            curr = anchor;
        } else {
            let step = if level <= 1 { 1 + ((curr - anchor) >> 8) } else { 1 };
            curr += step;
        }
    }
    append_lit_span(buf, anchor, block_end, lits);
}

fn emit_zstd_dict_id_bytes<B>(dict_id: u32, out_buf: B&) -> u8, bool {
    if dict_id == 0 {
        return 0, true;
    }
    if dict_id <= 0xFF {
        return 1, out_buf.try_push(dict_id as u8);
    }
    if dict_id <= 0xFFFF {
        return 2, comp_try_write_le_u16(out_buf, dict_id as u16);
    }
    return 3, comp_try_write_le_u32(out_buf, dict_id);
}

fn emit_zstd_fcs_bytes<B>(total: i64, fcs_flag: u8, out_buf: B&) -> bool {
    if fcs_flag == 0 {
        return out_buf.try_push(total as u8);
    }
    if fcs_flag == 1 {
        return comp_try_write_le_u16(out_buf, (total - 256) as u16);
    }
    if fcs_flag == 2 {
        return comp_try_write_le_u32(out_buf, total as u32);
    }
    guard comp_has_room(out_buf, 8) else { return false; }
    goose_core::write_le_u64(out_buf, total as u64);
    return true;
}

// Emits Zstandard frame header with optional `Dictionary_ID` and `Window_Descriptor` (RFC 8878 §3.1.1.1).
fn emit_zstd_frame_header_ex<B>(
    total:            i64,
    include_checksum: bool,
    dict_id:          u32,
    out_buf:          B&,
) -> bool {
    let single_segment = total <= ZSTD_MAX_WINDOW_SIZE;
    let dict_id_flag: u8 = if dict_id == 0 {
        0
    } else if dict_id <= 0xFF {
        1
    } else if dict_id <= 0xFFFF {
        2
    } else {
        3
    };
    let fcs_flag: u8 = if total < 256 && single_segment {
        0
    } else if total <= 65535 + 256 {
        1
    } else if total <= 4294967295 {
        2
    } else {
        3
    };
    var fhd: u8 = (fcs_flag << 6) | dict_id_flag;
    if single_segment { fhd |= 0x20; }
    if include_checksum { fhd |= 0x04; }
    guard out_buf.try_push(fhd) else { return false; }
    if !single_segment {
        guard out_buf.try_push(0x68 as u8) else { return false; } // 8 MiB Window_Descriptor
    }
    let _, ok_did = emit_zstd_dict_id_bytes(dict_id, out_buf);
    guard ok_did else { return false; }
    return emit_zstd_fcs_bytes(total, fcs_flag, out_buf);
}

fn emit_zstd_raw_blocks<B>(src: const u8[:], out_buf: B&) -> bool {
    let total = src.len;
    var offset: i64 = 0;
    while offset >= 0 && offset < total {
        let chunk_size = min(total - offset, ZSTD_BLOCKSIZE_MAX);
        let next_off = offset + chunk_size;
        let last_bit: u32 = if next_off == total { 1 } else { 0 };
        let block_hdr = last_bit | (ZSTD_BLOCK_TYPE_RAW << 1) | (((chunk_size & 0x3FFFF) as u32) << 3);
        guard offset <= next_off && next_off <= src.len else { return false; }
        let blk = src[offset..next_off];
        guard emit_zstd_u24_le(out_buf, block_hdr) && out_buf.try_append(blk) else {
            return false;
        }
        offset = next_off;
    }
    return true;
}

fn compress_windowed_zstd_blocks<B>(
    buf:         const u8[:],
    src_base:    i64,
    total:       i64,
    window_size: i64,
    rep:         u32[3]&,
    level:       i32,
    out_buf:     B&,
) -> bool {
    var table: i32[65536] = [-1; 65536];
    if src_base > 0 {
        let hash_log = if level <= 1 { 14 } else if level == 2 { 15 } else { 16 };
        let hash_mask = ((1 << hash_log) - 1) as u32;
        preindex_zstd_dict(buf, src_base, hash_log, hash_mask, table);
    }

    var seqs:    ZstdSeq[>..] = [];
    var lits:    u8[>..]      = [];
    var lit_sec: u8[>..]      = [];
    var seq_sec: u8[>..]      = [];
    var offset:  i64          = 0;
    while offset < total {
        let chunk_sz = min(total - offset, ZSTD_BLOCKSIZE_MAX);
        let next_off = offset + chunk_sz;
        let b_start = src_base + offset;
        let b_end = src_base + next_off;
        guard b_start >= 0 && b_end <= buf.len && b_start < b_end else { return false; }

        let saved_rep = rep;
        find_matches_windowed(buf, b_start, b_end, src_base, window_size, rep, table, seqs, lits, level);
        lit_sec.clear();
        seq_sec.clear();
        guard encode_zstd_literals_section(lits[..], lit_sec) else { return false; }
        encode_sequences(seqs[..], saved_rep, seq_sec);
        guard finalize_zstd_block(
            buf[b_start..b_end], lit_sec[..], seq_sec[..], seqs.len,
            saved_rep, rep, next_off == total, out_buf,
        ) else {
            return false;
        }
        offset = next_off;
    }
    return true;
}

fn zstd_compress_nonempty_blocks<B>(
    src:          const u8[:],
    dict_content: const u8[:],
    rep_init:     u32[3],
    level:        i32,
    out_buf:      B&,
) -> bool {
    if level <= 0 {
        return emit_zstd_raw_blocks(src, out_buf);
    }
    init_global_ctables();
    var rep = rep_init;
    let total = src.len;
    let window_size = min(total, ZSTD_MAX_WINDOW_SIZE);
    let d_off = max(0, dict_content.len - ZSTD_MAX_WINDOW_SIZE);
    guard d_off >= 0 && d_off <= dict_content.len else { return false; }
    let d_tail = dict_content[d_off..];
    if d_tail.len == 0 && total <= ZSTD_BLOCKSIZE_MAX {
        return compress_block(src, rep, true, level, out_buf);
    }
    if d_tail.len == 0 {
        return compress_windowed_zstd_blocks(src, 0, total, window_size, rep, level, out_buf);
    }
    var combined: u8[>..] = [];
    combined.append(d_tail);
    combined.append(src);
    return compress_windowed_zstd_blocks(
        combined[..], d_tail.len, total, window_size, rep, level, out_buf,
    );
}

fn zstd_compress_blocks_core<B>(
    src:              const u8[:],
    dict_content:     const u8[:],
    dict_id:          u32,
    rep_init:         u32[3],
    level:            i32,
    include_checksum: bool,
    out_buf:          B&,
) -> bool {
    let total = src.len;
    let saved_len = out_buf.len;
    var committed = false;
    defer if !committed { out_buf.resize(saved_len); };

    guard comp_try_write_le_u32(out_buf, ZSTD_MAGIC) &&
          emit_zstd_frame_header_ex(total, include_checksum, dict_id, out_buf) else {
        return false;
    }
    if total == 0 {
        guard emit_zstd_u24_le(out_buf, 1) else { return false; }
    } else {
        guard zstd_compress_nonempty_blocks(src, dict_content, rep_init, level, out_buf) else {
            return false;
        }
    }
    if include_checksum {
        guard comp_try_write_le_u32(out_buf, xxh64_digest_32(src)) else { return false; }
    }
    committed = true;
    return true;
}

// level 1: fast compression (hash_log 14, step accelerator)
// level 2: balanced compression (hash_log 15)
// level 3: default compression (hash_log 16, rep0 check)
fn zstd_compress_level<B>(src: const u8[:], out_buf: B&, level: i32 = 3, include_checksum: bool = true) -> bool {
    let def_rep: u32[3] = [1, 4, 8];
    return zstd_compress_blocks_core(src, "", 0, def_rep, level, include_checksum, out_buf);
}

// Compresses input slice using Zstandard frame container (level 3 by default).
fn zstd_compress<B>(src: const u8[:], out_buf: B&, include_checksum: bool = true) -> bool {
    return zstd_compress_level(src, out_buf, 3, include_checksum);
}

// Compresses input slice using Zstandard frame container with an external raw or formatted dictionary (RFC 8878 §5).
fn zstd_compress_with_dict<B>(
    src:              const u8[:],
    dict:             const u8[:],
    out_buf:          B&,
    level:            i32  = 3,
    include_checksum: bool = true,
) -> bool {
    var parsed_dict = ParsedZstdDict {};
    let raw_dict, dict_err = prepare_zstd_dict_context(dict, parsed_dict);
    guard dict_err == CompressError.None else { return false; }
    let rep_init: u32[3] = if parsed_dict.is_formatted { parsed_dict.rep } else { [1, 4, 8] };
    let dict_id = if parsed_dict.is_formatted { parsed_dict.dict_id } else { 0 };
    return zstd_compress_blocks_core(src, raw_dict, dict_id, rep_init, level, include_checksum, out_buf);
}

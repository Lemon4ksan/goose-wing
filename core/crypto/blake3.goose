// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// BLAKE3 cryptographic hash function, keyed MAC, and key derivation (KDF) per the
// official BLAKE3 specification (§2 & §5.1). Zero heap allocations and DSE-safe zeroization.
//
// ============================================================================
//  Input bytes -> 64 B blocks -> 1024 B chunks -> binary Merkle parent merges
//  - Unkeyed hash: IV, flags = 0
//  - Keyed MAC:    key_words, flags |= KEYED_HASH (16)
//  - Derive key:   phase 1 hashes context with DERIVE_KEY_CONTEXT (32) into
//                  ctx_key; phase 2 hashes IKM with DERIVE_KEY_MATERIAL (64)
//  - Domain bits:  CHUNK_START (1), CHUNK_END (2), PARENT (4), ROOT (8)
// ============================================================================
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.math;
import core.crypto.ct;

const BLAKE3_OUT_LEN:   i64 = 32;
const BLAKE3_KEY_LEN:   i64 = 32;
const BLAKE3_BLOCK_LEN: i64 = 64;
const BLAKE3_CHUNK_LEN: i64 = 1024;
const BLAKE3_MAX_DEPTH: i64 = 54;

const BLAKE3_CHUNK_START:         u32 = 1;
const BLAKE3_CHUNK_END:           u32 = 2;
const BLAKE3_PARENT:              u32 = 4;
const BLAKE3_ROOT:                u32 = 8;
const BLAKE3_KEYED_HASH:          u32 = 16;
const BLAKE3_DERIVE_KEY_CONTEXT:  u32 = 32;
const BLAKE3_DERIVE_KEY_MATERIAL: u32 = 64;

const BLAKE3_IV: const u32[8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

struct Blake3Output {
    input_cv:    u32[8]  = [0; 8],
    block_words: u32[16] = [0; 16],
    counter:     u64     = 0,
    block_len:   u32     = 0,
    flags:       u32     = 0,
}

struct Blake3ChunkState {
    cv:                u32[8] = [0; 8],
    chunk_counter:     u64    = 0,
    blk_buf:           u8[64] = [0; 64],
    block_len:         i64    = 0,
    blocks_compressed: i64    = 0,
    flags:             u32    = 0,
}

// Incremental BLAKE3 hasher supporting regular hash, keyed MAC, and derive_key modes.
// Invariant(blake3-cv-stack): `cv_stack` holds 54 chaining values (432 `u32` words) to cover
// trees up to 2^54 chunks (2^64 bytes); removing the `BLAKE3_MAX_DEPTH` bound risks overflow.
struct Blake3Hasher {
    chunk:        Blake3ChunkState = Blake3ChunkState { .. },
    key_words:    u32[8]           = [0; 8],
    cv_stack:     u32[432]         = [0; 432],
    cv_stack_len: i64              = 0,
    flags:        u32              = 0,
}

checkfree inline fn blake3_g(
    s:  u32[16]&,
    a:  i64,
    b:  i64,
    c:  i64,
    d:  i64,
    mx: u32,
    my: u32,
) {
    s[a] = s[a] + s[b] + mx;
    s[d] = goose_core::rotr32(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];
    s[b] = goose_core::rotr32(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b] + my;
    s[d] = goose_core::rotr32(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];
    s[b] = goose_core::rotr32(s[b] ^ s[c], 7);
}

checkfree fn blake3_round(s: u32[16]&, m: const u32[16]&) {
    blake3_g(s, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(s, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(s, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(s, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(s, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(s, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(s, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(s, 3, 4, 9, 14, m[14], m[15]);
}

checkfree fn blake3_permute(m: u32[16]&) {
    let p: u32[16] = [
        m[2], m[6], m[3], m[10], m[7], m[0], m[4], m[13],
        m[1], m[11], m[12], m[5], m[9], m[14], m[15], m[8],
    ];
    for i in 16 { m[i] = p[i]; }
}

checkfree fn blake3_compress(
    cv:          const u32[8]&,
    block_words: const u32[16]&,
    counter:     u64,
    block_len:   u32,
    flags:       u32,
) -> u32[16] {
    var s: u32[16] = [0; 16];
    for i in 8 { s[i] = cv[i]; }
    s[8] = BLAKE3_IV[0];
    s[9] = BLAKE3_IV[1];
    s[10] = BLAKE3_IV[2];
    s[11] = BLAKE3_IV[3];
    s[12] = (counter & 0xFFFFFFFF) as u32;
    s[13] = ((counter >> 32) & 0xFFFFFFFF) as u32;
    s[14] = block_len;
    s[15] = flags;

    var blk = block_words;
    for r in 7 {
        blake3_round(s, blk);
        if r < 6 { blake3_permute(blk); }
    }
    for i in 8 {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    return s;
}

checkfree fn blake3_first_8(out: const u32[16]&) -> u32[8] {
    var cv: u32[8] = [0; 8];
    for i in 8 { cv[i] = out[i]; }
    return cv;
}

checkfree fn blake3_words16_from_le(src: const u8[64]&, dst: u32[16]&) {
    for i in 16 {
        dst[i] = goose_core::read_le_u32(src[..], i * 4);
    }
}

checkfree fn blake3_words8_from_le(src: const u8[32]&, dst: u32[8]&) {
    for i in 8 {
        dst[i] = goose_core::read_le_u32(src[..], i * 4);
    }
}

fn blake3_output_cv(o: const Blake3Output&) -> u32[8] {
    var words = blake3_compress(o.input_cv, o.block_words, o.counter, o.block_len, o.flags);
    defer secure_zeroize_u32_slice(words[..]);
    return blake3_first_8(words);
}

fn blake3_output_root_bytes(o: const Blake3Output&, out: u8[:]) {
    guard out.len > 0 else { return; }
    var tmp:   u8[64]  = [0; 64];
    var words: u32[16] = [0; 16];
    defer secure_zeroize_slice(tmp[..]);
    defer secure_zeroize_u32_slice(words[..]);
    let blocks = (out.len - 1) / 64 + 1;
    // Invariant(blake3-xof-counter): Each 64-byte root output block passes its block index `blk`
    // with `BLAKE3_ROOT` set; reusing counter 0 would repeat the first 64 bytes across XOF output.
    for blk in blocks {
        let off = blk * 64;
        words = blake3_compress(
            o.input_cv,
            o.block_words,
            blk as u64,
            o.block_len,
            o.flags | BLAKE3_ROOT,
        );
        for i in 16 { goose_core::write_le_u32_at(tmp[..], i * 4, words[i]); }
        let take = min(64, out.len - off);
        for i in take { out[off + i] = tmp[i]; }
    }
}

inline fn blake3_new_chunk_state(
    key_words:     const u32[8]&,
    chunk_counter: u64,
    flags:         u32,
) -> Blake3ChunkState {
    return Blake3ChunkState {
        cv:            key_words,
        chunk_counter: chunk_counter,
        flags:         flags,
        ..
    };
}

inline fn blake3_chunk_len(cs: const Blake3ChunkState&) -> i64 {
    return BLAKE3_BLOCK_LEN * cs.blocks_compressed + cs.block_len;
}

inline fn blake3_chunk_start_flag(blocks_compressed: i64) -> u32 {
    return if blocks_compressed == 0 { BLAKE3_CHUNK_START } else { 0 };
}

inline fn blake3_flush_full_block(
    cs:          Blake3ChunkState&,
    block_words: u32[16]&,
    comp:        u32[16]&,
) {
    blake3_words16_from_le(cs.blk_buf, block_words);
    let f = cs.flags | blake3_chunk_start_flag(cs.blocks_compressed);
    comp = blake3_compress(cs.cv, block_words, cs.chunk_counter, BLAKE3_BLOCK_LEN as u32, f);
    cs.cv = blake3_first_8(comp);
    cs.blocks_compressed += 1;
    secure_zeroize_slice(cs.blk_buf[..]);
    cs.block_len = 0;
}

fn blake3_chunk_update(cs: Blake3ChunkState&, data: const u8[:]) {
    guard data.len > 0 else { return; }
    var block_words: u32[16] = [0; 16];
    var comp:        u32[16] = [0; 16];
    defer secure_zeroize_u32_slice(block_words[..]);
    defer secure_zeroize_u32_slice(comp[..]);
    if cs.block_len == BLAKE3_BLOCK_LEN {
        blake3_flush_full_block(cs, block_words, comp);
    }
    let blen = cs.block_len;
    guard blen >= 0 && blen <= BLAKE3_BLOCK_LEN else { return; }
    let first_take = min(BLAKE3_BLOCK_LEN - blen, data.len);
    let first_end = blen + first_take;
    guard first_end >= blen && first_end <= BLAKE3_BLOCK_LEN else { return; }
    cs.blk_buf[blen..first_end].copy_from(data[..first_take]);
    cs.block_len = first_end;
    guard first_take < data.len else { return; }
    let tail_blocks = (data.len - first_take - 1) / BLAKE3_BLOCK_LEN + 1;
    var rem = data[first_take..];
    for _ in tail_blocks {
        blake3_flush_full_block(cs, block_words, comp);
        let take = min(BLAKE3_BLOCK_LEN, rem.len);
        cs.blk_buf[..take].copy_from(rem[..take]);
        cs.block_len = take;
        rem = rem[take..];
    }
}

fn blake3_chunk_output(cs: const Blake3ChunkState&) -> Blake3Output {
    var block_words: u32[16] = [0; 16];
    blake3_words16_from_le(cs.blk_buf, block_words);
    let f = cs.flags | blake3_chunk_start_flag(cs.blocks_compressed) | BLAKE3_CHUNK_END;
    return Blake3Output {
        input_cv:    cs.cv,
        block_words: block_words,
        counter:     cs.chunk_counter,
        block_len:   cs.block_len as u32,
        flags:       f,
    };
}

fn blake3_parent_output(
    left_cv:   const u32[8]&,
    right_cv:  const u32[8]&,
    key_words: const u32[8]&,
    flags:     u32,
) -> Blake3Output {
    var words: u32[16] = [0; 16];
    for i in 8 {
        words[i] = left_cv[i];
        words[8 + i] = right_cv[i];
    }
    return Blake3Output {
        input_cv:    key_words,
        block_words: words,
        counter:     0,
        block_len:   BLAKE3_BLOCK_LEN as u32,
        flags:       BLAKE3_PARENT | flags,
    };
}

fn blake3_new_internal(key_words: const u32[8]&, flags: u32) -> Blake3Hasher {
    return Blake3Hasher {
        chunk:     blake3_new_chunk_state(key_words, 0, flags),
        key_words: key_words,
        flags:     flags,
        ..
    };
}

// Constructs a new BLAKE3 hasher for standard hashing.
fn blake3_hasher_new() -> Blake3Hasher {
    return blake3_new_internal(BLAKE3_IV, 0);
}

// Constructs a new BLAKE3 hasher for 32-byte keyed MAC mode.
fn blake3_hasher_new_keyed(key: const u8[32]&) -> Blake3Hasher {
    var key_words: u32[8] = [0; 8];
    defer secure_zeroize_u32_slice(key_words[..]);
    blake3_words8_from_le(key, key_words);
    return blake3_new_internal(key_words, BLAKE3_KEYED_HASH);
}

// Constructs a new BLAKE3 hasher for key derivation (`derive_key`) from a domain context string.
fn blake3_hasher_new_derive_key(context: const u8[:]) -> Blake3Hasher {
    defer secure_scrub_stack();
    var ctx_hasher = blake3_new_internal(BLAKE3_IV, BLAKE3_DERIVE_KEY_CONTEXT);
    defer zeroize_blake3_hasher(ctx_hasher);
    blake3_update(ctx_hasher, context);
    var ctx_key = blake3_finalize(ctx_hasher);
    defer secure_zeroize_32(ctx_key);
    var key_words: u32[8] = [0; 8];
    defer secure_zeroize_u32_slice(key_words[..]);
    blake3_words8_from_le(ctx_key, key_words);
    return blake3_new_internal(key_words, BLAKE3_DERIVE_KEY_MATERIAL);
}

// Zeroizes all secret chaining and block state held inside a `Blake3Hasher`.
fn zeroize_blake3_hasher(h: Blake3Hasher&) {
    secure_zeroize_u32_slice(h.chunk.cv[..]);
    secure_zeroize_slice(h.chunk.blk_buf[..]);
    secure_zeroize_u32_slice(h.key_words[..]);
    secure_zeroize_u32_slice(h.cv_stack[..]);
    h.chunk.chunk_counter = 0;
    h.chunk.block_len = 0;
    h.chunk.blocks_compressed = 0;
    h.chunk.flags = 0;
    h.cv_stack_len = 0;
    h.flags = 0;
}

fn blake3_push_cv(h: Blake3Hasher&, cv: const u32[8]&) {
    guard h.cv_stack_len >= 0 && h.cv_stack_len < BLAKE3_MAX_DEPTH else { return; }
    let base = h.cv_stack_len * 8;
    let end = base + 8;
    guard base >= 0 && end >= base && end <= h.cv_stack.len else { return; }
    h.cv_stack[base..end].copy_from(cv[..]);
    h.cv_stack_len += 1;
}

fn blake3_pop_cv(h: Blake3Hasher&) -> u32[8] {
    var cv: u32[8] = [0; 8];
    guard h.cv_stack_len > 0 && h.cv_stack_len <= BLAKE3_MAX_DEPTH else { return cv; }
    h.cv_stack_len -= 1;
    let base = h.cv_stack_len * 8;
    let end = base + 8;
    guard base >= 0 && end >= base && end <= h.cv_stack.len else { return cv; }
    cv[..].copy_from(h.cv_stack[base..end]);
    // Defense(zeroization): Erase popped subtree chaining values immediately so keyed or derived
    // intermediate states do not persist inside `h.cv_stack` across later chunk rollovers.
    secure_zeroize_u32_slice(h.cv_stack[base..end]);
    return cv;
}

fn blake3_add_chunk_cv(h: Blake3Hasher&, initial_cv: const u32[8]&, total_chunks: u64) {
    var new_cv = initial_cv;
    var left: u32[8] = [0; 8];
    var pout = default<Blake3Output>();
    defer secure_zeroize_u32_slice(new_cv[..]);
    defer secure_zeroize_u32_slice(left[..]);
    defer zeroize_blake3_output(pout);
    defer if (h.flags & (BLAKE3_KEYED_HASH | BLAKE3_DERIVE_KEY_MATERIAL)) != 0 {
        secure_scrub_stack();
    }
    var rem = total_chunks;
    let max_merges = h.cv_stack_len;
    // Invariant(blake3-lazy-merge): Merge only while trailing zero bits exist in `total_chunks`
    // so unmerged subtrees remain on `cv_stack` and only `blake3_finalize_xof` sets `BLAKE3_ROOT`.
    for _ in max_merges {
        if (rem & 1) != 0 { break; }
        left = blake3_pop_cv(h);
        pout = blake3_parent_output(left, new_cv, h.key_words, h.flags);
        new_cv = blake3_output_cv(pout);
        rem >>= 1;
    }
    blake3_push_cv(h, new_cv);
}

inline fn blake3_rollover_chunk(
    h:         Blake3Hasher&,
    chunk_out: Blake3Output&,
    chunk_cv:  u32[8]&,
) {
    chunk_out = blake3_chunk_output(h.chunk);
    chunk_cv = blake3_output_cv(chunk_out);
    let total_chunks = h.chunk.chunk_counter + 1;
    blake3_add_chunk_cv(h, chunk_cv, total_chunks);
    secure_zeroize_u32_slice(h.chunk.cv[..]);
    secure_zeroize_slice(h.chunk.blk_buf[..]);
    h.chunk = blake3_new_chunk_state(h.key_words, total_chunks, h.flags);
}

// 8-lane SoA BLAKE3 G quarter-round for `checkfree simd fn` multi-chunk compression.
checkfree inline fn blake3_g8(
    s:  u32[8][16]&,
    a:  i64,
    b:  i64,
    c:  i64,
    d:  i64,
    mx: const u32[8]&,
    my: const u32[8]&,
) {
    for l in 8 {
        s[a][l] = s[a][l] + s[b][l] + mx[l];
        let x0 = s[d][l] ^ s[a][l];
        s[d][l] = (x0 >> 16) | (x0 << 16);
        s[c][l] = s[c][l] + s[d][l];
        let x1 = s[b][l] ^ s[c][l];
        s[b][l] = (x1 >> 12) | (x1 << 20);
        s[a][l] = s[a][l] + s[b][l] + my[l];
        let x2 = s[d][l] ^ s[a][l];
        s[d][l] = (x2 >> 8) | (x2 << 24);
        s[c][l] = s[c][l] + s[d][l];
        let x3 = s[b][l] ^ s[c][l];
        s[b][l] = (x3 >> 7) | (x3 << 25);
    }
}

checkfree inline fn blake3_round8(s: u32[8][16]&, m: const u32[8][16]&) {
    blake3_g8(s, 0, 4, 8, 12, m[0], m[1]);
    blake3_g8(s, 1, 5, 9, 13, m[2], m[3]);
    blake3_g8(s, 2, 6, 10, 14, m[4], m[5]);
    blake3_g8(s, 3, 7, 11, 15, m[6], m[7]);
    blake3_g8(s, 0, 5, 10, 15, m[8], m[9]);
    blake3_g8(s, 1, 6, 11, 12, m[10], m[11]);
    blake3_g8(s, 2, 7, 8, 13, m[12], m[13]);
    blake3_g8(s, 3, 4, 9, 14, m[14], m[15]);
}

checkfree inline fn blake3_permute8(m: u32[8][16]&) {
    let p: u32[8][16] = [
        m[2], m[6], m[3], m[10], m[7], m[0], m[4], m[13],
        m[1], m[11], m[12], m[5], m[9], m[14], m[15], m[8],
    ];
    for i in 16 {
        for l in 8 { m[i][l] = p[i][l]; }
    }
}

// 8-way parallel BLAKE3 chunk compression (8192 bytes -> 8 chaining values).
// Uses local state arrays (no aliasing `&` parameters) and a compact 7-round loop.
checkfree simd fn blake3_compress_8chunks_simd(
    data:         const u8[:],
    key_words:    const u32[8]&,
    base_counter: u64,
    flags:        u32,
    out_cvs:      u32[8][8]&,
) {
    guard data.len >= 8192 else { return; }
    var cv: u32[8][8]  = [[0; 8]; 8];
    var s:  u32[8][16] = [[0; 8]; 16];
    var m:  u32[8][16] = [[0; 8]; 16];
    for i in 8 {
        let kw = key_words[i];
        for l in 8 { cv[i][l] = kw; }
    }
    let ctr_lo_base = (base_counter & 0xFFFFFFFF) as u32;
    let ctr_hi_base = ((base_counter >> 32) & 0xFFFFFFFF) as u32;
    for blk in 16 {
        let blk_off = blk * 64;
        for w in 16 {
            let w_off = blk_off + w * 4;
            for l in 8 {
                let off = l * 1024 + w_off;
                let b0 = data[off] as u32;
                let b1 = (data[off + 1] as u32) << 8;
                let b2 = (data[off + 2] as u32) << 16;
                let b3 = (data[off + 3] as u32) << 24;
                m[w][l] = b0 | b1 | b2 | b3;
            }
        }
        let bf = flags |
                 (if blk == 0 { BLAKE3_CHUNK_START } else { 0 }) |
                 (if blk == 15 { BLAKE3_CHUNK_END } else { 0 });
        for i in 8 {
            for l in 8 { s[i][l] = cv[i][l]; }
        }
        for l in 8 {
            s[8][l] = BLAKE3_IV[0];
            s[9][l] = BLAKE3_IV[1];
            s[10][l] = BLAKE3_IV[2];
            s[11][l] = BLAKE3_IV[3];
            let c_full = base_counter + (l as u64);
            let c_lo = ctr_lo_base + (l as u32);
            s[12][l] = if c_lo >= ctr_lo_base { c_lo } else { (c_full & 0xFFFFFFFF) as u32 };
            s[13][l] = if c_lo >= ctr_lo_base { ctr_hi_base } else { ((c_full >> 32) & 0xFFFFFFFF) as u32 };
            s[14][l] = BLAKE3_BLOCK_LEN as u32;
            s[15][l] = bf;
        }
        for r in 7 {
            blake3_round8(s, m);
            if r < 6 { blake3_permute8(m); }
        }
        for i in 8 {
            for l in 8 { cv[i][l] = s[i][l] ^ s[i + 8][l]; }
        }
    }
    for l in 8 {
        for i in 8 { out_cvs[l][i] = cv[i][l]; }
    }
}

fn blake3_update_8chunks(h: Blake3Hasher&, data: const u8[:]) {
    guard data.len >= 8192 else { return; }
    var out_cvs: u32[8][8] = [[0; 8]; 8];
    let is_secret = (h.flags & (BLAKE3_KEYED_HASH | BLAKE3_DERIVE_KEY_MATERIAL)) != 0;
    defer if is_secret {
        for i in 8 { secure_zeroize_u32_slice(out_cvs[i][..]); }
        secure_scrub_stack();
    };
    let base_ctr = h.chunk.chunk_counter;
    blake3_compress_8chunks_simd(data, h.key_words, base_ctr, h.flags, out_cvs);
    for l in 8 {
        blake3_add_chunk_cv(h, out_cvs[l], base_ctr + (l as u64) + 1);
    }
    secure_zeroize_u32_slice(h.chunk.cv[..]);
    secure_zeroize_slice(h.chunk.blk_buf[..]);
    h.chunk = blake3_new_chunk_state(h.key_words, base_ctr + 8, h.flags);
}

// Streams input bytes into `h`.
fn blake3_update(h: Blake3Hasher&, input: const u8[:]) {
    guard input.len > 0 else { return; }
    var chunk_out = default<Blake3Output>();
    var chunk_cv: u32[8] = [0; 8];
    defer zeroize_blake3_output(chunk_out);
    defer secure_zeroize_u32_slice(chunk_cv[..]);
    // Defense(stack-scrub): Scrub caller stack frames only in keyed/KDF modes so secret chaining
    // words do not linger after returning without penalizing unkeyed hashing throughput.
    defer if (h.flags & (BLAKE3_KEYED_HASH | BLAKE3_DERIVE_KEY_MATERIAL)) != 0 {
        secure_scrub_stack();
    }
    if blake3_chunk_len(h.chunk) == BLAKE3_CHUNK_LEN {
        blake3_rollover_chunk(h, chunk_out, chunk_cv);
    }
    if blake3_chunk_len(h.chunk) == 0 && input.len <= BLAKE3_CHUNK_LEN {
        blake3_chunk_update(h.chunk, input);
        return;
    }
    var rem = input;
    if blake3_chunk_len(h.chunk) != 0 {
        let first_take = min(BLAKE3_CHUNK_LEN - blake3_chunk_len(h.chunk), rem.len);
        guard first_take >= 0 && first_take <= rem.len else { return; }
        blake3_chunk_update(h.chunk, rem[..first_take]);
        rem = rem[first_take..];
        guard rem.len > 0 else { return; }
        blake3_rollover_chunk(h, chunk_out, chunk_cv);
    }
    // Invariant(blake3-8chunk-root): Strictly `>` 8192 so chunk `base_ctr + 7` is never the final
    // root chunk (a final chunk must defer `BLAKE3_ROOT` until `blake3_finalize_xof`).
    while rem.len > 8 * BLAKE3_CHUNK_LEN {
        blake3_update_8chunks(h, rem[..8192]);
        rem = rem[8192..];
    }
    while rem.len > BLAKE3_CHUNK_LEN {
        blake3_chunk_update(h.chunk, rem[..BLAKE3_CHUNK_LEN]);
        blake3_rollover_chunk(h, chunk_out, chunk_cv);
        rem = rem[BLAKE3_CHUNK_LEN..];
    }
    if rem.len > 0 {
        blake3_chunk_update(h.chunk, rem);
    }
}

inline fn zeroize_blake3_output(o: Blake3Output&) {
    secure_zeroize_u32_slice(o.input_cv[..]);
    secure_zeroize_u32_slice(o.block_words[..]);
    o.counter = 0;
    o.block_len = 0;
    o.flags = 0;
}

// Finalizes the hash into arbitrary-length XOF output `out`.
fn blake3_finalize_xof(h: const Blake3Hasher&, out: u8[:]) {
    defer if (h.flags & (BLAKE3_KEYED_HASH | BLAKE3_DERIVE_KEY_MATERIAL)) != 0 {
        secure_scrub_stack();
    }
    var output = blake3_chunk_output(h.chunk);
    defer zeroize_blake3_output(output);
    var left:  u32[8] = [0; 8];
    var right: u32[8] = [0; 8];
    defer secure_zeroize_u32_slice(left[..]);
    defer secure_zeroize_u32_slice(right[..]);
    var idx = h.cv_stack_len;
    while idx > 0 {
        idx -= 1;
        let base = idx * 8;
        let end = base + 8;
        guard base >= 0 && end >= base && end <= h.cv_stack.len else { break; }
        left[..].copy_from(h.cv_stack[base..end]);
        right = blake3_output_cv(output);
        output = blake3_parent_output(left, right, h.key_words, h.flags);
    }
    blake3_output_root_bytes(output, out);
}

// Finalizes the hash and returns the standard 32-byte digest.
fn blake3_finalize(h: const Blake3Hasher&) -> u8[32] {
    var out: u8[32] = [0; 32];
    blake3_finalize_xof(h, out[..]);
    return out;
}

// Computes the 32-byte BLAKE3 digest of `data`.
fn blake3(data: const u8[:]) -> u8[32] {
    var h = blake3_hasher_new();
    blake3_update(h, data);
    return blake3_finalize(h);
}

// Computes the 32-byte keyed BLAKE3 MAC of `data` using a 32-byte secret `key`.
fn blake3_keyed_hash(key: const u8[32]&, data: const u8[:]) -> u8[32] {
    defer secure_scrub_stack();
    var h = blake3_hasher_new_keyed(key);
    defer zeroize_blake3_hasher(h);
    blake3_update(h, data);
    return blake3_finalize(h);
}

// Derives a 32-byte key from application domain `context` and input key material `ikm`.
fn blake3_derive_key(context: const u8[:], ikm: const u8[:]) -> u8[32] {
    defer secure_scrub_stack();
    var h = blake3_hasher_new_derive_key(context);
    defer zeroize_blake3_hasher(h);
    blake3_update(h, ikm);
    return blake3_finalize(h);
}

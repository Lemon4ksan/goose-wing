// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Constant-time primitives and key zeroization backed by SorinS/goose-crypto.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import crypto.bignum.ct;
import core.io.cork;

namespace core = wing_core;

// ---- constant-time branchless primitives -----------------------------------

inline fn ct_barrier_u8(val: u8) -> u8 {
    return bignum::ct_barrier_u32(val) as! u8;
}

// Wipes 128 KiB of caller-below native stack (matches SorinS/goose-crypto `ct_scrub_stack` default,
// exceeding 2x the deepest 49.3 KiB P-256 ECDH stack frame).
inline fn secure_scrub_stack() {
    bignum::ct_scrub_stack();
}

// Wipes `n` bytes of caller-below native stack for shallow crypto helpers (SHA, HKDF, AES-GCM, C fast paths).
inline fn secure_scrub_stack_bytes(n: i64) {
    guard n > 0 else { return; }
    bignum::ct_scrub_stack(n);
}

// Branchless conditional selection: returns if_true when bit == 1, if_false when bit == 0.
inline fn ct_select_u8(bit: u8, if_true: u8, if_false: u8) -> u8 {
    let mask = ct_barrier_u8(0 - (bit & 1));
    return (if_false & (~mask)) | (if_true & mask);
}

// Branchless 32-byte SIMD XOR-OR difference accumulator for constant-time slice comparison.
checkfree simd fn ct_eq_diff_simd(bytes_a: const u8[:], bytes_b: const u8[:]) -> i64, u8 {
    let n = bytes_a.len;
    guard n == bytes_b.len && n >= 64 else { return 0, 0; }
    var diff: u8  = 0;
    var i:    i64 = 0;
    while i >= 0 && i <= n - 32 {
        let a_blk = bytes_a[i..i + 32];
        let b_blk = bytes_b[i..i + 32];
        for j in 32 {
            diff |= a_blk[j] ^ b_blk[j];
        }
        i += 32;
    }
    return i, diff;
}

// Constant-time slice equality check returning 1 if equal, 0 otherwise without branching on bytes.
fn ct_eq_bytes_bit(bytes_a: const u8[:], bytes_b: const u8[:]) -> u8 {
    guard bytes_a.len == bytes_b.len else { return 0; }
    var off:        i64 = 0;
    var tail_accum: u8  = 0;
    if bytes_a.len >= 64 {
        let next_off, diff_simd = ct_eq_diff_simd(bytes_a, bytes_b);
        off = next_off;
        tail_accum = diff_simd;
    }
    var diff_accum: u32 = 0;
    while off >= 0 && off <= bytes_a.len - 4 && bytes_a.len == bytes_b.len {
        diff_accum |= goose_core::read_le_u32(bytes_a, off) ^ goose_core::read_le_u32(bytes_b, off);
        off += 4;
    }
    guard off >= 0 && bytes_a.len == bytes_b.len else { return 0; }
    for i in off..bytes_a.len {
        tail_accum |= bytes_a[i] ^ bytes_b[i];
    }
    // Defense(ct-compare-barrier): Barrier both the OR-reduced accumulator and final decision bit
    // so -O2/-O3/LTO cannot fold XOR/OR reductions into early-exit branches on secret bytes.
    let total_diff = bignum::ct_barrier_u32(diff_accum | tail_accum);
    let non_zero = (total_diff | (0 - total_diff)) >> 31;
    return ct_barrier_u8((1 - non_zero) as u8);
}

// Constant-time slice equality check: only branches on public length before reading secret bytes.
fn ct_eq_bytes(bytes_a: const u8[:], bytes_b: const u8[:]) -> bool {
    return ct_eq_bytes_bit(bytes_a, bytes_b) == 1;
}

// Constant-time 16-byte authentication tag comparison returning 1 if equal, 0 otherwise.
inline fn ct_eq_tag16_bit(tag_a: const u8[16]&, tag_b: const u8[16]&) -> u8 {
    let diff0 = goose_core::read_le_u64(tag_a[..], 0) ^ goose_core::read_le_u64(tag_b[..], 0);
    let diff1 = goose_core::read_le_u64(tag_a[..], 8) ^ goose_core::read_le_u64(tag_b[..], 8);
    let diff = bignum::ct_barrier_u64(diff0 | diff1);
    let non_zero = (diff | (0 - diff)) >> 63;
    return ct_barrier_u8((1 - non_zero) as u8);
}

// Constant-time 16-byte authentication tag comparison (Poly1305 / AES-GCM).
fn ct_eq_tag16(tag_a: const u8[16]&, tag_b: const u8[16]&) -> bool {
    return ct_eq_tag16_bit(tag_a, tag_b) == 1;
}

// Constant-time all-zero check returning 1 if every byte of `data` is 0, 0 otherwise.
// Invariant(hiss-pure-kernel): Kept pure without FFI barriers so hiss v0.7.0 translates and proves
// `lean/WingProofs/Gen/CoreCryptoCt.lean` and `CoreCryptoCtProps.lean`. Secret callers must wrap
// the return value in `ct_barrier_u8` or `ct_declassify_u8`.
inline fn ct_is_zero_bit(data: const u8[:]) -> u8 {
    var acc: u8 = 0;
    for b in data {
        acc |= b;
    }
    let d = acc as u32;
    let non_zero = (d | (0 - d)) >> 31;
    return (1 - non_zero) as u8;
}

// Constant-time 32-byte MAC comparison (HMAC-SHA256).
fn ct_eq_tag32(tag_a: const u8[32]&, tag_b: const u8[32]&) -> bool {
    let diff0 = goose_core::read_le_u64(tag_a[..], 0) ^ goose_core::read_le_u64(tag_b[..], 0);
    let diff1 = goose_core::read_le_u64(tag_a[..], 8) ^ goose_core::read_le_u64(tag_b[..], 8);
    let diff2 = goose_core::read_le_u64(tag_a[..], 16) ^ goose_core::read_le_u64(tag_b[..], 16);
    let diff3 = goose_core::read_le_u64(tag_a[..], 24) ^ goose_core::read_le_u64(tag_b[..], 24);
    let diff = bignum::ct_barrier_u64(diff0 | diff1 | diff2 | diff3);
    let non_zero = (diff | (0 - diff)) >> 63;
    return ct_barrier_u8((1 - non_zero) as u8) == 1;
}

// Constant-time 48-byte MAC comparison (HMAC-SHA384).
fn ct_eq_tag48(tag_a: const u8[48]&, tag_b: const u8[48]&) -> bool {
    let d0 = goose_core::read_le_u64(tag_a[..], 0) ^ goose_core::read_le_u64(tag_b[..], 0);
    let d1 = goose_core::read_le_u64(tag_a[..], 8) ^ goose_core::read_le_u64(tag_b[..], 8);
    let d2 = goose_core::read_le_u64(tag_a[..], 16) ^ goose_core::read_le_u64(tag_b[..], 16);
    let d3 = goose_core::read_le_u64(tag_a[..], 24) ^ goose_core::read_le_u64(tag_b[..], 24);
    let d4 = goose_core::read_le_u64(tag_a[..], 32) ^ goose_core::read_le_u64(tag_b[..], 32);
    let d5 = goose_core::read_le_u64(tag_a[..], 40) ^ goose_core::read_le_u64(tag_b[..], 40);
    let diff = bignum::ct_barrier_u64(d0 | d1 | d2 | d3 | d4 | d5);
    let non_zero = (diff | (0 - diff)) >> 63;
    return ct_barrier_u8((1 - non_zero) as u8) == 1;
}

extern fn native_secure_zeroize_u16(slice: u16[:]) = "wing_secure_zeroize_u16";
extern fn native_secure_zeroize_i32(slice: i32[:]) = "wing_secure_zeroize_i32";
extern fn native_ct_copy_bytes(dst: u8[:], src: const u8[:]) = "wing_ct_copy_bytes";
extern fn native_ct_declassify(buf: const u8[:]) = "wing_ct_declassify";
extern fn native_ct_declassify_u8(val: u8) -> u8 = "wing_ct_declassify_u8";

fn ct_copy_bytes(dst: u8[:], src: const u8[:]) {
    guard dst.len > 0 && src.len > 0 else { return; }
    native_ct_copy_bytes(dst, src);
}

// Marks a public slice computed from constant-time logic as defined for ctgrind verification.
inline fn ct_declassify_slice(buf: const u8[:]) {
    guard buf.len > 0 else { return; }
    native_ct_declassify(buf);
}

// Marks a public single-byte condition/flag as defined for ctgrind verification.
inline fn ct_declassify_u8(val: u8) -> u8 {
    return native_ct_declassify_u8(val);
}

// ---- secret memory zeroization & KeySlot (secrecy pattern) -----------------

fn secure_zeroize_16(buf: u8[16]&) {
    bignum::ct_zeroize(buf[..]);
}

fn secure_zeroize_32(buf: u8[32]&) {
    bignum::ct_zeroize(buf[..]);
}

fn secure_zeroize_48(buf: u8[48]&) {
    bignum::ct_zeroize(buf[..]);
}

fn secure_zeroize_64(buf: u8[64]&) {
    bignum::ct_zeroize(buf[..]);
}

fn secure_zeroize_slice(buf: u8[:]) {
    guard buf.len > 0 else { return; }
    bignum::ct_zeroize(buf);
}

// Zeroizes a u32 word slice via `goose-crypto` DSE-proof wipe.
inline fn secure_zeroize_u32_slice(buf: u32[:]) {
    guard buf.len > 0 else { return; }
    bignum::ct_zeroize(buf);
}

// Zeroizes a u64 word slice via `goose-crypto` DSE-proof wipe.
inline fn secure_zeroize_u64_slice(buf: u64[:]) {
    guard buf.len > 0 else { return; }
    bignum::ct_zeroize(buf);
}

// Zeroizes a u16 word slice using volatile C stores immune to compiler DSE.
inline fn secure_zeroize_u16_slice(buf: u16[:]) {
    native_secure_zeroize_u16(buf);
}

// Zeroizes an i32 word slice using volatile C stores immune to compiler DSE.
inline fn secure_zeroize_i32_slice(buf: i32[:]) {
    native_secure_zeroize_i32(buf);
}

inline fn crypto_buf_has_room<A>(arr: const A&, needed: i64) -> bool {
    return needed >= 0 && arr.len <= arr.cap && needed <= arr.cap - arr.len;
}

inline fn crypto_buf_has_room(arr: const u8[>..]&, needed: i64) -> bool {
    return needed >= 0;
}

inline fn secure_zeroize_buf_tail<A>(arr: A&, start_len: i64) {
    if start_len >= 0 && start_len < arr.len {
        secure_zeroize_slice(arr[start_len..]);
    }
}

inline fn secure_zeroize_buf_tail(cb: CorkBuffer&, start_len: i64) {
    let end_len = cb.len;
    if start_len >= 0 && start_len < end_len && end_len <= cb.storage.len {
        secure_zeroize_slice(cb.storage[start_len..end_len]);
    }
}

inline fn finish_crypto_out<B>(out: B&, start_len: i64, expected: i64) -> bool {
    guard out.len - start_len == expected else {
        if out.len > start_len {
            secure_zeroize_buf_tail(out, start_len);
            out.resize(start_len);
        }
        return false;
    }
    return true;
}

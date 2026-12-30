// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Secure Hash Algorithms: SHA-256, SHA-384, SHA-512, SHA-512/256 (FIPS 180-4),
// SHA-1 (RFC 3174), HMAC (RFC 2104 / RFC 4231), and HKDF (RFC 5869),
// backed by SorinS/goose-crypto (hardware SHA-NI / AVX2 / ARM64 SHA2).
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.sha256;
import crypto.bignum.sha512;
import crypto.bignum.sha1;
import crypto.bignum.hmac;
import core.crypto.ct;

extern fn native_sha256_blocks_hw(state: u32&, blocks: const u8[:]) -> i64 = "wing_sha256_blocks_hw";
extern fn native_sha256_oneshot_hw(data: const u8[:], out32: u8[:]) -> i32 = "wing_sha256_oneshot_hw";
extern fn native_hmac_sha256_hw(
    key:   const u8[:],
    p1:    const u8[:],
    p2:    const u8[:],
    p3:    const u8[:],
    out32: u8[:],
) -> i32 = "wing_hmac_sha256_hw";
extern fn native_hkdf_expand_sha256_hw(prk: const u8[:], info: const u8[:], out: u8[:]) -> i32 =
    "wing_hkdf_expand_sha256_hw";

// ---- sha-256 (fips 180-4 / rfc 6234) ---------------------------------------

struct Sha256Ctx {
    inner: bignum::Sha256 = bignum::Sha256 {
        h: [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ],
        buf:   [0; 64],
        used:  0,
        total: 0,
    },
}

fn zeroize_sha256_ctx(ctx: Sha256Ctx&) {
    secure_zeroize_u32_slice(ctx.inner.h[..]);
    secure_zeroize_slice(ctx.inner.buf[..]);
    ctx.inner.used = 0;
    ctx.inner.total = 0;
}

fn sha256_update(ctx: Sha256Ctx&, data: const u8[:]) {
    guard data.len > 0 else { return; }
    if ctx.inner.used == 0 && data.len >= 64 {
        let done = native_sha256_blocks_hw(ctx.inner.h[0], data);
        if done > 0 {
            ctx.inner.total += done as u64;
            if done < data.len {
                bignum::sha256_update(ctx.inner, data[done..]);
            }
            return;
        }
    }
    bignum::sha256_update(ctx.inner, data);
}

fn sha256_final(ctx: Sha256Ctx&) -> u8[32] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha256_final(ctx.inner);
}

fn sha256(data: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    if native_sha256_oneshot_hw(data, out[..]) != 0 {
        return out;
    }
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha256(data);
}

// ---- hmac-sha256 & hkdf-sha256 (rfc 2104 / rfc 5869) -----------------------

fn hmac_sha256(key: const u8[:], message: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    if native_hmac_sha256_hw(key, message, "", "", out[..]) != 0 {
        return out;
    }
    defer secure_scrub_stack_bytes(2048);
    return bignum::hmac_sha256(key, message);
}

// Evaluates HMAC-SHA256 across up to three sequential byte slices without heap allocations.
fn hmac_sha256_parts(key: const u8[:], p1: const u8[:], p2: const u8[:], p3: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    if native_hmac_sha256_hw(key, p1, p2, p3, out[..]) != 0 {
        return out;
    }
    defer secure_scrub_stack_bytes(2048);
    return bignum_detail::hmac_sha256_3(key, p1, p2, p3);
}

fn hkdf_extract(salt: const u8[:], ikm: const u8[:]) -> u8[32] {
    var prk: u8[32] = [0; 32];
    let zeros: u8[32] = [0; 32];
    let eff_salt = if salt.len > 0 { salt } else { zeros[..] };
    if native_hmac_sha256_hw(eff_salt, ikm, "", "", prk[..]) != 0 {
        return prk;
    }
    defer secure_scrub_stack_bytes(2048);
    return bignum::hmac_sha256(eff_salt, ikm);
}

fn hkdf_expand_32(prk: const u8[32]&, info: const u8[:]) -> u8[32] {
    var okm: u8[32] = [0; 32];
    let _ = hkdf_expand_bytes_256(prk[..], info, 32, okm[..]);
    return okm;
}

fn hkdf_sha256_32(ikm: const u8[32]&, salt: const u8[:], info: const u8[:]) -> u8[32] {
    var prk = hkdf_extract(salt, ikm[..]);
    defer secure_zeroize_32(prk);
    return hkdf_expand_32(prk, info);
}

// ---- sha-384, sha-512, sha-512/256 (fips 180-4) ----------------------------

struct Sha384Ctx {
    inner: bignum::Sha512 = bignum::Sha512 {
        h: [
            0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
            0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
        ],
        buf:    [0; 128],
        used:   0,
        total:  0,
        outlen: 48,
    },
}

fn zeroize_sha384_ctx(ctx: Sha384Ctx&) {
    secure_zeroize_u64_slice(ctx.inner.h[..]);
    secure_zeroize_slice(ctx.inner.buf[..]);
    ctx.inner.used = 0;
    ctx.inner.total = 0;
}

fn sha384_update(ctx: Sha384Ctx&, data: const u8[:]) {
    bignum::sha512_update(ctx.inner, data);
}

fn sha384_final(ctx: Sha384Ctx&) -> u8[48] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha384_final(ctx.inner);
}

fn sha384(data: const u8[:]) -> u8[48] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha384(data);
}

struct Sha512Ctx {
    inner: bignum::Sha512 = bignum::Sha512 {
        h: [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ],
        buf:    [0; 128],
        used:   0,
        total:  0,
        outlen: 64,
    },
}

fn sha512_update(ctx: Sha512Ctx&, data: const u8[:]) {
    bignum::sha512_update(ctx.inner, data);
}

fn sha512_final(ctx: Sha512Ctx&) -> u8[64] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha512_final(ctx.inner);
}

fn sha512(data: const u8[:]) -> u8[64] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha512(data);
}

struct Sha512_256Ctx {
    inner: bignum::Sha512 = bignum::Sha512 {
        h: [
            0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
            0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2,
        ],
        buf:    [0; 128],
        used:   0,
        total:  0,
        outlen: 32,
    },
}

fn sha512_256_update(ctx: Sha512_256Ctx&, data: const u8[:]) {
    bignum::sha512_update(ctx.inner, data);
}

fn sha512_256_final(ctx: Sha512_256Ctx&) -> u8[32] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha512_256_final(ctx.inner);
}

fn sha512_256(data: const u8[:]) -> u8[32] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha512_256(data);
}

// ---- hmac-sha384, hmac-sha512, hkdf-sha384 (rfc 2104 / rfc 5869) -----------

fn hmac_sha512(key: const u8[:], message: const u8[:]) -> u8[64] {
    defer secure_scrub_stack_bytes(2048);
    return bignum::hmac_sha512(key, message);
}

fn hmac_sha384(key: const u8[:], message: const u8[:]) -> u8[48] {
    defer secure_scrub_stack_bytes(2048);
    return bignum::hmac_sha384(key, message);
}

// Evaluates HMAC-SHA384 across up to three sequential byte slices without heap allocations.
fn hmac_sha384_parts(key: const u8[:], p1: const u8[:], p2: const u8[:], p3: const u8[:]) -> u8[48] {
    defer secure_scrub_stack_bytes(2048);
    var full = bignum_detail::hmac_sha512_3(384, key, p1, p2, p3);
    defer secure_zeroize_64(full);
    var out: u8[48] = [0; 48];
    for i in 48 {
        out[i] = full[i];
    }
    return out;
}

fn hkdf_extract_384(salt: const u8[:], ikm: const u8[:]) -> u8[48] {
    let zeros: u8[48] = [0; 48];
    let eff_salt = if salt.len > 0 { salt } else { zeros[..] };
    return hmac_sha384(eff_salt, ikm);
}

fn hkdf_expand_bytes_256(prk: const u8[:], info: const u8[:], length: u16, out: u8[:]) -> bool {
    let len_i64 = length as i64;
    guard prk.len >= 32 && len_i64 <= 255 * 32 && out.len >= len_i64 else { return false; }
    guard len_i64 > 0 else { return true; }
    if native_hkdf_expand_sha256_hw(prk, info, out[..len_i64]) != 0 {
        return true;
    }
    defer secure_scrub_stack_bytes(2048);
    var prev: u8[32] = [0; 32];
    defer secure_zeroize_32(prev);
    var prev_len: i64   = 0;
    var pos:      i64   = 0;
    var ctr:      u8[1] = [1];
    while pos >= 0 && pos < len_i64 {
        guard prev_len >= 0 && prev_len <= 32 else { return false; }
        prev = bignum_detail::hmac_sha256_3(prk, prev[..prev_len], info, ctr[..]);
        prev_len = 32;
        let take = min(32, len_i64 - pos);
        let next_pos = pos + take;
        guard take > 0 && take <= 32 && next_pos >= pos && next_pos <= out.len else { return false; }
        out[pos..next_pos].copy_from(prev[..take]);
        pos = next_pos;
        ctr[0] += 1;
    }
    return true;
}

fn hkdf_expand_bytes_384(prk: const u8[:], info: const u8[:], length: u16, out: u8[:]) -> bool {
    let len_i64 = length as i64;
    guard prk.len >= 48 && len_i64 <= 255 * 48 && out.len >= len_i64 else { return false; }
    guard len_i64 > 0 else { return true; }
    defer secure_scrub_stack_bytes(2048);
    var prev: u8[48] = [0; 48];
    defer secure_zeroize_48(prev);
    var prev_len: i64   = 0;
    var pos:      i64   = 0;
    var ctr:      u8[1] = [1];
    while pos >= 0 && pos < len_i64 {
        guard prev_len >= 0 && prev_len <= 48 else { return false; }
        var full = bignum_detail::hmac_sha512_3(384, prk, prev[..prev_len], info, ctr[..]);
        prev[..].copy_from(full[..48]);
        secure_zeroize_64(full);
        prev_len = 48;
        let take = min(48, len_i64 - pos);
        let next_pos = pos + take;
        guard take > 0 && take <= 48 && next_pos >= pos && next_pos <= out.len else { return false; }
        out[pos..next_pos].copy_from(prev[..take]);
        pos = next_pos;
        ctr[0] += 1;
    }
    return true;
}

// ---- sha-1 (rfc 3174, for rfc 6455 websocket handshakes) --------------------

fn sha1_compress(state: u32[5]&, chunk: const u8[:]) {
    guard chunk.len >= 64 else { return; }
    bignum_detail::sha1_blocks(state, chunk[..64]);
}

fn sha1(data: const u8[:]) -> u8[20] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::sha1(data); // nosec G401 - legacy protocol hash wrapper
}

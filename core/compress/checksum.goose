// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// The Goose checksum module: SIMD-accelerated CRC-32 (IEEE 802.3) and Adler-32 (RFC 1950).
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";

extern fn native_crc32_simd(initial: u32, buf: const u8[:]) -> u32 = "wing_simd_crc32_update";
extern fn native_adler32_simd(initial: u32, buf: const u8[:]) -> u32 = "wing_simd_adler32_update";

// Computes running CRC-32 value across buf via VPCLMULQDQ/PCLMULQDQ SIMD for >= 16 bytes
// and goose-core Slice-by-8 IEEE 802.3 CRC-32 for short tails.
fn crc32_update(initial: u32, buf: const u8[:]) -> u32 {
    if buf.len >= 16 {
        return native_crc32_simd(initial, buf);
    }
    return goose_core::crc32_ieee_update(initial, buf);
}

fn crc32(buf: const u8[:]) -> u32 {
    return crc32_update(0, buf);
}

// ---- adler-32 (rfc 1950) ---------------------------------------------------

const ADLER_BASE: u32 = 65521;

// Computes running Adler-32 checksum across buf via AVX2/SSSE3 SIMD for >= 16 bytes.
fn adler32_update(initial: u32, buf: const u8[:]) -> u32 {
    if buf.len >= 16 {
        return native_adler32_simd(initial, buf);
    }
    var s1 = (initial & 0xFFFF) % ADLER_BASE;
    var s2 = ((initial >> 16) & 0xFFFF) % ADLER_BASE;
    for b in buf {
        s1 += b;
        s2 += s1;
    }
    s1 %= ADLER_BASE;
    s2 %= ADLER_BASE;
    return (s2 << 16) | s1;
}

// Computes RFC 1950 Adler-32 checksum of buf.
fn adler32(buf: const u8[:]) -> u32 {
    return adler32_update(1, buf);
}

// ---- xxhash-64 (rfc 8878 zstandard content checksum) -----------------------

const XXH64_PRIME1: u64 = 0x9E3779B185EBCA87;
const XXH64_PRIME2: u64 = 0xC2B2AE3D27D4EB4F;
const XXH64_PRIME3: u64 = 0x165667B19E3779F9;
const XXH64_PRIME4: u64 = 0x85EBCA77C2B2AE63;
const XXH64_PRIME5: u64 = 0x27D4EB2F165667C5;

inline fn xxh64_rotl(x: u64, r: u64) -> u64 {
    return goose_core::rotl64(x, r as u32);
}

inline fn xxh64_round(acc: u64, input: u64) -> u64 {
    var a = acc + input * XXH64_PRIME2;
    a = xxh64_rotl(a, 31);
    a = a * XXH64_PRIME1;
    return a;
}

inline fn xxh64_merge_round(acc: u64, val: u64) -> u64 {
    let v = xxh64_round(0, val);
    var a = acc ^ v;
    a = a * XXH64_PRIME1 + XXH64_PRIME4;
    return a;
}

inline fn xxh64_avalanche(hash: u64) -> u64 {
    var h = hash ^ (hash >> 33);
    h = h * XXH64_PRIME2;
    h = h ^ (h >> 29);
    h = h * XXH64_PRIME3;
    h = h ^ (h >> 32);
    return h;
}

// Computes standard 64-bit XXH64 hash with optional seed (default 0).
fn xxh64(buf: const u8[:], seed: u64 = 0) -> u64 {
    let len = buf.len;
    var h64 = seed + XXH64_PRIME5;
    var offset: i64 = 0;

    if len >= 32 {
        var v1 = seed + XXH64_PRIME1 + XXH64_PRIME2;
        var v2 = seed + XXH64_PRIME2;
        var v3 = seed;
        var v4 = seed - XXH64_PRIME1;

        let limit32 = len - 32;
        while offset >= 0 && offset <= limit32 {
            let s = buf[offset..offset + 32];
            v1 = xxh64_round(v1, goose_core::read_le_u64(s, 0));
            v2 = xxh64_round(v2, goose_core::read_le_u64(s, 8));
            v3 = xxh64_round(v3, goose_core::read_le_u64(s, 16));
            v4 = xxh64_round(v4, goose_core::read_le_u64(s, 24));
            offset += 32;
        }

        h64 = xxh64_rotl(v1, 1) + xxh64_rotl(v2, 7) + xxh64_rotl(v3, 12) + xxh64_rotl(v4, 18);
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        h64 = xxh64_merge_round(h64, v4);
    }

    h64 += len as u64;

    while offset >= 0 && offset <= len - 8 {
        let k1 = xxh64_round(0, goose_core::read_le_u64(buf, offset));
        offset += 8;
        h64 = h64 ^ k1;
        h64 = xxh64_rotl(h64, 27) * XXH64_PRIME1 + XXH64_PRIME4;
    }

    if offset >= 0 && offset <= len - 4 {
        h64 = h64 ^ (goose_core::read_le_u32(buf, offset) * XXH64_PRIME1);
        offset += 4;
        h64 = xxh64_rotl(h64, 23) * XXH64_PRIME2 + XXH64_PRIME3;
    }

    guard offset >= 0 && offset <= len else { return xxh64_avalanche(h64); }
    for b in buf[offset..len] {
        h64 = h64 ^ (b * XXH64_PRIME5);
        h64 = xxh64_rotl(h64, 11) * XXH64_PRIME1;
    }

    return xxh64_avalanche(h64);
}

// Computes the RFC 8878 Zstandard 32-bit content checksum (lower 32 bits of XXH64 with seed 0).
fn xxh64_digest_32(buf: const u8[:]) -> u32 {
    return (xxh64(buf, 0) & 0xFFFFFFFF) as u32;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Fast non-cryptographic hash functions (FNV-1a, wyhash64) and hash combinators.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";

const FNV1A_32_OFFSET: u32 = 0x811C9DC5;
const FNV1A_32_PRIME:  u32 = 0x01000193;
const FNV1A_64_OFFSET: u64 = 0xCBF29CE484222325;
const FNV1A_64_PRIME:  u64 = 0x00000100000001B3;

// Computes 32-bit FNV-1a hash over byte slice.
checkfree inline fn fnv1a_32(data: const u8[:]) -> u32 {
    var h: u32 = FNV1A_32_OFFSET;
    for i in data.len {
        h ^= data[i];
        h *= FNV1A_32_PRIME;
    }
    return h;
}

// Computes 64-bit FNV-1a hash over byte slice.
checkfree inline fn fnv1a_64(data: const u8[:]) -> u64 {
    var h = FNV1A_64_OFFSET;
    for i in data.len {
        h ^= data[i];
        h *= FNV1A_64_PRIME;
    }
    return h;
}

const WYHASH_DEFAULT_SECRET: u64[4] = [
    0xa0761d6478bd642f,
    0xe7037ed1a0b428db,
    0x8ebc6af09c88c6e3,
    0x589965cc75374cc3,
];

inline fn wy_read_small(data: const u8[:], len: i64) -> u64 {
    guard len > 0 && len <= data.len else { return 0; }
    let mid = len / 2;
    let last = len - 1;
    return ((data[0] as u64) << 16) |
           ((data[mid] as u64) << 8) |
           data[last];
}

inline fn wyhash_finalize(a: u64, b: u64, seed: u64, len: i64, secret: const u64[4]&) -> u64 {
    let lo, hi = goose_core::mul_wide_u64(a ^ secret[1], b ^ seed);
    return goose_core::wymum(lo ^ secret[0] ^ (len as u64), hi ^ secret[1]);
}

// Canonical WyHash64 non-cryptographic 64-bit hash function.
fn wyhash64_with_secret(data: const u8[:], seed_in: u64, secret: const u64[4]&) -> u64 {
    let len = data.len;
    var seed = seed_in ^ goose_core::wymum(seed_in ^ secret[0], secret[1]);
    if len <= 16 {
        if len >= 4 {
            let half = (len >> 3) << 2;
            let a = ((goose_core::read_le_u32(data, 0) as u64) << 32) | goose_core::read_le_u32(data, half);
            let b_hi = (goose_core::read_le_u32(data, len - 4) as u64) << 32;
            let b = b_hi | goose_core::read_le_u32(data, len - 4 - half);
            return wyhash_finalize(a, b, seed, len, secret);
        }
        let a = if len > 0 { wy_read_small(data, len) } else { 0 };
        return wyhash_finalize(a, 0, seed, len, secret);
    }
    var i = len;
    var p = 0;
    if i > 48 {
        var see1 = seed;
        var see2 = seed;
        while i > 48 {
            seed = goose_core::wymum(
                goose_core::read_le_u64(data, p) ^ secret[1],
                goose_core::read_le_u64(data, p + 8) ^ seed,
            );
            see1 = goose_core::wymum(
                goose_core::read_le_u64(data, p + 16) ^ secret[2],
                goose_core::read_le_u64(data, p + 24) ^ see1,
            );
            see2 = goose_core::wymum(
                goose_core::read_le_u64(data, p + 32) ^ secret[3],
                goose_core::read_le_u64(data, p + 40) ^ see2,
            );
            p += 48;
            i -= 48;
        }
        seed ^= see1 ^ see2;
    }
    while i > 16 {
        seed = goose_core::wymum(
            goose_core::read_le_u64(data, p) ^ secret[1],
            goose_core::read_le_u64(data, p + 8) ^ seed,
        );
        i -= 16;
        p += 16;
    }
    let a = goose_core::read_le_u64(data, len - 16);
    let b = goose_core::read_le_u64(data, len - 8);
    return wyhash_finalize(a, b, seed, len, secret);
}

inline fn wyhash64(data: const u8[:], seed: u64 = 0) -> u64 {
    return wyhash64_with_secret(data, seed, WYHASH_DEFAULT_SECRET);
}

// Golden ratio non-commutative hash combiner (64-bit).
inline fn hash_combine_u64(seed: u64, val: u64) -> u64 {
    return seed ^ (val + 0x9e3779b97f4a7c15 + (seed << 6) + (seed >> 2));
}

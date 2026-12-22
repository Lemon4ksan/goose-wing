// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Constant-time branchless arithmetic, bit masking, and bounds clamping.
// Protects against timing side-channel attacks and CPU branch mispredictions.
namespace wing_core;

import std;

// Fundamental integer boundary constants
const U64_MAX: u64 = 0xFFFFFFFFFFFFFFFF;
const I32_MIN: i32 = -2147483647 - 1;
const I64_MIN: i64 = -9223372036854775807 - 1;
const I64_MAX: i64 = 9223372036854775807;

// Returns 1 if x == 0, 0 otherwise (branchless 32-bit).
checkfree inline fn ct_is_zero_u32(x: u32) -> u32 {
    return 1 ^ (((x | (0 - x)) >> 31) & 1);
}

// Returns 1 if x == 0, 0 otherwise (branchless 64-bit).
checkfree inline fn ct_is_zero_u64(x: u64) -> u64 {
    return 1 ^ (((x | (0 - x)) >> 63) & 1);
}

// Returns 1 if a == b, 0 otherwise (branchless 32-bit).
checkfree inline fn ct_eq_u32(a: u32, b: u32) -> u32 {
    let diff = a ^ b;
    return 1 ^ (((diff | (0 - diff)) >> 31) & 1);
}

// Returns 1 if a < b, 0 otherwise (branchless unsigned 32-bit comparison).
checkfree inline fn ct_lt_u32(a: u32, b: u32) -> u32 {
    let diff = a - b;
    let bit = ((~a & b) | ((~a ^ b) & diff)) >> 31;
    return bit & 1;
}

// Returns 1 if a < b, 0 otherwise (branchless unsigned 64-bit comparison).
checkfree inline fn ct_lt_u64(a: u64, b: u64) -> u64 {
    let diff = a - b;
    let bit = ((~a & b) | ((~a ^ b) & diff)) >> 63;
    return bit & 1;
}

extern fn ct_barrier_u32(val: u32) -> u32 = "wing_ct_barrier_u32";
extern fn ct_barrier_u64(val: u64) -> u64 = "wing_ct_barrier_u64";

// Creates an all-ones mask (0xFFFFFFFF) if bit == 1, or 0 if bit == 0.
checkfree inline fn ct_mask_u32(bit: u32) -> u32 {
    return ct_barrier_u32(0 - (bit & 1));
}

// Creates an all-ones mask (0xFFFFFFFFFFFFFFFF) if bit == 1, or 0 if bit == 0.
checkfree inline fn ct_mask_u64(bit: u64) -> u64 {
    return ct_barrier_u64(0 - (bit & 1));
}

// Constant-time multiplexer: returns if_true when mask is ~0, if_false when mask is 0.
checkfree inline fn ct_select_u32(mask: u32, if_true: u32, if_false: u32) -> u32 {
    return (if_false & (~mask)) | (if_true & mask);
}

// Constant-time multiplexer: returns if_true when mask is ~0, if_false when mask is 0.
checkfree inline fn ct_select_u64(mask: u64, if_true: u64, if_false: u64) -> u64 {
    return (if_false & (~mask)) | (if_true & mask);
}

// Branchless unsigned minimum (64-bit).
inline fn ct_min_u64(a: u64, b: u64) -> u64 {
    let mask = ct_mask_u64(ct_lt_u64(a, b));
    return ct_select_u64(mask, a, b);
}

// Branchless unsigned maximum (64-bit).
inline fn ct_max_u64(a: u64, b: u64) -> u64 {
    let mask = ct_mask_u64(ct_lt_u64(b, a));
    return ct_select_u64(mask, a, b);
}

// Branchless signed minimum (64-bit).
// Defense(signed-overflow): Subtracts in wrapping u64 and folds (a ^ b) into the sign bit so
// extreme pairs like I64_MIN - 1 do not abort in debug builds.
inline fn ct_min_i64(a: i64, b: i64) -> i64 {
    let ua = a as! u64;
    let ub = b as! u64;
    let diff = (ua - ub) as! i64;
    let s = ((diff ^ ((a ^ b) & (diff ^ a))) >> 63) & 1;
    let mask = ct_mask_u64(s as! u64);
    return ct_select_u64(mask, ua, ub) as! i64;
}

// Branchless signed maximum (64-bit).
// Defense(signed-overflow): Subtracts in wrapping u64 and folds (a ^ b) into the sign bit so
// extreme pairs like I64_MIN - 1 do not abort in debug builds.
inline fn ct_max_i64(a: i64, b: i64) -> i64 {
    let ua = a as! u64;
    let ub = b as! u64;
    let diff = (ub - ua) as! i64;
    let s = ((diff ^ ((a ^ b) & (diff ^ b))) >> 63) & 1;
    let mask = ct_mask_u64(s as! u64);
    return ct_select_u64(mask, ua, ub) as! i64;
}

// Branchless absolute value for i64 without branching.
// Defense(signed-overflow): Computes branchless abs in wrapping u64 so I64_MIN does not trigger a
// signed overflow abort in debug builds.
inline fn ct_abs_i64(x: i64) -> i64 {
    let mask = x >> 63;
    let ux = x as! u64;
    let umask = mask as! u64;
    return (((ux ^ umask) - umask) as! i64);
}

// Clamps signed 64-bit value into [low, high] in constant time.
inline fn clamp_i64(val: i64, low: i64, high: i64) -> i64 {
    return ct_min_i64(ct_max_i64(val, low), high);
}

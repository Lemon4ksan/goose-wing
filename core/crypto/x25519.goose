// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic zero-allocation Curve25519 Diffie-Hellman Key Exchange (RFC 7748).
// Backed by pure 0-BCE Goose Fe9 comb/ladder with C fast-path and bounded DSE-proof stack scrubbing.
// === X25519 Key Exchange (core/crypto/x25519.goose, RFC 7748) ===
//
//   scalar -> x25519_base_scalarmult (pure-Goose CT Fe9 comb, u = (Z+Y)/(Z-Y))
//   (scalar, point) -> x25519_scalarmult / x25519_shared_secret (rejects all-zero)
//
// Usage:
//   let pk = core::x25519_base_scalarmult(sk);
//   let ss, ok = core::x25519_shared_secret(sk, peer_pk);
// ===
namespace wing_core;

import std;
import core.crypto.ct;
import core.crypto.fe25519_internal;

extern fn native_x25519_scalarmult(scalar: const u8[:], point: const u8[:], out: u8[:]) -> i32 =
    "wing_x25519_scalarmult";
extern fn native_x25519_base(scalar: const u8[:], out: u8[:]) -> i32 = "wing_x25519_base";
extern fn native_x25519_shared(scalar: const u8[:], point: const u8[:], out: u8[:]) -> i32 =
    "wing_x25519_shared";

// Performs constant-time Curve25519 scalar multiplication (RFC 7748 §5).
// Defense(x25519-zero-secret): Masks non-canonical MSB and rejects all-zero shared secrets from
// low-order points (RFC 7748 Sections 5 and 6.1).
fn x25519_scalarmult(scalar: const u8[32]&, point: const u8[32]&) -> u8[32] {
    defer secure_scrub_stack_bytes(4096);
    var out: u8[32] = [0; 32];
    if native_x25519_scalarmult(scalar[..], point[..], out[..]) != 0 {
        return out;
    }
    return x25519_scalarmult_fe9(scalar, point);
}

// Multiplies scalar by the standard Curve25519 base point u = 9.
fn x25519_base_scalarmult(scalar: const u8[32]&) -> u8[32] {
    defer secure_scrub_stack_bytes(4096);
    var out: u8[32] = [0; 32];
    if native_x25519_base(scalar[..], out[..]) != 0 {
        return out;
    }
    return x25519_base_fe9(scalar);
}

// Constant-time check if 32-byte shared secret is all zeros (RFC 7748 §6.1).
fn x25519_is_all_zero(ss: const u8[32]&) -> bool {
    let zero: u8[32] = [0; 32];
    return ct_eq_tag32(ss, zero);
}

// Performs X25519 Diffie-Hellman shared secret calculation (RFC 7748 §6.1).
// Returns (shared_secret, true) on success, or ([0; 32], false) on low-order point.
fn x25519_shared_secret(scalar: const u8[32]&, point: const u8[32]&) -> u8[32], bool {
    defer secure_scrub_stack_bytes(4096);
    var out: u8[32] = [0; 32];
    let rc = native_x25519_shared(scalar[..], point[..], out[..]);
    if rc > 0 { return out, true; }
    if rc < 0 { return out, false; }
    out = x25519_scalarmult_fe9(scalar, point);
    let ok = !x25519_is_all_zero(out);
    return out, ok;
}

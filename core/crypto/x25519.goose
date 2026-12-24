// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic zero-allocation Curve25519 Diffie-Hellman Key Exchange (RFC 7748).
// Backed by SorinS/goose-crypto with DSE-proof stack scrubbing.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.x25519;
import core.crypto.ct;

extern fn native_x25519_scalarmult(scalar: const u8[:], point: const u8[:], out: u8[:]) -> i32 =
    "wing_x25519_scalarmult";
extern fn native_x25519_base(scalar: const u8[:], out: u8[:]) -> i32 = "wing_x25519_base";
extern fn native_x25519_shared(scalar: const u8[:], point: const u8[:], out: u8[:]) -> i32 =
    "wing_x25519_shared";

// Performs constant-time Curve25519 scalar multiplication (RFC 7748 §5).
// Defense(x25519-zero-secret): Masks non-canonical MSB and rejects all-zero shared secrets from
// low-order points (RFC 7748 Sections 5 and 6.1).
fn x25519_scalarmult(scalar: const u8[32]&, point: const u8[32]&) -> u8[32] {
    defer secure_scrub_stack();
    var out: u8[32] = [0; 32];
    if native_x25519_scalarmult(scalar[..], point[..], out[..]) != 0 {
        return out;
    }
    return bignum::x25519(scalar[..], point[..]);
}

// Multiplies scalar by the standard Curve25519 base point u = 9.
fn x25519_base_scalarmult(scalar: const u8[32]&) -> u8[32] {
    defer secure_scrub_stack();
    var out: u8[32] = [0; 32];
    if native_x25519_base(scalar[..], out[..]) != 0 {
        return out;
    }
    return bignum::x25519_base(scalar[..]);
}

// Constant-time check if 32-byte shared secret is all zeros (RFC 7748 §6.1).
fn x25519_is_all_zero(ss: const u8[32]&) -> bool {
    let zero: u8[32] = [0; 32];
    return ct_eq_tag32(ss, zero);
}

// Performs X25519 Diffie-Hellman shared secret calculation (RFC 7748 §6.1).
// Returns (shared_secret, true) on success, or ([0; 32], false) on low-order point.
fn x25519_shared_secret(scalar: const u8[32]&, point: const u8[32]&) -> u8[32], bool {
    defer secure_scrub_stack();
    var out: u8[32] = [0; 32];
    let rc = native_x25519_shared(scalar[..], point[..], out[..]);
    if rc > 0 { return out, true; }
    if rc < 0 { return out, false; }
    return bignum::x25519_shared(scalar[..], point[..]);
}

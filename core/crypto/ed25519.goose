// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Edwards-curve Digital Signature Algorithm (Ed25519) (RFC 8032).
// Backed by SorinS/goose-crypto@v0.9.8 with built-in strict small-order point rejection.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import crypto.bignum.ed25519;
import core.crypto.ct;

struct Ed25519KeyPair {
    seed:       u8[32] = [0; 32],
    public_key: u8[32] = [0; 32],
}

// Derives the 32-byte Ed25519 public key from a 32-byte seed (RFC 8032 §5.1.5).
fn ed25519_public_key(seed: const u8[32]&) -> u8[32] {
    defer secure_scrub_stack();
    return bignum::ed25519_public(seed[..]);
}

// Derives a key pair from a 32-byte seed (RFC 8032 §5.1.5).
fn ed25519_keypair(seed: const u8[32]&) -> Ed25519KeyPair {
    let pub_key = ed25519_public_key(seed);
    return Ed25519KeyPair {
        seed:       seed,
        public_key: pub_key,
    };
}

// Signs an arbitrary message using a 32-byte seed and precomputed public key (RFC 8032 §5.1.6).
fn ed25519_sign_with_pub(
    seed:    const u8[32]&,
    pub_key: const u8[32]&,
    message: const u8[:],
) -> u8[64] {
    let _ = pub_key;
    defer secure_scrub_stack();
    return bignum::ed25519_sign(seed[..], message);
}

// Signs an arbitrary byte message using a 32-byte seed (RFC 8032 §5.1.6).
fn ed25519_sign(seed: const u8[32]&, message: const u8[:]) -> u8[64] {
    defer secure_scrub_stack();
    return bignum::ed25519_sign(seed[..], message);
}

// Verifies a 64-byte Ed25519 signature against a 32-byte public key (RFC 8032 §5.1.7).
// Delegates directly to `goose-crypto` strict verification (small-order A/R rejection built in).
fn ed25519_verify(public_key: const u8[32]&, message: const u8[:], signature: const u8[64]&) -> bool {
    return bignum::ed25519_verify_strict(public_key[..], message, signature[..]);
}

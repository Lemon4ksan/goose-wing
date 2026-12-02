// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Edwards-curve Digital Signature Algorithm (Ed25519) (RFC 8032).
// Backed by SorinS/goose-crypto with strict small-order point rejection and stack scrubbing.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import crypto.bignum.ed25519;
import core.crypto.ct;

struct Ed25519KeyPair {
    seed:       u8[32] = [0; 32],
    public_key: u8[32] = [0; 32],
}

// Ed25519 base-point subgroup order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
const ED25519_L_BYTES: const u8[32] = [
    0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
    0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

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
    defer secure_scrub_stack();
    let _ = pub_key;
    return bignum::ed25519_sign(seed[..], message);
}

// Signs an arbitrary byte message using a 32-byte seed (RFC 8032 §5.1.6).
fn ed25519_sign(seed: const u8[32]&, message: const u8[:]) -> u8[64] {
    defer secure_scrub_stack();
    return bignum::ed25519_sign(seed[..], message);
}

// Verifies a 64-byte Ed25519 signature against a 32-byte public key (RFC 8032 §5.1.7).
// Uses strict verification rejecting small-order public keys and small-order R components.
fn ed25519_verify(public_key: const u8[32]&, message: const u8[:], signature: const u8[64]&) -> bool {
    return bignum::ed25519_verify_strict(public_key[..], message, signature[..]);
}

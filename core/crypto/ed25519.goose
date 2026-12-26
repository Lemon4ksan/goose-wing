// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Edwards-curve Digital Signature Algorithm (Ed25519) (RFC 8032).
// Pure 0-BCE Goose radix-2^28.33 (Fe9, 3-way Karatsuba) engine with constant-time
// 32x8 radix-16 comb signing, Straus wNAF verification, and strict small-order rejection.
// === Ed25519 Signature Engine (core/crypto/ed25519.goose, RFC 8032) ===
//
//   seed -> ed25519_public_key / ed25519_sign / ed25519_sign_with_pub (CT Fe9 comb)
//   (pub, msg, sig) -> ed25519_verify (Straus wNAF + strict canonical/E[8] rejection)
//
// Usage:
//   let pk = core::ed25519_public_key(seed);
//   let sig = core::ed25519_sign_with_pub(seed, pk, msg);
//   let ok = core::ed25519_verify(pk, msg, sig);
// ===
namespace wing_core;

import std;
import core.crypto.ct;
import core.crypto.sha;
import core.crypto.fe25519_internal;

struct Ed25519KeyPair {
    seed:       u8[32] = [0; 32],
    public_key: u8[32] = [0; 32],
}

// Derives the 32-byte Ed25519 public key from a 32-byte seed (RFC 8032 §5.1.5).
fn ed25519_public_key(seed: const u8[32]&) -> u8[32] {
    defer secure_scrub_stack_bytes(8192);
    var az = sha512(seed[..]);
    var a: u8[32] = [0; 32];
    defer {
        secure_zeroize_64(az);
        secure_zeroize_32(a);
    };
    for i in 32 { a[i] = az[i]; }
    clamp_curve25519_scalar(a);
    let pt = ge_scalarmult_base_ct(a);
    return ge_p3_tobytes_with_inv(pt, fe9_inv(pt.z));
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
    defer secure_scrub_stack_bytes(8192);
    var az = sha512(seed[..]);
    var a: u8[32] = [0; 32];
    var r_hash = sha512_parts_2(az[32..64], message);
    var r_sc = sc_reduce_64(r_hash);
    defer {
        secure_zeroize_64(az);
        secure_zeroize_32(a);
        secure_zeroize_64(r_hash);
        secure_zeroize_32(r_sc);
    };
    for i in 32 { a[i] = az[i]; }
    clamp_curve25519_scalar(a);

    let r_pt = ge_scalarmult_base_ct(r_sc);
    let r_bytes = ge_p3_tobytes_with_inv(r_pt, fe9_inv(r_pt.z));

    var h_hash = sha512_parts_3(r_bytes[..], pub_key[..], message);
    var h_sc = sc_reduce_64(h_hash);
    defer {
        secure_zeroize_64(h_hash);
        secure_zeroize_32(h_sc);
    };
    let s_bytes = sc_muladd(h_sc, a, r_sc);

    var sig: u8[64] = [0; 64];
    for i in 32 {
        sig[i] = r_bytes[i];
        sig[32 + i] = s_bytes[i];
    }
    return sig;
}

// Signs an arbitrary byte message using a 32-byte seed (RFC 8032 §5.1.6).
// Uses Montgomery batch inversion on (A.Z, R.Z) to eliminate a second field inversion.
fn ed25519_sign(seed: const u8[32]&, message: const u8[:]) -> u8[64] {
    defer secure_scrub_stack_bytes(8192);
    var az = sha512(seed[..]);
    var a: u8[32] = [0; 32];
    var r_hash = sha512_parts_2(az[32..64], message);
    var r_sc = sc_reduce_64(r_hash);
    defer {
        secure_zeroize_64(az);
        secure_zeroize_32(a);
        secure_zeroize_64(r_hash);
        secure_zeroize_32(r_sc);
    };
    for i in 32 { a[i] = az[i]; }
    clamp_curve25519_scalar(a);

    let a_pt = ge_scalarmult_base_ct(a);
    let r_pt = ge_scalarmult_base_ct(r_sc);
    let az_rz = fe9_mul(a_pt.z, r_pt.z);
    let inv_both = fe9_inv(az_rz);
    let a_bytes = ge_p3_tobytes_with_inv(a_pt, fe9_mul(inv_both, r_pt.z));
    let r_bytes = ge_p3_tobytes_with_inv(r_pt, fe9_mul(inv_both, a_pt.z));

    var h_hash = sha512_parts_3(r_bytes[..], a_bytes[..], message);
    var h_sc = sc_reduce_64(h_hash);
    defer {
        secure_zeroize_64(h_hash);
        secure_zeroize_32(h_sc);
    };
    let s_bytes = sc_muladd(h_sc, a, r_sc);

    var sig: u8[64] = [0; 64];
    for i in 32 {
        sig[i] = r_bytes[i];
        sig[32 + i] = s_bytes[i];
    }
    return sig;
}

// Verifies a 64-byte Ed25519 signature against a 32-byte public key (RFC 8032 §5.1.7).
// Enforces canonical S < L, canonical y < p, and strict small-order E[8] point rejection on A and R.
// Uses Antipa 128-bit 4-way Straus verification modulo 8L (odd u) with 255-bit Straus fallback.
fn ed25519_verify(public_key: const u8[32]&, message: const u8[:], signature: const u8[64]&) -> bool {
    var r_bytes: u8[32] = [0; 32];
    var s_bytes: u8[32] = [0; 32];
    for i in 32 {
        r_bytes[i] = signature[i];
        s_bytes[i] = signature[32 + i];
    }
    guard sc_is_canonical(s_bytes) else { return false; }

    var a_neg = GeP3 { .. };
    guard ge_frombytes_negate_strict(public_key, a_neg) else { return false; }
    var r_neg = GeP3 { .. };
    guard ge_frombytes_negate_strict(r_bytes, r_neg) else { return false; }

    let h_hash = sha512_parts_3(r_bytes[..], public_key[..], message);
    let h_sc = sc_reduce_64(h_hash);

    var u_sc: u8[32] = [0; 32];
    var v_sc: u8[32] = [0; 32];
    var v_neg = false;
    if sc_half_gcd_mod_8l(h_sc, u_sc, v_sc, v_neg) {
        if v_neg {
            a_neg.x = fe9_neg(a_neg.x);
            a_neg.t = fe9_neg(a_neg.t);
        }
        let zero32: u8[32] = [0; 32];
        let w_sc = sc_muladd(u_sc, s_bytes, zero32);
        let acc = ge_quad_scalarmult_132(w_sc, v_sc, a_neg, u_sc, r_neg);
        return ge_p2_is_identity(acc);
    }

    let r_calc = ge_double_scalarmult_vartime(h_sc, a_neg, s_bytes);
    let r_check = ge_p2_tobytes(r_calc);
    return ct_eq_tag32(r_check, r_bytes);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// FIPS 202 SHA3/SHAKE and FIPS 203 ML-KEM polynomial helpers backed by SorinS/goose-crypto.
// ============================================================================
// Post-Quantum SHA3 and Poly256 Helpers (tls/pq_ntt_internal.goose, FIPS 202)
// ----------------------------------------------------------------------------
//   data -> sha3_256 -> 32-byte digest (backed by SorinS/goose-crypto)
//   FIPS 203 modulus constant FIPS203_Q and Poly256 layout
//
// Usage:
//   let digest = sha3_256(msg);
// ============================================================================
namespace wing_tls_internal;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.sha3;
import crypto.bignum.mlkem;
import core;

namespace core = wing_core;

const FIPS203_Q: i32 = 3329;

struct Poly256 {
    coeffs: i32[256] = [0; 256],
}

fn sha3_256(data: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    let _ = bignum::sha3_into(256, data, out[..]);
    return out;
}

fn sha3_512(data: const u8[:]) -> u8[64] {
    var out: u8[64] = [0; 64];
    let _ = bignum::sha3_into(512, data, out[..]);
    return out;
}

fn shake128_squeeze(data: const u8[:], out: u8[:]) {
    var st = bignum::shake_init(128);
    bignum::sha3_update(st, data);
    bignum::shake_read(st, out);
}

fn shake256_squeeze(data: const u8[:], out: u8[:]) {
    var st = bignum::shake_init(256);
    bignum::sha3_update(st, data);
    bignum::shake_read(st, out);
}

// FIPS 203 Section 4.1: J(z || c) = SHAKE256(z || c, 32).
fn ml_kem_j(z: const u8[:], ct: const u8[:]) -> u8[32] {
    defer core::secure_scrub_stack();
    var st = bignum::shake_init(256);
    defer core::secure_zeroize_u64_slice(st.a[..]);
    bignum::sha3_update(st, z);
    bignum::sha3_update(st, ct);
    var out: u8[32] = [0; 32];
    bignum::shake_read(st, out[..]);
    return out;
}

fn poly_add(a: const Poly256&, b: const Poly256&) -> Poly256 {
    var out = Poly256 {};
    for i in 256 {
        var s = a.coeffs[i] + b.coeffs[i];
        if s >= FIPS203_Q { s -= FIPS203_Q; }
        out.coeffs[i] = s;
    }
    return out;
}

fn poly_sub(a: const Poly256&, b: const Poly256&) -> Poly256 {
    var out = Poly256 {};
    for i in 256 {
        var d = a.coeffs[i] - b.coeffs[i];
        if d < 0 { d += FIPS203_Q; }
        out.coeffs[i] = d;
    }
    return out;
}

fn poly_ntt(f_in: const Poly256&) -> Poly256 {
    var tmp: i16[256] = [0; 256];
    for i in 256 { tmp[i] = f_in.coeffs[i] as! i16; }
    bignum_detail::mlkem_ntt(tmp[..]);
    var out = Poly256 {};
    for i in 256 { out.coeffs[i] = bignum_detail::mlkem_canon(tmp[i]); }
    return out;
}

fn poly_invntt(f_in: const Poly256&) -> Poly256 {
    var tmp: i16[256] = [0; 256];
    for i in 256 { tmp[i] = f_in.coeffs[i] as! i16; }
    bignum_detail::mlkem_ntt_inv(tmp[..]);
    var out = Poly256 {};
    for i in 256 { out.coeffs[i] = bignum_detail::mlkem_canon(tmp[i]); }
    return out;
}

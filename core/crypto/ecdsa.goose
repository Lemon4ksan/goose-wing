// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ECDSA and ECDH over NIST P-256 (secp256r1) and P-384 (secp384r1).
// Backed by SorinS/goose-crypto (precomputed P-256 table and fixed-width 64-bit Montgomery engine)
// with cached module-level Curve parameters and DSE-proof stack scrubbing.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.ec;
import crypto.bignum.mont;
import core.crypto.ct;
import core.crypto.sha;

extern fn native_p256_pubkey(priv: const u8[:], out65: u8[:]) -> i32 = "wing_p256_pubkey";
extern fn native_p256_ecdh(priv: const u8[:], peer65: const u8[:], out32: u8[:]) -> i32 = "wing_p256_ecdh";
extern fn native_p256_ecdsa_sign(priv: const u8[:], msg: const u8[:], out64: u8[:]) -> i32 =
    "wing_p256_ecdsa_sign";

// Cached curve structs avoid re-parsing hex constants and recomputing Montgomery R^2 on every call.
let C_P256: bignum::Curve = bignum::p256();
let C_P384: bignum::Curve = bignum::p384();

// Defense(ec-stack-scrub): Bounded volatile stack scrubs sized above measured GCC -O2/-O3 peak
// frame depths (scalar 176B, native P-256 <=2.6 KiB, bignum pubkey <=16.3 KiB, bignum ECDH/ECDSA
// <=50.8 KiB) so secret limbs are wiped without paying 128 KiB memset on shallow EC paths.
const EC_SCRUB_SCALAR_BYTES:        i64 = 2048;
const EC_SCRUB_NATIVE_PUBKEY_BYTES: i64 = 4096;
const EC_SCRUB_NATIVE_P256_BYTES:   i64 = 8192;
const EC_SCRUB_BIGNUM_PUBKEY_BYTES: i64 = 32768;
const EC_SCRUB_BIGNUM_EC_BYTES:     i64 = 65536;

// ---- NIST P-256 (secp256r1) ------------------------------------------------

struct U256 {
    v: u32[8] = [0; 8],
}

const P256_MOD: const u32[8] = [
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000,
    0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF,
];

const P256_ORDER: const u32[8] = [
    0xFC632551, 0xF3B9CAC2, 0xA7179E84, 0xBCE6FAAD,
    0xFFFFFFFF, 0xFFFFFFFF, 0x00000000, 0xFFFFFFFF,
];

const P256_GX: const u32[8] = [
    0xD898C296, 0xF4A13945, 0x2DEB33A0, 0x77037D81,
    0x63A440F2, 0xF8BCE6E5, 0xE12C4247, 0x6B17D1F2,
];

const P256_GY: const u32[8] = [
    0x37BF51F5, 0xCBB64068, 0x6B315ECE, 0x2BCE3357,
    0x7C0F9E16, 0x8EE7EB4A, 0xFE1A7F9B, 0x4FE342E2,
];

const P256_B: const u32[8] = [
    0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6, 0x651D06B0,
    0x769886BC, 0xB3EBBD55, 0xAA3A93E7, 0x5AC635D8,
];

struct P256Point {
    x:        U256 = U256 { .. },
    y:        U256 = U256 { .. },
    infinity: bool = true,
}

fn u256_cmp(a: U256, b: const u32[8]&) -> i32 {
    var i: i64 = 7;
    while i >= 0 {
        if a.v[i] < b[i] { return -1; }
        if a.v[i] > b[i] { return 1; }
        i -= 1;
    }
    return 0;
}

fn limbs_sub(a: const u32[:], b: const u32[:], dst: u32[:]) -> i64 {
    guard a.len == b.len && a.len == dst.len else { return 0; }
    var borrow: i64 = 0;
    for i in a.len {
        let d = (a[i] as i64) - b[i] - borrow;
        dst[i] = (d & 0xFFFFFFFF) as u32;
        borrow = ((d as! u64) >> 63) as! i64;
    }
    return borrow;
}

fn limbs_add_inplace(dst: u32[:], m: const u32[:]) {
    guard dst.len == m.len else { return; }
    var carry: i64 = 0;
    for i in dst.len {
        let s = (dst[i] as i64) + m[i] + carry;
        dst[i] = (s & 0xFFFFFFFF) as u32;
        carry = s >> 32;
    }
}

// Defense(rfc6979-order-reduce): Reduces private scalars modulo curve order in constant time and
// rejects 0/order before signing so deterministic HMAC-DRBG receives canonical int2octets(x).
fn limbs_reduce_order_bytes(priv_key: const u8[:], order: const u32[:], out: u8[:]) -> bool {
    guard order.len > 0 && order.len <= 12 && priv_key.len == order.len * 4 && out.len == priv_key.len else {
        return false;
    }
    var limbs_buf: u32[12] = [0; 12];
    var diff_buf:  u32[12] = [0; 12];
    let limbs = limbs_buf[..order.len];
    let diff = diff_buf[..order.len];
    defer secure_zeroize_u32_slice(limbs);
    defer secure_zeroize_u32_slice(diff);
    bignum::limbs_from_be(limbs, priv_key);
    let borrow = limbs_sub(limbs, order, diff);
    let use_diff_mask: u32 = 0 - (ct_barrier_u8((1 - borrow) as u8) as u32);
    var acc: u32 = 0;
    for i in order.len {
        limbs[i] = (limbs[i] & (~use_diff_mask)) | (diff[i] & use_diff_mask);
        acc |= limbs[i];
    }
    let nz_bit = (((acc | (0 - acc)) >> 31) & 1) as u8;
    guard ct_declassify_u8(nz_bit) != 0 else { return false; }
    bignum::be_from_limbs(out, limbs);
    return true;
}

fn u256_sub_mod(a: U256, b: U256, m: const u32[8]&) -> U256 {
    var out = U256 { .. };
    if limbs_sub(a.v[..], b.v[..], out.v[..]) != 0 {
        limbs_add_inplace(out.v[..], m[..]);
    }
    return out;
}

fn u256_mul_mod(a: U256, b: U256, m: const u32[8]&) -> U256 {
    var r2:      u32[8]  = [0; 8];
    var am:      u32[8]  = [0; 8];
    var res:     u32[8]  = [0; 8];
    var scratch: u32[10] = [0; 10];
    let m0i = bignum::mont_m0i(m[0]);
    bignum::mont_r2(r2[..], m[..]);
    bignum::mont_mul(am[..], a.v[..], r2[..], m[..], m0i, scratch[..]);
    bignum::mont_mul(res[..], am[..], b.v[..], m[..], m0i, scratch[..]);
    return U256 { v: res };
}

fn u256_reduce_order_bytes(priv_key: const u8[32]&) -> u8[32], bool {
    var out: u8[32] = [0; 32];
    let ok = limbs_reduce_order_bytes(priv_key[..], P256_ORDER[..], out[..]);
    return out, ok;
}

// Validates that a 32-byte big-endian private key lies strictly in `[1, P256_ORDER - 1]` (FIPS 186-5).
fn is_valid_p256_private_key(priv_key: const u8[32]&) -> bool {
    defer secure_scrub_stack_bytes(EC_SCRUB_SCALAR_BYTES);
    var sc, ok = bignum::ec_scalar(C_P256, priv_key[..]);
    defer secure_zeroize_u32_slice(sc[..]);
    return ok;
}

fn p256_point_to_ec(pt: P256Point) -> bignum::EcPoint, bool {
    if pt.infinity {
        return bignum::ec_infinity(C_P256), true;
    }
    var sec1: u8[65] = [0; 65];
    sec1[0] = 0x04;
    bignum::be_from_limbs(sec1[1..33], pt.x.v[..]);
    bignum::be_from_limbs(sec1[33..65], pt.y.v[..]);
    return bignum::ec_decode(C_P256, sec1[..]);
}

fn ec_to_p256_point(ep: bignum::EcPoint) -> P256Point {
    let x, y, ok = bignum::ec_affine(C_P256, ep);
    guard ok && x.len >= 8 && y.len >= 8 else { return P256Point { infinity: true, .. }; }
    var pt = P256Point { infinity: false, .. };
    for i in 8 {
        pt.x.v[i] = x[i];
        pt.y.v[i] = y[i];
    }
    return pt;
}

fn p256_is_on_curve(pt: P256Point) -> bool {
    guard !pt.infinity else { return false; }
    guard u256_cmp(pt.x, P256_MOD) < 0 && u256_cmp(pt.y, P256_MOD) < 0 else { return false; }
    let _, ok = p256_point_to_ec(pt);
    return ok;
}

fn p256_point_double(pt: P256Point) -> P256Point {
    let ep, ok = p256_point_to_ec(pt);
    guard ok else { return P256Point { infinity: true, .. }; }
    return ec_to_p256_point(bignum::ec_add(C_P256, ep, ep));
}

fn p256_point_add(p1: P256Point, p2: P256Point) -> P256Point {
    let e1, ok1 = p256_point_to_ec(p1);
    let e2, ok2 = p256_point_to_ec(p2);
    guard ok1 && ok2 else { return P256Point { infinity: true, .. }; }
    return ec_to_p256_point(bignum::ec_add(C_P256, e1, e2));
}

fn p256_scalar_mul(pt: P256Point, scalar: U256) -> P256Point {
    defer secure_scrub_stack_bytes(EC_SCRUB_BIGNUM_EC_BYTES);
    let ep, ok = p256_point_to_ec(pt);
    guard ok else { return P256Point { infinity: true, .. }; }
    return ec_to_p256_point(bignum::ec_mul(C_P256, scalar.v[..], ep));
}

fn p256_muladd_shamir(_g: P256Point, u1: U256, q: P256Point, u2: U256) -> P256Point {
    let eq, okq = p256_point_to_ec(q);
    guard okq else { return P256Point { infinity: true, .. }; }
    return ec_to_p256_point(bignum_detail::ec_mul2_vartime(C_P256, u1.v[..], eq, u2.v[..]));
}

// Decodes a 65-byte uncompressed SEC1 NIST P-256 public key (`0x04 || X || Y`) and verifies it lies on the curve.
//
// Example:
//   pub_key = [0x04, X(32), Y(32)]
//   returns: P256Point, ok = true
fn decode_p256_public_key(pub_key: const u8[:]) -> P256Point, bool {
    guard pub_key.len == 65 && pub_key[0] == 0x04 else {
        return P256Point { infinity: true, .. }, false;
    }
    let ep, ok = bignum::ec_decode(C_P256, pub_key);
    guard ok else { return P256Point { infinity: true, .. }, false; }
    return ec_to_p256_point(ep), true;
}

// Decodes an ASN.1 DER-encoded P-256 ECDSA signature into a 64-byte raw `r || s` buffer.
//
// Example:
//   der_sig = [0x30, 0x44, 0x02, 0x20, R..., 0x02, 0x20, S...]
//   returns: ok = true, out_raw = R(32) || S(32)
// Defense(ecdsa-der-range): Rejects r or s outside [1, P256_ORDER - 1] before copying into
// out_raw, preventing zero or out-of-range ASN.1 integers from escaping the DER decoder.
fn ecdsa_p256_decode_der_sig(der_sig: const u8[:], out_raw: u8[64]&) -> bool {
    var tmp: u8[64] = [0; 64];
    guard bignum::ecdsa_sig_from_der_into(C_P256, der_sig, tmp[..]) else { return false; }
    let _, ok_r = bignum::ec_scalar(C_P256, tmp[..32]);
    let _, ok_s = bignum::ec_scalar(C_P256, tmp[32..]);
    guard ok_r && ok_s else { return false; }
    out_raw = tmp;
    return true;
}

// Encodes a 64-byte raw `r || s` P-256 signature into ASN.1 DER `SEQUENCE { r, s }` format.
fn ecdsa_p256_encode_der_sig(raw_sig: const u8[64]&, out: u8[..72]&) -> bool {
    var der_buf: u8[72] = [0; 72];
    let n = bignum::ecdsa_sig_to_der_into(raw_sig[..], der_buf[..]);
    guard n > 0 && n <= out.cap else { return false; }
    out.clear();
    out.append(der_buf[..n]);
    return true;
}

// Derives the 65-byte uncompressed SEC1 public key (`0x04 || X || Y`) from a 32-byte P-256 private scalar.
fn ecdsa_p256_public_key(priv_key: const u8[32]&) -> u8[65] {
    var scrub_bytes = EC_SCRUB_NATIVE_PUBKEY_BYTES;
    defer secure_scrub_stack_bytes(scrub_bytes);
    var out: u8[65] = [0; 65];
    var reduced, ok_r = u256_reduce_order_bytes(priv_key);
    defer secure_zeroize_32(reduced);
    guard ok_r else { return out; }
    if native_p256_pubkey(reduced[..], out[..]) != 0 {
        return out;
    }
    scrub_bytes = EC_SCRUB_BIGNUM_PUBKEY_BYTES;
    let _ = bignum::ec_public_key_into(C_P256, reduced[..], out[..]);
    return out;
}

// Computes an RFC 8446 Section 4.2.8.2 NIST P-256 (secp256r1) ECDH 32-byte shared secret.
fn p256_ecdh_shared_secret(priv_key: const u8[32]&, peer_pub: const u8[:]) -> u8[32], bool {
    var scrub_bytes = EC_SCRUB_NATIVE_P256_BYTES;
    defer secure_scrub_stack_bytes(scrub_bytes);
    var out: u8[32] = [0; 32];
    guard peer_pub.len == 65 && peer_pub[0] == 0x04 else { return out, false; }
    var reduced, ok_r = u256_reduce_order_bytes(priv_key);
    defer secure_zeroize_32(reduced);
    guard ok_r else { return out, false; }
    let rc = native_p256_ecdh(reduced[..], peer_pub, out[..]);
    if rc > 0 { return out, true; }
    if rc < 0 { return out, false; }
    scrub_bytes = EC_SCRUB_BIGNUM_EC_BYTES;
    let ok = bignum::ecdh_shared_into(C_P256, reduced[..], peer_pub, out[..]);
    return out, ok;
}

// Deterministic RFC 6979 ECDSA P-256 SHA-256 signature generation returning 64-byte `r || s`.
fn ecdsa_p256_sign(priv_key: const u8[32]&, message: const u8[:]) -> u8[64] {
    var scrub_bytes = EC_SCRUB_NATIVE_P256_BYTES;
    defer secure_scrub_stack_bytes(scrub_bytes);
    var out: u8[64] = [0; 64];
    var reduced, ok_r = u256_reduce_order_bytes(priv_key);
    defer secure_zeroize_32(reduced);
    guard ok_r else { return out; }
    if native_p256_ecdsa_sign(reduced[..], message, out[..]) != 0 {
        return out;
    }
    scrub_bytes = EC_SCRUB_BIGNUM_EC_BYTES;
    let _ = bignum::ecdsa_sign_into(C_P256, reduced[..], message, out[..]);
    return out;
}

// Verifies a decoded 64-byte `r || s` P-256 signature against affine public point `q_pt` and reduced hash `z`.
fn ecdsa_p256_verify_raw_pt(q_pt: P256Point, z: U256, raw_sig: const u8[64]&) -> bool {
    guard !q_pt.infinity else { return false; }
    var pk: u8[65] = [0; 65];
    pk[0] = 0x04;
    bignum::be_from_limbs(pk[1..33], q_pt.x.v[..]);
    bignum::be_from_limbs(pk[33..65], q_pt.y.v[..]);
    var digest: u8[32] = [0; 32];
    bignum::be_from_limbs(digest[..], z.v[..]);
    return bignum::ecdsa_verify_digest(C_P256, pk[..], digest[..], raw_sig[..]);
}

// Verifies an ASN.1 DER-encoded ECDSA P-256 SHA-256 signature (`SEQUENCE { r, s }`).
fn ecdsa_p256_verify_der(pub_key: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    guard pub_key.len == 65 && pub_key[0] == 0x04 else { return false; }
    var raw: u8[64] = [0; 64];
    guard ecdsa_p256_decode_der_sig(sig, raw) else { return false; }
    return bignum::ecdsa_verify(C_P256, pub_key, message, raw[..]);
}

// Verifies a fixed-width 64-byte IEEE P1363 (`r || s`) ECDSA P-256 SHA-256 signature.
fn ecdsa_p256_verify_p1363(pub_key: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    guard pub_key.len == 65 && pub_key[0] == 0x04 && sig.len == 64 else { return false; }
    return bignum::ecdsa_verify(C_P256, pub_key, message, sig);
}

// Verifies an ECDSA P-256 SHA-256 signature (accepts 64-byte raw `r || s` or ASN.1 DER `SEQUENCE { r, s }`).
fn ecdsa_p256_verify(pub_key: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    if ecdsa_p256_verify_der(pub_key, message, sig) {
        return true;
    }
    return ecdsa_p256_verify_p1363(pub_key, message, sig);
}

// ---- NIST P-384 (secp384r1) ------------------------------------------------

struct U384 {
    v: u32[12] = [0; 12],
}

const P384_MOD: const u32[12] = [
    0xFFFFFFFF, 0x00000000, 0x00000000, 0xFFFFFFFF,
    0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
];

const P384_ORDER: const u32[12] = [
    0xCCC52973, 0xECEC196A, 0x48B0A77A, 0x581A0DB2,
    0xF4372DDF, 0xC7634D81, 0xFFFFFFFF, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
];

const P384_GX: const u32[12] = [
    0x72760AB7, 0x3A545E38, 0xBF55296C, 0x5502F25D,
    0x82542A38, 0x59F741E0, 0x8BA79B98, 0x6E1D3B62,
    0xF320AD74, 0x8EB1C71E, 0xBE8B0537, 0xAA87CA22,
];

const P384_GY: const u32[12] = [
    0x90EA0E5F, 0x7A431D7C, 0x1D7E819D, 0x0A60B1CE,
    0xB5F0B8C0, 0xE9DA3113, 0x289A147C, 0xF8F41DBD,
    0x9292DC29, 0x5D9E98BF, 0x96262C6F, 0x3617DE4A,
];

const P384_B: const u32[12] = [
    0xD3EC2AEF, 0x2A85C8ED, 0x8A2ED19D, 0xC656398D,
    0x5013875A, 0x0314088F, 0xFE814112, 0x181D9C6E,
    0xE3F82D19, 0x988E056B, 0xE23EE7E4, 0xB3312FA7,
];

struct P384Point {
    x:        U384 = U384 { .. },
    y:        U384 = U384 { .. },
    infinity: bool = true,
}

fn u384_cmp(a: U384, b: const u32[12]&) -> i32 {
    var i: i64 = 11;
    while i >= 0 {
        if a.v[i] < b[i] { return -1; }
        if a.v[i] > b[i] { return 1; }
        i -= 1;
    }
    return 0;
}

fn u384_sub_mod(a: U384, b: U384, m: const u32[12]&) -> U384 {
    var out = U384 { .. };
    if limbs_sub(a.v[..], b.v[..], out.v[..]) != 0 {
        limbs_add_inplace(out.v[..], m[..]);
    }
    return out;
}

fn u384_mul_mod(a: U384, b: U384, m: const u32[12]&) -> U384 {
    var r2:      u32[12] = [0; 12];
    var am:      u32[12] = [0; 12];
    var res:     u32[12] = [0; 12];
    var scratch: u32[14] = [0; 14];
    let m0i = bignum::mont_m0i(m[0]);
    bignum::mont_r2(r2[..], m[..]);
    bignum::mont_mul(am[..], a.v[..], r2[..], m[..], m0i, scratch[..]);
    bignum::mont_mul(res[..], am[..], b.v[..], m[..], m0i, scratch[..]);
    return U384 { v: res };
}

fn u384_reduce_order_bytes(priv_key: const u8[48]&) -> u8[48], bool {
    var out: u8[48] = [0; 48];
    let ok = limbs_reduce_order_bytes(priv_key[..], P384_ORDER[..], out[..]);
    return out, ok;
}

fn p384_point_to_ec(pt: P384Point) -> bignum::EcPoint, bool {
    if pt.infinity {
        return bignum::ec_infinity(C_P384), true;
    }
    var sec1: u8[97] = [0; 97];
    sec1[0] = 0x04;
    bignum::be_from_limbs(sec1[1..49], pt.x.v[..]);
    bignum::be_from_limbs(sec1[49..97], pt.y.v[..]);
    return bignum::ec_decode(C_P384, sec1[..]);
}

fn ec_to_p384_point(ep: bignum::EcPoint) -> P384Point {
    let x, y, ok = bignum::ec_affine(C_P384, ep);
    guard ok && x.len >= 12 && y.len >= 12 else { return P384Point { infinity: true, .. }; }
    var pt = P384Point { infinity: false, .. };
    for i in 12 {
        pt.x.v[i] = x[i];
        pt.y.v[i] = y[i];
    }
    return pt;
}

fn p384_is_on_curve(pt: P384Point) -> bool {
    guard !pt.infinity else { return false; }
    guard u384_cmp(pt.x, P384_MOD) < 0 && u384_cmp(pt.y, P384_MOD) < 0 else { return false; }
    let _, ok = p384_point_to_ec(pt);
    return ok;
}

fn p384_point_double(pt: P384Point) -> P384Point {
    let ep, ok = p384_point_to_ec(pt);
    guard ok else { return P384Point { infinity: true, .. }; }
    return ec_to_p384_point(bignum::ec_add(C_P384, ep, ep));
}

fn p384_point_add(p1: P384Point, p2: P384Point) -> P384Point {
    let e1, ok1 = p384_point_to_ec(p1);
    let e2, ok2 = p384_point_to_ec(p2);
    guard ok1 && ok2 else { return P384Point { infinity: true, .. }; }
    return ec_to_p384_point(bignum::ec_add(C_P384, e1, e2));
}

fn p384_scalar_mul(pt: P384Point, scalar: U384) -> P384Point {
    defer secure_scrub_stack_bytes(EC_SCRUB_BIGNUM_EC_BYTES);
    let ep, ok = p384_point_to_ec(pt);
    guard ok else { return P384Point { infinity: true, .. }; }
    return ec_to_p384_point(bignum::ec_mul(C_P384, scalar.v[..], ep));
}

fn p384_muladd_shamir(_g: P384Point, u1: U384, q: P384Point, u2: U384) -> P384Point {
    let eq, okq = p384_point_to_ec(q);
    guard okq else { return P384Point { infinity: true, .. }; }
    return ec_to_p384_point(bignum_detail::ec_mul2_vartime(C_P384, u1.v[..], eq, u2.v[..]));
}

// Decodes a 97-byte uncompressed SEC1 NIST P-384 public key (`0x04 || X || Y`) and verifies it lies on the curve.
//
// Example:
//   pub_key = [0x04, X(48), Y(48)]
//   returns: P384Point, ok = true
fn decode_p384_public_key(pub_key: const u8[:]) -> P384Point, bool {
    guard pub_key.len == 97 && pub_key[0] == 0x04 else {
        return P384Point { infinity: true, .. }, false;
    }
    let ep, ok = bignum::ec_decode(C_P384, pub_key);
    guard ok else { return P384Point { infinity: true, .. }, false; }
    return ec_to_p384_point(ep), true;
}

// Decodes an ASN.1 DER-encoded P-384 ECDSA signature into a 96-byte raw `r || s` buffer.
//
// Example:
//   der_sig = [0x30, 0x64, 0x02, 0x30, R..., 0x02, 0x30, S...]
//   returns: ok = true, out_raw = R(48) || S(48)
// Defense(ecdsa-der-range): Rejects r or s outside [1, P384_ORDER - 1] before copying into
// out_raw, preventing zero or out-of-range ASN.1 integers from escaping the DER decoder.
fn ecdsa_p384_decode_der_sig(der_sig: const u8[:], out_raw: u8[96]&) -> bool {
    var tmp: u8[96] = [0; 96];
    guard bignum::ecdsa_sig_from_der_into(C_P384, der_sig, tmp[..]) else { return false; }
    let _, ok_r = bignum::ec_scalar(C_P384, tmp[..48]);
    let _, ok_s = bignum::ec_scalar(C_P384, tmp[48..]);
    guard ok_r && ok_s else { return false; }
    out_raw = tmp;
    return true;
}

// Derives the 97-byte uncompressed SEC1 public key (`0x04 || X || Y`) from a 48-byte P-384 private scalar.
fn ecdsa_p384_public_key(priv_key: const u8[48]&) -> u8[97] {
    defer secure_scrub_stack_bytes(EC_SCRUB_BIGNUM_PUBKEY_BYTES);
    var out: u8[97] = [0; 97];
    var reduced, ok_r = u384_reduce_order_bytes(priv_key);
    defer secure_zeroize_48(reduced);
    guard ok_r else { return out; }
    let _ = bignum::ec_public_key_into(C_P384, reduced[..], out[..]);
    return out;
}

// Deterministic RFC 6979 ECDSA P-384 SHA-384 signature generation returning 96-byte `r || s`.
fn ecdsa_p384_sign(priv_key: const u8[48]&, message: const u8[:]) -> u8[96] {
    defer secure_scrub_stack_bytes(EC_SCRUB_BIGNUM_EC_BYTES);
    var out: u8[96] = [0; 96];
    var reduced, ok_r = u384_reduce_order_bytes(priv_key);
    defer secure_zeroize_48(reduced);
    guard ok_r else { return out; }
    let _ = bignum::ecdsa_sign_into(C_P384, reduced[..], message, out[..]);
    return out;
}

// Derives a 97-byte uncompressed SEC1 NIST P-384 (secp384r1) public key (`0x04 || X || Y`).
fn p384_ecdh_public_key(priv_key: const u8[48]&) -> u8[97], bool {
    defer secure_scrub_stack_bytes(EC_SCRUB_BIGNUM_PUBKEY_BYTES);
    var out: u8[97] = [0; 97];
    var reduced, ok_r = u384_reduce_order_bytes(priv_key);
    defer secure_zeroize_48(reduced);
    guard ok_r else { return out, false; }
    let ok = bignum::ec_public_key_into(C_P384, reduced[..], out[..]);
    return out, ok;
}

// Computes an RFC 8446 Section 4.2.8.2 NIST P-384 (secp384r1) ECDH 48-byte shared secret.
fn p384_ecdh_shared_secret(priv_key: const u8[48]&, peer_pub: const u8[:]) -> u8[48], bool {
    defer secure_scrub_stack_bytes(EC_SCRUB_BIGNUM_EC_BYTES);
    var out: u8[48] = [0; 48];
    guard peer_pub.len == 97 && peer_pub[0] == 0x04 else { return out, false; }
    var reduced, ok_r = u384_reduce_order_bytes(priv_key);
    defer secure_zeroize_48(reduced);
    guard ok_r else { return out, false; }
    let ok = bignum::ecdh_shared_into(C_P384, reduced[..], peer_pub, out[..]);
    return out, ok;
}

// Verifies a decoded 96-byte `r || s` P-384 signature against affine public point `q_pt` and reduced hash `z`.
fn ecdsa_p384_verify_raw_pt(q_pt: P384Point, z: U384, raw_sig: const u8[96]&) -> bool {
    guard !q_pt.infinity else { return false; }
    var pk: u8[97] = [0; 97];
    pk[0] = 0x04;
    bignum::be_from_limbs(pk[1..49], q_pt.x.v[..]);
    bignum::be_from_limbs(pk[49..97], q_pt.y.v[..]);
    var digest: u8[48] = [0; 48];
    bignum::be_from_limbs(digest[..], z.v[..]);
    return bignum::ecdsa_verify_digest(C_P384, pk[..], digest[..], raw_sig[..]);
}

// Verifies an ASN.1 DER-encoded ECDSA P-384 SHA-384 signature (`SEQUENCE { r, s }`).
fn ecdsa_p384_verify_der(pub_key: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    guard pub_key.len == 97 && pub_key[0] == 0x04 else { return false; }
    var raw: u8[96] = [0; 96];
    guard ecdsa_p384_decode_der_sig(sig, raw) else { return false; }
    return bignum::ecdsa_verify(C_P384, pub_key, message, raw[..]);
}

// Verifies a fixed-width 96-byte IEEE P1363 (`r || s`) ECDSA P-384 SHA-384 signature.
fn ecdsa_p384_verify_p1363(pub_key: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    guard pub_key.len == 97 && pub_key[0] == 0x04 && sig.len == 96 else { return false; }
    return bignum::ecdsa_verify(C_P384, pub_key, message, sig);
}

// Verifies an ECDSA P-384 SHA-384 signature (accepts 96-byte raw `r || s` or ASN.1 DER `SEQUENCE { r, s }`).
fn ecdsa_p384_verify(pub_key: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    if ecdsa_p384_verify_der(pub_key, message, sig) {
        return true;
    }
    return ecdsa_p384_verify_p1363(pub_key, message, sig);
}

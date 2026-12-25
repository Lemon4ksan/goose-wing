// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RSA PKCS#1 v1.5 and RSASSA-PSS verification & signing (RFC 8017).
// Backed by SorinS/goose-crypto (bignum.rsa for PKCS#1/PSS verify and Chaum-blinded
// non-CRT `(n, e, d)` signing with Bellcore fault check).
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.rsa;
import crypto.bignum.mont;
import core.crypto.ct;

// NIST SP 800-57 / RFC 8446 minimum RSA modulus size (2048 bits = 256 bytes).
const RSA_MIN_MODULUS_BYTES: i64 = 256;

const RSA_DEFAULT_E_65537: const u8[3] = [0x01, 0x00, 0x01];
const RSA_DEFAULT_E_3:     const u8[1] = [0x03];

// Constant-time big-endian unsigned byte comparison: returns -1 if a < b, 0 if a == b, 1 if a > b.
fn rsa_be_cmp(a: const u8[:], b: const u8[:]) -> i32 {
    if a.len != b.len {
        return if a.len < b.len { -1 } else { 1 };
    }
    var lt: u32 = 0;
    var gt: u32 = 0;
    for i in a.len {
        let av = a[i] as u32;
        let bv = b[i] as u32;
        let eq_so_far = ((lt | gt) ^ 1) & 1;
        let a_lt_b = ((av - bv) >> 31) & 1;
        let b_lt_a = ((bv - av) >> 31) & 1;
        lt |= eq_so_far & a_lt_b;
        gt |= eq_so_far & b_lt_a;
    }
    return (gt as i32) - (lt as i32);
}

fn rsa_exp_is_nonzero_bit(exp: const u8[:]) -> u8 {
    var acc: u8 = 0;
    for b in exp { acc |= b; }
    let d = acc as u32;
    return ((d | (0 - d)) >> 31) as u8;
}

// Multiplies big-endian `a` and `b` modulo odd `m` (`a, b < m`) via `bignum::mont_mul`.
fn rsa_be_mul_mod(a: const u8[:], b: const u8[:], m: const u8[:], out: u8[..512]&) {
    let k = m.len;
    let n = (k + 3) / 4;
    guard k > 0 && k <= 512 && n > 0 && n <= 128 && (m[k - 1] & 1) == 1 &&
        a.len <= n * 4 && b.len <= n * 4 else {
        out.clear();
        return;
    }
    defer secure_scrub_stack();
    var m_l:     u32[128] = [0; 128];
    var a_l:     u32[128] = [0; 128];
    var b_l:     u32[128] = [0; 128];
    var r2:      u32[128] = [0; 128];
    var am:      u32[128] = [0; 128];
    var res:     u32[128] = [0; 128];
    var scratch: u32[130] = [0; 130];
    defer secure_zeroize_u32_slice(m_l[..]);
    defer secure_zeroize_u32_slice(r2[..]);
    defer secure_zeroize_u32_slice(a_l[..]);
    defer secure_zeroize_u32_slice(b_l[..]);
    defer secure_zeroize_u32_slice(am[..]);
    defer secure_zeroize_u32_slice(res[..]);
    defer secure_zeroize_u32_slice(scratch[..]);
    bignum::limbs_from_be(m_l[..n], m);
    bignum::limbs_from_be(a_l[..n], a);
    bignum::limbs_from_be(b_l[..n], b);
    let m0i = bignum::mont_m0i(m_l[0]);
    bignum::mont_r2(r2[..n], m_l[..n]);
    bignum::mont_mul(am[..n], a_l[..n], r2[..n], m_l[..n], m0i, scratch[..n + 2]);
    bignum::mont_mul(res[..n], am[..n], b_l[..n], m_l[..n], m0i, scratch[..n + 2]);
    out.resize(k, 0);
    bignum::be_from_limbs(out[..k], res[..n]);
}

// Computes constant-time `out = base^exp mod m` via `bignum::mont_modexp`.
fn rsa_mod_exp(base: const u8[:], exp: const u8[:], m: const u8[:], out: u8[..512]&) -> bool {
    defer secure_scrub_stack();
    let k = m.len;
    let n = (k + 3) / 4;
    let en = (exp.len + 3) / 4;
    guard k >= 64 && k <= 512 && n > 0 && n <= 128 && base.len == k &&
        exp.len > 0 && en > 0 && en <= 129 else {
        return false;
    }
    guard (m[k - 1] & 1) == 1 && m[0] != 0 else { return false; }
    let base_ok = ct_declassify_u8((((rsa_be_cmp(base, m) as! u32) >> 31) & 1) as u8);
    let exp_ok = ct_declassify_u8(rsa_exp_is_nonzero_bit(exp));
    guard base_ok != 0 && exp_ok != 0 else { return false; }

    var m_l: u32[128] = [0; 128];
    var x_l: u32[128] = [0; 128];
    var e_l: u32[129] = [0; 129];
    var r2:  u32[128] = [0; 128];
    var r_l: u32[128] = [0; 128];
    defer secure_zeroize_u32_slice(x_l[..]);
    defer secure_zeroize_u32_slice(e_l[..]);
    defer secure_zeroize_u32_slice(r_l[..]);
    bignum::limbs_from_be(m_l[..n], m);
    bignum::limbs_from_be(x_l[..n], base);
    bignum::limbs_from_be(e_l[..en], exp);
    let m0i = bignum::mont_m0i(m_l[0]);
    bignum::mont_r2(r2[..n], m_l[..n]);
    bignum::mont_modexp(r_l[..n], x_l[..n], e_l[..en], m_l[..n], m0i, r2[..n]);
    out.resize(k, 0);
    bignum::be_from_limbs(out[..k], r_l[..n]);
    return true;
}

// Validates that an RSA public exponent `e_be` is an odd integer in `3 <= e < n` with odd >=2048-bit modulus `n`.
fn is_valid_rsa_public_exponent(e_be: const u8[:], n_be: const u8[:]) -> bool {
    guard e_be.len > 0 && n_be.len >= RSA_MIN_MODULUS_BYTES && n_be[0] != 0 &&
        (n_be[n_be.len - 1] & 1) == 1 else {
        return false;
    }
    var start = e_be.len;
    for b, i in e_be {
        if b != 0 {
            start = i;
            break;
        }
    }
    let e_trim = e_be[start..e_be.len];
    guard e_trim.len >= 1 && e_trim.len <= n_be.len else { return false; }
    guard (e_trim[e_trim.len - 1] & 1) == 1 else { return false; }
    guard e_trim.len > 1 || e_trim[0] >= 3 else { return false; }
    if e_trim.len == n_be.len {
        guard rsa_be_cmp(e_trim, n_be) < 0 else { return false; }
    }
    return true;
}

// ---- ASN.1 DER RSAPublicKey Parser (RFC 8017 Appendix A.1.1) -------------

// Reads an ASN.1 DER tag and length at `idx`, advancing `idx` to the value payload.
// Leaves `idx` unchanged on error.
//
// Example:
//   der = [0x02, 0x81, 0x80, ...], idx = 0
//   returns: tag = 0x02, len = 128, ok = true, idx = 3
fn parse_der_tlv_header(der: const u8[:], idx: i64&) -> u8, i64, bool {
    let pos = idx;
    guard pos >= 0 && pos <= der.len - 2 else { return 0, 0, false; }
    let hdr = der[pos..pos + 2];
    let tag = hdr[0];
    let b1 = hdr[1];
    var next_idx = pos + 2;
    if (b1 & 0x80) == 0 {
        let len = b1 as i64;
        guard len <= der.len - next_idx else { return 0, 0, false; }
        idx = next_idx;
        return tag, len, true;
    }
    let num_bytes = (b1 & 0x7F) as i64;
    let len_end = next_idx + num_bytes;
    guard num_bytes >= 1 && num_bytes <= 2 && len_end >= next_idx && len_end <= der.len else {
        return 0, 0, false;
    }
    var len: i64 = 0;
    for b in der[next_idx..len_end] {
        len = (len << 8) | b;
    }
    guard (num_bytes == 1 && len >= 128) || (num_bytes == 2 && len >= 256) else { return 0, 0, false; }
    next_idx = len_end;
    guard len >= 0 && len <= der.len - next_idx else { return 0, 0, false; }
    idx = next_idx;
    return tag, len, true;
}

// Reads a positive canonical ASN.1 DER INTEGER at `idx`, stripping a single `0x00` sign byte.
// Leaves `idx` unchanged on error.
//
// Example:
//   der = [0x02, 0x03, 0x01, 0x00, 0x01], idx = 0
//   returns: [0x01, 0x00, 0x01], ok = true, idx = 5
fn parse_der_positive_int(der: const u8[:], idx: i64&) -> const u8[:], bool {
    let saved = idx;
    let tag, len, ok = parse_der_tlv_header(der, idx);
    let start = idx;
    let end = start + len;
    guard ok && tag == 0x02 && len >= 1 && start >= 0 && end >= start && end <= der.len else {
        idx = saved;
        return "", false;
    }
    var val = der[start..end];
    guard val.len >= 1 && (val[0] & 0x80) == 0 else {
        idx = saved;
        return "", false;
    }
    if val[0] == 0x00 {
        guard val.len > 1 && (val[1] & 0x80) != 0 else {
            idx = saved;
            return "", false;
        }
        val = val[1..val.len];
    }
    idx += len;
    return val, true;
}

// Parses an ASN.1 DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
// Strips a single leading `0x00` sign-padding byte from positive DER integers.
//
// Example:
//   der = [0x30, ..., 0x02, ..., 0x00, N..., 0x02, 0x03, 0x01, 0x00, 0x01]
//   returns: n_be = N, e_be = [0x01, 0x00, 0x01], ok = true
fn parse_rsa_public_key_der(der: const u8[:]) -> const u8[:], const u8[:], bool {
    var idx: i64 = 0;
    let seq_tag, seq_len, seq_ok = parse_der_tlv_header(der, idx);
    guard seq_ok && seq_tag == 0x30 && idx + seq_len == der.len else { return "", "", false; }

    let n_slice, n_ok = parse_der_positive_int(der, idx);
    guard n_ok && n_slice.len >= RSA_MIN_MODULUS_BYTES && n_slice[0] != 0 &&
        (n_slice.len > RSA_MIN_MODULUS_BYTES || (n_slice[0] & 0x80) != 0) else {
        return "", "", false;
    }

    let e_slice, e_ok = parse_der_positive_int(der, idx);
    guard e_ok && idx == der.len && is_valid_rsa_public_exponent(e_slice, n_slice) else {
        return "", "", false;
    }
    return n_slice, e_slice, true;
}

// ---- EMSA-PKCS1-v1_5 & RSASSA-PSS via bignum.rsa -------------------------

fn rsa_private_key_from_nd(
    n_be: const u8[:],
    e_be: const u8[:],
    d_be: const u8[:],
) -> bignum::RsaPrivateKey, bool {
    var empty = bignum::RsaPrivateKey { n: [], e: [], d: [], p: [], q: [], dp: [], dq: [], qinv: [] };
    guard n_be.len >= RSA_MIN_MODULUS_BYTES && n_be.len <= 512 && n_be[0] != 0 &&
        (n_be[n_be.len - 1] & 1) == 1 && d_be.len > 1 && d_be.len <= 520 else {
        return empty, false;
    }
    if e_be.len > 0 {
        guard is_valid_rsa_public_exponent(e_be, n_be) else { return empty, false; }
        return bignum::rsa_key_from_bytes_nd(n_be, e_be, d_be);
    }
    var key65537, ok65537 = bignum::rsa_key_from_bytes_nd(n_be, RSA_DEFAULT_E_65537[..], d_be);
    if ok65537 { return key65537, true; }
    zeroize_rsa_private_key(key65537);
    return bignum::rsa_key_from_bytes_nd(n_be, RSA_DEFAULT_E_3[..], d_be);
}

fn rsa_copy_sig_out(sig: const u8[:], out_sig: u8[..512]&) -> bool {
    guard sig.len > 0 && sig.len <= out_sig.cap else {
        out_sig.clear();
        return false;
    }
    out_sig.clear();
    out_sig.append(sig);
    return true;
}

// Defense(rsa-pss-embits): Delegates PSS encode and verify to bignum routines deriving emBits =
// modBits - 1 and masking top zbits so non-byte-aligned moduli (e.g. 2049-bit) work.
// Defense(rsa-pkcs1-full-em): Rebuilds canonical EM and compares whole with ct_eq_bytes so
// Bleichenbacher cube-root suffixes and nested DigestInfo NULLs fail.
fn rsa_verify_core(
    n_be:    const u8[:],
    e_be:    const u8[:],
    message: const u8[:],
    sig:     const u8[:],
    bits:    i64,
    is_pss:  bool,
) -> bool {
    guard sig.len == n_be.len && is_valid_rsa_public_exponent(e_be, n_be) else { return false; }
    let pub_key, ok = bignum::rsa_public_from_bytes(n_be, e_be);
    guard ok else { return false; }
    if is_pss {
        return bignum::rsa_verify_pss(pub_key, message, sig, bits, bits / 8);
    }
    return bignum::rsa_verify_pkcs1(pub_key, message, sig, bits);
}

fn rsa_verify_der_core(
    spki_pubkey_der: const u8[:],
    message:         const u8[:],
    sig:             const u8[:],
    bits:            i64,
    is_pss:          bool,
) -> bool {
    let n_be, e_be, ok = parse_rsa_public_key_der(spki_pubkey_der);
    guard ok else { return false; }
    return rsa_verify_core(n_be, e_be, message, sig, bits, is_pss);
}

fn rsa_pkcs1_sha256_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_core(n_be, e_be, message, sig, 256, false);
}

fn rsa_pkcs1_sha384_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_core(n_be, e_be, message, sig, 384, false);
}

fn rsa_pkcs1_sha256_verify_der(spki_pubkey_der: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_der_core(spki_pubkey_der, message, sig, 256, false);
}

inline fn zeroize_rsa_private_key(k: bignum::RsaPrivateKey&) {
    secure_zeroize_u32_slice(k.d[..]);
    secure_zeroize_u32_slice(k.p[..]);
    secure_zeroize_u32_slice(k.q[..]);
    secure_zeroize_u32_slice(k.dp[..]);
    secure_zeroize_u32_slice(k.dq[..]);
    secure_zeroize_u32_slice(k.qinv[..]);
    secure_zeroize_u32_slice(k.r2p[..]);
    secure_zeroize_u32_slice(k.r2q[..]);
}

fn rsa_pkcs1_sha256_sign_blinded(
    n_be:    const u8[:],
    d_be:    const u8[:],
    e_be:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    defer secure_scrub_stack();
    var priv_key, ok_k = rsa_private_key_from_nd(n_be, e_be, d_be);
    defer zeroize_rsa_private_key(priv_key);
    guard ok_k else { return false; }
    let sig, ok_s = bignum::rsa_sign_pkcs1(priv_key, message, 256);
    guard ok_s else { return false; }
    return rsa_copy_sig_out(sig[..], out_sig);
}

fn rsa_pkcs1_sha256_sign(
    n_be:    const u8[:],
    d_be:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    return rsa_pkcs1_sha256_sign_blinded(n_be, d_be, "", message, out_sig);
}

fn rsa_pss_sha256_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_core(n_be, e_be, message, sig, 256, true);
}

fn rsa_pss_sha384_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_core(n_be, e_be, message, sig, 384, true);
}

fn rsa_pss_sha512_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_core(n_be, e_be, message, sig, 512, true);
}

fn rsa_pss_sha256_verify_der(spki_pubkey_der: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_der_core(spki_pubkey_der, message, sig, 256, true);
}

fn rsa_pss_sha384_verify_der(spki_pubkey_der: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_der_core(spki_pubkey_der, message, sig, 384, true);
}

fn rsa_pss_sha512_verify_der(spki_pubkey_der: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_verify_der_core(spki_pubkey_der, message, sig, 512, true);
}

fn rsa_pss_sign_core(
    n_be:    const u8[:],
    d_be:    const u8[:],
    e_be:    const u8[:],
    salt:    const u8[:],
    message: const u8[:],
    bits:    i64,
    out_sig: u8[..512]&,
) -> bool {
    guard salt.len == bits / 8 else { return false; }
    defer secure_scrub_stack();
    var priv_key, ok_k = rsa_private_key_from_nd(n_be, e_be, d_be);
    defer zeroize_rsa_private_key(priv_key);
    guard ok_k else { return false; }
    let sig, ok_s = bignum::rsa_sign_pss_with_salt(priv_key, message, salt, bits);
    guard ok_s else { return false; }
    return rsa_copy_sig_out(sig[..], out_sig);
}

fn rsa_pss_sha256_sign_blinded(
    n_be:    const u8[:],
    d_be:    const u8[:],
    e_be:    const u8[:],
    salt:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    return rsa_pss_sign_core(n_be, d_be, e_be, salt, message, 256, out_sig);
}

fn rsa_pss_sha256_sign(
    n_be:    const u8[:],
    d_be:    const u8[:],
    salt:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    return rsa_pss_sign_core(n_be, d_be, "", salt, message, 256, out_sig);
}

fn rsa_pss_sha512_sign(
    n_be:    const u8[:],
    d_be:    const u8[:],
    salt:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    return rsa_pss_sign_core(n_be, d_be, "", salt, message, 512, out_sig);
}

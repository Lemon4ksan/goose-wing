// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RSA PKCS#1 v1.5 and RSASSA-PSS verification & signing (RFC 8017).
// Backed by SorinS/goose-crypto (bignum.rsa for verification and bignum.mont for
// constant-time 64-bit Montgomery modular exponentiation on non-CRT `(n, d)` keys).
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import crypto.bignum.rsa;
import crypto.bignum.mont;
import core.crypto.ct;
import core.crypto.csprng;
import core.crypto.sha;

// NIST SP 800-57 / RFC 8446 minimum RSA modulus size (2048 bits = 256 bytes).
const RSA_MIN_MODULUS_BYTES: i64 = 256;

// DigestInfo DER prefix for SHA-256 (19 bytes).
const PKCS1_DIGESTINFO_SHA256: const u8[19] = [
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

// DigestInfo DER prefix for SHA-384 (19 bytes).
const PKCS1_DIGESTINFO_SHA384: const u8[19] = [
    0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
];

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

fn rsa_exp_gt_one_bit(exp: const u8[:]) -> u8 {
    guard exp.len > 0 else { return 0; }
    var hi_acc: u8 = 0;
    for i in (exp.len - 1) { hi_acc |= exp[i]; }
    let last = exp[exp.len - 1];
    let hi_u:       u32 = hi_acc;
    let last_shift: u32 = (last >> 1);
    let hi_nz = ((hi_u | (0 - hi_u)) >> 31) as u8;
    let last_gt1 = ((last_shift | (0 - last_shift)) >> 31) as u8;
    return hi_nz | last_gt1;
}

// Multiplies big-endian `a` and `b` modulo odd `m` (`a, b < m`) via `bignum::mont_mul`.
fn rsa_be_mul_mod(a: const u8[:], b: const u8[:], m: const u8[:], out: u8[..512]&) {
    let k = m.len;
    let n = (k + 3) / 4;
    guard k > 0 && k <= 512 && n <= 128 && (m[k - 1] & 1) == 1 else {
        out.clear();
        return;
    }
    var m_l:     u32[128] = [0; 128];
    var a_l:     u32[128] = [0; 128];
    var b_l:     u32[128] = [0; 128];
    var r2:      u32[128] = [0; 128];
    var am:      u32[128] = [0; 128];
    var res:     u32[128] = [0; 128];
    var scratch: u32[130] = [0; 130];
    defer secure_zeroize_u32_slice(a_l[..n]);
    defer secure_zeroize_u32_slice(b_l[..n]);
    defer secure_zeroize_u32_slice(am[..n]);
    defer secure_zeroize_u32_slice(res[..n]);
    defer secure_zeroize_u32_slice(scratch[..n + 2]);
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
    guard k >= 64 && k <= 512 && n <= 128 && base.len == k && exp.len > 0 && en <= 129 else {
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
    defer secure_zeroize_u32_slice(x_l[..n]);
    defer secure_zeroize_u32_slice(e_l[..en]);
    defer secure_zeroize_u32_slice(r_l[..n]);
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

// Samples a random Chaum blinding pair `(r, r^-1 mod m)` for modulus limbs `m_l`.
fn sample_rsa_blinding_pair(
    m_l:     const u32[:],
    k:       i64,
    n:       i64,
    r_be:    u8[:],
    rinv_be: u8[:],
) -> bool {
    var r_l:    u32[128] = [0; 128];
    var rinv_l: u32[128] = [0; 128];
    defer secure_zeroize_u32_slice(r_l[..n]);
    defer secure_zeroize_u32_slice(rinv_l[..n]);
    for _ in 8 {
        guard csprng_fill(r_be[1..k]) else { return false; }
        r_be[0] = 0x00;
        r_be[k - 2] |= 0x01;
        r_be[k - 1] |= 0x01;
        bignum::limbs_from_be(r_l[..n], r_be[..k]);
        if bignum::ct_mod_inv(rinv_l[..n], r_l[..n], m_l[..n]) == 1 {
            bignum::be_from_limbs(rinv_be[..k], rinv_l[..n]);
            return true;
        }
    }
    return false;
}

// Constant-time Chaum-blinded RSA modular exponentiation with Bellcore fault check.
fn rsa_mod_exp_blinded(
    base:    const u8[:],
    exp:     const u8[:],
    pub_exp: const u8[:],
    m:       const u8[:],
    out:     u8[..512]&,
) -> bool {
    defer secure_scrub_stack();
    let k = m.len;
    let n = (k + 3) / 4;
    guard k >= RSA_MIN_MODULUS_BYTES && k <= 512 && n <= 128 && base.len == k && exp.len > 1 && exp.len <= 512 else {
        return false;
    }
    guard is_valid_rsa_public_exponent(pub_exp, m) else { return false; }
    let base_ok = ct_declassify_u8((((rsa_be_cmp(base, m) as! u32) >> 31) & 1) as u8);
    let exp_ok = ct_declassify_u8(rsa_exp_gt_one_bit(exp));
    guard base_ok != 0 && exp_ok != 0 else { return false; }

    var m_l:        u32[128]  = [0; 128];
    var r_be:       u8[512]   = [0; 512];
    var rinv_be:    u8[512]   = [0; 512];
    var r_e:        u8[..512] = [];
    var blind_base: u8[..512] = [];
    var blind_res:  u8[..512] = [];
    var check:      u8[..512] = [];
    defer secure_zeroize_slice(r_be[..k]);
    defer secure_zeroize_slice(rinv_be[..k]);
    defer secure_zeroize_slice(r_e[..]);
    defer secure_zeroize_slice(blind_base[..]);
    defer secure_zeroize_slice(blind_res[..]);
    defer secure_zeroize_slice(check[..]);

    bignum::limbs_from_be(m_l[..n], m);
    guard sample_rsa_blinding_pair(m_l[..n], k, n, r_be[..k], rinv_be[..k]) else { return false; }
    guard rsa_mod_exp(r_be[..k], pub_exp, m, r_e) else { return false; }
    rsa_be_mul_mod(base, r_e[..], m, blind_base);
    guard rsa_mod_exp(blind_base[..], exp, m, blind_res) else { return false; }
    rsa_be_mul_mod(blind_res[..], rinv_be[..k], m, out);
    let check_ok = rsa_mod_exp(out[..], pub_exp, m, check);
    let verified_ok = ct_declassify_u8(ct_eq_bytes_bit(check[..], base));
    guard check_ok && verified_ok != 0 else {
        secure_zeroize_slice(out[..]);
        out.clear();
        return false;
    }
    return true;
}

// Constant-time RSA modular exponentiation for secret `exp >= 2` (2048+ bit modulus).
fn rsa_mod_exp_exp_blinded(base: const u8[:], exp: const u8[:], m: const u8[:], out: u8[..512]&) -> bool {
    guard m.len >= RSA_MIN_MODULUS_BYTES && exp.len > 1 && exp.len <= 512 else { return false; }
    let exp_ok = ct_declassify_u8(rsa_exp_gt_one_bit(exp));
    guard exp_ok != 0 else { return false; }
    return rsa_mod_exp(base, exp, m, out);
}

// Validates that an RSA public exponent `e_be` is an odd integer in `3 <= e < n` with odd >=2048-bit modulus `n`.
fn is_valid_rsa_public_exponent(e_be: const u8[:], n_be: const u8[:]) -> bool {
    guard e_be.len > 0 && n_be.len >= RSA_MIN_MODULUS_BYTES && (n_be[n_be.len - 1] & 1) == 1 else {
        return false;
    }
    var start: i64 = 0;
    while start < e_be.len && e_be[start] == 0 {
        start += 1;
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
    guard idx + 2 <= der.len else { return 0, 0, false; }
    let tag = der[idx];
    let b1 = der[idx + 1];
    var next_idx = idx + 2;
    if (b1 & 0x80) == 0 {
        let len = b1 as i64;
        guard next_idx + len <= der.len else { return 0, 0, false; }
        idx = next_idx;
        return tag, len, true;
    }
    let num_bytes = (b1 & 0x7F) as i64;
    guard num_bytes >= 1 && num_bytes <= 2 && next_idx + num_bytes <= der.len else { return 0, 0, false; }
    var len: i64 = 0;
    for i in num_bytes {
        len = (len << 8) | der[next_idx + i];
    }
    guard (num_bytes == 1 && len >= 128) || (num_bytes == 2 && len >= 256) else { return 0, 0, false; }
    next_idx += num_bytes;
    guard next_idx + len <= der.len else { return 0, 0, false; }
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
    guard ok && tag == 0x02 && len >= 1 else {
        idx = saved;
        return "", false;
    }
    var val = der[idx..idx + len];
    guard (val[0] & 0x80) == 0 else {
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

// ---- EMSA-PKCS1-v1_5 & RSASSA-PSS Verification (via bignum.rsa) ----------

fn build_emsa_pkcs1_v15(
    digest_info_prefix: const u8[:],
    hash:               const u8[:],
    em_len:             i64,
    out_em:             u8[..512]&,
) -> bool {
    let t_len = digest_info_prefix.len + hash.len;
    guard em_len >= t_len + 11 && em_len <= 512 else { return false; }
    out_em.clear();
    out_em.push(0x00);
    out_em.push(0x01);
    let ps_len = em_len - t_len - 3;
    for _ in ps_len { out_em.push(0xFF); }
    out_em.push(0x00);
    out_em.append(digest_info_prefix);
    out_em.append(hash);
    return true;
}

fn rsa_pkcs1_sha256_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    guard sig.len == n_be.len && is_valid_rsa_public_exponent(e_be, n_be) else { return false; }
    let pub_key, ok = bignum::rsa_public_from_bytes(n_be, e_be);
    if ok {
        return bignum::rsa_verify_pkcs1(pub_key, message, sig, 256);
    }
    var em: u8[..512] = [];
    guard rsa_mod_exp(sig, e_be, n_be, em) else { return false; }
    let digest = sha256(message);
    var expected_em: u8[..512] = [];
    guard build_emsa_pkcs1_v15(PKCS1_DIGESTINFO_SHA256[..], digest[..], n_be.len, expected_em) else { return false; }
    return ct_eq_bytes(em[..], expected_em[..]);
}

fn rsa_pkcs1_sha384_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    guard sig.len == n_be.len && is_valid_rsa_public_exponent(e_be, n_be) else { return false; }
    let pub_key, ok = bignum::rsa_public_from_bytes(n_be, e_be);
    if ok {
        return bignum::rsa_verify_pkcs1(pub_key, message, sig, 384);
    }
    var em: u8[..512] = [];
    guard rsa_mod_exp(sig, e_be, n_be, em) else { return false; }
    let digest = sha384(message);
    var expected_em: u8[..512] = [];
    guard build_emsa_pkcs1_v15(PKCS1_DIGESTINFO_SHA384[..], digest[..], n_be.len, expected_em) else { return false; }
    return ct_eq_bytes(em[..], expected_em[..]);
}

fn rsa_pkcs1_sha256_verify_der(spki_pubkey_der: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    let n_be, e_be, ok = parse_rsa_public_key_der(spki_pubkey_der);
    guard ok else { return false; }
    return rsa_pkcs1_sha256_verify(n_be, e_be, message, sig);
}

fn rsa_pkcs1_sha256_sign(
    n_be:    const u8[:],
    d_be:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    let digest = sha256(message);
    var em: u8[..512] = [];
    defer secure_zeroize_slice(em[..]);
    guard build_emsa_pkcs1_v15(PKCS1_DIGESTINFO_SHA256[..], digest[..], n_be.len, em) else { return false; }
    return rsa_mod_exp_exp_blinded(em[..], d_be, n_be, out_sig);
}

fn rsa_pkcs1_sha256_sign_blinded(
    n_be:    const u8[:],
    d_be:    const u8[:],
    e_be:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    let digest = sha256(message);
    var em: u8[..512] = [];
    defer secure_zeroize_slice(em[..]);
    guard build_emsa_pkcs1_v15(PKCS1_DIGESTINFO_SHA256[..], digest[..], n_be.len, em) else { return false; }
    return rsa_mod_exp_blinded(em[..], d_be, e_be, n_be, out_sig);
}

// ---- MGF1 & RSASSA-PSS Encoding / Verification (RFC 8017 Section 9.1) ----

inline fn mgf1_hash_block(hash_in: const u8[:], hash_len: i64, blk: u8[64]&) {
    if hash_len == 32 {
        let h = sha256(hash_in);
        for i in 32 { blk[i] = h[i]; }
    } else if hash_len == 48 {
        let h = sha384(hash_in);
        for i in 48 { blk[i] = h[i]; }
    } else {
        let h = sha512(hash_in);
        for i in 64 { blk[i] = h[i]; }
    }
}

fn rsa_mgf1_xor(seed: const u8[:], hash_len: i64, dst: u8[:]) {
    guard seed.len <= 64 && (hash_len == 32 || hash_len == 48 || hash_len == 64) else { return; }
    var counter: u32      = 0;
    var offset:  i64      = 0;
    var hash_in: u8[..68] = [];
    var blk:     u8[64]   = [0; 64];
    while offset < dst.len {
        hash_in.clear();
        hash_in.append(seed);
        hash_in.push(((counter >> 24) & 0xFF) as u8);
        hash_in.push(((counter >> 16) & 0xFF) as u8);
        hash_in.push(((counter >> 8) & 0xFF) as u8);
        hash_in.push((counter & 0xFF) as u8);
        mgf1_hash_block(hash_in[..], hash_len, blk);
        let lim = min(hash_len, dst.len - offset);
        for i in lim { dst[offset + i] ^= blk[i]; }
        offset += hash_len;
        counter += 1;
    }
}

inline fn pss_top_mask(mod_first_byte: u8) -> u8 {
    if mod_first_byte <= 1 { return 0xFF; }
    var top_mask: u8 = 0xFF;
    var b = mod_first_byte;
    while (b & 0x80) == 0 && b != 0 {
        top_mask >>= 1;
        b <<= 1;
    }
    return top_mask >> 1;
}

fn verify_emsa_pss(em: const u8[:], m_hash: const u8[:], mod_first_byte: u8) -> bool {
    let h_len = m_hash.len;
    let em_len = em.len;
    guard (h_len == 32 || h_len == 48 || h_len == 64) && mod_first_byte >= 1 else { return false; }
    guard em_len >= h_len + h_len + 2 && em_len <= 512 && em[em_len - 1] == 0xBC else { return false; }
    let top_mask = pss_top_mask(mod_first_byte);
    guard (em[0] & (~top_mask)) == 0 else { return false; }
    let db_len = em_len - h_len - 1;
    var db: u8[512] = [0; 512];
    for i in db_len { db[i] = em[i]; }
    let h_slice = em[db_len..db_len + h_len];
    rsa_mgf1_xor(h_slice, h_len, db[0..db_len]);
    db[0] &= top_mask;
    let zero_pad_len = db_len - h_len - 1;
    for i in zero_pad_len {
        guard db[i] == 0x00 else { return false; }
    }
    guard db[zero_pad_len] == 0x01 else { return false; }
    let salt = db[zero_pad_len + 1..db_len];
    var m_prime: u8[..136] = [];
    for _ in 8 { m_prime.push(0x00); }
    m_prime.append(m_hash);
    m_prime.append(salt);
    if h_len == 32 {
        let h_calc = sha256(m_prime[..]);
        return ct_eq_bytes(h_calc[..], h_slice);
    }
    if h_len == 48 {
        let h_calc = sha384(m_prime[..]);
        return ct_eq_bytes(h_calc[..], h_slice);
    }
    let h_calc = sha512(m_prime[..]);
    return ct_eq_bytes(h_calc[..], h_slice);
}

fn rsa_pss_verify_core(
    n_be:    const u8[:],
    e_be:    const u8[:],
    message: const u8[:],
    sig:     const u8[:],
    bits:    i64,
) -> bool {
    guard sig.len == n_be.len && is_valid_rsa_public_exponent(e_be, n_be) else { return false; }
    let h_len = bits / 8;
    let pub_key, ok = bignum::rsa_public_from_bytes(n_be, e_be);
    if ok {
        return bignum::rsa_verify_pss(pub_key, message, sig, h_len, bits);
    }
    var em: u8[..512] = [];
    guard rsa_mod_exp(sig, e_be, n_be, em) else { return false; }
    var h_buf: u8[..64] = [];
    if bits == 256 {
        let d = sha256(message);
        h_buf.append(d[..]);
    } else if bits == 384 {
        let d = sha384(message);
        h_buf.append(d[..]);
    } else {
        let d = sha512(message);
        h_buf.append(d[..]);
    }
    if n_be[0] == 1 {
        guard em.len > 1 && em[0] == 0x00 else { return false; }
        return verify_emsa_pss(em[1..], h_buf[..], 1);
    }
    return verify_emsa_pss(em[..], h_buf[..], n_be[0]);
}

fn rsa_pss_sha256_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_pss_verify_core(n_be, e_be, message, sig, 256);
}

fn rsa_pss_sha384_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_pss_verify_core(n_be, e_be, message, sig, 384);
}

fn rsa_pss_sha512_verify(n_be: const u8[:], e_be: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    return rsa_pss_verify_core(n_be, e_be, message, sig, 512);
}

fn rsa_pss_sha256_verify_der(spki_pubkey_der: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    let n_be, e_be, ok = parse_rsa_public_key_der(spki_pubkey_der);
    guard ok else { return false; }
    return rsa_pss_sha256_verify(n_be, e_be, message, sig);
}

fn rsa_pss_sha384_verify_der(spki_pubkey_der: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    let n_be, e_be, ok = parse_rsa_public_key_der(spki_pubkey_der);
    guard ok else { return false; }
    return rsa_pss_sha384_verify(n_be, e_be, message, sig);
}

fn rsa_pss_sha512_verify_der(spki_pubkey_der: const u8[:], message: const u8[:], sig: const u8[:]) -> bool {
    let n_be, e_be, ok = parse_rsa_public_key_der(spki_pubkey_der);
    guard ok else { return false; }
    return rsa_pss_sha512_verify(n_be, e_be, message, sig);
}

fn encode_emsa_pss(
    m_hash:         const u8[:],
    salt:           const u8[:],
    em_len:         i64,
    mod_first_byte: u8,
    out_em:         u8[..512]&,
) -> bool {
    let h_len = m_hash.len;
    let s_len = salt.len;
    guard (h_len == 32 || h_len == 48 || h_len == 64) && mod_first_byte >= 1 else { return false; }
    guard s_len == h_len && em_len >= h_len + s_len + 2 && em_len <= 512 else { return false; }
    var m_prime: u8[..136] = [];
    for _ in 8 { m_prime.push(0x00); }
    m_prime.append(m_hash);
    m_prime.append(salt);
    var h_buf: u8[..64] = [];
    if h_len == 32 {
        let d = sha256(m_prime[..]);
        h_buf.append(d[..]);
    } else if h_len == 48 {
        let d = sha384(m_prime[..]);
        h_buf.append(d[..]);
    } else {
        let d = sha512(m_prime[..]);
        h_buf.append(d[..]);
    }
    let db_len = em_len - h_len - 1;
    let zero_pad_len = db_len - s_len - 1;
    var db: u8[512] = [0; 512];
    db[zero_pad_len] = 0x01;
    for i in s_len { db[zero_pad_len + 1 + i] = salt[i]; }
    rsa_mgf1_xor(h_buf[..], h_len, db[0..db_len]);
    db[0] &= pss_top_mask(mod_first_byte);
    out_em.clear();
    out_em.append(db[0..db_len]);
    out_em.append(h_buf[..]);
    out_em.push(0xBC);
    return true;
}

fn encode_pss_for_modulus(
    m_hash: const u8[:],
    salt:   const u8[:],
    n_be:   const u8[:],
    out_em: u8[..512]&,
) -> bool {
    guard n_be.len > 0 && n_be.len <= 512 else { return false; }
    if n_be[0] == 1 {
        var sub_em: u8[..512] = [];
        defer secure_zeroize_slice(sub_em[..]);
        guard encode_emsa_pss(m_hash, salt, n_be.len - 1, 1, sub_em) else { return false; }
        out_em.clear();
        guard out_em.try_push(0x00) && out_em.try_append(sub_em[..]) else {
            out_em.clear();
            return false;
        }
        return true;
    }
    return encode_emsa_pss(m_hash, salt, n_be.len, n_be[0], out_em);
}

fn rsa_pss_sha256_sign(
    n_be:    const u8[:],
    d_be:    const u8[:],
    salt:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    guard n_be.len >= RSA_MIN_MODULUS_BYTES && salt.len == 32 else { return false; }
    let m_hash = sha256(message);
    var em: u8[..512] = [];
    defer secure_zeroize_slice(em[..]);
    guard encode_pss_for_modulus(m_hash[..], salt, n_be, em) else { return false; }
    return rsa_mod_exp_exp_blinded(em[..], d_be, n_be, out_sig);
}

fn rsa_pss_sha256_sign_blinded(
    n_be:    const u8[:],
    d_be:    const u8[:],
    e_be:    const u8[:],
    salt:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    guard n_be.len >= RSA_MIN_MODULUS_BYTES && salt.len == 32 else { return false; }
    let m_hash = sha256(message);
    var em: u8[..512] = [];
    defer secure_zeroize_slice(em[..]);
    guard encode_pss_for_modulus(m_hash[..], salt, n_be, em) else { return false; }
    return rsa_mod_exp_blinded(em[..], d_be, e_be, n_be, out_sig);
}

fn rsa_pss_sha512_sign(
    n_be:    const u8[:],
    d_be:    const u8[:],
    salt:    const u8[:],
    message: const u8[:],
    out_sig: u8[..512]&,
) -> bool {
    guard n_be.len >= RSA_MIN_MODULUS_BYTES && salt.len == 64 else { return false; }
    let m_hash = sha512(message);
    var em: u8[..512] = [];
    defer secure_zeroize_slice(em[..]);
    guard encode_pss_for_modulus(m_hash[..], salt, n_be, em) else { return false; }
    return rsa_mod_exp_exp_blinded(em[..], d_be, n_be, out_sig);
}

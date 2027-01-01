// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// C-callable cryptographic entry points for the ctgrind / TIMECOP taint harness.
// Build C library via:
//   goose --standalone --header .lit/cache/ctgrind/ctgrind_target.h \
//     -o .lit/cache/ctgrind/ctgrind_target.c tools/ctgrind/ctgrind_target.goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

fn copy_12(src: const u8[:], dst: u8[12]&) -> bool {
    guard src.len == 12 else { return false; }
    for i in 12 { dst[i] = src[i]; }
    return true;
}

fn copy_16(src: const u8[:], dst: u8[16]&) -> bool {
    guard src.len == 16 else { return false; }
    for i in 16 { dst[i] = src[i]; }
    return true;
}

fn copy_24(src: const u8[:], dst: u8[24]&) -> bool {
    guard src.len == 24 else { return false; }
    for i in 24 { dst[i] = src[i]; }
    return true;
}

fn copy_32(src: const u8[:], dst: u8[32]&) -> bool {
    guard src.len == 32 else { return false; }
    for i in 32 { dst[i] = src[i]; }
    return true;
}

fn copy_48(src: const u8[:], dst: u8[48]&) -> bool {
    guard src.len == 48 else { return false; }
    for i in 48 { dst[i] = src[i]; }
    return true;
}

export fn wing_ctgrind_ct_eq_bytes(a: const u8[:], b: const u8[:]) -> u8 {
    guard a.len > 0 && a.len == b.len else { return 0; }
    return if core::ct_eq_bytes(a, b) { 1 } else { 0 };
}

export fn wing_ctgrind_aes128_block(key: const u8[:], pt: const u8[:], out: u8[:]) -> u8 {
    var k: u8[16] = [0; 16];
    var p: u8[16] = [0; 16];
    guard copy_16(key, k) && copy_16(pt, p) && out.len >= 16 else { return 0; }
    var ks = core::aes128_key_schedule(k);
    let ct = core::aes128_encrypt_block(ks, p);
    core::zeroize_aes128_ks(ks);
    for i in 16 { out[i] = ct[i]; }
    return 1;
}

export fn wing_ctgrind_aes256_block(key: const u8[:], pt: const u8[:], out: u8[:]) -> u8 {
    var k: u8[32] = [0; 32];
    var p: u8[16] = [0; 16];
    guard copy_32(key, k) && copy_16(pt, p) && out.len >= 16 else { return 0; }
    var ks = core::aes256_key_schedule(k);
    let ct = core::aes_encrypt_block(ks, p);
    core::zeroize_aes256_ks(ks);
    for i in 16 { out[i] = ct[i]; }
    return 1;
}

export fn wing_ctgrind_chacha20_poly1305(
    key: const u8[:],
    iv:  const u8[:],
    pt:  const u8[:],
    out: u8[:],
) -> u8 {
    var k: u8[32] = [0; 32];
    var n: u8[12] = [0; 12];
    let need = goose_core::add_sat_i64(pt.len, 16);
    guard copy_32(key, k) && copy_12(iv, n) && out.len >= need else { return 0; }
    let tag, written, ok = core::chacha20_poly1305_seal(k, n, pt, "", out[..pt.len]);
    guard ok && written == pt.len else { return 0; }
    let tag_dst = out[pt.len..need];
    for i in 16 { tag_dst[i] = tag[i]; }
    return 1;
}

export fn wing_ctgrind_x25519_scalarmult(
    scalar: const u8[:],
    point:  const u8[:],
    out:    u8[:],
) -> u8 {
    var s: u8[32] = [0; 32];
    var p: u8[32] = [0; 32];
    guard copy_32(scalar, s) && copy_32(point, p) && out.len >= 32 else { return 0; }
    let res = core::x25519_scalarmult(s, p);
    for i in 32 { out[i] = res[i]; }
    return 1;
}

export fn wing_ctgrind_ecdsa_p256_sign(
    priv: const u8[:],
    msg:  const u8[:],
    out:  u8[:],
) -> u8 {
    var k: u8[32] = [0; 32];
    guard copy_32(priv, k) && out.len >= 64 else { return 0; }
    let sig = core::ecdsa_p256_sign(k, msg);
    for i in 64 { out[i] = sig[i]; }
    return 1;
}

export fn wing_ctgrind_ed25519_sign(
    seed: const u8[:],
    msg:  const u8[:],
    out:  u8[:],
) -> u8 {
    var s: u8[32] = [0; 32];
    guard copy_32(seed, s) && out.len >= 64 else { return 0; }
    let sig = core::ed25519_sign(s, msg);
    for i in 64 { out[i] = sig[i]; }
    return 1;
}

export fn wing_ctgrind_rsa_mod_exp(
    base:   const u8[:],
    exp:    const u8[:],
    mod_be: const u8[:],
    out:    u8[:],
) -> u8 {
    let k = mod_be.len;
    guard k >= 64 && k <= 512 && out.len >= k else { return 0; }
    var res: u8[..512] = [];
    guard core::rsa_mod_exp(base, exp, mod_be, res) && res.len == k else { return 0; }
    for i in res.len { out[i] = res[i]; }
    return 1;
}

export fn wing_ctgrind_p256_public_key(priv: const u8[:], out: u8[:]) -> u8 {
    var k: u8[32] = [0; 32];
    guard copy_32(priv, k) && out.len >= 65 else { return 0; }
    let pub = core::ecdsa_p256_public_key(k);
    for i in 65 { out[i] = pub[i]; }
    return 1;
}

export fn wing_ctgrind_p256_ecdh(
    priv:     const u8[:],
    peer_pub: const u8[:],
    out:      u8[:],
) -> u8 {
    var k: u8[32] = [0; 32];
    guard copy_32(priv, k) && out.len >= 32 else { return 0; }
    let ss, ok = core::p256_ecdh_shared_secret(k, peer_pub);
    guard ok else { return 0; }
    for i in 32 { out[i] = ss[i]; }
    return 1;
}

export fn wing_ctgrind_rsa_pss_sign_blinded(
    n_be: const u8[:],
    d_be: const u8[:],
    e_be: const u8[:],
    salt: const u8[:],
    msg:  const u8[:],
    out:  u8[:],
) -> u8 {
    let k = n_be.len;
    guard k >= core::RSA_MIN_MODULUS_BYTES && k <= 512 && out.len >= k else { return 0; }
    var sig: u8[..512] = [];
    defer core::secure_zeroize_slice(sig[..]);
    guard core::rsa_pss_sha256_sign_blinded(n_be, d_be, e_be, salt, msg, sig) && sig.len == k else {
        return 0;
    }
    for i in sig.len { out[i] = sig[i]; }
    return 1;
}

export fn wing_ctgrind_rsa_pss_verify(
    n_be: const u8[:],
    e_be: const u8[:],
    msg:  const u8[:],
    sig:  const u8[:],
) -> u8 {
    return if core::rsa_pss_sha256_verify(n_be, e_be, msg, sig) { 1 } else { 0 };
}

export fn wing_ctgrind_mlkem768_keygen(
    d_seed: const u8[:],
    z_seed: const u8[:],
    ek_out: u8[:],
    dk_out: u8[:],
) -> u8 {
    var d: u8[32] = [0; 32];
    var z: u8[32] = [0; 32];
    guard copy_32(d_seed, d) && copy_32(z_seed, z) else { return 0; }
    guard ek_out.len >= 1184 && dk_out.len >= 2400 else { return 0; }
    let ek, dk = tls_internal::mlkem768_keygen(d, z);
    for i in 1184 { ek_out[i] = ek[i]; }
    for i in 2400 { dk_out[i] = dk[i]; }
    return 1;
}

export fn wing_ctgrind_mlkem768_encaps(
    ek_in:  const u8[:],
    m_seed: const u8[:],
    ct_out: u8[:],
    ss_out: u8[:],
) -> u8 {
    var m: u8[32] = [0; 32];
    guard ek_in.len == 1184 && copy_32(m_seed, m) else { return 0; }
    guard ct_out.len >= 1088 && ss_out.len >= 32 else { return 0; }
    var ek: u8[1184] = [0; 1184];
    for i in 1184 { ek[i] = ek_in[i]; }
    let ct, ss, ok = tls_internal::mlkem768_encapsulate(ek, m);
    guard ok else { return 0; }
    for i in 1088 { ct_out[i] = ct[i]; }
    for i in 32 { ss_out[i] = ss[i]; }
    return 1;
}

export fn wing_ctgrind_mlkem768_decapsulate(
    ct:     const u8[:],
    dk:     const u8[:],
    ss_out: u8[:],
) -> u8 {
    guard ct.len == 1088 && dk.len == 2400 && ss_out.len >= 32 else { return 0; }
    guard tls_internal::mlkem768_decapsulate(ct, dk, ss_out) else { return 0; }
    return 1;
}

export fn wing_ctgrind_ecdsa_p384_sign(
    priv: const u8[:],
    msg:  const u8[:],
    out:  u8[:],
) -> u8 {
    var k: u8[48] = [0; 48];
    defer core::secure_zeroize_48(k);
    guard copy_48(priv, k) && out.len >= 96 else { return 0; }
    let sig = core::ecdsa_p384_sign(k, msg);
    for i in 96 { out[i] = sig[i]; }
    return 1;
}

export fn wing_ctgrind_p384_public_key(priv: const u8[:], out: u8[:]) -> u8 {
    var k: u8[48] = [0; 48];
    defer core::secure_zeroize_48(k);
    guard copy_48(priv, k) && out.len >= 97 else { return 0; }
    let pub = core::ecdsa_p384_public_key(k);
    for i in 97 { out[i] = pub[i]; }
    return 1;
}

export fn wing_ctgrind_p384_ecdh(
    priv:     const u8[:],
    peer_pub: const u8[:],
    out:      u8[:],
) -> u8 {
    var k: u8[48] = [0; 48];
    defer core::secure_zeroize_48(k);
    guard copy_48(priv, k) && out.len >= 48 else { return 0; }
    let ss, ok = core::p384_ecdh_shared_secret(k, peer_pub);
    guard ok else { return 0; }
    for i in 48 { out[i] = ss[i]; }
    return 1;
}

export fn wing_ctgrind_rsa_pkcs1_sha256_sign(
    n_be: const u8[:],
    d_be: const u8[:],
    msg:  const u8[:],
    out:  u8[:],
) -> u8 {
    let k = n_be.len;
    guard k >= core::RSA_MIN_MODULUS_BYTES && k <= 512 && out.len >= k else { return 0; }
    var sig: u8[..512] = [];
    defer core::secure_zeroize_slice(sig[..]);
    guard core::rsa_pkcs1_sha256_sign(n_be, d_be, msg, sig) && sig.len == k else { return 0; }
    for i in sig.len { out[i] = sig[i]; }
    return 1;
}

export fn wing_ctgrind_rsa_pss_sha256_sign(
    n_be: const u8[:],
    d_be: const u8[:],
    salt: const u8[:],
    msg:  const u8[:],
    out:  u8[:],
) -> u8 {
    let k = n_be.len;
    guard k >= core::RSA_MIN_MODULUS_BYTES && k <= 512 && out.len >= k else { return 0; }
    var sig: u8[..512] = [];
    defer core::secure_zeroize_slice(sig[..]);
    guard core::rsa_pss_sha256_sign(n_be, d_be, salt, msg, sig) && sig.len == k else { return 0; }
    for i in sig.len { out[i] = sig[i]; }
    return 1;
}

export fn wing_ctgrind_rsa_pss_sha512_sign(
    n_be: const u8[:],
    d_be: const u8[:],
    salt: const u8[:],
    msg:  const u8[:],
    out:  u8[:],
) -> u8 {
    let k = n_be.len;
    guard k >= core::RSA_MIN_MODULUS_BYTES && k <= 512 && out.len >= k else { return 0; }
    var sig: u8[..512] = [];
    defer core::secure_zeroize_slice(sig[..]);
    guard core::rsa_pss_sha512_sign(n_be, d_be, salt, msg, sig) && sig.len == k else { return 0; }
    for i in sig.len { out[i] = sig[i]; }
    return 1;
}

export fn wing_ctgrind_xchacha20_poly1305(
    key: const u8[:],
    iv:  const u8[:],
    pt:  const u8[:],
    out: u8[:],
) -> u8 {
    var k: u8[32] = [0; 32];
    var n: u8[24] = [0; 24];
    defer core::secure_zeroize_32(k);
    guard copy_32(key, k) && copy_24(iv, n) else { return 0; }
    var ct_buf: u8[..272] = [];
    let tag, ok = core::xchacha20_poly1305_seal(k, n, pt, "", ct_buf);
    guard ok && ct_buf.try_append(tag[..]) && ct_buf.len <= out.len else { return 0; }
    for i in ct_buf.len { out[i] = ct_buf[i]; }
    return 1;
}

export fn wing_ctgrind_hmac_hkdf_sha256(
    key:  const u8[:],
    salt: const u8[:],
    info: const u8[:],
    out:  u8[:],
) -> u8 {
    var k: u8[32] = [0; 32];
    defer core::secure_zeroize_32(k);
    guard copy_32(key, k) && out.len >= 64 else { return 0; }
    let mac = core::hmac_sha256(k[..], info);
    let okm = core::hkdf_sha256_32(k, salt, info);
    let okm_dst = out[32..64];
    for i in 32 { out[i] = mac[i]; okm_dst[i] = okm[i]; }
    return 1;
}

inline fn copy_iv12_and_tag16(
    iv:  const u8[:],
    tag: const u8[:],
    n:   u8[12]&,
    t:   u8[16]&,
) -> bool {
    return copy_12(iv, n) && copy_16(tag, t);
}

inline fn copy_hpke_seal_outputs(
    enc:     const u8[:],
    ct:      const u8[:],
    out_enc: u8[:],
    out_ct:  u8[:],
) -> u8 {
    guard out_enc.len >= 32 && ct.len <= out_ct.len else { return 0; }
    for i in 32 { out_enc[i] = enc[i]; }
    for i in ct.len { out_ct[i] = ct[i]; }
    return 1;
}

export fn wing_ctgrind_aes128_gcm_open(
    key: const u8[:],
    iv:  const u8[:],
    ct:  const u8[:],
    tag: const u8[:],
    out: u8[:],
) -> u8 {
    var k: u8[16] = [0; 16];
    var n: u8[12] = [0; 12];
    var t: u8[16] = [0; 16];
    defer core::secure_zeroize_16(k);
    guard copy_16(key, k) && copy_iv12_and_tag16(iv, tag, n, t) else { return 0; }
    guard out.len >= ct.len else { return 0; }
    let _, ok = core::aes128_gcm_open_into(k, n, ct, "", t, out);
    return if ok { 1 } else { 2 };
}

export fn wing_ctgrind_chacha20_poly1305_open(
    key: const u8[:],
    iv:  const u8[:],
    ct:  const u8[:],
    tag: const u8[:],
    out: u8[:],
) -> u8 {
    var k: u8[32] = [0; 32];
    var n: u8[12] = [0; 12];
    var t: u8[16] = [0; 16];
    defer core::secure_zeroize_32(k);
    guard copy_32(key, k) && copy_iv12_and_tag16(iv, tag, n, t) else { return 0; }
    guard out.len >= ct.len else { return 0; }
    let _, ok = core::chacha20_poly1305_open_into(k, n, ct, "", t, out);
    return if ok { 1 } else { 2 };
}

export fn wing_ctgrind_xchacha20_poly1305_open(
    key: const u8[:],
    iv:  const u8[:],
    ct:  const u8[:],
    tag: const u8[:],
    out: u8[:],
) -> u8 {
    var k: u8[32] = [0; 32];
    var n: u8[24] = [0; 24];
    var t: u8[16] = [0; 16];
    defer core::secure_zeroize_32(k);
    guard copy_32(key, k) && copy_24(iv, n) && copy_16(tag, t) else { return 0; }
    var pt_buf: u8[..256] = [];
    defer core::secure_zeroize_slice(pt_buf[..]);
    let ok = core::xchacha20_poly1305_open(k, n, ct, "", t, pt_buf);
    guard ok && pt_buf.len <= out.len else { return 2; }
    for i in pt_buf.len { out[i] = pt_buf[i]; }
    return 1;
}

export fn wing_ctgrind_tls_key_schedule(
    ecdhe:   const u8[:],
    hs_hash: const u8[:],
    out:     u8[:],
) -> u8 {
    guard ecdhe.len == 32 && hs_hash.len == 32 && out.len >= 32 else { return 0; }
    var ks, ok = tls_internal::ks_init(rfc::TLS_CIPHER_AES_128_GCM_SHA256);
    defer tls_internal::ks_zeroize(ks);
    guard ok && tls_internal::ks_init_early_secret(ks, "") &&
        tls_internal::ks_advance_to_handshake(ks, ecdhe) &&
        tls_internal::ks_derive_handshake_traffic(ks, hs_hash) &&
        tls_internal::ks_advance_to_master(ks, hs_hash) else {
        return 0;
    }
    for i in 32 { out[i] = ks.client_ap_traffic[i]; }
    return 1;
}

export fn wing_ctgrind_hpke_seal_base(
    pk_r:    const u8[:],
    eph_sk:  const u8[:],
    pt:      const u8[:],
    out_enc: u8[:],
    out_ct:  u8[:],
) -> u8 {
    var pk: u8[32] = [0; 32];
    var sk: u8[32] = [0; 32];
    defer core::secure_zeroize_32(sk);
    guard copy_32(pk_r, pk) && copy_32(eph_sk, sk) else { return 0; }
    var enc: u8[32]    = [0; 32];
    var ct:  u8[..272] = [];
    let ok = core::hpke_seal_base(
        pk, "", "", pt, sk, rfc::HPKE_AEAD_AES_128_GCM, enc, ct,
    );
    guard ok else { return 0; }
    return copy_hpke_seal_outputs(enc, ct, out_enc, out_ct);
}

export fn wing_ctgrind_hpke_open_base(
    sk_r: const u8[:],
    enc:  const u8[:],
    ct:   const u8[:],
    out:  u8[:],
) -> u8 {
    var sk: u8[32] = [0; 32];
    var e:  u8[32] = [0; 32];
    defer core::secure_zeroize_32(sk);
    guard copy_32(sk_r, sk) && copy_32(enc, e) else { return 0; }
    var pt: u8[..256] = [];
    defer core::secure_zeroize_slice(pt[..]);
    let ok = core::hpke_open_base(e, sk, "", "", ct, rfc::HPKE_AEAD_AES_128_GCM, pt);
    guard ok && pt.len <= out.len else { return 2; }
    for i in pt.len { out[i] = pt[i]; }
    return 1;
}

export fn wing_ctgrind_aes128_gcm_seal_pure(
    key: const u8[:],
    iv:  const u8[:],
    pt:  const u8[:],
    aad: const u8[:],
    out: u8[:],
) -> u8 {
    var k: u8[16] = [0; 16];
    var n: u8[12] = [0; 12];
    defer core::secure_zeroize_16(k);
    let need = goose_core::add_sat_i64(pt.len, 16);
    guard copy_16(key, k) && copy_12(iv, n) && out.len >= need else { return 0; }
    let tag, written, ok = core::aes_gcm_seal_pure(k[..], n, pt, aad, out[..pt.len]);
    guard ok && written == pt.len else { return 0; }
    let tag_dst = out[pt.len..need];
    for i in 16 { tag_dst[i] = tag[i]; }
    return 1;
}

fn main() {}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Advanced Encryption Standard (AES) FIPS 197 and Galois/Counter Mode (AES-GCM) NIST SP 800-38D.
// Backed by SorinS/goose-crypto (hardware AES-NI + PCLMULQDQ on x86-64, AES + PMULL on ARM64,
// with bitsliced constant-time fallback) and DSE-proof secret zeroization.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.aes;
import crypto.bignum.gcm;
import core.crypto.ct;
import core.crypto.sha;

// NIST SP 800-38D §5.2.1.1: maximum plaintext length per 96-bit IV invocation is (2^32 - 2) * 16 bytes.
const AES_GCM_MAX_BYTES: i64 = 68719476704;

struct Aes256KeySchedule {
    inner: bignum::Aes = default<bignum::Aes>(),
}

inline fn zeroize_aes256_ks(ks: Aes256KeySchedule&) {
    bignum::aes_zeroize(ks.inner);
}

fn aes256_key_schedule(key: const u8[32]&) -> Aes256KeySchedule {
    defer secure_scrub_stack_bytes(1024);
    return Aes256KeySchedule { inner: bignum::aes_init(key[..]) };
}

fn aes_encrypt_block(ks: const Aes256KeySchedule&, input: const u8[16]&) -> u8[16] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::aes_encrypt_block(ks.inner, input[..]);
}

fn aes256_decrypt_block(ks: const Aes256KeySchedule&, input: const u8[16]&) -> u8[16] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::aes_decrypt_block(ks.inner, input[..]);
}

struct Aes128KeySchedule {
    inner: bignum::Aes = default<bignum::Aes>(),
}

inline fn zeroize_aes128_ks(ks: Aes128KeySchedule&) {
    bignum::aes_zeroize(ks.inner);
}

fn aes128_key_schedule(key: const u8[16]&) -> Aes128KeySchedule {
    defer secure_scrub_stack_bytes(1024);
    return Aes128KeySchedule { inner: bignum::aes_init(key[..]) };
}

fn aes128_encrypt_block(ks: const Aes128KeySchedule&, input: const u8[16]&) -> u8[16] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::aes_encrypt_block(ks.inner, input[..]);
}

// ---- prepared AES-GCM key context ------------------------------------------

struct AesGcmKey {
    inner:   bignum::AesGcm = default<bignum::AesGcm>(),
    key_len: u8             = 0,
    valid:   bool           = false,
}

// Securely wipes pre-expanded AES-GCM round keys and GHASH subkeys.
fn zeroize_aes_gcm_key(ctx: AesGcmKey&) {
    bignum::aes_gcm_zeroize(ctx.inner);
    ctx.key_len = 0;
    ctx.valid = false;
}

// Pre-expands an AES-128 (16-byte) or AES-256 (32-byte) key into `ctx` for repeated AEAD calls.
fn aes_gcm_prepare_key(key: const u8[:], ctx: AesGcmKey&) -> bool {
    guard key.len == 16 || key.len == 32 else {
        zeroize_aes_gcm_key(ctx);
        return false;
    }
    defer secure_scrub_stack_bytes(1536);
    ctx.inner = bignum::aes_gcm_init(key);
    ctx.key_len = key.len as u8;
    ctx.valid = true;
    return true;
}

// Encrypts and authenticates `plaintext` into `dst` using pre-expanded `ctx` (NIST SP 800-38D).
//
// Example:
//   ctx = prepared AES-128 key, iv12 = nonce, plaintext = "hello", aad = "", dst = [0; 5]
//   returns: tag16, written = 5, ok = true
fn aes_gcm_seal_prepared(
    ctx:       const AesGcmKey&,
    iv12:      const u8[12]&,
    plaintext: const u8[:],
    aad:       const u8[:],
    dst:       u8[:],
) -> u8[16], i64, bool {
    var tag: u8[16] = [0; 16];
    guard ctx.valid && plaintext.len <= AES_GCM_MAX_BYTES && dst.len >= plaintext.len else {
        return tag, 0, false;
    }
    let out_slice = dst[..plaintext.len];
    out_slice.copy_from(plaintext);
    return aes_gcm_seal_prepared_inplace(ctx, iv12, out_slice, aad);
}

// Decrypts and verifies `ciphertext` into `dst` using pre-expanded `ctx` (NIST SP 800-38D).
//
// Example:
//   ctx = prepared AES-128 key, iv12 = nonce, ciphertext = [..5], aad = "", tag = tag16, dst = [0; 5]
//   returns: written = 5, ok = true
fn aes_gcm_open_prepared_into(
    ctx:        const AesGcmKey&,
    iv12:       const u8[12]&,
    ciphertext: const u8[:],
    aad:        const u8[:],
    tag:        const u8[16]&,
    dst:        u8[:],
) -> i64, bool {
    guard ciphertext.len <= AES_GCM_MAX_BYTES && dst.len >= ciphertext.len else {
        return 0, false;
    }
    let out_slice = dst[..ciphertext.len];
    out_slice.copy_from(ciphertext);
    return aes_gcm_open_prepared_inplace(ctx, iv12, out_slice, aad, tag);
}

// Decrypts and verifies `in_out` in-place using pre-expanded `ctx` (NIST SP 800-38D).
// On tag mismatch, executes `secure_zeroize_slice(in_out)` and returns `(0, false)`.
//
// Example:
//   ctx = prepared AES-128 key, iv12 = nonce, in_out = [..5], aad = "", tag = tag16
//   returns: written = 5, ok = true (with `in_out` decrypted in-place)
fn aes_gcm_open_prepared_inplace(
    ctx:    const AesGcmKey&,
    iv12:   const u8[12]&,
    in_out: u8[:],
    aad:    const u8[:],
    tag:    const u8[16]&,
) -> i64, bool {
    guard in_out.len <= AES_GCM_MAX_BYTES && ctx.valid else {
        secure_zeroize_slice(in_out);
        return 0, false;
    }
    defer secure_scrub_stack_bytes(1024);
    guard bignum::aes_gcm_decrypt(ctx.inner, iv12[..], aad, in_out, tag[..]) else {
        secure_zeroize_slice(in_out);
        return 0, false;
    }
    return in_out.len, true;
}

// Encrypts and authenticates `buf` in-place using pre-expanded `ctx` (NIST SP 800-38D).
//
// Example:
//   ctx = prepared AES-128 key, iv12 = nonce, buf = [1, 2, 3, 4], aad = ""
//   returns: tag16, written = 4, ok = true (with `buf` encrypted in-place)
fn aes_gcm_seal_prepared_inplace(
    ctx:  const AesGcmKey&,
    iv12: const u8[12]&,
    buf:  u8[:],
    aad:  const u8[:],
) -> u8[16], i64, bool {
    var tag: u8[16] = [0; 16];
    guard ctx.valid && buf.len <= AES_GCM_MAX_BYTES else {
        return tag, 0, false;
    }
    defer secure_scrub_stack_bytes(1024);
    tag = bignum::aes_gcm_encrypt(ctx.inner, iv12[..], aad, buf);
    return tag, buf.len, true;
}

// ---- one-shot AES-128/256-GCM AEAD -----------------------------------------

fn aes_gcm_seal_inplace_raw(
    key:     const u8[:],
    nonce12: const u8[12]&,
    in_out:  u8[:],
    aad:     const u8[:],
) -> u8[16], bool {
    var tag: u8[16] = [0; 16];
    guard (key.len == 16 || key.len == 32) && in_out.len <= AES_GCM_MAX_BYTES else {
        return tag, false;
    }
    defer secure_scrub_stack_bytes(1536);
    var g = bignum::aes_gcm_init(key);
    defer bignum::aes_gcm_zeroize(g);
    tag = bignum::aes_gcm_encrypt(g, nonce12[..], aad, in_out);
    return tag, true;
}

// Decrypts and verifies `in_out` in-place using 128-bit or 256-bit `key` (NIST SP 800-38D).
//
// Example:
//   key = [0; 16], nonce12 = [0; 12], in_out = [..4], aad = "", tag = tag16
//   returns: written = 4, ok = true
fn aes_gcm_open_inplace_raw(
    key:     const u8[:],
    nonce12: const u8[12]&,
    in_out:  u8[:],
    aad:     const u8[:],
    tag:     const u8[16]&,
) -> i64, bool {
    guard (key.len == 16 || key.len == 32) && in_out.len <= AES_GCM_MAX_BYTES else {
        secure_zeroize_slice(in_out);
        return 0, false;
    }
    defer secure_scrub_stack_bytes(1536);
    var g = bignum::aes_gcm_init(key);
    defer bignum::aes_gcm_zeroize(g);
    guard bignum::aes_gcm_decrypt(g, nonce12[..], aad, in_out, tag[..]) else {
        secure_zeroize_slice(in_out);
        return 0, false;
    }
    return in_out.len, true;
}

fn aes_gcm_seal_pure(
    key:       const u8[:],
    nonce12:   const u8[12]&,
    plaintext: const u8[:],
    aad:       const u8[:],
    dst:       u8[:],
) -> u8[16], i64, bool {
    var empty_tag: u8[16] = [0; 16];
    guard (key.len == 16 || key.len == 32) && plaintext.len <= AES_GCM_MAX_BYTES && dst.len >= plaintext.len else {
        return empty_tag, 0, false;
    }
    let out_slice = dst[..plaintext.len];
    out_slice.copy_from(plaintext);
    let tag, ok = aes_gcm_seal_inplace_raw(key, nonce12, out_slice, aad);
    guard ok else { return empty_tag, 0, false; }
    return tag, plaintext.len, true;
}

fn aes_gcm_open_pure(
    key:        const u8[:],
    nonce12:    const u8[12]&,
    ciphertext: const u8[:],
    aad:        const u8[:],
    tag:        const u8[16]&,
    dst:        u8[:],
) -> i64, bool {
    guard (key.len == 16 || key.len == 32) && ciphertext.len <= AES_GCM_MAX_BYTES && dst.len >= ciphertext.len else {
        return 0, false;
    }
    let out_slice = dst[..ciphertext.len];
    out_slice.copy_from(ciphertext);
    return aes_gcm_open_inplace_raw(key, nonce12, out_slice, aad, tag);
}

fn aes_gcm_open_buf<B>(
    key:           const u8[:],
    nonce12:       const u8[12]&,
    ciphertext:    const u8[:],
    aad:           const u8[:],
    tag:           const u8[16]&,
    out_plaintext: B&,
) -> bool {
    guard ciphertext.len <= AES_GCM_MAX_BYTES && crypto_buf_has_room(out_plaintext, ciphertext.len) else {
        return false;
    }
    defer secure_scrub_stack_bytes(2048);
    let start_len = out_plaintext.len;
    if ciphertext.len <= 2048 {
        var pt_buf: u8[2048] = [0; 2048];
        let pt_slice = pt_buf[..ciphertext.len];
        defer secure_zeroize_slice(pt_slice);
        let _, ok = aes_gcm_open_pure(key, nonce12, ciphertext, aad, tag, pt_slice);
        guard ok else { return false; }
        out_plaintext.append(pt_slice);
    } else {
        var pt_vec: u8[>..] = [];
        pt_vec.resize(ciphertext.len, 0);
        defer secure_zeroize_slice(pt_vec[..]);
        let _, ok = aes_gcm_open_pure(key, nonce12, ciphertext, aad, tag, pt_vec[..]);
        guard ok else {
            out_plaintext.resize(start_len);
            return false;
        }
        out_plaintext.append(pt_vec[..]);
    }
    return finish_crypto_out(out_plaintext, start_len, ciphertext.len);
}

// In-place AES-256-GCM AEAD decryption (NIST SP 800-38D).
// On tag mismatch, executes secure_zeroize_slice(in_out) and returns 0, false.
fn aes256_gcm_open_inplace(
    key:     const u8[32]&,
    nonce12: const u8[12]&,
    in_out:  u8[:],
    aad:     const u8[:],
    tag:     const u8[16]&,
) -> i64, bool {
    return aes_gcm_open_inplace_raw(key[..], nonce12, in_out, aad, tag);
}

// In-place AES-256-GCM AEAD encryption (NIST SP 800-38D).
fn aes256_gcm_seal_inplace(
    key:     const u8[32]&,
    nonce12: const u8[12]&,
    in_out:  u8[:],
    aad:     const u8[:],
) -> u8[16], bool {
    return aes_gcm_seal_inplace_raw(key[..], nonce12, in_out, aad);
}

fn aes256_gcm_open_into(
    key:        const u8[32]&,
    nonce12:    const u8[12]&,
    ciphertext: const u8[:],
    aad:        const u8[:],
    tag:        const u8[16]&,
    dst:        u8[:],
) -> i64, bool {
    return aes_gcm_open_pure(key[..], nonce12, ciphertext, aad, tag, dst);
}

fn aes256_gcm_seal(
    key:       const u8[32]&,
    nonce12:   const u8[12]&,
    plaintext: const u8[:],
    aad:       const u8[:],
    dst:       u8[:],
) -> u8[16], i64, bool {
    return aes_gcm_seal_pure(key[..], nonce12, plaintext, aad, dst);
}

fn aes256_gcm_open<B>(
    key:           const u8[32]&,
    nonce12:       const u8[12]&,
    ciphertext:    const u8[:],
    aad:           const u8[:],
    tag:           const u8[16]&,
    out_plaintext: B&,
) -> bool {
    return aes_gcm_open_buf(key[..], nonce12, ciphertext, aad, tag, out_plaintext);
}

// In-place AES-128-GCM AEAD decryption (NIST SP 800-38D).
// On tag mismatch, executes secure_zeroize_slice(in_out) and returns 0, false.
fn aes128_gcm_open_inplace(
    key:     const u8[16]&,
    nonce12: const u8[12]&,
    in_out:  u8[:],
    aad:     const u8[:],
    tag:     const u8[16]&,
) -> i64, bool {
    return aes_gcm_open_inplace_raw(key[..], nonce12, in_out, aad, tag);
}

// In-place AES-128-GCM AEAD encryption (NIST SP 800-38D).
fn aes128_gcm_seal_inplace(
    key:     const u8[16]&,
    nonce12: const u8[12]&,
    in_out:  u8[:],
    aad:     const u8[:],
) -> u8[16], bool {
    return aes_gcm_seal_inplace_raw(key[..], nonce12, in_out, aad);
}

fn aes128_gcm_open_into(
    key:        const u8[16]&,
    nonce12:    const u8[12]&,
    ciphertext: const u8[:],
    aad:        const u8[:],
    tag:        const u8[16]&,
    dst:        u8[:],
) -> i64, bool {
    return aes_gcm_open_pure(key[..], nonce12, ciphertext, aad, tag, dst);
}

fn aes128_gcm_seal(
    key:       const u8[16]&,
    nonce12:   const u8[12]&,
    plaintext: const u8[:],
    aad:       const u8[:],
    dst:       u8[:],
) -> u8[16], i64, bool {
    return aes_gcm_seal_pure(key[..], nonce12, plaintext, aad, dst);
}

fn aes128_gcm_open<B>(
    key:           const u8[16]&,
    nonce12:       const u8[12]&,
    ciphertext:    const u8[:],
    aad:           const u8[:],
    tag:           const u8[16]&,
    out_plaintext: B&,
) -> bool {
    return aes_gcm_open_buf(key[..], nonce12, ciphertext, aad, tag, out_plaintext);
}

// HKDF-SHA256 + AES-256-GCM scheme (32-byte salt + 12-byte nonce).
fn hkdf_aes256_gcm_seal(
    master_key: const u8[32]&,
    salt32:     const u8[32]&,
    nonce12:    const u8[12]&,
    plaintext:  const u8[:],
    aad:        const u8[:],
    dst:        u8[:],
) -> u8[16], i64, bool {
    var derived_key = hkdf_sha256_32(master_key, salt32[..], "aes-256-gcm-cookie");
    defer secure_zeroize_32(derived_key);
    return aes256_gcm_seal(derived_key, nonce12, plaintext, aad, dst);
}

fn hkdf_aes256_gcm_open_into(
    master_key: const u8[32]&,
    salt32:     const u8[32]&,
    nonce12:    const u8[12]&,
    ciphertext: const u8[:],
    aad:        const u8[:],
    tag:        const u8[16]&,
    dst:        u8[:],
) -> i64, bool {
    var derived_key = hkdf_sha256_32(master_key, salt32[..], "aes-256-gcm-cookie");
    defer secure_zeroize_32(derived_key);
    return aes256_gcm_open_into(derived_key, nonce12, ciphertext, aad, tag, dst);
}

fn hkdf_aes256_gcm_open<B>(
    master_key:    const u8[32]&,
    salt32:        const u8[32]&,
    nonce12:       const u8[12]&,
    ciphertext:    const u8[:],
    aad:           const u8[:],
    tag:           const u8[16]&,
    out_plaintext: B&,
) -> bool {
    var derived_key = hkdf_sha256_32(master_key, salt32[..], "aes-256-gcm-cookie");
    defer secure_zeroize_32(derived_key);
    return aes256_gcm_open(derived_key, nonce12, ciphertext, aad, tag, out_plaintext);
}

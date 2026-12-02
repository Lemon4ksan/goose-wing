// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ChaCha20, HChaCha20, Poly1305, and ChaCha20-Poly1305 / XChaCha20-Poly1305 AEAD (RFC 8439).
// Backed by SorinS/goose-crypto with DSE-proof secret zeroization.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import crypto.bignum.chacha20;
import core.math;
import core.crypto.ct;

namespace core = wing_core;

// RFC 8439 §2.8: maximum plaintext length per 96-bit nonce is (2^32 - 1) * 64 bytes.
const CHACHA20_POLY1305_MAX_BYTES: i64 = 274877906880;

fn hchacha20(key: const u8[32]&, nonce16: const u8[16]&) -> u8[32] {
    defer secure_scrub_stack();
    return bignum::hchacha20(key[..], nonce16[..]);
}

fn chacha20_block(key: const u8[32]&, counter: u32, nonce12: const u8[12]&) -> u8[64] {
    defer secure_scrub_stack();
    return bignum::chacha20_block(key[..], counter, nonce12[..]);
}

fn chacha20_xor<B>(
    key:     const u8[32]&,
    counter: u32,
    nonce12: const u8[12]&,
    input:   const u8[:],
    out:     B&,
) -> bool {
    guard crypto_buf_has_room(out, input.len) else {
        return false;
    }
    defer secure_scrub_stack();
    let start_len = out.len;
    if input.len <= 2048 {
        var tmp: u8[2048] = [0; 2048];
        let s = tmp[..input.len];
        defer secure_zeroize_slice(s);
        for i in input.len { s[i] = input[i]; }
        guard bignum::chacha20_try_xor(key[..], counter, nonce12[..], s) else {
            out.resize(start_len);
            return false;
        }
        out.append(s);
    } else {
        var tmp: u8[>..] = [];
        tmp.resize(input.len, 0);
        defer secure_zeroize_slice(tmp[..]);
        for i in input.len { tmp[i] = input[i]; }
        guard bignum::chacha20_try_xor(key[..], counter, nonce12[..], tmp[..]) else {
            out.resize(start_len);
            return false;
        }
        out.append(tmp[..]);
    }
    if core::sub_sat_i64(out.len, start_len) != input.len {
        out.resize(start_len);
        return false;
    }
    return true;
}

fn poly1305_mac(key32: const u8[32]&, msg: const u8[:]) -> u8[16] {
    defer secure_scrub_stack();
    return bignum::poly1305(key32[..], msg);
}

fn xchacha20_poly1305_seal<B>(
    key:            const u8[32]&,
    nonce24:        const u8[24]&,
    plaintext:      const u8[:],
    aad:            const u8[:],
    out_ciphertext: B&,
) -> u8[16], bool {
    var empty_tag: u8[16] = [0; 16];
    guard plaintext.len <= CHACHA20_POLY1305_MAX_BYTES && crypto_buf_has_room(out_ciphertext, plaintext.len) else {
        return empty_tag, false;
    }
    defer secure_scrub_stack();
    let start_len = out_ciphertext.len;
    var tag: u8[16] = [0; 16];
    if plaintext.len <= 2048 {
        var tmp: u8[2048] = [0; 2048];
        let s = tmp[..plaintext.len];
        defer secure_zeroize_slice(s);
        for i in plaintext.len { s[i] = plaintext[i]; }
        tag = bignum::xchacha20_poly1305_encrypt(key[..], nonce24[..], aad, s);
        out_ciphertext.append(s);
    } else {
        var tmp: u8[>..] = [];
        tmp.resize(plaintext.len, 0);
        defer secure_zeroize_slice(tmp[..]);
        for i in plaintext.len { tmp[i] = plaintext[i]; }
        tag = bignum::xchacha20_poly1305_encrypt(key[..], nonce24[..], aad, tmp[..]);
        out_ciphertext.append(tmp[..]);
    }
    guard core::sub_sat_i64(out_ciphertext.len, start_len) == plaintext.len else {
        out_ciphertext.resize(start_len);
        secure_zeroize_16(tag);
        return empty_tag, false;
    }
    return tag, true;
}

fn xchacha20_poly1305_open<B>(
    key:           const u8[32]&,
    nonce24:       const u8[24]&,
    ciphertext:    const u8[:],
    aad:           const u8[:],
    tag:           const u8[16]&,
    out_plaintext: B&,
) -> bool {
    guard ciphertext.len <= CHACHA20_POLY1305_MAX_BYTES && crypto_buf_has_room(out_plaintext, ciphertext.len) else {
        return false;
    }
    defer secure_scrub_stack();
    let start_len = out_plaintext.len;
    if ciphertext.len <= 2048 {
        var tmp: u8[2048] = [0; 2048];
        let s = tmp[..ciphertext.len];
        defer secure_zeroize_slice(s);
        for i in ciphertext.len { s[i] = ciphertext[i]; }
        guard bignum::xchacha20_poly1305_decrypt(key[..], nonce24[..], aad, s, tag[..]) else {
            return false;
        }
        out_plaintext.append(s);
    } else {
        var tmp: u8[>..] = [];
        tmp.resize(ciphertext.len, 0);
        defer secure_zeroize_slice(tmp[..]);
        for i in ciphertext.len { tmp[i] = ciphertext[i]; }
        guard bignum::xchacha20_poly1305_decrypt(key[..], nonce24[..], aad, tmp[..], tag[..]) else {
            out_plaintext.resize(start_len);
            return false;
        }
        out_plaintext.append(tmp[..]);
    }
    if core::sub_sat_i64(out_plaintext.len, start_len) != ciphertext.len {
        if out_plaintext.len > start_len {
            secure_zeroize_buf_tail(out_plaintext, start_len);
            out_plaintext.resize(start_len);
        }
        return false;
    }
    return true;
}

fn chacha20_poly1305_seal_pure(
    key:       const u8[32]&,
    nonce12:   const u8[12]&,
    plaintext: const u8[:],
    aad:       const u8[:],
    dst:       u8[:],
) -> u8[16], i64, bool {
    var empty_tag: u8[16] = [0; 16];
    guard plaintext.len <= CHACHA20_POLY1305_MAX_BYTES && dst.len >= plaintext.len else {
        return empty_tag, 0, false;
    }
    defer secure_scrub_stack();
    let out_slice = dst[..plaintext.len];
    for i in plaintext.len {
        out_slice[i] = plaintext[i];
    }
    let tag = bignum::chacha20_poly1305_encrypt(key[..], nonce12[..], aad, out_slice);
    return tag, plaintext.len, true;
}

fn chacha20_poly1305_open_pure(
    key:        const u8[32]&,
    nonce12:    const u8[12]&,
    ciphertext: const u8[:],
    aad:        const u8[:],
    tag:        const u8[16]&,
    dst:        u8[:],
) -> i64, bool {
    guard ciphertext.len <= CHACHA20_POLY1305_MAX_BYTES && dst.len >= ciphertext.len else {
        return 0, false;
    }
    defer secure_scrub_stack();
    let out_slice = dst[..ciphertext.len];
    for i in ciphertext.len {
        out_slice[i] = ciphertext[i];
    }
    guard bignum::chacha20_poly1305_decrypt(key[..], nonce12[..], aad, out_slice, tag[..]) else {
        secure_zeroize_slice(out_slice);
        return 0, false;
    }
    return ciphertext.len, true;
}

// In-place ChaCha20-Poly1305 AEAD decryption (RFC 8439).
// On tag mismatch, executes secure_zeroize_slice(in_out) and returns 0, false.
fn chacha20_poly1305_open_inplace(
    key:     const u8[32]&,
    nonce12: const u8[12]&,
    in_out:  u8[:],
    aad:     const u8[:],
    tag:     const u8[16]&,
) -> i64, bool {
    guard in_out.len <= CHACHA20_POLY1305_MAX_BYTES else {
        secure_zeroize_slice(in_out);
        return 0, false;
    }
    defer secure_scrub_stack();
    guard bignum::chacha20_poly1305_decrypt(key[..], nonce12[..], aad, in_out, tag[..]) else {
        secure_zeroize_slice(in_out);
        return 0, false;
    }
    return in_out.len, true;
}

// In-place ChaCha20-Poly1305 AEAD encryption (RFC 8439).
fn chacha20_poly1305_seal_inplace(
    key:     const u8[32]&,
    nonce12: const u8[12]&,
    in_out:  u8[:],
    aad:     const u8[:],
) -> u8[16], bool {
    var tag: u8[16] = [0; 16];
    guard in_out.len <= CHACHA20_POLY1305_MAX_BYTES else { return tag, false; }
    defer secure_scrub_stack();
    tag = bignum::chacha20_poly1305_encrypt(key[..], nonce12[..], aad, in_out);
    return tag, true;
}

// Out-of-place ChaCha20-Poly1305 AEAD decryption into caller-provided destination slice (RFC 8439).
fn chacha20_poly1305_open_into(
    key:        const u8[32]&,
    nonce12:    const u8[12]&,
    ciphertext: const u8[:],
    aad:        const u8[:],
    tag:        const u8[16]&,
    dst:        u8[:],
) -> i64, bool {
    return chacha20_poly1305_open_pure(key, nonce12, ciphertext, aad, tag, dst);
}

// Out-of-place ChaCha20-Poly1305 AEAD encryption into caller-provided destination slice (RFC 8439).
fn chacha20_poly1305_seal(
    key:       const u8[32]&,
    nonce12:   const u8[12]&,
    plaintext: const u8[:],
    aad:       const u8[:],
    dst:       u8[:],
) -> u8[16], i64, bool {
    return chacha20_poly1305_seal_pure(key, nonce12, plaintext, aad, dst);
}

fn chacha20_poly1305_open<B>(
    key:           const u8[32]&,
    nonce12:       const u8[12]&,
    ciphertext:    const u8[:],
    aad:           const u8[:],
    tag:           const u8[16]&,
    out_plaintext: B&,
) -> bool {
    guard ciphertext.len <= CHACHA20_POLY1305_MAX_BYTES && crypto_buf_has_room(out_plaintext, ciphertext.len) else {
        return false;
    }
    defer secure_scrub_stack();
    let start_len = out_plaintext.len;
    if ciphertext.len <= 2048 {
        var tmp: u8[2048] = [0; 2048];
        let s = tmp[..ciphertext.len];
        defer secure_zeroize_slice(s);
        let _, ok = chacha20_poly1305_open_pure(key, nonce12, ciphertext, aad, tag, s);
        guard ok else { return false; }
        out_plaintext.append(s);
    } else {
        var tmp: u8[>..] = [];
        tmp.resize(ciphertext.len, 0);
        defer secure_zeroize_slice(tmp[..]);
        let _, ok = chacha20_poly1305_open_pure(key, nonce12, ciphertext, aad, tag, tmp[..]);
        guard ok else {
            out_plaintext.resize(start_len);
            return false;
        }
        out_plaintext.append(tmp[..]);
    }
    if core::sub_sat_i64(out_plaintext.len, start_len) != ciphertext.len {
        if out_plaintext.len > start_len {
            secure_zeroize_buf_tail(out_plaintext, start_len);
            out_plaintext.resize(start_len);
        }
        return false;
    }
    return true;
}

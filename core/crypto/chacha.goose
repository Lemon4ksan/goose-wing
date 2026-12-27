// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ChaCha20, HChaCha20, Poly1305, and ChaCha20-Poly1305 / XChaCha20-Poly1305 AEAD (RFC 8439).
// Backed by SorinS/goose-crypto with DSE-proof secret zeroization.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.chacha20;
import core.math;
import core.crypto.ct;

namespace core = wing_core;

fn hchacha20(key: const u8[32]&, nonce16: const u8[16]&) -> u8[32] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::hchacha20(key[..], nonce16[..]);
}

fn chacha20_block(key: const u8[32]&, counter: u32, nonce12: const u8[12]&) -> u8[64] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::chacha20_block(key[..], counter, nonce12[..]);
}

inline fn chacha_out_tail<A>(arr: A&, start_len: i64) -> u8[:] {
    guard start_len >= 0 && start_len <= arr.len else { return arr[..0]; }
    return arr[start_len..];
}

inline fn chacha_out_tail(cb: CorkBuffer&, start_len: i64) -> u8[:] {
    let end_len = min(cb.len, cb.storage.len);
    guard start_len >= 0 && start_len <= end_len else { return cb.storage[..0]; }
    return cb.storage[start_len..end_len];
}

inline fn chacha_append_inplace<B, F>(src: const u8[:], out: B&) -> bool {
    guard crypto_buf_has_room(out, src.len) else { return false; }
    let start_len = out.len;
    out.append(src);
    let dst = chacha_out_tail(out, start_len);
    guard dst.len == src.len && F(dst) else {
        secure_zeroize_buf_tail(out, start_len);
        out.resize(start_len);
        return false;
    }
    return finish_crypto_out(out, start_len, src.len);
}

// RFC 8439 Section 2.4: The ChaCha20 Encryption Algorithm - in-place keystream XOR.
// Leaves `in_out` unchanged and returns false if the 32-bit block counter would wrap.
fn chacha20_xor_inplace(
    key:     const u8[32]&,
    counter: u32,
    nonce12: const u8[12]&,
    in_out:  u8[:],
) -> bool {
    guard bignum::chacha20_fits(counter, in_out.len) else { return false; }
    defer secure_scrub_stack_bytes(1024);
    return bignum::chacha20_try_xor(key[..], counter, nonce12[..], in_out);
}

// RFC 8439 Section 2.4: The ChaCha20 Encryption Algorithm - appends `input` XORed in-place in `out`.
fn chacha20_xor<B>(
    key:     const u8[32]&,
    counter: u32,
    nonce12: const u8[12]&,
    input:   const u8[:],
    out:     B&,
) -> bool {
    guard bignum::chacha20_fits(counter, input.len) else { return false; }
    defer secure_scrub_stack_bytes(1024);
    return chacha_append_inplace(input, out) { dst =>
        bignum::chacha20_try_xor(key[..], counter, nonce12[..], dst)
    };
}

// Defense(chacha-poly-boundary): Enforces 2^128 Poly1305 padding and AAD length binding across
// 16-byte boundaries (RFC 8439 Sections 2.5 and 2.8).
fn poly1305_mac(key32: const u8[32]&, msg: const u8[:]) -> u8[16] {
    defer secure_scrub_stack_bytes(1024);
    return bignum::poly1305(key32[..], msg);
}

fn xchacha20_poly1305_seal<B>(
    key:            const u8[32]&,
    nonce24:        const u8[24]&,
    plaintext:      const u8[:],
    aad:            const u8[:],
    out_ciphertext: B&,
) -> u8[16], bool {
    var tag: u8[16] = [0; 16];
    guard bignum::chacha20_fits(1, plaintext.len) else { return tag, false; }
    defer secure_scrub_stack_bytes(1024);
    let ok = chacha_append_inplace(plaintext, out_ciphertext) { dst =>
        tag = bignum::xchacha20_poly1305_encrypt(key[..], nonce24[..], aad, dst);
        true
    };
    if !ok { secure_zeroize_16(tag); }
    return tag, ok;
}

fn xchacha20_poly1305_open<B>(
    key:           const u8[32]&,
    nonce24:       const u8[24]&,
    ciphertext:    const u8[:],
    aad:           const u8[:],
    tag:           const u8[16]&,
    out_plaintext: B&,
) -> bool {
    defer secure_scrub_stack_bytes(1024);
    return chacha_append_inplace(ciphertext, out_plaintext) { dst =>
        bignum::xchacha20_poly1305_decrypt(key[..], nonce24[..], aad, dst, tag[..])
    };
}

fn chacha20_poly1305_seal_pure(
    key:       const u8[32]&,
    nonce12:   const u8[12]&,
    plaintext: const u8[:],
    aad:       const u8[:],
    dst:       u8[:],
) -> u8[16], i64, bool {
    var empty_tag: u8[16] = [0; 16];
    guard bignum::chacha20_fits(1, plaintext.len) && dst.len >= plaintext.len else {
        return empty_tag, 0, false;
    }
    defer secure_scrub_stack_bytes(1024);
    let out_slice = dst[..plaintext.len];
    out_slice.copy_from(plaintext);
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
    guard dst.len >= ciphertext.len else {
        return 0, false;
    }
    defer secure_scrub_stack_bytes(1024);
    let out_slice = dst[..ciphertext.len];
    out_slice.copy_from(ciphertext);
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
    defer secure_scrub_stack_bytes(1024);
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
    guard bignum::chacha20_fits(1, in_out.len) else { return tag, false; }
    defer secure_scrub_stack_bytes(1024);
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
    defer secure_scrub_stack_bytes(1024);
    return chacha_append_inplace(ciphertext, out_plaintext) { dst =>
        bignum::chacha20_poly1305_decrypt(key[..], nonce12[..], aad, dst, tag[..])
    };
}

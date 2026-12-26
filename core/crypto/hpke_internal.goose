// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for HPKE (RFC 9180) key schedule, DHKEM, and AEAD dispatch.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core.math;
import core.io;
import core.crypto.ct;
import core.crypto.sha;
import core.crypto.aes;
import core.crypto.chacha;
import core.crypto.x25519;

// RFC 9180 Section 7.1-7.3: HPKE mode and algorithm identifiers.
const HPKE_MODE_BASE:                    u8  = 0x00;
const HPKE_KEM_DHKEM_X25519_HKDF_SHA256: u16 = 0x0020;
const HPKE_KDF_HKDF_SHA256:              u16 = 0x0001;
const HPKE_AEAD_AES_128_GCM:             u16 = 0x0001;
const HPKE_AEAD_AES_256_GCM:             u16 = 0x0002;
const HPKE_AEAD_CHACHA20_POLY1305:       u16 = 0x0003;
const HPKE_AEAD_EXPORT_ONLY:             u16 = 0xFFFF;

// ---- HPKE (RFC 9180) internal helpers --------------------------------------

inline fn build_hpke_suite_id(kem_id: u16, kdf_id: u16, aead_id: u16) -> u8[10] {
    var sid: u8[..10] = "HPKE";
    sid.append_u16_be(kem_id);
    sid.append_u16_be(kdf_id);
    sid.append_u16_be(aead_id);
    var out: u8[10] = [0; 10];
    ct_copy_bytes(out[..], sid[..]);
    return out;
}

// Computes LabeledExtract(salt, label, ikm) = HKDF-Extract(salt, "HPKE-v1" || suite_id || label || ikm).
fn hpke_labeled_extract(
    suite_id: const u8[:],
    salt:     const u8[:],
    label:    const u8[:],
    ikm:      const u8[:],
) -> u8[32], bool {
    var labeled_ikm: u8[..4096] = [];
    let tail = goose_core::add_sat_i64(suite_id.len, goose_core::add_sat_i64(label.len, ikm.len));
    let needed = goose_core::add_sat_i64(7, tail);
    guard needed <= labeled_ikm.cap else {
        return [0; 32], false;
    }
    guard labeled_ikm.try_append("HPKE-v1")
        && labeled_ikm.try_append(suite_id)
        && labeled_ikm.try_append(label)
        && labeled_ikm.try_append(ikm) else {
        secure_zeroize_slice(labeled_ikm[..]);
        return [0; 32], false;
    }

    let prk = hkdf_extract(salt, labeled_ikm[..]);
    secure_zeroize_slice(labeled_ikm[..]);
    return prk, true;
}

inline fn is_valid_hpke_aead(aead_id: u16) -> bool {
    return aead_id == HPKE_AEAD_AES_128_GCM ||
        aead_id == HPKE_AEAD_AES_256_GCM ||
        aead_id == HPKE_AEAD_CHACHA20_POLY1305 ||
        aead_id == HPKE_AEAD_EXPORT_ONLY;
}

fn derive_kem_shared_secret(
    kem_suite_id:      const u8[:],
    dh:                const u8[32]&,
    enc:               const u8[32]&,
    pkR:               const u8[32]&,
    out_shared_secret: u8[32]&,
) -> bool {
    var kem_context: u8[64] = [0; 64];
    ct_copy_bytes(kem_context[..32], enc[..]);
    ct_copy_bytes(kem_context[32..], pkR[..]);
    var eae_prk, ok_eae = hpke_labeled_extract(kem_suite_id, [], "eae_prk", dh[..]);
    defer secure_zeroize_32(eae_prk);
    guard ok_eae else { return false; }
    return hpke_labeled_expand(
        kem_suite_id,
        eae_prk[..],
        "shared_secret",
        kem_context[..],
        32,
        out_shared_secret[..],
    );
}

fn dhkem_x25519_encap(
    pkR:               const u8[32]&,
    ephemeral_sk:      const u8[32]&,
    out_enc:           u8[32]&,
    out_shared_secret: u8[32]&,
) -> bool {
    var dh = x25519_scalarmult(ephemeral_sk, pkR);
    defer secure_zeroize_32(dh);
    guard ct_declassify_u8(ct_is_zero_bit(dh[..])) == 0 else {
        secure_zeroize_32(out_enc);
        return false;
    }
    let enc_local = x25519_base_scalarmult(ephemeral_sk);
    let kem_suite_id: u8[5] = [0x4B, 0x45, 0x4D, 0x00, 0x20];
    guard derive_kem_shared_secret(kem_suite_id[..], dh, enc_local, pkR, out_shared_secret) else {
        secure_zeroize_32(out_enc);
        return false;
    }
    out_enc = enc_local;
    return true;
}

fn dhkem_x25519_decap(
    enc:               const u8[32]&,
    skR:               const u8[32]&,
    pkR:               const u8[32]&,
    out_shared_secret: u8[32]&,
) -> bool {
    var dh = x25519_scalarmult(skR, enc);
    defer secure_zeroize_32(dh);
    guard ct_declassify_u8(ct_is_zero_bit(dh[..])) == 0 else {
        return false;
    }
    let kem_suite_id: u8[5] = [0x4B, 0x45, 0x4D, 0x00, 0x20];
    return derive_kem_shared_secret(kem_suite_id[..], dh, enc, pkR, out_shared_secret);
}

// RFC 9180 Section 5.1: Creating the Encryption Context - Derives base-mode HPKE key schedule and exporter secret.
fn hpke_key_schedule_base(
    kem_id:        u16,
    kdf_id:        u16,
    aead_id:       u16,
    shared_secret: const u8[32]&,
    info:          const u8[:],
    out_ctx:       HpkeContext&,
) -> bool {
    var committed = false;
    defer if !committed { zeroize_hpke_context(out_ctx); };

    let hpke_suite_id = build_hpke_suite_id(kem_id, kdf_id, aead_id);
    let psk_id_hash, ok_psk = hpke_labeled_extract(hpke_suite_id[..], [], "psk_id_hash", []);
    guard ok_psk else { return false; }
    let info_hash, ok_info = hpke_labeled_extract(hpke_suite_id[..], [], "info_hash", info);
    guard ok_info else { return false; }

    var ks_context: u8[65] = [0; 65];
    ks_context[0] = HPKE_MODE_BASE;
    ct_copy_bytes(ks_context[1..33], psk_id_hash[..]);
    ct_copy_bytes(ks_context[33..65], info_hash[..]);

    var secret, ok_sec = hpke_labeled_extract(hpke_suite_id[..], shared_secret[..], "secret", []);
    defer secure_zeroize_32(secret);
    guard ok_sec else { return false; }

    var key_len:   u16 = 0;
    var nonce_len: u16 = 0;
    if aead_id != HPKE_AEAD_EXPORT_ONLY {
        key_len = if aead_id == HPKE_AEAD_AES_128_GCM { 16 } else { 32 };
        nonce_len = 12;
        guard hpke_labeled_expand(
            hpke_suite_id[..], secret[..], "key", ks_context[..], key_len, out_ctx.key[..key_len],
        ) else {
            return false;
        }
        guard hpke_labeled_expand(
            hpke_suite_id[..], secret[..], "base_nonce", ks_context[..], nonce_len, out_ctx.base_nonce[..nonce_len],
        ) else {
            return false;
        }
    }
    guard hpke_labeled_expand(
        hpke_suite_id[..], secret[..], "exp", ks_context[..], 32, out_ctx.exporter_secret[..],
    ) else {
        return false;
    }
    out_ctx.aead_id = aead_id;
    out_ctx.kem_id = kem_id;
    out_ctx.kdf_id = kdf_id;
    out_ctx.key_len = key_len;
    out_ctx.nonce_len = nonce_len;
    out_ctx.seq = 0;
    committed = true;
    return true;
}

// Computes current AEAD nonce: nonce = base_nonce ^ (0^32 || be64(seq)).
inline fn hpke_compute_nonce(ctx: const HpkeContext&) -> u8[12] {
    var nonce = ctx.base_nonce;
    var seq_bytes: u8[8] = [0; 8];
    goose_core::write_be_u64_at(seq_bytes[..], 0, ctx.seq);
    for i in 8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    return nonce;
}

fn hpke_dispatch_seal<B>(
    aead_id: u16,
    key:     const u8[32]&,
    nonce:   const u8[12]&,
    pt:      const u8[:],
    aad:     const u8[:],
    out:     B&,
) -> bool {
    // RFC 9180 Section 5.2: Encryption and Decryption - Export-only contexts reject AEAD Seal operations.
    guard aead_id != HPKE_AEAD_EXPORT_ONLY && is_valid_hpke_aead(aead_id) else { return false; }
    guard goose_core::add_sat_i64(out.len, goose_core::add_sat_i64(pt.len, 16)) <= out.cap else {
        return false;
    }
    let ct_start = out.len;
    out.resize(goose_core::add_sat_i64(ct_start, pt.len), 0);
    guard ct_start >= 0 && ct_start <= out.len else {
        out.resize(ct_start);
        return false;
    }
    let ct_dst = out[ct_start..];
    var tag: u8[16] = [0; 16];
    var ok = false;
    if aead_id == HPKE_AEAD_CHACHA20_POLY1305 {
        let t, _, s = chacha20_poly1305_seal(key, nonce, pt, aad, ct_dst);
        tag = t;
        ok = s;
    } else {
        let gcm_key = if aead_id == HPKE_AEAD_AES_128_GCM { key[..16] } else { key[..] };
        let t, _, s = aes_gcm_seal_pure(gcm_key, nonce, pt, aad, ct_dst);
        tag = t;
        ok = s;
    }
    guard ok else {
        out.resize(ct_start);
        return false;
    }
    out.append(tag[..]);
    return true;
}

inline fn hpke_dispatch_open<B>(
    aead_id: u16,
    key:     const u8[32]&,
    nonce:   const u8[12]&,
    ct:      const u8[:],
    aad:     const u8[:],
    tag:     const u8[16]&,
    out:     B&,
) -> bool {
    if aead_id == HPKE_AEAD_AES_128_GCM || aead_id == HPKE_AEAD_AES_256_GCM {
        let gcm_key = if aead_id == HPKE_AEAD_AES_128_GCM { key[..16] } else { key[..] };
        return aes_gcm_open_buf(gcm_key, nonce, ct, aad, tag, out);
    }
    if aead_id == HPKE_AEAD_CHACHA20_POLY1305 {
        return chacha20_poly1305_open(key, nonce, ct, aad, tag, out);
    }
    return false;
}

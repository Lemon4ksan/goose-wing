// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Cryptographic Cookie Jar Internal Helpers ===
//
// Module map:
//   capacity/keys -> can_fit / can_fit_base64url / find_{active_,}key_idx / zeroize_jar_key_slot
//   AEAD wire     -> {seal,open}_binary_{xchacha20,hkdf_aes}
//   HMAC / b64url -> compute_signed_jar_mac / decode_jar_base64url
//
// Usage:
//   let idx, ok = security_internal::find_active_key_idx(store);
//   let fit = security_internal::can_fit_base64url(out, raw_len);

// Internal helpers for shared buffer capacity checks and cryptographic cookie jars.
namespace wing_security_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;

namespace core = wing_core;
namespace security = wing_security;

// ---- Shared buffer capacity predicates -------------------------------------

inline fn can_fit<B>(buf: const B&, needed: i64) -> bool {
    return needed >= 0 && needed <= buf.cap;
}

inline fn can_fit(buf: const u8[>..]&, needed: i64) -> bool {
    return needed >= 0;
}

// Defense(jar-b64url-cap): Verifies 4 * raw_len <= 3 * buf.cap before base64url encoding so
// bounded cookie buffers fail cleanly instead of truncating or aborting.
inline fn can_fit_base64url<B>(buf: const B&, raw_len: i64) -> bool {
    return goose_core::mul_sat_i64(raw_len, 4) <= goose_core::mul_sat_i64(buf.cap, 3);
}

inline fn can_fit_base64url(buf: const u8[>..]&, raw_len: i64) -> bool {
    return true;
}

// ---- CryptoJar internal constants & helpers --------------------------------

const WIRE_VER_XCHACHA20:    u8 = 0x01;
const WIRE_VER_HKDF_AES_GCM: u8 = 0x02;
const WIRE_VER_HMAC_SHA256:  u8 = 0x03;

const K_OVERHEAD_XCHACHA20:    i64 = 53; // 1 + 4 + 8 + 24 + 16
const K_OVERHEAD_HKDF_AES_GCM: i64 = 65; // 1 + 4 + 32 + 12 + 16
const K_OVERHEAD_HMAC_SHA256:  i64 = 45; // 1 + 4 + 8 + 32
const MAX_COOKIE_NAME_LEN:     i64 = 4096;
const MAX_ENCODED_COOKIE_LEN:  i64 = 16384;

inline fn is_nonzero_key_32(key: const u8[32]&) -> bool {
    var acc: u8 = 0;
    for b in key {
        acc |= b;
    }
    return acc != 0;
}

fn find_active_key_idx(store: const security::KeyStore&) -> i64, bool {
    let idx = store.active_idx;
    guard idx >= 0 && idx < store.keys.len else {
        return -1, false;
    }
    guard !store.keys[idx].revoked else { return -1, false; }
    return idx, true;
}

fn find_key_idx(store: const security::KeyStore&, key_id: u32) -> i64, bool {
    for &k, idx in store.keys {
        if k.key_id == key_id && !k.revoked {
            return idx, true;
        }
    }
    return -1, false;
}

// Additional Authenticated Data (AAD) for context binding:
// ver (1B) || key_id (4B) || timestamp_sec (8B) || cookie_name_len (2B) || cookie_name
// [|| context_len (2B) || context [|| salt_len (2B) || salt]].
// When `context` and `salt` are empty, emits the exact 15 + len(cookie_name) legacy AAD.
// When `context` is non-empty on HKDF-AES-GCM, the full 256-bit `salt` is also bound into AAD.
//
// Example:
//   ver = 1, key_id = 1, timestamp_sec = 1700000000, cookie_name = "sid", out = []
//   out becomes [0x01, 0,0,0,1, 0,0,0,0,0x65,0x53,0xF1,0x00, 0,3, 's','i','d']
fn build_cookie_aad<B>(
    ver:           u8,
    key_id:        u32,
    timestamp_sec: u64,
    cookie_name:   const u8[:],
    out:           B&,
    context:       const u8[:] = "",
    salt:          const u8[:] = "",
) {
    out.push(ver);
    out.append_u32_be(key_id);
    out.append_u64_be(timestamp_sec);
    out.append_u16_be(cookie_name.len as u16);
    out.append(cookie_name);
    if context.len > 0 {
        out.append_u16_be(context.len as u16);
        out.append(context);
        if salt.len > 0 {
            out.append_u16_be(salt.len as u16);
            out.append(salt);
        }
    }
}

// Framed HMAC input buffer for SignedJar:
// ver (1B) || key_id (4B) || timestamp (8B) || cookie_name_len (2B) || cookie_name || payload_len (4B) || payload.
//
// Example:
//   key_id = 1, cookie_sec = 1700000000, cookie_name = "sid", payload = "ok", out = []
//   out becomes [0x03, 0,0,0,1, 0,0,0,0,0x65,0x53,0xF1,0x00, 0,3, 's','i','d', 0,0,0,2, 'o','k']
fn build_signed_to_sign<B>(
    key_id:      u32,
    cookie_sec:  u64,
    cookie_name: const u8[:],
    payload:     const u8[:],
    out:         B&,
) {
    out.push(WIRE_VER_HMAC_SHA256);
    out.append_u32_be(key_id);
    out.append_u64_be(cookie_sec);
    out.append_u16_be(cookie_name.len as u16);
    out.append(cookie_name);
    out.append_u32_be(payload.len as u32);
    out.append(payload);
}

fn zeroize_jar_key_slot(slot: security::KeySlot&) {
    core::secure_zeroize_32(slot.master_key);
    core::secure_zeroize_32(slot.signing_key);
    core::secure_zeroize_32(slot.encryption_key);
    slot.revoked = true;
}

inline fn is_jar_key_valid_at(slot: const security::KeySlot&, now_sec: i64) -> bool {
    guard !slot.revoked else { return false; }
    if slot.expires_at_sec > 0 && now_sec > 0 && now_sec >= slot.expires_at_sec {
        return false;
    }
    return true;
}

// RFC 8439 Section 4: Security Considerations - Mix OS CSPRNG, clock, and cookie name for AEAD nonce uniqueness.
// Fails closed if CSPRNG entropy cannot be obtained (AUTH-06 / EDGE-05).
fn generate_jar_entropy(
    seed:        u64,
    now_sec:     i64,
    cookie_name: const u8[:] = "",
    domain:      u64         = 0,
) -> u8[32], bool {
    let now_ns = core::sim_now_ns() as u64;
    let name_hash = core::fnv1a_64(cookie_name);
    var entropy_in: u8[64] = [0; 64];
    defer core::secure_zeroize_64(entropy_in);
    var seq = 0 as u64;
    if core::sim_rng_is_active() {
        guard core::sim_rng_fill(entropy_in[0..32]) else { return [0; 32], false; }
        seq = goose_core::next_u64(core::g_sim.rng_state);
    } else {
        guard core::csprng_fill(entropy_in[0..32]) else { return [0; 32], false; }
    }
    goose_core::write_le_u64_at(entropy_in[..], 32, seed ^ domain ^ name_hash);
    goose_core::write_le_u64_at(entropy_in[..], 40, seq);
    goose_core::write_le_u64_at(entropy_in[..], 48, now_ns);
    goose_core::write_le_u64_at(entropy_in[..], 56, now_sec as u64);
    return core::sha256(entropy_in[..]), true;
}

inline fn init_hkdf_salt_nonce(
    nonce_seed:  u64,
    now_sec:     i64,
    cookie_name: const u8[:],
    salt:        u8[32]&,
    nonce12:     u8[12]&,
) -> bool {
    var entropy1, ok1 = generate_jar_entropy(nonce_seed, now_sec, cookie_name, 0x73616c745f686b64);
    defer core::secure_zeroize_32(entropy1);
    guard ok1 else {
        core::secure_zeroize_32(salt);
        core::secure_zeroize_slice(nonce12[..]);
        return false;
    }
    var entropy2, ok2 = generate_jar_entropy(nonce_seed, now_sec, cookie_name, 0x6e6f6e63655f3132);
    defer core::secure_zeroize_32(entropy2);
    guard ok2 else {
        core::secure_zeroize_32(salt);
        core::secure_zeroize_slice(nonce12[..]);
        return false;
    }
    salt = entropy1;
    goose_core::write_le_u64_at(salt[..], 8, now_sec as u64);
    core::ct_copy_bytes(nonce12[..], entropy2[..12]);
    return true;
}

// Defense(jar-hkdf-seal-cap): Checks out capacity covers header, ciphertext, and tag before
// sealing to prevent bounded-buffer aborts.
fn seal_binary_hkdf_aes<B>(
    slot:        const security::KeySlot&,
    cookie_name: const u8[:],
    plaintext:   const u8[:],
    now_sec:     i64,
    nonce_seed:  u64,
    out:         B&,
    context:     const u8[:] = "",
) -> bool {
    guard now_sec > 0 && is_jar_key_valid_at(slot, now_sec) &&
        cookie_name.len > 0 && cookie_name.len <= MAX_COOKIE_NAME_LEN else { return false; }
    guard can_fit(out, goose_core::add_sat_i64(K_OVERHEAD_HKDF_AES_GCM, plaintext.len)) else { return false; }

    var salt:    u8[32] = [0; 32];
    var nonce12: u8[12] = [0; 12];
    defer core::secure_zeroize_32(salt);
    defer core::secure_zeroize_slice(nonce12[..]);
    guard init_hkdf_salt_nonce(nonce_seed, now_sec, cookie_name, salt, nonce12) else { return false; }

    var committed = false;
    defer if !committed { core::secure_zeroize_slice(out[..]); out.clear(); };

    out.clear();
    out.push(WIRE_VER_HKDF_AES_GCM);
    out.append_u32_be(slot.key_id);
    out.append(salt[..]);
    out.append(nonce12[..]);

    var aad_stack: u8[..4224] = [];
    defer core::secure_zeroize_slice(aad_stack[..]);
    let aad_salt = if context.len > 0 { salt[..] } else { "" };
    build_cookie_aad(WIRE_VER_HKDF_AES_GCM, slot.key_id, now_sec as u64, cookie_name, aad_stack, context, aad_salt);
    let ct_start = out.len;
    out.resize(goose_core::add_sat_i64(ct_start, plaintext.len), 0);
    guard ct_start >= 0 && ct_start <= out.len else {
        core::secure_zeroize_slice(out[..]);
        out.clear();
        return false;
    }
    let tag, _, ok_seal = core::hkdf_aes256_gcm_seal(
        slot.encryption_key, salt, nonce12, plaintext, aad_stack[..], out[ct_start..],
    );
    guard ok_seal else {
        core::secure_zeroize_slice(out[..]);
        out.clear();
        return false;
    }
    out.append(tag[..]);
    committed = true;
    return true;
}

// Defense(jar-xchacha-seal-cap): Checks out capacity covers header, ciphertext, and tag before
// sealing to prevent bounded-buffer aborts.
fn seal_binary_xchacha20<B>(
    slot:        const security::KeySlot&,
    cookie_name: const u8[:],
    plaintext:   const u8[:],
    now_sec:     i64,
    nonce_seed:  u64,
    out:         B&,
    context:     const u8[:] = "",
) -> bool {
    guard now_sec > 0 && is_jar_key_valid_at(slot, now_sec) &&
        cookie_name.len > 0 && cookie_name.len <= MAX_COOKIE_NAME_LEN else { return false; }
    guard can_fit(out, goose_core::add_sat_i64(K_OVERHEAD_XCHACHA20, plaintext.len)) else { return false; }

    var entropy, ok_ent = generate_jar_entropy(nonce_seed, now_sec, cookie_name, 0x7863686163686132);
    defer core::secure_zeroize_32(entropy);
    guard ok_ent else { return false; }

    var committed = false;
    defer if !committed { core::secure_zeroize_slice(out[..]); out.clear(); };

    out.clear();
    let now_u = now_sec as u64;
    out.push(WIRE_VER_XCHACHA20);
    out.append_u32_be(slot.key_id);
    out.append_u64_be(now_u);

    var nonce24: u8[24] = [0; 24];
    defer core::secure_zeroize_slice(nonce24[..]);
    core::ct_copy_bytes(nonce24[..], entropy[..24]);
    out.append(nonce24[..]);

    var aad_stack: u8[..4224] = [];
    defer core::secure_zeroize_slice(aad_stack[..]);
    build_cookie_aad(WIRE_VER_XCHACHA20, slot.key_id, now_u, cookie_name, aad_stack, context);
    let tag, ok_seal = core::xchacha20_poly1305_seal(slot.encryption_key, nonce24, plaintext, aad_stack[..], out);
    guard ok_seal else {
        core::secure_zeroize_slice(out[..]);
        out.clear();
        return false;
    }
    out.append(tag[..]);
    committed = true;
    return true;
}

// Appends decrypted XChaCha20-Poly1305 cookie payload into `out`, preserving existing contents on failure.
// Defense(jar-open-cap): Verifies out capacity covers saved_len + ct_len before decrypting and
// wipes partial output on failure.
fn open_binary_xchacha20<B>(
    jar:         const security::PrivateJar&,
    slot:        const security::KeySlot&,
    cookie_name: const u8[:],
    raw_wire:    const u8[:],
    now_sec:     i64,
    out:         B&,
) -> bool {
    guard is_jar_key_valid_at(slot, now_sec) &&
        cookie_name.len > 0 && cookie_name.len <= MAX_COOKIE_NAME_LEN &&
        raw_wire.len >= K_OVERHEAD_XCHACHA20 else {
        return false;
    }
    let saved_len = out.len;
    let ct_len = goose_core::sub_sat_i64(raw_wire.len, K_OVERHEAD_XCHACHA20);
    guard can_fit(out, goose_core::add_sat_i64(saved_len, ct_len)) else { return false; }

    let ts = goose_core::read_be_u64(raw_wire, 5);
    guard security::is_cookie_timestamp_valid(jar.store, ts, now_sec) else { return false; }

    var committed = false;
    defer if !committed {
        if saved_len >= 0 && saved_len <= out.len {
            core::secure_zeroize_slice(out[saved_len..]);
        }
        out.resize(saved_len);
    };

    var nonce24: u8[24] = [0; 24];
    core::ct_copy_bytes(nonce24[..], raw_wire[13..37]);

    let tag_off = goose_core::add_sat_i64(37, ct_len);
    let tag_end = goose_core::add_sat_i64(tag_off, 16);
    guard tag_off >= 37 && tag_off <= raw_wire.len && tag_end >= tag_off && tag_end <= raw_wire.len else {
        return false;
    }
    let ct = raw_wire[37..tag_off];

    var tag: u8[16] = [0; 16];
    core::ct_copy_bytes(tag[..], raw_wire[tag_off..tag_end]);

    var aad_stack: u8[..4224] = [];
    defer core::secure_zeroize_slice(aad_stack[..]);
    build_cookie_aad(WIRE_VER_XCHACHA20, slot.key_id, ts, cookie_name, aad_stack, jar.context[..]);
    guard core::xchacha20_poly1305_open(slot.encryption_key, nonce24, ct, aad_stack[..], tag, out) else {
        return false;
    }
    guard goose_core::sub_sat_i64(out.len, saved_len) == ct_len else { return false; }
    committed = true;
    return true;
}

fn open_binary_hkdf_aes<B>(
    jar:         const security::PrivateJar&,
    slot:        const security::KeySlot&,
    cookie_name: const u8[:],
    raw_wire:    const u8[:],
    now_sec:     i64,
    out:         B&,
) -> bool {
    guard is_jar_key_valid_at(slot, now_sec) &&
        cookie_name.len > 0 && cookie_name.len <= MAX_COOKIE_NAME_LEN &&
        raw_wire.len >= K_OVERHEAD_HKDF_AES_GCM else {
        return false;
    }
    let saved_len = out.len;
    let ct_len = goose_core::sub_sat_i64(raw_wire.len, K_OVERHEAD_HKDF_AES_GCM);
    guard can_fit(out, goose_core::add_sat_i64(saved_len, ct_len)) else { return false; }

    var salt32: u8[32] = [0; 32];
    core::ct_copy_bytes(salt32[..], raw_wire[5..37]);
    let ts = goose_core::read_le_u64(salt32[..], 8);
    guard security::is_cookie_timestamp_valid(jar.store, ts, now_sec) else { return false; }

    var committed = false;
    defer if !committed {
        if saved_len >= 0 && saved_len <= out.len {
            core::secure_zeroize_slice(out[saved_len..]);
        }
        out.resize(saved_len);
    };

    var nonce12: u8[12] = [0; 12];
    core::ct_copy_bytes(nonce12[..], raw_wire[37..49]);
    let tag_off = goose_core::add_sat_i64(49, ct_len);
    let tag_end = goose_core::add_sat_i64(tag_off, 16);
    guard tag_off >= 49 && tag_off <= raw_wire.len && tag_end >= tag_off && tag_end <= raw_wire.len else {
        return false;
    }
    let ct = raw_wire[49..tag_off];

    var tag: u8[16] = [0; 16];
    core::ct_copy_bytes(tag[..], raw_wire[tag_off..tag_end]);

    var aad_stack: u8[..4224] = [];
    defer core::secure_zeroize_slice(aad_stack[..]);
    let aad_salt = if jar.context.len > 0 { salt32[..] } else { "" };
    build_cookie_aad(WIRE_VER_HKDF_AES_GCM, slot.key_id, ts, cookie_name, aad_stack, jar.context[..], aad_salt);
    guard core::hkdf_aes256_gcm_open(slot.encryption_key, salt32, nonce12, ct, aad_stack[..], tag, out) else {
        return false;
    }
    guard goose_core::sub_sat_i64(out.len, saved_len) == ct_len else { return false; }
    committed = true;
    return true;
}

fn compute_signed_jar_mac(
    signing_key: const u8[32]&,
    key_id:      u32,
    cookie_u:    u64,
    cookie_name: const u8[:],
    payload:     const u8[:],
) -> u8[32] {
    var to_sign_stack: u8[..8320] = [];
    defer core::secure_zeroize_slice(to_sign_stack[..]);
    let sign_len = goose_core::add_sat_i64(19, goose_core::add_sat_i64(cookie_name.len, payload.len));
    if sign_len <= to_sign_stack.cap {
        build_signed_to_sign(key_id, cookie_u, cookie_name, payload, to_sign_stack);
        return core::hmac_sha256(signing_key[..], to_sign_stack[..]);
    }
    var to_sign_dyn: u8[>..] = [];
    defer core::secure_zeroize_slice(to_sign_dyn[..]);
    build_signed_to_sign(key_id, cookie_u, cookie_name, payload, to_sign_dyn);
    return core::hmac_sha256(signing_key[..], to_sign_dyn[..]);
}

// Decodes base64url cookie into stack_buf (<= 5500 chars) or dyn_buf, returning a view of the decoded wire bytes.
//
// Example:
//   encoded_val = "AQID", stack_buf = [], dyn_buf = []
//   returns: [0x01, 0x02, 0x03], ok = true
fn decode_jar_base64url(
    encoded_val: const u8[:],
    stack_buf:   u8[..4200]&,
    dyn_buf:     u8[>..]&,
) -> const u8[:], bool {
    guard encoded_val.len > 0 && encoded_val.len <= MAX_ENCODED_COOKIE_LEN else {
        return encoded_val[..0], false;
    }
    if encoded_val.len <= 5500 {
        guard core::base64url_decode(encoded_val, stack_buf) else { return encoded_val[..0], false; }
        return stack_buf[..], true;
    }
    guard core::base64url_decode(encoded_val, dyn_buf) else { return encoded_val[..0], false; }
    return dyn_buf[..], true;
}

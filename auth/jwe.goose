// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// JWE compact encryption/decryption (dir, A256KW, ECDH-ES with A128GCM/A256GCM, RFC 7516 / RFC 7518)
// and ConcatKDF SHA-256 (RFC 7518 Section 4.6.2).
// ============================================================================
// JWE Compact Encryption (auth/jwe.goose, RFC 7516 / RFC 7518)
// ----------------------------------------------------------------------------
//   dir        -> jwe_{seal,open}_dir_{a128gcm,a256gcm} (+ _random_iv)
//   A256KW     -> aes256_kw_{wrap,unwrap} -> jwe_{seal,open}_a256kw
//   ECDH-ES    -> concat_kdf_sha256{,_bytes} -> jwe_{seal,open}_ecdh_es
//   AEAD core  -> jwe_aead_{seal,open} (5-part compact JWE framing)
//
// Usage:
//   var tok: u8[>..] = [];
//   let ok = auth::jwe_seal_dir_a256gcm_random_iv(hdr_b64, cek, plaintext, tok);
// ============================================================================
namespace wing_auth;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .types;
import .internal;

namespace auth_internal = wing_auth_internal;
namespace core = wing_core;

// ---- Random & Key-Derivation Helpers (RFC 7518 §4.6.2) ---------------------

inline fn jwe_random_fill(dst: u8[:]) -> bool {
    if core::sim_rng_is_active() {
        return core::sim_rng_fill(dst);
    }
    return core::csprng_fill(dst);
}

// RFC 7518 Section 4.6.2: Single-round ConcatKDF-SHA256 writing 16 (128-bit) or 32 (256-bit) bytes to `out_key`.
fn concat_kdf_sha256_bytes(
    z:        const u8[:],
    alg_id:   const u8[:],
    apu:      const u8[:],
    apv:      const u8[:],
    key_bits: u32,
    out_key:  u8[:],
) -> bool {
    let key_len = (key_bits / 8) as i64;
    guard z.len > 0 && alg_id.len > 0 && (key_bits == 128 || key_bits == 256) && out_key.len >= key_len else {
        return false;
    }
    var input_buf: u8[>..] = [];
    defer core::secure_zeroize_slice(input_buf[..]);
    guard auth_internal::build_concat_kdf_input(input_buf, z, alg_id, apu, apv, key_bits) else {
        return false;
    }
    var digest = core::sha256(input_buf[..]);
    defer core::secure_zeroize_32(digest);
    for i in key_len {
        out_key[i] = digest[i];
    }
    return true;
}

// RFC 7518 Section 4.6.2: Key Derivation for ECDH Key Agreement - single-round 256-bit ConcatKDF-SHA256.
// Defense(jwe-kdf-prot-uri): Rejects KDF input truncation, validates JWE protected_b64, and
// enforces https:// with unique JSON keys in device grants.
fn concat_kdf_sha256(
    z:        const u8[32]&,
    alg_id:   const u8[:],
    apu:      const u8[:],
    apv:      const u8[:],
    key_bits: u32,
) -> u8[32], bool {
    var out: u8[32] = [0; 32];
    guard key_bits == 256 && concat_kdf_sha256_bytes(z[..], alg_id, apu, apv, key_bits, out[..]) else {
        return [0; 32], false;
    }
    return out, true;
}

// ---- AES-256 Key Wrap (RFC 3394 / RFC 7518 §4.4) ---------------------------

inline fn jwe_kw_xor_t(a: u8[8]&, t: u64) {
    a[0] ^= ((t >> 56) & 0xFF) as u8;
    a[1] ^= ((t >> 48) & 0xFF) as u8;
    a[2] ^= ((t >> 40) & 0xFF) as u8;
    a[3] ^= ((t >> 32) & 0xFF) as u8;
    a[4] ^= ((t >> 24) & 0xFF) as u8;
    a[5] ^= ((t >> 16) & 0xFF) as u8;
    a[6] ^= ((t >> 8) & 0xFF) as u8;
    a[7] ^= (t & 0xFF) as u8;
}

inline fn jwe_kw_wrap_step(
    ks: const core::Aes256KeySchedule&,
    a:  u8[8]&,
    r:  u8[32]&,
    i:  i64,
    t:  u64,
) {
    var blk: u8[16] = [0; 16];
    defer core::secure_zeroize_16(blk);
    for k in 8 {
        blk[k] = a[k];
        blk[8 + k] = r[i * 8 + k];
    }
    var b = core::aes_encrypt_block(ks, blk);
    defer core::secure_zeroize_16(b);
    for k in 8 {
        a[k] = b[k];
        r[i * 8 + k] = b[8 + k];
    }
    jwe_kw_xor_t(a, t);
}

inline fn jwe_kw_unwrap_step(
    ks: const core::Aes256KeySchedule&,
    a:  u8[8]&,
    r:  u8[32]&,
    i:  i64,
    t:  u64,
) {
    guard i >= 0 && i < 4 else { return; }
    var a_xor: u8[8] = a;
    defer core::secure_zeroize_slice(a_xor[..]);
    jwe_kw_xor_t(a_xor, t);
    var blk: u8[16] = [0; 16];
    defer core::secure_zeroize_16(blk);
    for k in 8 {
        blk[k] = a_xor[k];
        blk[8 + k] = r[i * 8 + k];
    }
    var b = core::aes256_decrypt_block(ks, blk);
    defer core::secure_zeroize_16(b);
    for k in 8 {
        a[k] = b[k];
        r[i * 8 + k] = b[8 + k];
    }
}

// RFC 3394 Section 2.2.1: Wraps a 16-byte or 32-byte CEK under a 256-bit `kek` into `out`.
fn aes256_kw_wrap(kek: const u8[32]&, cek: const u8[:], out: u8[..48]&) -> bool {
    out.clear();
    guard cek.len == 16 || cek.len == 32 else { return false; }
    defer core::secure_scrub_stack();
    var ks = core::aes256_key_schedule(kek);
    defer core::zeroize_aes256_ks(ks);

    let n = cek.len / 8;
    var a: u8[8]  = [0xA6; 8];
    var r: u8[32] = [0; 32];
    defer core::secure_zeroize_slice(a[..]);
    defer core::secure_zeroize_32(r);
    for k in cek.len { r[k] = cek[k]; }

    for j in 6 {
        for i in n {
            jwe_kw_wrap_step(ks, a, r, i, (n * j + i + 1) as! u64);
        }
    }
    guard out.try_append(a[..]) && out.try_append(r[..cek.len]) else {
        out.clear();
        return false;
    }
    return true;
}

// RFC 3394 Section 2.2.2: Unwraps a 24-byte or 40-byte wrapped CEK under a 256-bit `kek` into `out_cek`.
fn aes256_kw_unwrap(kek: const u8[32]&, wrapped: const u8[:], out_cek: u8[..32]&) -> bool {
    out_cek.clear();
    guard wrapped.len == 24 || wrapped.len == 40 else { return false; }
    defer core::secure_scrub_stack();
    var ks = core::aes256_key_schedule(kek);
    defer core::zeroize_aes256_ks(ks);

    let cek_len = wrapped.len - 8;
    let n = cek_len / 8;
    guard wrapped.len >= 24 && cek_len >= 16 && cek_len <= 32 && 8 + cek_len <= wrapped.len else { return false; }
    var a: u8[8]  = [0; 8];
    var r: u8[32] = [0; 32];
    defer core::secure_zeroize_slice(a[..]);
    defer core::secure_zeroize_32(r);
    for k in 8 { a[k] = wrapped[k]; }
    for k in cek_len { r[k] = wrapped[8 + k]; }

    var j: i64 = 5;
    while j >= 0 {
        var i: i64 = n - 1;
        while i >= 0 {
            jwe_kw_unwrap_step(ks, a, r, i, (n * j + i + 1) as! u64);
            i -= 1;
        }
        j -= 1;
    }
    let iv_expected: const u8[8] = [0xA6; 8];
    guard core::ct_eq_bytes(a[..], iv_expected[..]) else {
        out_cek.clear();
        return false;
    }
    guard cek_len >= 0 && cek_len <= 32 && out_cek.try_set(r[..cek_len]) else {
        out_cek.clear();
        return false;
    }
    return true;
}

// ---- Shared JWE AEAD & Compact Serialization Helpers ----------------------

inline fn jwe_enc_key_len(enc: const u8[:]) -> i64 {
    if enc == "A128GCM" { return 16; }
    if enc == "A256GCM" { return 32; }
    return 0;
}

fn jwe_aead_seal(
    enc:       const u8[:],
    cek:       const u8[:],
    iv:        const u8[12]&,
    plaintext: const u8[:],
    aad:       const u8[:],
    dst:       u8[:],
) -> u8[16], i64, bool {
    if enc == "A128GCM" && cek.len == 16 {
        var k16: u8[16] = [0; 16];
        defer core::secure_zeroize_16(k16);
        for i in 16 { k16[i] = cek[i]; }
        return core::aes128_gcm_seal(k16, iv, plaintext, aad, dst);
    }
    if enc == "A256GCM" && cek.len == 32 {
        var k32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(k32);
        for i in 32 { k32[i] = cek[i]; }
        return core::aes256_gcm_seal(k32, iv, plaintext, aad, dst);
    }
    return [0; 16], 0, false;
}

inline fn jwe_aead_open<B>(
    enc: const u8[:],
    cek: const u8[:],
    iv:  const u8[12]&,
    ct:  const u8[:],
    aad: const u8[:],
    tag: const u8[16]&,
    out: B&,
) -> bool {
    if enc == "A128GCM" && cek.len == 16 {
        var k16: u8[16] = [0; 16];
        defer core::secure_zeroize_16(k16);
        for i in 16 { k16[i] = cek[i]; }
        return core::aes128_gcm_open(k16, iv, ct, aad, tag, out);
    }
    if enc == "A256GCM" && cek.len == 32 {
        var k32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(k32);
        for i in 32 { k32[i] = cek[i]; }
        return core::aes256_gcm_open(k32, iv, ct, aad, tag, out);
    }
    return false;
}

inline fn jwe_format_compact<B>(
    protected_b64: const u8[:],
    enc_key_b64:   const u8[:],
    iv:            const u8[12]&,
    ct:            const u8[:],
    tag:           const u8[16]&,
    out:           B&,
) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };

    var iv_b64:  u8[..24] = [];
    var ct_b64:  u8[>..]  = [];
    var tag_b64: u8[..24] = [];
    core::base64url_encode(iv[..], iv_b64);
    core::base64url_encode(ct, ct_b64);
    core::base64url_encode(tag[..], tag_b64);

    let total_len = goose_core::add_sat_i64(
        protected_b64.len,
        goose_core::add_sat_i64(
            enc_key_b64.len,
            goose_core::add_sat_i64(
                iv_b64.len,
                goose_core::add_sat_i64(ct_b64.len, goose_core::add_sat_i64(tag_b64.len, 4)),
            ),
        ),
    );
    guard total_len <= MAX_JWT_TOKEN_LEN else { return false; }

    out.clear();
    guard out.try_append(protected_b64) && out.try_push('.' as u8) else { return false; }
    guard out.try_append(enc_key_b64) && out.try_push('.' as u8) else { return false; }
    guard out.try_append(iv_b64[..]) && out.try_push('.' as u8) else { return false; }
    guard out.try_append(ct_b64[..]) && out.try_push('.' as u8) else { return false; }
    guard out.try_append(tag_b64[..]) else { return false; }
    committed = true;
    return true;
}

inline fn jwe_seal_with_cek<B>(
    protected_b64: const u8[:],
    enc_key_b64:   const u8[:],
    enc:           const u8[:],
    cek:           const u8[:],
    iv:            const u8[12]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    var ct_buf: u8[>..] = [];
    defer core::secure_zeroize_slice(ct_buf[..]);
    ct_buf.resize(plaintext.len, 0);
    let tag, ct_len, ok_seal = jwe_aead_seal(enc, cek, iv, plaintext, protected_b64, ct_buf[..]);
    guard ok_seal && ct_len >= 0 && ct_len <= ct_buf.len else {
        out.resize(0);
        return false;
    }
    return jwe_format_compact(protected_b64, enc_key_b64, iv, ct_buf[..ct_len], tag, out);
}

inline fn jwe_decode_compact_segments(
    compact_token: const u8[:],
    parts:         auth_internal::JweParts,
    iv12:          u8[12]&,
    ct_buf:        u8[>..]&,
    tag16:         u8[16]&,
) -> bool {
    let d1 = parts.d1;
    let d2 = parts.d2;
    let d3 = parts.d3;
    let d4 = parts.d4;
    guard d1 > 0 && d1 < d2 && d2 < d3 && d3 < d4 && d4 < compact_token.len else { return false; }
    let iv_start = d2 + 1;
    let ct_start = d3 + 1;
    let tag_start = d4 + 1;
    guard iv_start >= 0 && iv_start <= d3 && ct_start >= 0 && ct_start <= d4 &&
        tag_start >= 0 && tag_start <= compact_token.len else {
        return false;
    }
    let iv_b64 = compact_token[iv_start..d3];
    let ct_b64 = compact_token[ct_start..d4];
    let tag_b64 = compact_token[tag_start..];
    guard iv_b64.index_of_byte('=') == -1 &&
        ct_b64.index_of_byte('=') == -1 &&
        tag_b64.index_of_byte('=') == -1 else { return false; }

    var iv_buf:  u8[..16] = [];
    var tag_buf: u8[..24] = [];
    defer core::secure_zeroize_slice(iv_buf[..]);
    defer core::secure_zeroize_slice(tag_buf[..]);
    guard core::base64url_decode(iv_b64, iv_buf) && iv_buf.len == 12 else { return false; }
    guard core::base64url_decode(tag_b64, tag_buf) && tag_buf.len == 16 else { return false; }
    guard core::base64url_decode(ct_b64, ct_buf) else { return false; }
    let iv_s = iv_buf[..];
    let tag_s = tag_buf[..];
    guard iv_s.len == 12 && tag_s.len == 16 else { return false; }
    for i in 12 { iv12[i] = iv_s[i]; }
    for i in 16 { tag16[i] = tag_s[i]; }
    return true;
}

// ---- Direct Encryption (dir + A128GCM / A256GCM, RFC 7516 §5) --------------

inline fn jwe_seal_dir_core<B>(
    protected_b64: const u8[:],
    expected_enc:  const u8[:],
    cek:           const u8[:],
    iv:            const u8[12]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    var hdr = JweHeader { .. };
    guard auth_internal::parse_jwe_protected_header(protected_b64, hdr) &&
        hdr.alg[..] == "dir" && hdr.enc[..] == expected_enc && !hdr.has_epk else {
        out.resize(0);
        return false;
    }
    return jwe_seal_with_cek(protected_b64, "", expected_enc, cek, iv, plaintext, out);
}

inline fn jwe_open_dir_core<B>(
    compact_token: const u8[:],
    expected_enc:  const u8[:],
    cek:           const u8[:],
    out:           B&,
) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };

    let parts, ok_parts = auth_internal::split_jwe_compact_parts(compact_token);
    let d1 = parts.d1;
    let d2 = parts.d2;
    guard ok_parts && d1 >= 0 && d1 <= compact_token.len && d2 == d1 + 1 else {
        return false;
    }
    let protected_b64 = compact_token[..d1];
    var hdr = JweHeader { .. };
    guard auth_internal::parse_jwe_protected_header(protected_b64, hdr) &&
        hdr.alg[..] == "dir" && hdr.enc[..] == expected_enc && !hdr.has_epk else {
        return false;
    }

    var iv12:   u8[12]  = [0; 12];
    var tag16:  u8[16]  = [0; 16];
    var ct_buf: u8[>..] = [];
    defer core::secure_zeroize_slice(iv12[..]);
    defer core::secure_zeroize_slice(tag16[..]);
    defer core::secure_zeroize_slice(ct_buf[..]);
    guard jwe_decode_compact_segments(compact_token, parts, iv12, ct_buf, tag16) else { return false; }

    out.clear();
    guard jwe_aead_open(expected_enc, cek, iv12, ct_buf[..], protected_b64, tag16, out) else { return false; }
    committed = true;
    return true;
}

// RFC 7516 Section 5.1: Seals plaintext under "dir"+"A256GCM" with a fresh 96-bit CSPRNG IV into `out`.
fn jwe_seal_dir_a256gcm_random_iv<B>(
    protected_b64: const u8[:],
    cek:           const u8[32]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    var iv: u8[12] = [0; 12];
    defer core::secure_zeroize_slice(iv[..]);
    guard jwe_random_fill(iv[..]) else {
        out.resize(0);
        return false;
    }
    return jwe_seal_dir_a256gcm(protected_b64, cek, iv, plaintext, out);
}

// RFC 7516 Section 5.1: Message Encryption - seals plaintext under "dir"+"A256GCM" into compact JWE `out`.
fn jwe_seal_dir_a256gcm<B>(
    protected_b64: const u8[:],
    cek:           const u8[32]&,
    iv:            const u8[12]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    return jwe_seal_dir_core(protected_b64, "A256GCM", cek[..], iv, plaintext, out);
}

// RFC 7516 Section 5.2: Message Decryption - verifies header/tag and decrypts "dir"+"A256GCM" JWE into `out`.
fn jwe_open_dir_a256gcm<B>(
    compact_token: const u8[:],
    cek:           const u8[32]&,
    out:           B&,
) -> bool {
    return jwe_open_dir_core(compact_token, "A256GCM", cek[..], out);
}

// RFC 7516 / RFC 7518 §5.3: Seals plaintext under "dir"+"A128GCM" with a fresh 96-bit CSPRNG IV into `out`.
fn jwe_seal_dir_a128gcm_random_iv<B>(
    protected_b64: const u8[:],
    cek:           const u8[16]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    var iv: u8[12] = [0; 12];
    defer core::secure_zeroize_slice(iv[..]);
    guard jwe_random_fill(iv[..]) else {
        out.resize(0);
        return false;
    }
    return jwe_seal_dir_a128gcm(protected_b64, cek, iv, plaintext, out);
}

// RFC 7516 / RFC 7518 §5.3: Seals plaintext under "dir"+"A128GCM" into compact JWE `out`.
fn jwe_seal_dir_a128gcm<B>(
    protected_b64: const u8[:],
    cek:           const u8[16]&,
    iv:            const u8[12]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    return jwe_seal_dir_core(protected_b64, "A128GCM", cek[..], iv, plaintext, out);
}

// RFC 7516 / RFC 7518 §5.3: Verifies header/tag and decrypts "dir"+"A128GCM" JWE into `out`.
fn jwe_open_dir_a128gcm<B>(
    compact_token: const u8[:],
    cek:           const u8[16]&,
    out:           B&,
) -> bool {
    return jwe_open_dir_core(compact_token, "A128GCM", cek[..], out);
}

// ---- AES-256 Key Wrap (A256KW + A128GCM / A256GCM, RFC 7518 §4.4) ----------

// RFC 7518 §4.4: Seals plaintext under "A256KW" + ("A128GCM" or "A256GCM") with explicit CEK and IV.
fn jwe_seal_a256kw<B>(
    protected_b64: const u8[:],
    kek:           const u8[32]&,
    cek:           const u8[:],
    iv:            const u8[12]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    var hdr = JweHeader { .. };
    guard auth_internal::parse_jwe_protected_header(protected_b64, hdr) &&
        hdr.alg[..] == "A256KW" && !hdr.has_epk else {
        out.resize(0);
        return false;
    }
    let want_cek_len = jwe_enc_key_len(hdr.enc[..]);
    guard want_cek_len > 0 && cek.len == want_cek_len else {
        out.resize(0);
        return false;
    }
    var wrapped_cek: u8[..48] = [];
    defer core::secure_zeroize_slice(wrapped_cek[..]);
    guard aes256_kw_wrap(kek, cek, wrapped_cek) else {
        out.resize(0);
        return false;
    }
    var ek_b64: u8[..96] = [];
    defer core::secure_zeroize_slice(ek_b64[..]);
    core::base64url_encode(wrapped_cek[..], ek_b64);
    return jwe_seal_with_cek(protected_b64, ek_b64[..], hdr.enc[..], cek, iv, plaintext, out);
}

// RFC 7518 §4.4: Seals plaintext under "A256KW" with fresh CSPRNG CEK and IV.
fn jwe_seal_a256kw_random_iv<B>(
    protected_b64: const u8[:],
    kek:           const u8[32]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    var hdr = JweHeader { .. };
    guard auth_internal::parse_jwe_protected_header(protected_b64, hdr) &&
        hdr.alg[..] == "A256KW" && !hdr.has_epk else {
        out.resize(0);
        return false;
    }
    let cek_len = jwe_enc_key_len(hdr.enc[..]);
    guard cek_len == 16 || cek_len == 32 else {
        out.resize(0);
        return false;
    }
    var cek_buf: u8[32] = [0; 32];
    var iv:      u8[12] = [0; 12];
    defer core::secure_zeroize_32(cek_buf);
    defer core::secure_zeroize_slice(iv[..]);
    guard jwe_random_fill(cek_buf[..cek_len]) && jwe_random_fill(iv[..]) else {
        out.resize(0);
        return false;
    }
    return jwe_seal_a256kw(protected_b64, kek, cek_buf[..cek_len], iv, plaintext, out);
}

// RFC 7518 §4.4: Unwraps CEK using `kek` and decrypts "A256KW" compact JWE into `out`.
fn jwe_open_a256kw<B>(
    compact_token: const u8[:],
    kek:           const u8[32]&,
    out:           B&,
) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };

    let parts, ok_parts = auth_internal::split_jwe_compact_parts(compact_token);
    let d1 = parts.d1;
    let d2 = parts.d2;
    let ek_start = d1 + 1;
    guard ok_parts && d1 >= 0 && d1 <= compact_token.len && ek_start > d1 &&
        ek_start < d2 && d2 <= compact_token.len else {
        return false;
    }
    let protected_b64 = compact_token[..d1];
    let ek_b64 = compact_token[ek_start..d2];
    guard ek_b64.index_of_byte('=') == -1 else { return false; }

    var hdr = JweHeader { .. };
    guard auth_internal::parse_jwe_protected_header(protected_b64, hdr) &&
        hdr.alg[..] == "A256KW" && !hdr.has_epk else {
        return false;
    }
    let want_cek_len = jwe_enc_key_len(hdr.enc[..]);
    guard want_cek_len > 0 else { return false; }

    var wrapped: u8[..48] = [];
    var cek:     u8[..32] = [];
    defer core::secure_zeroize_slice(wrapped[..]);
    defer core::secure_zeroize_slice(cek[..]);
    guard core::base64url_decode(ek_b64, wrapped) else { return false; }
    guard aes256_kw_unwrap(kek, wrapped[..], cek) && cek.len == want_cek_len else { return false; }

    var iv12:   u8[12]  = [0; 12];
    var tag16:  u8[16]  = [0; 16];
    var ct_buf: u8[>..] = [];
    defer core::secure_zeroize_slice(iv12[..]);
    defer core::secure_zeroize_slice(tag16[..]);
    defer core::secure_zeroize_slice(ct_buf[..]);
    guard jwe_decode_compact_segments(compact_token, parts, iv12, ct_buf, tag16) else { return false; }

    out.clear();
    guard jwe_aead_open(hdr.enc[..], cek[..], iv12, ct_buf[..], protected_b64, tag16, out) else { return false; }
    committed = true;
    return true;
}

// ---- ECDH-ES Direct Key Agreement (P-256 / P-384 / X25519, RFC 7518 §4.6) -

inline fn jwe_ecdh_agree_seal(
    recipient_pub: const u8[:],
    epk_priv:      const u8[:],
    z_out:         u8[..48]&,
    epk_json:      u8[..512]&,
) -> bool {
    z_out.clear();
    epk_json.clear();
    if recipient_pub.len == 65 && recipient_pub[0] == 0x04 {
        guard epk_priv.len == 32 else { return false; }
        var priv32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(priv32);
        for i in 32 { priv32[i] = epk_priv[i]; }
        guard core::is_valid_p256_private_key(priv32) else { return false; }
        let epk_pub = core::ecdsa_p256_public_key(priv32);
        var ss, ok_ss = core::p256_ecdh_shared_secret(priv32, recipient_pub);
        defer core::secure_zeroize_32(ss);
        guard epk_pub[0] == 0x04 && ok_ss && z_out.try_set(ss[..]) else { return false; }
        var xb: u8[..64] = [];
        var yb: u8[..64] = [];
        core::base64url_encode(epk_pub[1..33], xb);
        core::base64url_encode(epk_pub[33..65], yb);
        return epk_json.try_append("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"") &&
            epk_json.try_append(xb[..]) && epk_json.try_append("\",\"y\":\"") &&
            epk_json.try_append(yb[..]) && epk_json.try_append("\"}");
    }
    if recipient_pub.len == 97 && recipient_pub[0] == 0x04 {
        guard epk_priv.len == 48 else { return false; }
        var priv48: u8[48] = [0; 48];
        defer core::secure_zeroize_48(priv48);
        for i in 48 { priv48[i] = epk_priv[i]; }
        guard auth_internal::is_valid_p384_private_key(priv48) else { return false; }
        let epk_pub, ok_pk = core::p384_ecdh_public_key(priv48);
        var ss, ok_ss = core::p384_ecdh_shared_secret(priv48, recipient_pub);
        defer core::secure_zeroize_48(ss);
        guard ok_pk && epk_pub[0] == 0x04 && ok_ss && z_out.try_set(ss[..]) else { return false; }
        var xb: u8[..96] = [];
        var yb: u8[..96] = [];
        core::base64url_encode(epk_pub[1..49], xb);
        core::base64url_encode(epk_pub[49..97], yb);
        return epk_json.try_append("{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"") &&
            epk_json.try_append(xb[..]) && epk_json.try_append("\",\"y\":\"") &&
            epk_json.try_append(yb[..]) && epk_json.try_append("\"}");
    }
    guard recipient_pub.len == 32 && epk_priv.len == 32 else { return false; }
    var priv32: u8[32] = [0; 32];
    var peer32: u8[32] = [0; 32];
    defer core::secure_zeroize_32(priv32);
    for i in 32 {
        priv32[i] = epk_priv[i];
        peer32[i] = recipient_pub[i];
    }
    let epk_pub = core::x25519_base_scalarmult(priv32);
    var ss, ok_ss = core::x25519_shared_secret(priv32, peer32);
    defer core::secure_zeroize_32(ss);
    guard ok_ss && z_out.try_set(ss[..]) else { return false; }
    var xb: u8[..64] = [];
    core::base64url_encode(epk_pub[..], xb);
    return epk_json.try_append("{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"") &&
        epk_json.try_append(xb[..]) && epk_json.try_append("\"}");
}

// Defense(jwe-apu-apv-bounds): Bounds apu/apv to 128 bytes and checks Base64URL encoding so
// header fields and Concat KDF inputs cannot diverge (RFC 7518 §4.6.2).
inline fn jwe_build_ecdh_protected_b64(
    enc_alg:       const u8[:],
    epk_json:      const u8[:],
    apu:           const u8[:],
    apv:           const u8[:],
    protected_b64: u8[..1536]&,
) -> bool {
    var hdr_json: u8[..1024] = [];
    guard hdr_json.try_append("{\"alg\":\"ECDH-ES\",\"enc\":") &&
        goose_core::try_format_json_string(hdr_json, enc_alg) &&
        hdr_json.try_append(",\"epk\":") &&
        hdr_json.try_append(epk_json) else { return false; }
    guard apu.len <= 128 && apv.len <= 128 else { return false; }
    if apu.len > 0 {
        var apu_b64: u8[..256] = [];
        guard core::try_base64url_encode(apu, apu_b64) else { return false; }
        guard hdr_json.try_append(",\"apu\":\"") &&
            hdr_json.try_append(apu_b64[..]) &&
            hdr_json.try_push('"' as u8) else { return false; }
    }
    if apv.len > 0 {
        var apv_b64: u8[..256] = [];
        guard core::try_base64url_encode(apv, apv_b64) else { return false; }
        guard hdr_json.try_append(",\"apv\":\"") &&
            hdr_json.try_append(apv_b64[..]) &&
            hdr_json.try_push('"' as u8) else { return false; }
    }
    guard hdr_json.try_push('}' as u8) else { return false; }
    protected_b64.clear();
    guard core::try_base64url_encode(hdr_json[..], protected_b64) else { return false; }
    return protected_b64.len > 0 && protected_b64.len <= MAX_JWT_HEADER_PART_LEN;
}

inline fn jwe_ecdh_agree_open_p256(
    hdr:            const JweHeader&,
    recipient_priv: const u8[:],
    z_out:          u8[..48]&,
) -> bool {
    guard recipient_priv.len == 32 && hdr.epk_x.index_of_byte('=') == -1 &&
        hdr.epk_y.index_of_byte('=') == -1 else { return false; }
    var dx: u8[..64] = [];
    var dy: u8[..64] = [];
    guard core::base64url_decode(hdr.epk_x[..], dx) && dx.len == 32 &&
        core::base64url_decode(hdr.epk_y[..], dy) && dy.len == 32 else { return false; }
    let dx_s = dx[..];
    let dy_s = dy[..];
    guard dx_s.len == 32 && dy_s.len == 32 else { return false; }
    var peer_pub: u8[65] = [0; 65];
    peer_pub[0] = 0x04;
    for i in 32 {
        peer_pub[1 + i] = dx_s[i];
        peer_pub[33 + i] = dy_s[i];
    }
    var priv32: u8[32] = [0; 32];
    defer core::secure_zeroize_32(priv32);
    for i in 32 { priv32[i] = recipient_priv[i]; }
    var ss, ok_ss = core::p256_ecdh_shared_secret(priv32, peer_pub[..]);
    defer core::secure_zeroize_32(ss);
    return ok_ss && z_out.try_set(ss[..]);
}

inline fn jwe_ecdh_agree_open_p384(
    hdr:            const JweHeader&,
    recipient_priv: const u8[:],
    z_out:          u8[..48]&,
) -> bool {
    guard recipient_priv.len == 48 && hdr.epk_x.index_of_byte('=') == -1 &&
        hdr.epk_y.index_of_byte('=') == -1 else { return false; }
    var dx: u8[..64] = [];
    var dy: u8[..64] = [];
    guard core::base64url_decode(hdr.epk_x[..], dx) && dx.len == 48 &&
        core::base64url_decode(hdr.epk_y[..], dy) && dy.len == 48 else { return false; }
    var peer_pub: u8[97] = [0; 97];
    peer_pub[0] = 0x04;
    for i in 48 {
        peer_pub[1 + i] = dx[i];
        peer_pub[49 + i] = dy[i];
    }
    var priv48: u8[48] = [0; 48];
    defer core::secure_zeroize_48(priv48);
    for i in 48 { priv48[i] = recipient_priv[i]; }
    var ss, ok_ss = core::p384_ecdh_shared_secret(priv48, peer_pub[..]);
    defer core::secure_zeroize_48(ss);
    return ok_ss && z_out.try_set(ss[..]);
}

// JweEcdhCurve selects the elliptic curve allowed when opening an ECDH-ES JWE header
// (RFC 7518 Section 4.6 / RFC 8037). jwe_ecdh_agree_open rejects tokens whose epk.kty/epk.crv do
// not match expected_crv.
enum JweEcdhCurve {
    // NIST P-256 (kty="EC", crv="P-256"); 32-byte recipient private key.
    P256,
    // NIST P-384 (kty="EC", crv="P-384"); 48-byte recipient private key.
    P384,
    // Curve25519 key agreement (kty="OKP", crv="X25519"); 32-byte recipient private key, no epk.y.
    X25519,
}

inline fn jwe_ecdh_agree_open(
    hdr:            const JweHeader&,
    recipient_priv: const u8[:],
    expected_crv:   JweEcdhCurve,
    z_out:          u8[..48]&,
) -> bool {
    z_out.clear();
    guard hdr.has_epk else { return false; }
    if expected_crv == JweEcdhCurve.P256 && hdr.epk_kty[..] == "EC" && hdr.epk_crv[..] == "P-256" {
        return jwe_ecdh_agree_open_p256(hdr, recipient_priv, z_out);
    }
    if expected_crv == JweEcdhCurve.P384 && hdr.epk_kty[..] == "EC" && hdr.epk_crv[..] == "P-384" {
        return jwe_ecdh_agree_open_p384(hdr, recipient_priv, z_out);
    }
    guard expected_crv == JweEcdhCurve.X25519 && hdr.epk_kty[..] == "OKP" && hdr.epk_crv[..] == "X25519" &&
        recipient_priv.len == 32 && hdr.epk_x.index_of_byte('=') == -1 && hdr.epk_y.len == 0 else {
        return false;
    }
    var dx: u8[..64] = [];
    guard core::base64url_decode(hdr.epk_x[..], dx) && dx.len == 32 else { return false; }
    let dx_s = dx[..];
    guard dx_s.len == 32 else { return false; }
    var priv32: u8[32] = [0; 32];
    var peer32: u8[32] = [0; 32];
    defer core::secure_zeroize_32(priv32);
    for i in 32 {
        priv32[i] = recipient_priv[i];
        peer32[i] = dx_s[i];
    }
    var ss, ok_ss = core::x25519_shared_secret(priv32, peer32);
    defer core::secure_zeroize_32(ss);
    return ok_ss && z_out.try_set(ss[..]);
}

// RFC 7518 §4.6: Seals plaintext under "ECDH-ES" (P-256/P-384/X25519) + A128GCM/A256GCM using caller-supplied ephemeral key and IV.
fn jwe_seal_ecdh_es_with_ephemeral<B>(
    recipient_pub: const u8[:],
    epk_priv:      const u8[:],
    enc_alg:       const u8[:],
    apu:           const u8[:],
    apv:           const u8[:],
    iv:            const u8[12]&,
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    let cek_len = jwe_enc_key_len(enc_alg);
    guard (cek_len == 16 || cek_len == 32) && !(apu.len > 0 && apv.len > 0 && apu == apv) else {
        out.resize(0);
        return false;
    }
    var z:        u8[..48]  = [];
    var epk_json: u8[..512] = [];
    defer core::secure_zeroize_slice(z[..]);
    guard jwe_ecdh_agree_seal(recipient_pub, epk_priv, z, epk_json) else {
        out.resize(0);
        return false;
    }
    var protected_b64: u8[..1536] = [];
    guard jwe_build_ecdh_protected_b64(enc_alg, epk_json[..], apu, apv, protected_b64) else {
        out.resize(0);
        return false;
    }
    var cek: u8[32] = [0; 32];
    defer core::secure_zeroize_32(cek);
    let key_bits = (cek_len * 8) as u32;
    guard concat_kdf_sha256_bytes(z[..], enc_alg, apu, apv, key_bits, cek[..cek_len]) else {
        out.resize(0);
        return false;
    }
    return jwe_seal_with_cek(protected_b64[..], "", enc_alg, cek[..cek_len], iv, plaintext, out);
}

// RFC 7518 §4.6: Seals plaintext under "ECDH-ES" (P-256/P-384/X25519) + A128GCM/A256GCM with fresh CSPRNG ephemeral key and IV.
fn jwe_seal_ecdh_es<B>(
    recipient_pub: const u8[:],
    enc_alg:       const u8[:],
    apu:           const u8[:],
    apv:           const u8[:],
    plaintext:     const u8[:],
    out:           B&,
) -> bool {
    guard !(apu.len > 0 && apv.len > 0 && apu == apv) else {
        out.resize(0);
        return false;
    }
    var priv_len: i64 = 0;
    if recipient_pub.len == 97 {
        priv_len = 48;
    } else if recipient_pub.len == 65 || recipient_pub.len == 32 {
        priv_len = 32;
    }
    guard priv_len > 0 else {
        out.resize(0);
        return false;
    }
    var epk_priv: u8[48] = [0; 48];
    var iv:       u8[12] = [0; 12];
    defer core::secure_zeroize_48(epk_priv);
    defer core::secure_zeroize_slice(iv[..]);
    guard jwe_random_fill(epk_priv[..priv_len]) && jwe_random_fill(iv[..]) else {
        out.resize(0);
        return false;
    }
    return jwe_seal_ecdh_es_with_ephemeral(
        recipient_pub, epk_priv[..priv_len], enc_alg, apu, apv, iv, plaintext, out,
    );
}

// RFC 7518 §4.6: Opens an "ECDH-ES" compact JWE (P-256/P-384/X25519 + A128GCM/A256GCM) with `recipient_priv` bound to `expected_crv`.
fn jwe_open_ecdh_es<B>(
    compact_token:  const u8[:],
    recipient_priv: const u8[:],
    out:            B&,
    expected_crv:   JweEcdhCurve = JweEcdhCurve.P256,
) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };

    let parts, ok_parts = auth_internal::split_jwe_compact_parts(compact_token);
    let d1 = parts.d1;
    let d2 = parts.d2;
    guard ok_parts && d1 >= 0 && d1 <= compact_token.len && d2 == d1 + 1 else {
        return false;
    }
    let protected_b64 = compact_token[..d1];

    var hdr = JweHeader { .. };
    guard auth_internal::parse_jwe_protected_header(protected_b64, hdr) && hdr.alg[..] == "ECDH-ES" else {
        return false;
    }
    let cek_len = jwe_enc_key_len(hdr.enc[..]);
    guard cek_len == 16 || cek_len == 32 else { return false; }

    var apu_dec: u8[..128] = [];
    var apv_dec: u8[..128] = [];
    if hdr.apu.len > 0 {
        guard hdr.apu[..].index_of_byte('=') == -1 && core::base64url_decode(hdr.apu[..], apu_dec) else {
            return false;
        }
    }
    if hdr.apv.len > 0 {
        guard hdr.apv[..].index_of_byte('=') == -1 && core::base64url_decode(hdr.apv[..], apv_dec) else {
            return false;
        }
    }
    guard !(apu_dec.len > 0 && apv_dec.len > 0 && apu_dec[..] == apv_dec[..]) else { return false; }

    var z:   u8[..48] = [];
    var cek: u8[32]   = [0; 32];
    defer core::secure_zeroize_slice(z[..]);
    defer core::secure_zeroize_32(cek);
    guard jwe_ecdh_agree_open(hdr, recipient_priv, expected_crv, z) else { return false; }
    guard concat_kdf_sha256_bytes(
        z[..], hdr.enc[..], apu_dec[..], apv_dec[..], (cek_len * 8) as u32, cek[..cek_len],
    ) else {
        return false;
    }

    var iv12:   u8[12]  = [0; 12];
    var tag16:  u8[16]  = [0; 16];
    var ct_buf: u8[>..] = [];
    defer core::secure_zeroize_slice(iv12[..]);
    defer core::secure_zeroize_slice(tag16[..]);
    defer core::secure_zeroize_slice(ct_buf[..]);
    guard jwe_decode_compact_segments(compact_token, parts, iv12, ct_buf, tag16) else { return false; }

    out.clear();
    guard jwe_aead_open(hdr.enc[..], cek[..cek_len], iv12, ct_buf[..], protected_b64, tag16, out) else {
        return false;
    }
    committed = true;
    return true;
}

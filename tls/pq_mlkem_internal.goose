// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal RFC 10024 hybrid key shares, secret combiners, and FIPS 203 ML-KEM-768 KEM operations.
namespace wing_tls_internal;

import std;
import crypto from "SorinS/goose-crypto@v0.9.6";
import crypto.bignum.mlkem;
import core;
import .pq_ntt_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;

// RFC 10024 Section 4.1: Client Share - Expected Client Key Share Length
inline fn pq_hybrid_client_share_len(group: u16) -> i64 {
    if group == rfc::GROUP_SECP256R1_MLKEM768 {
        return rfc::SECP256R1_MLKEM768_CLIENT_SHARE_LEN;
    } else if group == rfc::GROUP_X25519_MLKEM768 || group == rfc::GROUP_X25519_KYBER768_DRAFT00 {
        return rfc::HYBRID_CLIENT_SHARE_LEN;
    } else if group == rfc::GROUP_SECP384R1_MLKEM1024 {
        return rfc::SECP384R1_MLKEM1024_CLIENT_SHARE_LEN;
    }
    return 0;
}

// RFC 10024 Section 4.2: Server Share - Expected Server Key Share Length
inline fn pq_hybrid_server_share_len(group: u16) -> i64 {
    if group == rfc::GROUP_SECP256R1_MLKEM768 {
        return rfc::SECP256R1_MLKEM768_SERVER_SHARE_LEN;
    } else if group == rfc::GROUP_X25519_MLKEM768 || group == rfc::GROUP_X25519_KYBER768_DRAFT00 {
        return rfc::HYBRID_SERVER_SHARE_LEN;
    } else if group == rfc::GROUP_SECP384R1_MLKEM1024 {
        return rfc::SECP384R1_MLKEM1024_SERVER_SHARE_LEN;
    }
    return 0;
}

struct PostQuantumKeyShare {
    group:           u16      = rfc::GROUP_X25519_MLKEM768,
    x25519_public:   u8[32]   = [0; 32],
    mlkem768_public: u8[1184] = [0; 1184],
}

struct PostQuantumServerShare {
    group:               u16      = rfc::GROUP_X25519_MLKEM768,
    x25519_public:       u8[32]   = [0; 32],
    mlkem768_ciphertext: u8[1088] = [0; 1088],
}

struct SecP256r1MLKEM768KeyShare {
    group:            u16      = rfc::GROUP_SECP256R1_MLKEM768,
    secp256r1_public: u8[65]   = [0; 65],
    mlkem768_public:  u8[1184] = [0; 1184],
}

struct SecP256r1MLKEM768ServerShare {
    group:               u16      = rfc::GROUP_SECP256R1_MLKEM768,
    secp256r1_public:    u8[65]   = [0; 65],
    mlkem768_ciphertext: u8[1088] = [0; 1088],
}

struct SecP384r1MLKEM1024KeyShare {
    group:            u16      = rfc::GROUP_SECP384R1_MLKEM1024,
    secp384r1_public: u8[97]   = [0; 97],
    mlkem1024_public: u8[1568] = [0; 1568],
}

struct SecP384r1MLKEM1024ServerShare {
    group:                u16      = rfc::GROUP_SECP384R1_MLKEM1024,
    secp384r1_public:     u8[97]   = [0; 97],
    mlkem1024_ciphertext: u8[1568] = [0; 1568],
}

// Formats a KeyShareEntry for ClientHello:
// For GROUP_X25519_MLKEM768 (0x11EC): RFC 10024 Section 7.1 orders PQ (1184B) || Classical (32B).
// For GROUP_X25519_KYBER768_DRAFT00 (0x6399): Classical (32B) || PQ (1184B).
fn format_hybrid_key_share<B>(share: const PostQuantumKeyShare&, out: B&) {
    guard rfc::is_x25519_pq_group(share.group) else { return; }
    out.append_u16_be(share.group);
    out.append_u16_be(rfc::HYBRID_CLIENT_SHARE_LEN as u16);
    if share.group == rfc::GROUP_X25519_MLKEM768 {
        out.append(share.mlkem768_public[..]);
        out.append(share.x25519_public[..]);
    } else {
        out.append(share.x25519_public[..]);
        out.append(share.mlkem768_public[..]);
    }
}

// Parses a hybrid ClientHello KeyShareEntry from raw bytes.
// Enforces exact RFC 10024 wire length (1220 bytes) to prevent smuggling trailing data.
//
// Example:
//   raw = [0x11, 0xEC, 0x04, 0xC0, ...], share = PostQuantumKeyShare { .. }
//   returns: ok = true, share populated with group and public keys
fn parse_hybrid_key_share(share: PostQuantumKeyShare&, raw: const u8[:]) -> bool {
    guard raw.len == 4 + rfc::HYBRID_CLIENT_SHARE_LEN else { return false; }

    let group = core::read_be_u16(raw, 0);
    guard rfc::is_x25519_pq_group(group) else { return false; }

    let kex_len = core::read_be_u16(raw, 2) as i64;
    guard kex_len == rfc::HYBRID_CLIENT_SHARE_LEN else { return false; }

    if group == rfc::GROUP_X25519_MLKEM768 {
        guard verify_ek768_poly_modulus(raw[4..1188]) else { return false; }
        share.group = group;
        core::ct_copy_bytes(share.mlkem768_public[..], raw[4..1188]);
        core::ct_copy_bytes(share.x25519_public[..], raw[1188..1220]);
    } else {
        guard verify_ek768_poly_modulus(raw[36..1220]) else { return false; }
        share.group = group;
        core::ct_copy_bytes(share.x25519_public[..], raw[4..36]);
        core::ct_copy_bytes(share.mlkem768_public[..], raw[36..1220]);
    }

    return true;
}

// Formats a KeyShareEntry for ServerHello:
// For GROUP_X25519_MLKEM768 (0x11EC): RFC 10024 Section 7.1 orders PQ (1088B) || Classical (32B).
// For GROUP_X25519_KYBER768_DRAFT00 (0x6399): Classical (32B) || PQ (1088B).
fn format_hybrid_server_key_share<B>(share: const PostQuantumServerShare&, out: B&) {
    guard rfc::is_x25519_pq_group(share.group) else { return; }
    out.append_u16_be(share.group);
    out.append_u16_be(rfc::HYBRID_SERVER_SHARE_LEN as u16);
    if share.group == rfc::GROUP_X25519_MLKEM768 {
        out.append(share.mlkem768_ciphertext[..]);
        out.append(share.x25519_public[..]);
    } else {
        out.append(share.x25519_public[..]);
        out.append(share.mlkem768_ciphertext[..]);
    }
}

// Parses a hybrid ServerHello KeyShareEntry from raw bytes.
// Enforces exact RFC 10024 wire length (1124 bytes) to prevent smuggling trailing data.
//
// Example:
//   raw = [0x11, 0xEC, 0x04, 0x50, ...], share = PostQuantumServerShare { .. }
//   returns: ok = true, share populated with group, ciphertext, and public key
fn parse_hybrid_server_key_share(share: PostQuantumServerShare&, raw: const u8[:]) -> bool {
    guard raw.len == 4 + rfc::HYBRID_SERVER_SHARE_LEN else { return false; }

    let group = core::read_be_u16(raw, 0);
    guard rfc::is_x25519_pq_group(group) else { return false; }

    let kex_len = core::read_be_u16(raw, 2) as i64;
    guard kex_len == rfc::HYBRID_SERVER_SHARE_LEN else { return false; }

    share.group = group;
    if group == rfc::GROUP_X25519_MLKEM768 {
        core::ct_copy_bytes(share.mlkem768_ciphertext[..], raw[4..1092]);
        core::ct_copy_bytes(share.x25519_public[..], raw[1092..1124]);
    } else {
        core::ct_copy_bytes(share.x25519_public[..], raw[4..36]);
        core::ct_copy_bytes(share.mlkem768_ciphertext[..], raw[36..1124]);
    }

    return true;
}

// RFC 10024 Section 4.1: Client Share - Formats SecP256r1+ML-KEM-768 Client KeyShareEntry
fn format_secp256r1_mlkem768_key_share<B>(share: const SecP256r1MLKEM768KeyShare&, out: B&) {
    guard share.group == rfc::GROUP_SECP256R1_MLKEM768 else { return; }
    out.append_u16_be(share.group);
    out.append_u16_be(rfc::SECP256R1_MLKEM768_CLIENT_SHARE_LEN as u16);
    out.append(share.secp256r1_public[..]);
    out.append(share.mlkem768_public[..]);
}

// RFC 10024 Section 4.1: Client Share - Parses SecP256r1+ML-KEM-768 Client KeyShareEntry and validates P-256 curve point and ML-KEM-768 modulus.
//
// Example:
//   raw = [0x11, 0xEB, 0x04, 0xE1, 0x04, ... (1249 bytes key)]
//   returns: ok = true, share.group = 0x11EB, share.secp256r1_public = 65B, share.mlkem768_public = 1184B
fn parse_secp256r1_mlkem768_key_share(share: SecP256r1MLKEM768KeyShare&, raw: const u8[:]) -> bool {
    guard raw.len == 4 + rfc::SECP256R1_MLKEM768_CLIENT_SHARE_LEN else { return false; }

    let group = core::read_be_u16(raw, 0);
    guard group == rfc::GROUP_SECP256R1_MLKEM768 else { return false; }

    let kex_len = core::read_be_u16(raw, 2) as i64;
    guard kex_len == rfc::SECP256R1_MLKEM768_CLIENT_SHARE_LEN else { return false; }
    let _, ok_pt = core::decode_p256_public_key(raw[4..69]);
    guard ok_pt && verify_ek768_poly_modulus(raw[69..1253]) else { return false; }

    share.group = group;
    core::ct_copy_bytes(share.secp256r1_public[..], raw[4..69]);
    core::ct_copy_bytes(share.mlkem768_public[..], raw[69..1253]);

    return true;
}

// RFC 10024 Section 4.2: Server Share - Formats SecP256r1+ML-KEM-768 Server KeyShareEntry
fn format_secp256r1_mlkem768_server_share<B>(share: const SecP256r1MLKEM768ServerShare&, out: B&) {
    guard share.group == rfc::GROUP_SECP256R1_MLKEM768 else { return; }
    out.append_u16_be(share.group);
    out.append_u16_be(rfc::SECP256R1_MLKEM768_SERVER_SHARE_LEN as u16);
    out.append(share.secp256r1_public[..]);
    out.append(share.mlkem768_ciphertext[..]);
}

// RFC 10024 Section 4.2: Server Share - Parses SecP256r1+ML-KEM-768 Server KeyShareEntry and validates P-256 curve point.
//
// Example:
//   raw = [0x11, 0xEB, 0x04, 0x81, 0x04, ... (1153 bytes key + ciphertext)]
//   returns: ok = true, share.group = 0x11EB, share.secp256r1_public = 65B, share.mlkem768_ciphertext = 1088B
fn parse_secp256r1_mlkem768_server_share(share: SecP256r1MLKEM768ServerShare&, raw: const u8[:]) -> bool {
    guard raw.len == 4 + rfc::SECP256R1_MLKEM768_SERVER_SHARE_LEN else { return false; }

    let group = core::read_be_u16(raw, 0);
    guard group == rfc::GROUP_SECP256R1_MLKEM768 else { return false; }

    let kex_len = core::read_be_u16(raw, 2) as i64;
    guard kex_len == rfc::SECP256R1_MLKEM768_SERVER_SHARE_LEN else { return false; }
    let _, ok_pt = core::decode_p256_public_key(raw[4..69]);
    guard ok_pt else { return false; }

    share.group = group;
    core::ct_copy_bytes(share.secp256r1_public[..], raw[4..69]);
    core::ct_copy_bytes(share.mlkem768_ciphertext[..], raw[69..1157]);

    return true;
}

// RFC 10024 Section 4.1: Client Share - Formats SecP384r1+ML-KEM-1024 Client KeyShareEntry
fn format_secp384r1_mlkem1024_key_share<B>(share: const SecP384r1MLKEM1024KeyShare&, out: B&) {
    guard share.group == rfc::GROUP_SECP384R1_MLKEM1024 else { return; }
    out.append_u16_be(share.group);
    out.append_u16_be(rfc::SECP384R1_MLKEM1024_CLIENT_SHARE_LEN as u16);
    out.append(share.secp384r1_public[..]);
    out.append(share.mlkem1024_public[..]);
}

// RFC 10024 Section 4.1: Client Share - Parses SecP384r1+ML-KEM-1024 Client KeyShareEntry and validates P-384 curve point and ML-KEM-1024 modulus.
//
// Example:
//   raw = [0x11, 0xED, 0x06, 0x81, 0x04, ... (1665 bytes key)]
//   returns: ok = true, share.group = 0x11ED, share.secp384r1_public = 97B, share.mlkem1024_public = 1568B
fn parse_secp384r1_mlkem1024_key_share(share: SecP384r1MLKEM1024KeyShare&, raw: const u8[:]) -> bool {
    guard raw.len == 4 + rfc::SECP384R1_MLKEM1024_CLIENT_SHARE_LEN else { return false; }

    let group = core::read_be_u16(raw, 0);
    guard group == rfc::GROUP_SECP384R1_MLKEM1024 else { return false; }

    let kex_len = core::read_be_u16(raw, 2) as i64;
    guard kex_len == rfc::SECP384R1_MLKEM1024_CLIENT_SHARE_LEN else { return false; }
    let _, ok_pt = core::decode_p384_public_key(raw[4..101]);
    guard ok_pt && verify_ek1024_poly_modulus(raw[101..1669]) else { return false; }

    share.group = group;
    core::ct_copy_bytes(share.secp384r1_public[..], raw[4..101]);
    core::ct_copy_bytes(share.mlkem1024_public[..], raw[101..1669]);

    return true;
}

// RFC 10024 Section 4.2: Server Share - Formats SecP384r1+ML-KEM-1024 Server KeyShareEntry
fn format_secp384r1_mlkem1024_server_share<B>(share: const SecP384r1MLKEM1024ServerShare&, out: B&) {
    guard share.group == rfc::GROUP_SECP384R1_MLKEM1024 else { return; }
    out.append_u16_be(share.group);
    out.append_u16_be(rfc::SECP384R1_MLKEM1024_SERVER_SHARE_LEN as u16);
    out.append(share.secp384r1_public[..]);
    out.append(share.mlkem1024_ciphertext[..]);
}

// RFC 10024 Section 4.2: Server Share - Parses SecP384r1+ML-KEM-1024 Server KeyShareEntry and validates P-384 curve point.
//
// Example:
//   raw = [0x11, 0xED, 0x06, 0x81, 0x04, ... (1665 bytes key + ciphertext)]
//   returns: ok = true, share.group = 0x11ED, share.secp384r1_public = 97B, share.mlkem1024_ciphertext = 1568B
fn parse_secp384r1_mlkem1024_server_share(share: SecP384r1MLKEM1024ServerShare&, raw: const u8[:]) -> bool {
    guard raw.len == 4 + rfc::SECP384R1_MLKEM1024_SERVER_SHARE_LEN else { return false; }

    let group = core::read_be_u16(raw, 0);
    guard group == rfc::GROUP_SECP384R1_MLKEM1024 else { return false; }

    let kex_len = core::read_be_u16(raw, 2) as i64;
    guard kex_len == rfc::SECP384R1_MLKEM1024_SERVER_SHARE_LEN else { return false; }
    let _, ok_pt = core::decode_p384_public_key(raw[4..101]);
    guard ok_pt else { return false; }

    share.group = group;
    core::ct_copy_bytes(share.secp384r1_public[..], raw[4..101]);
    core::ct_copy_bytes(share.mlkem1024_ciphertext[..], raw[101..1669]);

    return true;
}

// RFC 10024 Section 4.3: Shared Secret - SecP256r1 + ML-KEM-768 raw 64-byte concatenation (ECDH || PQ).
fn derive_secp256r1_mlkem768_shared_secret(
    classical_ss: const u8[32]&,
    pq_ss:        const u8[32]&,
) -> u8[64] {
    var combined: u8[64] = [0; 64];
    core::ct_copy_bytes(combined[0..32], classical_ss[..]);
    core::ct_copy_bytes(combined[32..64], pq_ss[..]);
    return combined;
}

// RFC 10024 Section 4.3: Shared Secret - SecP384r1 + ML-KEM-1024 raw 80-byte concatenation (ECDH || PQ).
fn derive_secp384r1_mlkem1024_shared_secret(
    classical_ss: const u8[48]&,
    pq_ss:        const u8[32]&,
) -> u8[80] {
    var combined: u8[80] = [0; 80];
    core::ct_copy_bytes(combined[0..48], classical_ss[..]);
    core::ct_copy_bytes(combined[48..80], pq_ss[..]);
    return combined;
}

// RFC 10024 Section 4.3 & Section 7.1: X25519MLKEM768 raw 64-byte concatenation (PQ || X25519).
fn derive_x25519_mlkem768_shared_secret(
    classical_ss: const u8[32]&,
    pq_ss:        const u8[32]&,
) -> u8[64] {
    var combined: u8[64] = [0; 64];
    core::ct_copy_bytes(combined[0..32], pq_ss[..]);
    core::ct_copy_bytes(combined[32..64], classical_ss[..]);
    return combined;
}

// Validates non-zero entropy and concatenates X25519MLKEM768 shared secret (64B: PQ || Classical).
fn derive_x25519_mlkem768_shared_secret_checked(
    classical_ss: const u8[:],
    pq_ss:        const u8[:],
    out:          u8[:],
) -> bool {
    guard classical_ss.len == 32 && pq_ss.len == 32 && out.len >= 64 else { return false; }

    var classical_acc: u8 = 0;
    for b in classical_ss { classical_acc |= b; }
    guard classical_acc != 0 else { return false; }

    var pq_acc: u8 = 0;
    for b in pq_ss { pq_acc |= b; }
    guard pq_acc != 0 else { return false; }

    core::ct_copy_bytes(out[0..32], pq_ss[0..32]);
    core::ct_copy_bytes(out[32..64], classical_ss[0..32]);
    return true;
}

// Concatenates classical X25519 and post-quantum shared secrets (64B: classical || pq).
fn derive_hybrid_shared_secret(
    classical_ss: const u8[32]&,
    pq_ss:        const u8[32]&,
) -> u8[64] {
    var combined: u8[64] = [0; 64];
    core::ct_copy_bytes(combined[0..32], classical_ss[..]);
    core::ct_copy_bytes(combined[32..64], pq_ss[..]);
    return combined;
}

// Validates non-zero entropy and concatenates hybrid shared secret (64B: classical || pq; RFC 10024 §4.3).
fn derive_hybrid_shared_secret_checked(
    classical_ss: const u8[:],
    pq_ss:        const u8[:],
    out:          u8[:],
) -> bool {
    guard classical_ss.len == 32 && pq_ss.len == 32 && out.len >= 64 else { return false; }

    var classical_acc: u8 = 0;
    for b in classical_ss { classical_acc |= b; }
    guard classical_acc != 0 else { return false; }

    var pq_acc: u8 = 0;
    for b in pq_ss { pq_acc |= b; }
    guard pq_acc != 0 else { return false; }

    core::ct_copy_bytes(out[0..32], classical_ss[0..32]);
    core::ct_copy_bytes(out[32..64], pq_ss[0..32]);
    return true;
}

fn verify_ek768_poly_modulus(ek: const u8[:]) -> bool {
    return bignum::mlkem_ek_ok(3, ek);
}

fn verify_ek1024_poly_modulus(ek: const u8[:]) -> bool {
    return bignum::mlkem_ek_ok(4, ek);
}

// Performs wire-level ML-KEM-768 decapsulation (FIPS 203 Section 7.3) via SorinS/goose-crypto.
fn mlkem768_decapsulate(
    ct:            const u8[:],
    sk:            const u8[:],
    shared_secret: u8[:],
) -> bool {
    defer core::secure_scrub_stack();
    guard shared_secret.len >= rfc::MLKEM768_SHARED_SECRET_LEN else { return false; }
    guard ct.len == rfc::MLKEM768_CIPHERTEXT_LEN else { return false; }
    guard sk.len == rfc::MLKEM768_SECRET_KEY_LEN else { return false; }
    var ss, ok = bignum::mlkem_decaps_dk(3, sk, ct);
    defer core::secure_zeroize_slice(ss[..]);
    guard ok && ss.len == 32 else { return false; }
    core::ct_copy_bytes(shared_secret[0..32], ss[0..32]);
    return true;
}

// FIPS 203 Section 7.1 Algorithm 16: ML-KEM-768 Key Generation via SorinS/goose-crypto.
fn mlkem768_keygen(d_seed: const u8[32]&, z_seed: const u8[32]&) -> u8[1184], u8[2400] {
    defer core::secure_scrub_stack();
    var seed64: u8[64] = [0; 64];
    defer core::secure_zeroize_64(seed64);
    core::ct_copy_bytes(seed64[0..32], d_seed[..]);
    core::ct_copy_bytes(seed64[32..64], z_seed[..]);
    var ek_vec, dk_vec = bignum::mlkem_keys_from_seed(3, seed64[..]);
    defer core::secure_zeroize_slice(dk_vec[..]);
    var ek: u8[1184] = [0; 1184];
    var dk: u8[2400] = [0; 2400];
    if ek_vec.len == 1184 && dk_vec.len == 2400 {
        core::ct_copy_bytes(ek[..], ek_vec[..]);
        core::ct_copy_bytes(dk[..], dk_vec[..]);
    }
    if !mlkem768_verify_pct(ek, dk) {
        core::secure_zeroize_slice(ek[..]);
        core::secure_zeroize_slice(dk[..]);
    }
    return ek, dk;
}

// FIPS 203 Pairwise Consistency Test (PCT).
fn mlkem768_verify_pct(ek: const u8[1184]&, dk: const u8[2400]&) -> bool {
    defer core::secure_scrub_stack();
    core::ct_declassify_slice(ek[..]);
    core::ct_declassify_slice(dk[1152..2368]);
    guard verify_ek768_poly_modulus(ek[..]) else { return false; }
    let h_ek = sha3_256(ek[..]);
    guard core::ct_eq_bytes(dk[2336..2368], h_ek[..]) else { return false; }

    var m_pct = sha3_256(h_ek[..]);
    defer core::secure_zeroize_32(m_pct);
    var ct, ss_enc, ok_enc = mlkem768_encapsulate(ek, m_pct);
    defer core::secure_zeroize_slice(ct[..]);
    defer core::secure_zeroize_32(ss_enc);
    guard ok_enc else { return false; }

    var ss_dec: u8[32] = [0; 32];
    defer core::secure_zeroize_32(ss_dec);
    guard mlkem768_decapsulate(ct[..], dk[..], ss_dec[..]) else { return false; }
    return core::ct_declassify_u8(core::ct_eq_bytes_bit(ss_enc[..], ss_dec[..])) != 0;
}

// Generates an ML-KEM-768 keypair and verifies Pairwise Consistency Test (PCT) before returning.
fn mlkem768_keygen_checked(d_seed: const u8[32]&, z_seed: const u8[32]&) -> u8[1184], u8[2400], bool {
    var ek, dk = mlkem768_keygen(d_seed, z_seed);
    if !mlkem768_verify_pct(ek, dk) {
        core::secure_zeroize_slice(ek[..]);
        core::secure_zeroize_slice(dk[..]);
        return ek, dk, false;
    }
    return ek, dk, true;
}

// FIPS 203 Section 7.2 Algorithm 17: ML-KEM-768 Encapsulation via SorinS/goose-crypto.
fn mlkem768_encapsulate(ek: const u8[1184]&, m_rand: const u8[32]&) -> u8[1088], u8[32], bool {
    defer core::secure_scrub_stack();
    var ct: u8[1088] = [0; 1088];
    var ss: u8[32]   = [0; 32];
    var ss_vec, ct_vec, ok = bignum::mlkem_encaps_with(3, ek[..], m_rand[..]);
    defer core::secure_zeroize_slice(ss_vec[..]);
    guard ok && ct_vec.len == 1088 && ss_vec.len == 32 else { return ct, ss, false; }
    core::ct_copy_bytes(ct[..], ct_vec[..]);
    core::ct_copy_bytes(ss[..], ss_vec[..]);
    return ct, ss, true;
}

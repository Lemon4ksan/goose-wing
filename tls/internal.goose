// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal leaf helpers and protocol constants for the `tls` package.
// ============================================================================
// TLS Internal Leaf Helpers (tls/internal.goose)
// ----------------------------------------------------------------------------
//   locks / time -> native_tls_state_lock / unlock / parse_2digit / epoch math
//   PKI / PEM    -> crl_find_serial_slot / pem_find_* / rsa and p256 checks
//   constants    -> ASN.1 mask LUT, revocation age limit, SHA-512 RSA OID
//
// Usage:
//   let val, ok = parse_2digit(buf, 0);
//   let idx, found = crl_find_serial_slot(serials, serial);
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;

namespace core = wing_core;
namespace rfc = wing_rfc;

// ---- ASN.1 DER Internal Helpers (X.690 §8 & §10) --------------------------

const ASN1_UNUSED_BITS_MASK_LUT: const u8[8] = [0x00, 0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3F, 0x7F];

// Maximum age (10 days) accepted for OCSP responses and CRLs that omit nextUpdate (RFC 6960 §4.2.2.1).
const MAX_REVOCATION_AGE_SECS: i64 = 864000;

// RFC 4055 Section 5: sha512WithRSAEncryption (1.2.840.113549.1.1.13)
const OID_SIG_SHA512_RSA: const u8[9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];

// RFC 5758 Section 3.2: ecdsa-with-SHA512 (1.2.840.10045.4.3.4)
const OID_SIG_ECDSA_SHA512: const u8[8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];

// RFC 6962 Section 3.3: OCSP response SCT list extension OID (1.3.6.1.4.1.11129.2.4.5)
const OID_CT_OCSP_SCTS: const u8[10] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x05];

// Parses a 2-digit decimal integer from a slice at the given offset.
//
// Example:
//   buf = "20261028", off = 2
//   returns: val = 26, ok = true
fn parse_2digit(buf: const u8[:], off: i64) -> i64, bool {
    guard off >= 0 && off <= buf.len else { return 0, false; }
    let tail = buf[off..];
    guard tail.len >= 2 else { return 0, false; }
    let val, ok = tail[..2].parse_u64_dec();
    return val as i64, ok;
}

// Validates time fields and leap-year days in month per RFC 5280 Section 4.1.2.5.
inline fn validate_time_fields(
    year:  i64,
    month: i64,
    day:   i64,
    hour:  i64,
    min:   i64,
    sec:   i64,
) -> bool {
    guard month >= 1 && month <= 12 else { return false; }
    let max_days = core::days_in_month(year, month);
    guard max_days > 0 && day >= 1 && day <= max_days else { return false; }
    return hour >= 0 && hour <= 23 && min >= 0 && min <= 59 && sec >= 0 && sec <= 59;
}

fn civil_to_epoch_seconds(
    year:  i64,
    month: i64,
    day:   i64,
    hour:  i64,
    min:   i64,
    sec:   i64,
) -> i64, bool {
    guard validate_time_fields(year, month, day, hour, min, sec) else { return 0, false; }
    let days = core::civil_to_days(year, month, day);
    let day_secs = goose_core::mul_sat_i64(days, 86400);
    let hour_secs = goose_core::mul_sat_i64(hour, 3600);
    let min_secs = goose_core::mul_sat_i64(min, 60);
    let hms = goose_core::add_sat_i64(goose_core::add_sat_i64(hour_secs, min_secs), sec);
    return goose_core::add_sat_i64(day_secs, hms), true;
}

// ---- SCT Internal Helpers (RFC 6962 §3.2) ----------------------------------

// Packs two big-endian 32-bit halves into an RFC 6962 §3.2 64-bit millisecond timestamp.
//
// Example:
//   ts_hi = 0x0000018E, ts_lo = 0x00000001
//   returns: 0x0000018E00000001
inline fn pack_sct_timestamp_ms(ts_hi: u32, ts_lo: u32) -> u64 {
    return ((ts_hi as u64) << 32) | ts_lo;
}

// ---- Record Layer Internal Constants (RFC 8446 §5) -------------------------

const MAX_EMPTY_RECORDS:          i32 = 32;    // BoringSSL kMaxEmptyRecords DoS defense
const MAX_EARLY_DATA_SKIPPED:     i64 = 16384; // BoringSSL kMaxEarlyDataSkipped
const TLS_MIN_AEAD_PAYLOAD_LEN:   i64 = 17;
const MAX_QUIC_CRYPTO_BUFFER_LEN: i64 = 16384; // 16KB max handshake flight per encryption level

inline fn is_aes_gcm_cipher_suite(cipher_suite: u16) -> bool {
    return cipher_suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 ||
           cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384;
}

// ---- Ticket Internal Helpers (RFC 8446 §4.6.1) -----------------------------

inline fn calc_ticket_lifetime_ms(lifetime: u32) -> i64 {
    let clamped = min(lifetime, rfc::MAX_TICKET_LIFETIME_SECS) as i64;
    return goose_core::mul_sat_i64(clamped, 1000);
}

inline fn is_stateless_ticket_within_lifetime(issued_ms: i64, now_ms: i64, lifetime: u32) -> bool {
    guard issued_ms >= 0 && now_ms >= issued_ms && lifetime > 0 && lifetime <= rfc::MAX_TICKET_LIFETIME_SECS else {
        return false;
    }
    let elapsed_ms = goose_core::sub_sat_i64(now_ms, issued_ms);
    let max_age_ms = calc_ticket_lifetime_ms(lifetime);
    return elapsed_ms <= max_age_ms;
}

// ---- ECH / PEM / CRL / OCSP Leaf Constants & Pure Helpers ------------------

const MAX_CRL_SERIALS:             i64 = 1024;
const MAX_CONSECUTIVE_KEY_UPDATES: u32 = 32;
const MAX_CHAIN_DEPTH:             i64 = 8;
// Minimum RSA public key modulus size in octets (256 bytes = 2048 bits).
const MIN_RSA_MODULUS_BYTES: i64 = 256;

// RSASSA-PSS hash algorithm identifiers (RFC 4055 Section 3.1).
const PSS_HASH_NONE:   u8 = 0;
const PSS_HASH_SHA256: u8 = 1;
const PSS_HASH_SHA384: u8 = 2;
const PSS_HASH_SHA512: u8 = 3;

inline fn pss_expected_salt_len(pss_hash_id: u8) -> i64 {
    if pss_hash_id == PSS_HASH_SHA256 { return 32; }
    if pss_hash_id == PSS_HASH_SHA384 { return 48; }
    if pss_hash_id == PSS_HASH_SHA512 { return 64; }
    return 0;
}

// Defense(rsa-min-bits): Moduli strictly longer than MIN_RSA_MODULUS_BYTES (256B = 2048 bits)
// always have >= 2049 bits even when n_be[0] is in 0x01..0x7F; omitting the length check rejects
// valid 2049/3071/4095-bit RSA keys.
inline fn is_valid_rsa_pubkey_min_bits(pubkey_der: const u8[:]) -> bool {
    let n_be, _, ok = core::parse_rsa_public_key_der(pubkey_der);
    guard ok && n_be.len >= MIN_RSA_MODULUS_BYTES else { return false; }
    return n_be.len > MIN_RSA_MODULUS_BYTES || (n_be[0] & 0x80) != 0;
}

const PEM_PRE_EB:           const u8[:] = "-----BEGIN ";
const PEM_POST_EB:          const u8[:] = "-----END ";
const PEM_DASHES:           const u8[:] = "-----";
const PEM_MAX_DER_LEN:      i64         = 4096;
const PEM_MAX_LABEL_LEN:    i64         = 64;
const PEM_MAX_BUNDLE_BYTES: i64         = 1048576; // 1 MiB cap for PEM trust-store bundles

const P256_ORDER_BYTES: const u8[32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

inline fn pem_is_ws(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\r' || b == '\n';
}

fn pem_skip_to_next_line(raw: const u8[:], pos: i64) -> i64, bool {
    guard pos >= 0 && pos <= raw.len else { return pos, false; }
    let after_ows = raw[pos..].trim_start_bytes(" \t");
    let after_eol = after_ows.trim_start_bytes("\r\n");
    guard after_eol.len < after_ows.len else { return goose_core::sub_sat_i64(raw.len, after_ows.len), false; }
    return goose_core::sub_sat_i64(raw.len, after_eol.len), true;
}

fn pem_skip_end_line(raw: const u8[:], pos: i64) -> i64, bool {
    guard pos >= 0 && pos <= raw.len else { return pos, false; }
    let after_ows = raw[pos..].trim_start_bytes(" \t");
    if after_ows.len == 0 { return raw.len, true; }
    let after_eol = after_ows.trim_start_bytes("\r\n");
    guard after_eol.len < after_ows.len else { return goose_core::sub_sat_i64(raw.len, after_ows.len), false; }
    return goose_core::sub_sat_i64(raw.len, after_eol.len), true;
}

inline fn pem_is_label_char(b: u8) -> bool {
    return b >= 0x21 && b <= 0x7E && b != '-';
}

// RFC 7468 Section 2: label = [ labelchar *( ["-" / " "] labelchar ) ].
inline fn pem_is_valid_label(label: const u8[:]) -> bool {
    guard label.len > 0 && label.len <= PEM_MAX_LABEL_LEN else { return false; }
    guard pem_is_label_char(label[0]) && label.trim_end_bytes(" -").len == label.len else { return false; }
    var prev_sep = false;
    for b in label {
        if b == ' ' || b == '-' {
            guard !prev_sep else { return false; }
            prev_sep = true;
            continue;
        }
        guard pem_is_label_char(b) else { return false; }
        prev_sep = false;
    }
    return true;
}

inline fn pem_is_line_start(raw: const u8[:], pos: i64) -> bool {
    guard pos > 0 && pos <= raw.len else { return pos == 0; }
    return raw[..pos].trim_end_bytes("\r\n").len < pos;
}

inline fn pem_find_begin_line(
    raw:            const u8[:],
    start_idx:      i64,
    out_label:      u8[..64]&,
    out_body_start: i64&,
) -> bool {
    let n = raw.len;
    guard start_idx >= 0 && start_idx < n else { return false; }
    var search_from = start_idx;
    while search_from < n {
        guard search_from >= 0 else { return false; }
        let _, after_pre, ok_pre = raw[search_from..].split_once(PEM_PRE_EB);
        guard ok_pre else { return false; }
        let begin_pos = n - after_pre.len - PEM_PRE_EB.len;
        if !pem_is_line_start(raw, begin_pos) {
            search_from = begin_pos + 1;
            continue;
        }
        let lbl, after_dash, ok_dash = after_pre.split_once(PEM_DASHES);
        guard ok_dash && pem_is_valid_label(lbl) && out_label.try_set(lbl) else { return false; }
        let next_p, ok_p = pem_skip_to_next_line(raw, n - after_dash.len);
        guard ok_p else { return false; }
        out_body_start = next_p;
        return true;
    }
    return false;
}

inline fn pem_find_end_line(
    raw:          const u8[:],
    body_start:   i64,
    label:        const u8[:],
    out_body_end: i64&,
    out_next_idx: i64&,
) -> bool {
    let n = raw.len;
    guard body_start >= 0 && body_start < n else { return false; }
    var search_from = body_start;
    while search_from < n {
        guard search_from >= 0 else { return false; }
        let _, after_post, ok_post = raw[search_from..].split_once(PEM_POST_EB);
        guard ok_post else { return false; }
        let end_pos = n - after_post.len - PEM_POST_EB.len;
        if !pem_is_line_start(raw, end_pos) {
            search_from = end_pos + 1;
            continue;
        }
        let after_lbl, ok_lbl = after_post.strip_prefix(label);
        let after_dash, ok_dash = after_lbl.strip_prefix(PEM_DASHES);
        guard ok_lbl && ok_dash else { return false; }
        let next_p, ok_p = pem_skip_end_line(raw, n - after_dash.len);
        guard ok_p else { return false; }
        out_body_end = end_pos;
        out_next_idx = next_p;
        return true;
    }
    return false;
}

inline fn pem_decode_body<B>(body: const u8[:], out_der: B&) -> bool {
    var b64_clean: u8[..12288] = [];
    defer core::secure_zeroize_slice(b64_clean[..]);
    for b in body {
        if pem_is_ws(b) { continue; }
        guard b64_clean.try_push(b) else { return false; }
    }
    guard b64_clean.len > 0 else { return false; }
    out_der.clear();
    guard core::base64_decode(b64_clean[..], out_der) && out_der.len > 0 else {
        out_der.clear();
        return false;
    }
    return true;
}

inline fn is_valid_p256_scalar(scalar: const u8[:]) -> bool {
    guard scalar.len == 32 else { return false; }
    var non_zero: u32 = 0;
    var decided:  u32 = 0;
    var is_less:  u32 = 0;
    for i in 32 {
        let s: u32 = scalar[i];
        let n: u32 = P256_ORDER_BYTES[i];
        non_zero |= s;
        let lt = core::ct_barrier_u32(goose_core::ct_lt_u32(s, n));
        let ne = core::ct_barrier_u32(goose_core::ct_eq_u32(s, n) ^ 1);
        is_less |= (decided ^ 1) & lt;
        decided |= ne;
    }
    let nz_bit = core::ct_barrier_u32(goose_core::ct_is_zero_u32(non_zero) ^ 1);
    return (core::ct_barrier_u32(nz_bit & is_less) & 1) == 1;
}

// Locates `serial` or its sorted insertion index in `serials` using O(log N) binary search.
fn crl_find_serial_slot(serials: const u64[:], serial: u64) -> i64, bool {
    var lo: i64 = 0;
    var hi: i64 = serials.len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        guard mid >= 0 && mid < serials.len else { break; }
        let mid_val = serials[mid];
        if mid_val == serial {
            return mid, true;
        }
        if mid_val < serial {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo, false;
}

const TLS_LOCK_CIPHER_SLOTS: i32 = 0;

const TLS_LOCK_ENTROPY_POOL: i32 = 1;

const TLS_LOCK_TICKET_CACHE: i32 = 2;

const TLS_LOCK_ENDPOINT_SLOTS: i32 = 3;

const TLS_LOCK_PKI_SLOTS: i32 = 4;

const SIG_SCHEME_RSA_PSS_RSAE_SHA512: u16 = 0x0806; // RFC 8446 Section 4.2.3

const SIG_SCHEME_ECDSA_SECP521R1_SHA512: u16 = 0x0603; // RFC 8446 Section 4.2.3

// Controls whether `encode_ch_key_share_entries` also emits a classical X25519 share
// alongside a hybrid X25519MLKEM768 key share in ClientHello.
// Only affects the default X25519/PQ branch; when `p256_pub` is 65 or 97 bytes, or when
// `allowed_groups` excludes X25519, this setting has no effect.
enum ChShareSelection {
    // Emit X25519 whenever permitted by `allowed_groups`, including alongside X25519MLKEM768.
    Standard,
    // Omit the separate X25519 share when a valid X25519MLKEM768 share is emitted.
    PqOnly,
}

// Controls whether `parse_encrypted_extensions_alpn` accepts the TLS 1.3 `early_data`
// extension (0x002A) inside EncryptedExtensions (RFC 8446 Section 4.2.10).
// Defaults to `Reject` so servers cannot send unsolicited early-data acceptance.
enum EeEarlyDataPolicy {
    // Reject `early_data` (0x002A) in EncryptedExtensions as an unsolicited extension.
    Reject,
    // Permit an empty `early_data` (0x002A) extension when the client offered 0-RTT.
    Allow,
}

extern fn native_tls_state_lock(lock_id: i32) = "wing_tls_state_lock";

extern fn native_tls_state_unlock(lock_id: i32) = "wing_tls_state_unlock";

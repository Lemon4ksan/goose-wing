// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic zero-allocation TLS 1.3 Record Layer and RFC 9001 QUIC Crypto adapter.
// Conforms to RFC 8446 Section 5, RFC 9001 Section 5.4, and BoringSSL/BearSSL safety models.
// ============================================================================
// TLS 1.3 Record Layer (tls/record.goose, RFC 8446 Section 5, RFC 9001)
// ----------------------------------------------------------------------------
//   header  -> parse_record_header / encode_ciphertext_header
//   AEAD    -> compute_record_nonce / record_seal_into / record_decrypt_into
//   control -> unpack_inner_plaintext / parse_alert_message / CCS check
//   QUIC    -> quic_crypto_stream_ingest / quic_extract_hp_sample
//
// Usage:
//   let ct, al, ok = parse_record_header(hdr_bytes);
//   let code = alert_to_u8(tls::Alert.DecodeError);
// ============================================================================
namespace wing_tls;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .internal;
import .record_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

// TLS 1.3 alert descriptions (RFC 8446 Section 6.2; `ech_required` per RFC 9849 Section 6.1.6).
// Enum discriminants are package-local indices 0..27, NOT RFC wire codes. Always convert via
// `alert_to_u8` / `u8_to_alert` (backed by `TLS_ALERT_WIRE_CODES`).
// Note: many parsers and validators reuse `Alert.CloseNotify` as the "no error / ok" sentinel.
enum Alert {
    // Wire 0 (`close_notify`): clean shutdown; also reused as the ok/no-error return sentinel.
    CloseNotify,
    // Wire 10 (`unexpected_message`): inappropriate message, content type, or empty HS/alert record.
    UnexpectedMessage,
    // Wire 20 (`bad_record_mac`): AEAD authentication failure or truncated/tampered record.
    BadRecordMac,
    // Wire 22 (`record_overflow`): record plaintext or ciphertext exceeded RFC 8446 length limits.
    RecordOverflow,
    // Wire 40 (`handshake_failure`): no mutually supported parameters (cipher suite, sig scheme, etc.).
    HandshakeFailure,
    // Wire 42 (`bad_certificate`): malformed, invalid, or policy-rejected certificate (e.g. CA as leaf).
    BadCertificate,
    // Wire 43 (`unsupported_certificate`): unsupported key type, EKU, KeyUsage, or RPK format.
    UnsupportedCertificate,
    // Wire 44 (`certificate_revoked`): certificate revoked by CRL or OCSP response.
    CertificateRevoked,
    // Wire 45 (`certificate_expired`): certificate outside validity window (past grace period).
    CertificateExpired,
    // Wire 46 (`certificate_unknown`): unspecified certificate validation failure.
    CertificateUnknown,
    // Wire 47 (`illegal_parameter`): field out of range or inconsistent with other handshake fields.
    IllegalParameter,
    // Wire 48 (`unknown_ca`): certificate chain did not anchor to a trusted root.
    UnknownCa,
    // Wire 49 (`access_denied`): valid certificate rejected by access-control policy.
    AccessDenied,
    // Wire 50 (`decode_error`): malformed wire encoding; also fallback value from `u8_to_alert`.
    DecodeError,
    // Wire 51 (`decrypt_error`): handshake cryptographic verification failed (CV or Finished).
    DecryptError,
    // Wire 70 (`protocol_version`): peer requested an unsupported TLS/record version.
    ProtocolVersion,
    // Wire 71 (`insufficient_security`): peer parameters do not meet minimum security requirements.
    InsufficientSecurity,
    // Wire 80 (`internal_error`): local failure unrelated to peer input; fallback in `alert_to_u8`.
    InternalError,
    // Wire 86 (`inappropriate_fallback`): unexpected downgrade attempt.
    InappropriateFallback,
    // Wire 90 (`user_canceled`): non-fatal cancellation warning allowed in TLS 1.3 (up to 4 in RX).
    UserCanceled,
    // Wire 109 (`missing_extension`): required extension absent (e.g. QUIC `0x0039`).
    MissingExtension,
    // Wire 110 (`unsupported_extension`): peer sent an unsolicited or disallowed extension.
    UnsupportedExtension,
    // Wire 112 (`unrecognized_name`): server did not recognize the requested SNI host name.
    UnrecognizedName,
    // Wire 113 (`bad_certificate_status_response`): invalid or missing required OCSP staple.
    BadCertificateStatusResponse,
    // Wire 115 (`unknown_psk_identity`): no matching PSK identity (when PSK required).
    UnknownPskIdentity,
    // Wire 116 (`certificate_required`): client omitted a required certificate.
    CertificateRequired,
    // Wire 120 (`no_application_protocol`): ALPN negotiation failed or required ALPN omitted.
    NoApplicationProtocol,
    // Wire 121 (`ech_required`): server requires ECH (RFC 9849 Section 6.1.6).
    EchRequired,
}

const TLS_ALERT_WIRE_CODES: u8[28] = [
    rfc::TLS_ALERT_CLOSE_NOTIFY,
    rfc::TLS_ALERT_UNEXPECTED_MESSAGE,
    rfc::TLS_ALERT_BAD_RECORD_MAC,
    rfc::TLS_ALERT_RECORD_OVERFLOW,
    rfc::TLS_ALERT_HANDSHAKE_FAILURE,
    rfc::TLS_ALERT_BAD_CERTIFICATE,
    rfc::TLS_ALERT_UNSUPPORTED_CERTIFICATE,
    rfc::TLS_ALERT_CERTIFICATE_REVOKED,
    rfc::TLS_ALERT_CERTIFICATE_EXPIRED,
    rfc::TLS_ALERT_CERTIFICATE_UNKNOWN,
    rfc::TLS_ALERT_ILLEGAL_PARAMETER,
    rfc::TLS_ALERT_UNKNOWN_CA,
    rfc::TLS_ALERT_ACCESS_DENIED,
    rfc::TLS_ALERT_DECODE_ERROR,
    rfc::TLS_ALERT_DECRYPT_ERROR,
    rfc::TLS_ALERT_PROTOCOL_VERSION,
    rfc::TLS_ALERT_INSUFFICIENT_SECURITY,
    rfc::TLS_ALERT_INTERNAL_ERROR,
    rfc::TLS_ALERT_INAPPROPRIATE_FALLBACK,
    rfc::TLS_ALERT_USER_CANCELED,
    rfc::TLS_ALERT_MISSING_EXTENSION,
    rfc::TLS_ALERT_UNSUPPORTED_EXTENSION,
    rfc::TLS_ALERT_UNRECOGNIZED_NAME,
    rfc::TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE,
    rfc::TLS_ALERT_UNKNOWN_PSK_IDENTITY,
    rfc::TLS_ALERT_CERTIFICATE_REQUIRED,
    rfc::TLS_ALERT_NO_APPLICATION_PROTOCOL,
    rfc::TLS_ALERT_ECH_REQUIRED,
];

// Maps an `Alert` enum value to its RFC 8446 Section 6.2 wire description byte.
// Falls back to `TLS_ALERT_INTERNAL_ERROR` (80) if no variant matches.
checkfree fn alert_to_u8(alert: Alert) -> u8 {
    var idx: u32 = 0;
    const for <N, V> in variants<Alert> {
        let v: Alert = default<V>();
        if alert == v { return TLS_ALERT_WIRE_CODES[idx as i64]; }
        idx += 1;
    }
    return rfc::TLS_ALERT_INTERNAL_ERROR;
}

// Maps an RFC 8446 Section 6.2 wire alert byte to an `Alert` value.
// Returns `(Alert.DecodeError, false)` for unrecognized codes (no `Unknown` variant exists).
checkfree fn u8_to_alert(code: u8) -> Alert, bool {
    var idx: u32 = 0;
    const for <N, V> in variants<Alert> {
        if code == TLS_ALERT_WIRE_CODES[idx as i64] { return default<V>(), true; }
        idx += 1;
    }
    return Alert.DecodeError, false;
}

// Parses and validates a 2-byte TLS alert message according to RFC 8446 Section 6 & 6.1.
// Returns (level, alert, is_fatal, ok).
// - Alert records MUST be exactly 2 bytes (level + description).
// - Alert level MUST be 1 (warning) or 2 (fatal).
// - In TLS 1.3, warning alerts other than close_notify (0) and user_canceled (90) MUST be treated as fatal.
//
// Example:
//   data = [0x02, 0x31] (fatal, decode_error)
//   returns: level = 2, alert = Alert.DecodeError, is_fatal = true, ok = true
checkfree fn parse_alert_message(data: const u8[:]) -> u8, Alert, bool, bool {
    guard data.len == 2 else {
        return 0, Alert.DecodeError, true, false;
    }
    let level = data[0];
    let desc = data[1];

    guard level == 1 || level == 2 else {
        return level, Alert.IllegalParameter, true, false;
    }

    let alert, alert_ok = u8_to_alert(desc);
    guard alert_ok else {
        return level, Alert.IllegalParameter, true, false;
    }

    var is_fatal = true;
    if level == 1 {
        if desc == rfc::TLS_ALERT_CLOSE_NOTIFY || desc == rfc::TLS_ALERT_USER_CANCELED {
            is_fatal = false;
        }
    }
    return level, alert, is_fatal, true;
}

// Reads a single unsigned byte from `raw` at `cursor` and advances `cursor` by 1.
//
// Example:
//   raw = [0x17, 0x03], cursor = 0
//   returns: out = 0x17, ok = true, cursor = 1
checkfree inline fn slice_get_u8(raw: const u8[:], cursor: i64&, out: u8&) -> bool {
    let pos = cursor;
    guard pos >= 0 && pos < raw.len else {
        return false;
    }
    out = raw[pos];
    cursor = pos + 1;
    return true;
}

// Reads a single unsigned byte directly from `raw` at `cursor` (Rule 9 value return).
//
// Example:
//   raw = [0x17, 0x03], cursor = 0
//   returns: val = 0x17, ok = true, cursor = 1
checkfree fn slice_read_u8(raw: const u8[:], cursor: i64&) -> u8, bool {
    let pos = cursor;
    guard pos >= 0 && pos < raw.len else {
        return 0, false;
    }
    let val = raw[pos];
    cursor = pos + 1;
    return val, true;
}

// Reads a big-endian 16-bit unsigned integer from `raw` at `cursor` and advances `cursor` by 2.
//
// Example:
//   raw = [0x03, 0x03], cursor = 0
//   returns: out = 0x0303, ok = true, cursor = 2
checkfree inline fn slice_get_u16(raw: const u8[:], cursor: i64&, out: u16&) -> bool {
    let pos = cursor;
    guard pos >= 0 && pos <= raw.len else { return false; }
    let tail = raw[pos..];
    guard tail.len >= 2 else { return false; }
    out = tls_internal::tls_be_u16_head(tail);
    cursor = pos + 2;
    return true;
}

// Reads a big-endian 16-bit integer directly from `raw` at `cursor` (Rule 9 value return).
//
// Example:
//   raw = [0x03, 0x03], cursor = 0
//   returns: val = 0x0303, ok = true, cursor = 2
checkfree fn slice_read_u16(raw: const u8[:], cursor: i64&) -> u16, bool {
    let pos = cursor;
    guard pos >= 0 && pos <= raw.len else { return 0, false; }
    let tail = raw[pos..];
    guard tail.len >= 2 else { return 0, false; }
    let val = tls_internal::tls_be_u16_head(tail);
    cursor = pos + 2;
    return val, true;
}

// Reads a big-endian 24-bit unsigned integer from `raw` at `cursor` and advances `cursor` by 3.
//
// Example:
//   raw = [0x00, 0x01, 0x02], cursor = 0
//   returns: out = 0x000102, ok = true, cursor = 3
checkfree inline fn slice_get_u24(raw: const u8[:], cursor: i64&, out: u32&) -> bool {
    let pos = cursor;
    guard pos >= 0 && pos <= raw.len else { return false; }
    let tail = raw[pos..];
    guard tail.len >= 3 else { return false; }
    out = tls_internal::tls_be_u24_head(tail);
    cursor = pos + 3;
    return true;
}

// Reads a big-endian 24-bit integer directly from `raw` at `cursor` (Rule 9 value return).
//
// Example:
//   raw = [0x00, 0x01, 0x02], cursor = 0
//   returns: val = 0x000102, ok = true, cursor = 3
checkfree fn slice_read_u24(raw: const u8[:], cursor: i64&) -> u32, bool {
    let pos = cursor;
    guard pos >= 0 && pos <= raw.len else { return 0, false; }
    let tail = raw[pos..];
    guard tail.len >= 3 else { return 0, false; }
    let val = tls_internal::tls_be_u24_head(tail);
    cursor = pos + 3;
    return val, true;
}

// Reads a big-endian 32-bit unsigned integer from `raw` at `cursor` and advances `cursor` by 4.
//
// Example:
//   raw = [0x01, 0x02, 0x03, 0x04], cursor = 0
//   returns: out = 0x01020304, ok = true, cursor = 4
checkfree inline fn slice_get_u32(raw: const u8[:], cursor: i64&, out: u32&) -> bool {
    let pos = cursor;
    guard pos >= 0 && pos <= raw.len else { return false; }
    let tail = raw[pos..];
    guard tail.len >= 4 else { return false; }
    out = tls_internal::tls_be_u32_head(tail);
    cursor = pos + 4;
    return true;
}

// Reads a big-endian 32-bit integer directly from `raw` at `cursor` (Rule 9 value return).
//
// Example:
//   raw = [0x01, 0x02, 0x03, 0x04], cursor = 0
//   returns: val = 0x01020304, ok = true, cursor = 4
checkfree fn slice_read_u32(raw: const u8[:], cursor: i64&) -> u32, bool {
    let pos = cursor;
    guard pos >= 0 && pos <= raw.len else { return 0, false; }
    let tail = raw[pos..];
    guard tail.len >= 4 else { return 0, false; }
    let val = tls_internal::tls_be_u32_head(tail);
    cursor = pos + 4;
    return val, true;
}

// Extracts a zero-copy slice of `count` bytes from `raw` at `cursor` and advances `cursor` by `count`.
//
// Example:
//   raw = "hello", cursor = 1, count = 3
//   returns: sub = "ell", ok = true, cursor = 4
checkfree fn slice_get_bytes(raw: const u8[:], cursor: i64&, count: i64) -> const u8[:], bool {
    let pos = cursor;
    guard count >= 0 && pos >= 0 && pos <= raw.len else {
        return raw[..0], false;
    }
    let tail = raw[pos..];
    guard count <= tail.len else {
        return raw[..0], false;
    }
    let sub = tail[..count];
    cursor = pos + count;
    return sub, true;
}

// Extracts a 1-byte length-prefixed slice from `raw` at `cursor`.
// Leaves `cursor` unchanged on error.
//
// Example:
//   raw = [0x02, 0xAA, 0xBB], cursor = 0
//   returns: sub = [0xAA, 0xBB], ok = true, cursor = 3
checkfree fn slice_get_u8_length_prefixed(raw: const u8[:], cursor: i64&) -> const u8[:], bool {
    let saved = cursor;
    var length: u8 = 0;
    guard slice_get_u8(raw, cursor, length) else {
        return raw[..0], false;
    }
    let sub, ok = slice_get_bytes(raw, cursor, length);
    guard ok else {
        cursor = saved;
        return raw[..0], false;
    }
    return sub, true;
}

// Extracts a big-endian 2-byte length-prefixed slice from `raw` at `cursor`.
// Leaves `cursor` unchanged on error.
//
// Example:
//   raw = [0x00, 0x02, 0xAA, 0xBB], cursor = 0
//   returns: sub = [0xAA, 0xBB], ok = true, cursor = 4
checkfree fn slice_get_u16_length_prefixed(raw: const u8[:], cursor: i64&) -> const u8[:], bool {
    let saved = cursor;
    var length: u16 = 0;
    guard slice_get_u16(raw, cursor, length) else {
        return raw[..0], false;
    }
    let sub, ok = slice_get_bytes(raw, cursor, length);
    guard ok else {
        cursor = saved;
        return raw[..0], false;
    }
    return sub, true;
}

// Extracts a big-endian 3-byte length-prefixed slice from `raw` at `cursor`.
// Leaves `cursor` unchanged on error.
//
// Example:
//   raw = [0x00, 0x00, 0x02, 0xAA, 0xBB], cursor = 0
//   returns: sub = [0xAA, 0xBB], ok = true, cursor = 5
checkfree fn slice_get_u24_length_prefixed(raw: const u8[:], cursor: i64&) -> const u8[:], bool {
    let saved = cursor;
    var length: u32 = 0;
    guard slice_get_u24(raw, cursor, length) else {
        return raw[..0], false;
    }
    let sub, ok = slice_get_bytes(raw, cursor, length);
    guard ok else {
        cursor = saved;
        return raw[..0], false;
    }
    return sub, true;
}

// RFC 8446 §5.1 / BoringSSL single-MSS TCP Slow Start record size (1460 - 60 - 22).
const SINGLE_MSS_PLAINTEXT_LEN: i64 = 1378;

// 64 KB Slow Start threshold before scaling to 16 KB records.
const DYNAMIC_RESIZE_THRESHOLD_BYTES: u64 = 65536;

// RFC 8446 Section 5.5: Limits on Key Usage - AEAD confidentiality record ceilings.
const TLS_AES_GCM_KEY_UPDATE_LIMIT: u64 = 16777216;     // 2^24 records (below 2^24.5 AES-GCM bound)

const TLS_AES_GCM_HARD_RECORD_LIMIT: u64 = 23500000;    // Hard fail-closed ceiling below 2^24.5

const TLS_CHACHA20_KEY_UPDATE_LIMIT: u64 = 1073741824; // 2^30 records for ChaCha20-Poly1305

const TLS_CHACHA20_HARD_RECORD_LIMIT: u64 = 2147483648; // 2^31 hard fail-closed ceiling

// RFC 8446 Section 5.5: Limits on Key Usage - Reports whether the record sequence number
// has reached the threshold requiring an automatic KeyUpdate before further encryption.
checkfree inline fn aead_needs_key_update(cipher_suite: u16, seq_num: u64) -> bool {
    let limit = if cipher_suite == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 {
        TLS_CHACHA20_KEY_UPDATE_LIMIT
    } else {
        TLS_AES_GCM_KEY_UPDATE_LIMIT
    };
    return seq_num >= limit;
}

// RFC 8446 Section 5.5: Limits on Key Usage - Reports whether the record sequence number
// has reached or exceeded the fail-closed ceiling where further AEAD usage is forbidden.
checkfree inline fn aead_exceeds_hard_limit(cipher_suite: u16, seq_num: u64) -> bool {
    let limit = if cipher_suite == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 {
        TLS_CHACHA20_HARD_RECORD_LIMIT
    } else {
        TLS_AES_GCM_HARD_RECORD_LIMIT
    };
    return seq_num >= limit;
}

// Computes 96-bit (12-byte) per-record nonce: N = iv ^ (0^32 || be64(seq_num))
// Rejects 2^64 - 1 to prevent counter wraparound and nonce reuse (RFC 8446 Section 5.3).
checkfree fn compute_record_nonce(iv: const u8[12]&, seq_num: u64) -> u8[12], bool {
    var nonce: u8[12] = [0; 12];
    if seq_num == 0xFFFFFFFFFFFFFFFF {
        return nonce, false;
    }
    for i in 12 { nonce[i] = iv[i]; }
    nonce[4] ^= ((seq_num >> 56) & 0xFF) as u8;
    nonce[5] ^= ((seq_num >> 48) & 0xFF) as u8;
    nonce[6] ^= ((seq_num >> 40) & 0xFF) as u8;
    nonce[7] ^= ((seq_num >> 32) & 0xFF) as u8;
    nonce[8] ^= ((seq_num >> 24) & 0xFF) as u8;
    nonce[9] ^= ((seq_num >> 16) & 0xFF) as u8;
    nonce[10] ^= ((seq_num >> 8) & 0xFF) as u8;
    nonce[11] ^= (seq_num & 0xFF) as u8;
    return nonce, true;
}

// Validates and increments 64-bit record sequence number; rejects 2^64 - 1 (RFC 8446 Section 5.3).
checkfree inline fn increment_record_seq_num(seq_num: u64&) -> bool {
    if seq_num >= 0xFFFFFFFFFFFFFFFF {
        return false;
    }
    seq_num++;
    return true;
}

// Unpacks TLSInnerPlaintext: strips trailing 0x00 padding bytes and extracts true ContentType (RFC 8446 §5.4).
// Scans backwards from the end of authenticated plaintext and enforces valid inner ContentType (0x15..0x17),
// max plaintext length (16384 bytes), and non-empty non-application_data records.
//
// Example:
//   decrypted = ['o', 'k', 0x17, 0x00, 0x00]
//   returns: plain = "ok", content_type = 0x17, alert = Alert.CloseNotify
// Defense(tls13-empty-inner): Rejects all-zero padding and empty Handshake inner plaintexts with
// UnexpectedMessage while permitting empty AppData (RFC 8446 Section 5.4).
checkfree fn unpack_inner_plaintext(decrypted: const u8[:]) -> const u8[:], u8, Alert {
    guard decrypted.len > 0 else {
        return decrypted[..0], 0, Alert.UnexpectedMessage;
    }
    guard decrypted.len <= rfc::TLS_MAX_INNER_PLAINTEXT_LEN else {
        return decrypted[..0], 0, Alert.RecordOverflow;
    }

    var idx = decrypted.len;
    while idx > 0 {
        idx -= 1;
        let content_type = decrypted[idx];
        if content_type != 0x00 {
            let plain = decrypted[..idx];
            guard content_type >= rfc::TLS_CONTENT_ALERT &&
                content_type <= rfc::TLS_CONTENT_APPLICATION_DATA else {
                return decrypted[..0], 0, Alert.UnexpectedMessage;
            }
            guard plain.len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else {
                return decrypted[..0], 0, Alert.RecordOverflow;
            }
            guard plain.len > 0 || content_type == rfc::TLS_CONTENT_APPLICATION_DATA else {
                return decrypted[..0], 0, Alert.UnexpectedMessage;
            }
            return plain, content_type, Alert.CloseNotify;
        }
    }
    return decrypted[..0], 0, Alert.UnexpectedMessage;
}

// Compares two 16-byte authentication tags in constant time (RFC 8446 §5.2).
checkfree inline fn ct_compare_tag16(a: const u8[16]&, b: const u8[16]&) -> bool {
    var diff: u8 = 0;
    for i in 16 {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

// Non-inline 32B stack-bounce copy so GCC `-O2` SROA lowers slice copies to SSE2 16B `movdqu`.
checkfree fn record_copy_span(dst: u8[:], src: const u8[:]) {
    let n = src.len;
    guard n > 0 && n <= dst.len else { return; }
    var blk: u8[32] = [0; 32];
    var pos: i64    = 0;
    while pos >= 0 && pos <= n - 32 {
        blk[..].copy_from(src[pos..pos + 32]);
        dst[pos..pos + 32].copy_from(blk[..]);
        pos += 32;
    }
    if pos >= 0 && pos < n {
        let d = dst[pos..n];
        let s = src[pos..n];
        guard d.len == s.len else { return; }
        d.copy_from(s);
    }
}

fn record_prepare_seal(
    iv:             const u8[12]&,
    seq_num:        u64,
    inner_type:     u8,
    plaintext:      const u8[:],
    out_ciphertext: u8[:],
) -> u8[12], i64, i64, Alert, bool {
    var zero_nonce: u8[12] = [0; 12];
    let plen = plaintext.len;
    guard plen >= 0 && plen <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else {
        return zero_nonce, 0, 0, Alert.RecordOverflow, false;
    }
    guard inner_type >= rfc::TLS_CONTENT_ALERT && inner_type <= rfc::TLS_CONTENT_APPLICATION_DATA else {
        return zero_nonce, 0, 0, Alert.UnexpectedMessage, false;
    }
    // RFC 8446 Section 5.4: Record Padding - zero-length handshake and alert records MUST NOT be sent.
    guard plen > 0 || inner_type == rfc::TLS_CONTENT_APPLICATION_DATA else {
        return zero_nonce, 0, 0, Alert.UnexpectedMessage, false;
    }
    let inner_len = plen + 1;
    let ct_body_len = inner_len + rfc::TLS_AEAD_TAG_LEN;
    let total_len = 5 + ct_body_len;
    guard out_ciphertext.len >= total_len else {
        return zero_nonce, 0, 0, Alert.RecordOverflow, false;
    }
    let nonce, ok_nonce = compute_record_nonce(iv, seq_num);
    guard ok_nonce else { return zero_nonce, 0, 0, Alert.UnexpectedMessage, false; }

    let ct_len_u16 = (ct_body_len & 0xFFFF) as u16;
    guard ct_len_u16 >= 17 && ct_len_u16 <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        return zero_nonce, 0, 0, Alert.InternalError, false;
    }
    let plain_end = 5 + plen;
    let inner_end = 5 + inner_len;
    out_ciphertext[0] = rfc::TLS_CONTENT_APPLICATION_DATA;
    out_ciphertext[1] = (rfc::TLS_LEGACY_VERSION_1_2 >> 8) as u8;
    out_ciphertext[2] = (rfc::TLS_LEGACY_VERSION_1_2 & 0xFF) as u8;
    out_ciphertext[3] = (ct_len_u16 >> 8) as u8;
    out_ciphertext[4] = (ct_len_u16 & 0xFF) as u8;
    if plen >= 32 {
        record_copy_span(out_ciphertext[5..plain_end], plaintext);
    } else if plen > 0 {
        out_ciphertext[5..plain_end].copy_from(plaintext);
    }
    out_ciphertext[plain_end] = inner_type;
    return nonce, inner_end, total_len, Alert.CloseNotify, true;
}

fn record_finish_seal(
    out_ciphertext: u8[:],
    inner_end:      i64,
    total_len:      i64,
    tag:            const u8[16]&,
    ok_seal:        bool,
) -> i64, Alert, bool {
    guard inner_end >= 5 && inner_end <= total_len && total_len <= out_ciphertext.len else {
        return 0, Alert.InternalError, false;
    }
    guard ok_seal else {
        core::secure_zeroize_slice(out_ciphertext[..total_len]);
        return 0, Alert.InternalError, false;
    }
    guard total_len - inner_end == 16 else { return 0, Alert.InternalError, false; }
    out_ciphertext[inner_end..total_len].copy_from(tag[..]);
    return total_len, Alert.CloseNotify, true;
}

fn record_prepare_decrypt(
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: const u8[:],
    out_plaintext:  u8[:],
) -> u8[12], u8[16], i64, Alert, bool {
    var zero_nonce: u8[12] = [0; 12];
    var tag:        u8[16] = [0; 16];
    guard record_header.len == 5 else { return zero_nonce, tag, 0, Alert.DecodeError, false; }
    guard record_payload.len <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        return zero_nonce, tag, 0, Alert.RecordOverflow, false;
    }
    guard record_payload.len >= rfc::TLS_AEAD_TAG_LEN + 1 else {
        return zero_nonce, tag, 0, Alert.DecodeError, false;
    }
    let ct_len = record_payload.len - rfc::TLS_AEAD_TAG_LEN;
    guard ct_len <= rfc::TLS_MAX_INNER_PLAINTEXT_LEN && out_plaintext.len >= ct_len else {
        return zero_nonce, tag, 0, Alert.RecordOverflow, false;
    }
    let nonce, ok_nonce = compute_record_nonce(iv, seq_num);
    guard ok_nonce else { return zero_nonce, tag, 0, Alert.UnexpectedMessage, false; }
    let tag_slice = record_payload[ct_len..];
    guard tag_slice.len == 16 else { return zero_nonce, tag, 0, Alert.DecodeError, false; }
    tag[..].copy_from(tag_slice);
    return nonce, tag, ct_len, Alert.CloseNotify, true;
}

fn record_finish_decrypt(
    out_plaintext: u8[:],
    ct_len:        i64,
    dec_len:       i64,
    ok_open:       bool,
) -> i64, u8, Alert, bool {
    guard ct_len > 0 && ct_len <= out_plaintext.len else { return 0, 0, Alert.InternalError, false; }
    guard ok_open && dec_len == ct_len else {
        core::secure_zeroize_slice(out_plaintext[..ct_len]);
        return 0, 0, Alert.BadRecordMac, false;
    }
    let plain, inner_type, alert = unpack_inner_plaintext(out_plaintext[..ct_len]);
    guard alert == Alert.CloseNotify else {
        core::secure_zeroize_slice(out_plaintext[..ct_len]);
        return 0, 0, alert, false;
    }
    let plain_len = plain.len;
    if plain_len < ct_len {
        core::secure_zeroize_slice(out_plaintext[plain_len..ct_len]);
    }
    return plain_len, inner_type, Alert.CloseNotify, true;
}

// RFC 8446 Section 5.2: Record Payload Protection - Seals plaintext and inner ContentType into a TLSCiphertext record.
// Writes 5-byte header + encrypted (plaintext || inner_type) + 16-byte AES-128-GCM tag into `out_ciphertext`.
//
// Example:
//   key = [0; 16], iv = [0; 12], seq_num = 0, inner_type = 0x17, plaintext = "ping"
//   returns: total_len = 26, alert = Alert.CloseNotify, ok = true
fn record_seal_aes128_gcm_into(
    key:            const u8[16]&,
    iv:             const u8[12]&,
    seq_num:        u64,
    inner_type:     u8,
    plaintext:      const u8[:],
    out_ciphertext: u8[:],
) -> i64, Alert, bool {
    let nonce, inner_end, total_len, alert, ok = record_prepare_seal(
        iv, seq_num, inner_type, plaintext, out_ciphertext,
    );
    guard ok && inner_end >= 5 && inner_end <= total_len && total_len <= out_ciphertext.len else {
        return 0, alert, false;
    }
    let tag, ok_seal = core::aes128_gcm_seal_inplace(key, nonce, out_ciphertext[5..inner_end], out_ciphertext[..5]);
    return record_finish_seal(out_ciphertext, inner_end, total_len, tag, ok_seal);
}

// Decrypts and authenticates a TLS 1.3 record payload into a caller-provided bounded
// buffer `out_plaintext` with zero dynamic heap allocation (RFC 8446 §5.2).
//
// Example:
//   record_header = [0x17, 0x03, 0x03, 0x00, 0x15], record_payload = <21 bytes>
//   returns: plain_len = 4, inner_type = 0x17, alert = Alert.CloseNotify, ok = true
fn record_decrypt_aes128_gcm_into(
    key:            const u8[16]&,
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: const u8[:],
    out_plaintext:  u8[:],
) -> i64, u8, Alert, bool {
    let nonce, tag, ct_len, alert, ok = record_prepare_decrypt(
        iv, seq_num, record_header, record_payload, out_plaintext,
    );
    guard ok && ct_len > 0 && ct_len <= record_payload.len && ct_len <= out_plaintext.len else {
        return 0, 0, alert, false;
    }
    let dec_len, ok_open = core::aes128_gcm_open_into(
        key, nonce, record_payload[..ct_len], record_header, tag, out_plaintext[..ct_len],
    );
    return record_finish_decrypt(out_plaintext, ct_len, dec_len, ok_open);
}

// Decrypts and authenticates a TLS 1.3 record payload with AES-128-GCM (RFC 8446 §5.2).
// Clears `out_plaintext` on every error path to guarantee zero partial leakage.
fn record_decrypt_aes128_gcm(
    key:            const u8[16]&,
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: const u8[:],
    out_plaintext:  u8[>..]&,
) -> u8, Alert {
    var temp_dec: u8[16624] = [0; 16624];
    let plain_len, inner_type, alert, ok = record_decrypt_aes128_gcm_into(
        key, iv, seq_num, record_header, record_payload, temp_dec[..],
    );
    guard ok && plain_len >= 0 && plain_len <= temp_dec.len else {
        out_plaintext.clear();
        return 0, alert;
    }
    out_plaintext.clear();
    out_plaintext.append(temp_dec[..plain_len]);
    core::secure_zeroize_slice(temp_dec[..plain_len]);
    return inner_type, Alert.CloseNotify;
}

fn record_seal_aes256_gcm_into(
    key:            const u8[32]&,
    iv:             const u8[12]&,
    seq_num:        u64,
    inner_type:     u8,
    plaintext:      const u8[:],
    out_ciphertext: u8[:],
) -> i64, Alert, bool {
    let nonce, inner_end, total_len, alert, ok = record_prepare_seal(
        iv, seq_num, inner_type, plaintext, out_ciphertext,
    );
    guard ok && inner_end >= 5 && inner_end <= total_len && total_len <= out_ciphertext.len else {
        return 0, alert, false;
    }
    let tag, ok_seal = core::aes256_gcm_seal_inplace(key, nonce, out_ciphertext[5..inner_end], out_ciphertext[..5]);
    return record_finish_seal(out_ciphertext, inner_end, total_len, tag, ok_seal);
}

fn record_seal_chacha20_poly1305_into(
    key:            const u8[32]&,
    iv:             const u8[12]&,
    seq_num:        u64,
    inner_type:     u8,
    plaintext:      const u8[:],
    out_ciphertext: u8[:],
) -> i64, Alert, bool {
    let nonce, inner_end, total_len, alert, ok = record_prepare_seal(
        iv, seq_num, inner_type, plaintext, out_ciphertext,
    );
    guard ok && inner_end >= 5 && inner_end <= total_len && total_len <= out_ciphertext.len else {
        return 0, alert, false;
    }
    let tag, ok_seal = core::chacha20_poly1305_seal_inplace(
        key, nonce, out_ciphertext[5..inner_end], out_ciphertext[..5],
    );
    return record_finish_seal(out_ciphertext, inner_end, total_len, tag, ok_seal);
}

fn record_decrypt_aes256_gcm_into(
    key:            const u8[32]&,
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: const u8[:],
    out_plaintext:  u8[:],
) -> i64, u8, Alert, bool {
    let nonce, tag, ct_len, alert, ok = record_prepare_decrypt(
        iv, seq_num, record_header, record_payload, out_plaintext,
    );
    guard ok && ct_len > 0 && ct_len <= record_payload.len && ct_len <= out_plaintext.len else {
        return 0, 0, alert, false;
    }
    let dec_len, ok_open = core::aes256_gcm_open_into(
        key, nonce, record_payload[..ct_len], record_header, tag, out_plaintext[..ct_len],
    );
    return record_finish_decrypt(out_plaintext, ct_len, dec_len, ok_open);
}

fn record_decrypt_chacha20_poly1305_into(
    key:            const u8[32]&,
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: const u8[:],
    out_plaintext:  u8[:],
) -> i64, u8, Alert, bool {
    let nonce, tag, ct_len, alert, ok = record_prepare_decrypt(
        iv, seq_num, record_header, record_payload, out_plaintext,
    );
    guard ok && ct_len > 0 && ct_len <= record_payload.len && ct_len <= out_plaintext.len else {
        return 0, 0, alert, false;
    }
    let dec_len, ok_open = core::chacha20_poly1305_open_into(
        key, nonce, record_payload[..ct_len], record_header, tag, out_plaintext[..ct_len],
    );
    return record_finish_decrypt(out_plaintext, ct_len, dec_len, ok_open);
}

fn record_seal_into(
    cipher_suite:   u16,
    key:            const u8[:],
    iv:             const u8[12]&,
    seq_num:        u64,
    inner_type:     u8,
    plaintext:      const u8[:],
    out_ciphertext: u8[:],
) -> i64, Alert, bool {
    if cipher_suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 {
        guard key.len == 16 else { return 0, Alert.InternalError, false; }
        var key16: u8[16] = [0; 16];
        defer core::secure_zeroize_16(key16);
        for i in 16 { key16[i] = key[i]; }
        return record_seal_aes128_gcm_into(key16, iv, seq_num, inner_type, plaintext, out_ciphertext);
    }
    if cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        guard key.len == 32 else { return 0, Alert.InternalError, false; }
        var key32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(key32);
        for i in 32 { key32[i] = key[i]; }
        return record_seal_aes256_gcm_into(key32, iv, seq_num, inner_type, plaintext, out_ciphertext);
    }
    if cipher_suite == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 {
        guard key.len == 32 else { return 0, Alert.InternalError, false; }
        var key32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(key32);
        for i in 32 { key32[i] = key[i]; }
        return record_seal_chacha20_poly1305_into(
            key32, iv, seq_num, inner_type, plaintext, out_ciphertext,
        );
    }
    return 0, Alert.InternalError, false;
}

fn record_decrypt_into(
    cipher_suite:   u16,
    key:            const u8[:],
    iv:             const u8[12]&,
    seq_num:        u64,
    record_header:  const u8[:],
    record_payload: const u8[:],
    out_plaintext:  u8[:],
) -> i64, u8, Alert, bool {
    if cipher_suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 {
        guard key.len == 16 else { return 0, 0, Alert.InternalError, false; }
        var key16: u8[16] = [0; 16];
        defer core::secure_zeroize_16(key16);
        for i in 16 { key16[i] = key[i]; }
        return record_decrypt_aes128_gcm_into(
            key16, iv, seq_num, record_header, record_payload, out_plaintext,
        );
    }
    if cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        guard key.len == 32 else { return 0, 0, Alert.InternalError, false; }
        var key32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(key32);
        for i in 32 { key32[i] = key[i]; }
        return record_decrypt_aes256_gcm_into(
            key32, iv, seq_num, record_header, record_payload, out_plaintext,
        );
    }
    if cipher_suite == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 {
        guard key.len == 32 else { return 0, 0, Alert.InternalError, false; }
        var key32: u8[32] = [0; 32];
        defer core::secure_zeroize_32(key32);
        for i in 32 { key32[i] = key[i]; }
        return record_decrypt_chacha20_poly1305_into(
            key32,
            iv,
            seq_num,
            record_header,
            record_payload,
            out_plaintext,
        );
    }
    return 0, 0, Alert.InternalError, false;
}

// DoS filter tracking consecutive empty records, early data skipped volume, and CCS records.
struct RecordFilterState {
    empty_records_count:      i32 = 0,
    early_data_skipped_bytes: i64 = 0,
    ccs_count:                i32 = 0,
}

checkfree fn check_record_payload_length(state: RecordFilterState&, payload_len: i64, is_early_data: bool) -> Alert {
    guard payload_len >= 0 && payload_len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else {
        return Alert.RecordOverflow;
    }

    if payload_len == 0 {
        state.empty_records_count++;
        guard state.empty_records_count <= tls_internal::MAX_EMPTY_RECORDS else {
            return Alert.UnexpectedMessage;
        }
    } else {
        state.empty_records_count = 0;
    }

    if is_early_data {
        guard state.early_data_skipped_bytes >= 0 &&
            state.early_data_skipped_bytes <= tls_internal::MAX_EARLY_DATA_SKIPPED else {
            return Alert.UnexpectedMessage;
        }
        guard payload_len <= tls_internal::MAX_EARLY_DATA_SKIPPED - state.early_data_skipped_bytes else {
            return Alert.UnexpectedMessage;
        }
        state.early_data_skipped_bytes += payload_len;
    }
    return Alert.CloseNotify;
}

// Encodes the 5-byte TLSCiphertext record header (RFC 8446 §5.2).
// In TLS 1.3, TLSCiphertext outer content type MUST be application_data (0x17).
// Length MUST be at least 17 bytes (1 byte inner content type + 16 bytes AEAD tag)
// and at most rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN (16640 bytes).
inline fn encode_ciphertext_header<B>(out: B&, content_type: u8, ciphertext_len: u16) -> bool {
    guard ciphertext_len >= 17 && (ciphertext_len as i64) <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        return false;
    }
    guard content_type == rfc::TLS_CONTENT_APPLICATION_DATA else {
        return false;
    }
    guard goose_core::add_sat_i64(out.len, 5) <= out.cap else {
        return false;
    }
    out.push(content_type);
    out.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
    out.append_u16_be(ciphertext_len);
    return true;
}

// Parses 5-byte record header and validates RFC 8446 length bounds and legacy version.
//
// Example:
//   hdr_bytes = [0x17, 0x03, 0x03, 0x00, 0x10]
//   returns: content_type = 23, version = 0x0303, length = 16, alert = Alert.CloseNotify, ok = true
checkfree fn parse_record_header(hdr_bytes: const u8[:]) -> u8, u16, u16, Alert, bool {
    var idx: i64 = 0;
    return parse_record_header_at(hdr_bytes, idx);
}

// Parses a 5-byte TLS record header from `raw` at `idx` and advances `idx` by 5 on success.
// Leaves `idx` unchanged on error.
//
// Example:
//   raw = [0x17, 0x03, 0x03, 0x00, 0x10], idx = 0
//   returns: content_type = 23, version = 0x0303, length = 16, alert = Alert.CloseNotify, ok = true, idx = 5
checkfree fn parse_record_header_at(
    raw: const u8[:],
    idx: i64&,
) -> u8, u16, u16, Alert, bool {
    let saved = idx;
    var committed = false;
    defer if !committed { idx = saved; };

    var content_type: u8  = 0;
    var version:      u16 = 0;
    var length:       u16 = 0;
    guard slice_get_u8(raw, idx, content_type) &&
          slice_get_u16(raw, idx, version) &&
          slice_get_u16(raw, idx, length) else {
        return 0, 0, 0, Alert.DecodeError, false;
    }

    if version != rfc::TLS_LEGACY_VERSION_1_2 && version != rfc::TLS_LEGACY_VERSION_1_0 {
        return content_type, version, length, Alert.ProtocolVersion, false;
    }
    if content_type < rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC || content_type > rfc::TLS_CONTENT_APPLICATION_DATA {
        return content_type, version, length, Alert.UnexpectedMessage, false;
    }
    let max_len = if content_type == rfc::TLS_CONTENT_APPLICATION_DATA {
        rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN
    } else {
        rfc::TLS_MAX_RECORD_PLAINTEXT_LEN
    };
    if length > max_len {
        return content_type, version, length, Alert.RecordOverflow, false;
    }
    if length == 0 && content_type != rfc::TLS_CONTENT_APPLICATION_DATA {
        return content_type, version, length, Alert.UnexpectedMessage, false;
    }
    committed = true;
    return content_type, version, length, Alert.CloseNotify, true;
}

// Validates RFC 8446 Appendix D.4 Middlebox Compatibility Dummy ChangeCipherSpec record.
// A CCS record MUST contain exactly one single byte of value 0x01.
checkfree inline fn validate_change_cipher_spec_record(payload: const u8[:]) -> Alert {
    if payload.len != 1 {
        return Alert.DecodeError;
    }
    if payload[0] != 0x01 {
        return Alert.UnexpectedMessage;
    }
    return Alert.CloseNotify;
}

// Validates RFC 8446 Appendix D.4 Middlebox Compatibility ChangeCipherSpec record with state & flood protection:
// 1. Must occur during active handshake (after ClientHello, before Finished).
// 2. Flood protection (OpenSSL #10065 / CVE-2020-1967): at most 1 CCS record allowed during handshake.
// 3. Payload must be exactly 1 byte of value 0x01.
checkfree fn check_change_cipher_spec_record(
    state:            RecordFilterState&,
    payload:          const u8[:],
    handshake_active: bool,
) -> Alert {
    guard handshake_active else {
        return Alert.UnexpectedMessage;
    }
    guard state.ccs_count < rfc::MAX_CCS_RECORDS else {
        return Alert.UnexpectedMessage;
    }
    let alert = validate_change_cipher_spec_record(payload);
    guard alert == Alert.CloseNotify else {
        return alert;
    }
    state.ccs_count++;
    return Alert.CloseNotify;
}

// Encryption level for `QuicCryptoConn` and `provide_quic_data` (RFC 9001 Section 4).
// Matches BoringSSL `ssl_encryption_level_t` order (`Initial, EarlyData, Handshake, Application`).
// Distinct from `QuicTlsLevel` (in `tls/types.goose`), which orders `EarlyData` last and is used
// by the live `QuicTlsServer` / `QuicTlsClient` engine and `QuicTlsSecrets`.
// Encryption levels are distinct from packet number spaces: both `EarlyData` (0-RTT) and
// `Application` (1-RTT) share the Application Data packet number space (RFC 9000 Section 12.3).
enum QuicEncryptionLevel {
    // `ssl_encryption_initial` (0): Initial encryption level (Initial packet number space).
    Initial,     // ssl_encryption_initial (0)
    // `ssl_encryption_early_data` (1): 0-RTT encryption level (shares Application Data PN space).
    EarlyData,   // ssl_encryption_early_data (1)
    // `ssl_encryption_handshake` (2): Handshake encryption level (Handshake packet number space).
    Handshake,   // ssl_encryption_handshake (2)
    // `ssl_encryption_application` (3): 1-RTT encryption level (Application Data PN space).
    Application, // ssl_encryption_application (3)
}

// Output event union stored on `QuicCryptoConn.events` to model BoringSSL-style QUIC-TLS hooks.
// Currently defined for structure/symmetry only: no non-test code in this repository emits or
// consumes these variants (`provide_quic_data` validates level/length and returns an `Alert`).
enum QuicOutputEvent {
    // No event pending (default sentinel).
    None,
    // Install a derived read secret for `level` and TLS cipher suite `cipher_id`.
    SetReadSecret { level: QuicEncryptionLevel, cipher_id: u16, secret: u8[..48] = [], secret_len: u8 = 0 },
    // Install a derived write secret for `level` and TLS cipher suite `cipher_id`.
    SetWriteSecret { level: QuicEncryptionLevel, cipher_id: u16, secret: u8[..48] = [], secret_len: u8 = 0 },
    // Queue outbound CRYPTO frame bytes to send at `level`.
    AddHandshakeData { level: QuicEncryptionLevel, data: const u8[:] = [] },
    // Flush queued outbound handshake flight packets.
    FlushFlight,
    // Send a TLS alert at `level` to terminate the handshake.
    SendAlert { level: QuicEncryptionLevel, alert: Alert },
}

// Connection container for QUIC Crypto state machine isolation.
struct QuicCryptoConn {
    read_level:  QuicEncryptionLevel  = QuicEncryptionLevel.Initial,
    write_level: QuicEncryptionLevel  = QuicEncryptionLevel.Initial,
    events:      QuicOutputEvent[..8] = [],
}

const QUIC_CRYPTO_OOO_WINDOW_BYTES: i64 = 4096; // RFC 9000 Section 7.5 bounded OOO window

const QUIC_CRYPTO_OOO_MASK: u64 = 4095; // QUIC_CRYPTO_OOO_WINDOW_BYTES - 1

const QUIC_CRYPTO_OOO_MAX_RANGES: i64 = 16;     // Max disjoint out-of-order CRYPTO ranges

struct QuicCryptoOooRange {
    start: u64 = 0,
    end:   u64 = 0,
}

struct QuicCryptoStream {
    consumed_offset: u64                      = 0,
    buf:             u8[..16384]              = [],
    ooo_ring:        u8[4096]                 = [0; 4096],
    ooo_ranges:      QuicCryptoOooRange[..16] = [],
}

// Extracts 16-byte Header Protection sample from QUIC packet at offset pn_offset + 4 (RFC 9001 Section 5.4.2).
checkfree fn quic_extract_hp_sample(pkt: const u8[:], pn_offset: u32) -> const u8[:], bool {
    guard pn_offset > 0 else {
        return pkt[..0], false;
    }
    let sample_offset = (pn_offset as i64) + 4;
    guard sample_offset >= 0 && sample_offset <= pkt.len else {
        return pkt[..0], false;
    }
    let tail = pkt[sample_offset..];
    guard tail.len >= 16 else {
        return pkt[..0], false;
    }
    return tail[..16], true;
}

// Validates RFC 9001 invariants on incoming QUIC handshake bytes:
// 1. Encryption level must match current read_level.
// 2. CRYPTO frames cannot be empty (DecodeError) or exceed quota (RecordOverflow).
checkfree fn provide_quic_data(conn: QuicCryptoConn&, level: QuicEncryptionLevel, data: const u8[:]) -> Alert {
    guard level == conn.read_level else {
        return Alert.UnexpectedMessage;
    }
    guard data.len > 0 else {
        return Alert.DecodeError;
    }
    guard data.len <= tls_internal::MAX_QUIC_CRYPTO_BUFFER_LEN else {
        return Alert.RecordOverflow;
    }
    return Alert.CloseNotify;
}

// Ingests a QUIC CRYPTO frame (RFC 9000 Section 7.5, Section 19.6 / RFC 9001 Section 4),
// returning `(new_contiguous_bytes, ok)`. Buffers bounded out-of-order ranges up to
// `QUIC_CRYPTO_OOO_WINDOW_BYTES` and drains contiguous bytes as gaps close.
//
// Example:
//   stream.consumed_offset = 0, ingest(offset=4, "BBBB") -> (0, true) [staged]
//   ingest(offset=0, "AAAA") -> (8, true), stream.buf = "AAAABBBB", consumed_offset = 8
checkfree fn quic_crypto_stream_ingest(
    stream: QuicCryptoStream&,
    offset: u64,
    data:   const u8[:],
) -> i64, bool {
    // 1. Integer overflow check: offset + data.len must not wrap around u64 or exceed 2^62 - 1
    let end_offset, ok_end = tls_internal::quic_crypto_frame_end(offset, data.len);
    guard ok_end else { return 0, false; }

    // 2. Completely duplicate or zero-length frame at or before consumed_offset: safe no-op
    if end_offset <= stream.consumed_offset {
        return 0, true;
    }

    // 3. Out-of-order frame: stage within bounded OOO window (RFC 9000 Section 7.5)
    if offset > stream.consumed_offset {
        let rel_end, ok_rel = tls_internal::quic_crypto_offset_delta(end_offset, stream.consumed_offset);
        guard ok_rel && rel_end <= (tls_internal::MAX_QUIC_CRYPTO_BUFFER_LEN as u64) else {
            return 0, false;
        }
        if data.len == 0 { return 0, true; }
        guard tls_internal::quic_crypto_stage_ooo(stream, offset, end_offset, data) else { return 0, false; }
        return 0, true;
    }

    // 4. Overlapping or contiguous arrival: trim already-consumed prefix
    let skip_u, ok_skip = tls_internal::quic_crypto_offset_delta(stream.consumed_offset, offset);
    let skip = skip_u as i64;
    guard ok_skip && skip >= 0 && skip <= data.len else { return 0, false; }
    let new_data = data[skip..];

    // 5. Append contiguous bytes and drain any newly reachable staged OOO ranges
    let saved_buf_len = stream.buf.len;
    let saved_offset = stream.consumed_offset;
    guard tls_internal::quic_crypto_buf_append(stream.buf, new_data) else { return 0, false; }
    stream.consumed_offset = end_offset;

    guard tls_internal::quic_crypto_drain_ooo(stream) else {
        stream.buf.resize(saved_buf_len);
        stream.consumed_offset = saved_offset;
        return 0, false;
    }
    let total_u, ok_tot = tls_internal::quic_crypto_offset_delta(stream.consumed_offset, saved_offset);
    guard ok_tot else { return 0, false; }
    return total_u as i64, true;
}

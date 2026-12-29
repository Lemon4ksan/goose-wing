// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Privacy Pass & Blind RSA Internal Helpers ===
//
// Module map:
//   challenge -> read_param_key / parse_challenge_params / skip_other_auth_challenge_params
//   cache     -> find_free_token_slot / entry_matches_challenge / header_contains_private_token_scheme
//   blind RSA -> {encode,parse}_blind_rsa_pss_spki_der / blind_rsa_* / verify_pss_sha384_digest
//
// Usage:
//   let n_be, e_be, ok = security_internal::parse_blind_rsa_spki_der(spki_der);
//   let input = security_internal::build_blind_rsa_token_input(0x0002, nonce, digest, key_id);

// Internal helpers for Privacy Pass (RFC 9577) challenge parsing and token cache lookup.
namespace wing_security_internal;

import std;
import core;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import crypto.bignum;
import crypto.bignum.rsa;
import crypto.bignum.mont;
import crypto.bignum.hmac;
import rfc.http;
import .policy_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace security = wing_security;

// ---- Privacy Pass (RFC 9577) internal helpers ------------------------------

// Outcome of trying to consume a `token68` parameter (`try_skip_token68_challenge_param`) when
// skipping non-PrivateToken challenges in a `WWW-Authenticate` header (RFC 9110 Section 11.6.1).
enum Token68SkipResult {
    // Leading text is a key=value auth-param list rather than a `token68` credential.
    // Caller continues parsing comma-separated `key=val` pairs.
    NotToken68,
    // Valid `token68` (and trailing comma separator, if any) was consumed and `idx` advanced.
    Skipped,
    // Token looked like `token68` (or its delimiter failed) but violated `token68` syntax.
    // Caller must reject the header.
    Invalid,
}

// RFC 9577 Section 2.1.1.1: Server Name Encoding - Authority host[:port] without userinfo, path, or whitespace.
inline fn is_valid_privacypass_server_name(s: const u8[:]) -> bool {
    guard s.len > 0 && goose_core::find_byteset(s, "@/?#\\ \t,") < 0 && goose_core::swar_find_ctl(s) == s.len else {
        return false;
    }
    var probe: u8[..272] = "https://";
    guard probe.try_append(s) else { return false; }
    return security::extract_hostname_from_origin(probe[..]).len > 0;
}

inline fn is_valid_privacypass_origin_info(orig: const u8[:]) -> bool {
    if orig.len == 0 { return true; }
    var tok = goose_core::make_byte_tokenizer(orig, ',');
    loop {
        let item, ok = goose_core::token_next(tok);
        guard ok else { break; }
        guard is_valid_privacypass_server_name(item) else { return false; }
    }
    return true;
}

inline fn is_valid_quoted_pair_byte(b: u8) -> bool {
    return b == '\t' || b == ' ' || (b >= 0x21 && b <= 0x7E) || b >= 0x80;
}

inline fn is_valid_qdtext_byte(b: u8) -> bool {
    return b == '\t' || b == ' ' || b == 0x21 || (b >= 0x23 && b <= 0x5B) ||
        (b >= 0x5D && b <= 0x7E) || b >= 0x80;
}

// Scans an RFC 9110 Section 5.6.4 quoted-string starting at `quoted[0] == '"'`.
// Writes unescaped payload into `out` and returns consumed byte count including both quotes.
//
// Example:
//   quoted = "\"a\\\"b\", next"
//   returns: consumed = 6, ok = true, out = "a\"b"
fn decode_auth_quoted_string<B>(quoted: const u8[:], out: B&) -> i64, bool {
    guard quoted.len >= 2 && quoted[0] == '"' else { return 0, false; }
    var committed = false;
    defer if !committed { out.clear(); };

    out.clear();
    var pos: i64 = 1;
    for _ in quoted.len {
        guard pos >= 1 && pos < quoted.len else { break; }
        let b = quoted[pos];
        if b == '"' {
            committed = true;
            return pos + 1, true;
        }
        if b == '\\' {
            pos++;
            guard pos < quoted.len && is_valid_quoted_pair_byte(quoted[pos]) else { return 0, false; }
            guard out.try_push(quoted[pos]) else { return 0, false; }
        } else {
            guard is_valid_qdtext_byte(b) && out.try_push(b) else { return 0, false; }
        }
        pos++;
    }
    return 0, false;
}

// Extracts parameter value from key-value parameter string into `out`.
// Leaves `idx` and `out` unchanged on error.
//
// Example:
//   rem = "= \"abc\", def", idx = 0
//   returns: true, idx = 7, out = "abc"
fn parse_param_val<B>(rem: const u8[:], idx: i64&, out: B&) -> bool {
    let saved_idx = idx;
    guard saved_idx >= 0 && saved_idx <= rem.len else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out.resize(saved_len);
    };

    let after_key = rem[saved_idx..].trim_lws_start();
    guard after_key.len > 0 && after_key[0] == '=' else { return false; }
    let after_eq = after_key[1..].trim_lws_start();
    guard after_eq.len > 0 else { return false; }

    let v_start = goose_core::sub_sat_i64(rem.len, after_eq.len);
    if after_eq[0] == '"' {
        let consumed_q, ok_q = decode_auth_quoted_string(after_eq, out);
        guard ok_q else { return false; }
        let next_idx = goose_core::add_sat_i64(v_start, consumed_q);
        guard next_idx >= 0 && next_idx <= rem.len else { return false; }
        let tail = rem[next_idx..];
        guard tail.len == 0 || goose_core::is_lws(tail[0]) || tail[0] == ',' else { return false; }
        idx = next_idx;
        committed = true;
        return true;
    }
    let delim = goose_core::find_byteset(after_eq, ", \t");
    let val = if delim >= 0 && delim <= after_eq.len { after_eq[..delim] } else { after_eq };
    guard is_valid_cors_token(val) && out.try_set(val) else { return false; }
    idx = goose_core::add_sat_i64(v_start, val.len);
    committed = true;
    return true;
}

// Validates and stores a padded base64url-encoded challenge parameter (RFC 9577 Section 2.1.2).
//
// Example:
//   val = "AQIDBA=="
//   returns: true, challenge_b64 = "AQIDBA=="
fn decode_challenge_b64_param(val: const u8[:], challenge_b64: u8[..1024]&) -> bool {
    // RFC 9577 Section 2.1.2: Sending Token Challenges - The challenge base64url value MUST include padding.
    guard val.len > 0 && core::is_valid_padded_base64url(val) else { return false; }
    return challenge_b64.try_set(val);
}

// Decodes padded base64url-encoded token-key parameter into buffer (RFC 9577 Section 2.1.2).
//
// Example:
//   val = "ZXhhbXBsZQ=="
//   returns: ok = true, temp_token_key = "example"
fn decode_token_key_param(val: const u8[:], temp_token_key: u8[..1024]&) -> bool {
    // RFC 9577 Section 2.1.2: Sending Token Challenges - The token-key base64url value MUST include padding.
    guard val.len > 0 && core::is_valid_padded_base64url(val) else { return false; }
    var raw_key: u8[..1024] = [];
    guard core::base64url_decode(val, raw_key) && raw_key.len > 0 else { return false; }
    return temp_token_key.try_set(raw_key[..]);
}

// Scans an auth-param key token up to `=`, `,`, or whitespace.
//
// Example:
//   rem = "challenge=\"xyz\""
//   returns: "challenge"
fn read_param_key(rem: const u8[:]) -> const u8[:] {
    let delim = goose_core::find_byteset(rem, "=, \t");
    return if delim >= 0 && delim <= rem.len { rem[..delim] } else { rem };
}

inline fn is_next_auth_challenge_start(rem: const u8[:]) -> bool {
    let tok = read_param_key(rem);
    let tlen = tok.len;
    guard is_valid_cors_token(tok) && tlen >= 0 && tlen <= rem.len else { return false; }
    let rest = rem[tlen..];
    if rest.len == 0 || rest[0] == ',' {
        return true;
    }
    guard goose_core::is_lws(rest[0]) else { return false; }
    let after_ws = rest.trim_lws_start();
    return after_ws.len == 0 || after_ws[0] != '=';
}

// Advances `idx` past optional LWS and a required comma separator between auth-params or challenges.
//
// Example:
//   params_str = ", max-age=60", idx = 0
//   returns: true, idx = 1
inline fn consume_challenge_param_delimiter(params_str: const u8[:], idx: i64&) -> bool {
    let cur = idx;
    guard cur >= 0 && cur <= params_str.len else { return false; }
    let after_val = params_str[cur..].trim_lws_start();
    let comma_pos = goose_core::sub_sat_i64(params_str.len, after_val.len);
    idx = comma_pos;
    guard comma_pos < params_str.len else { return true; }
    guard comma_pos >= 0 && params_str[comma_pos] == ',' else { return false; }
    let next_pos = goose_core::add_sat_i64(comma_pos, 1);
    guard next_pos >= 0 && next_pos <= params_str.len else { return false; }
    idx = next_pos;
    return params_str[next_pos..].trim_lws().len > 0;
}

// Defense(privacypass-dup-params): Tracks challenge, token-key, and max-age in seen_mask so
// duplicate auth-params are rejected and both required params are enforced.
inline fn apply_privacypass_param(
    key:            const u8[:],
    val:            const u8[:],
    seen_mask:      u8&,
    challenge_b64:  u8[..1024]&,
    temp_token_key: u8[..1024]&,
    temp_max_age:   i64&,
) -> bool {
    if key.eq_ascii_fold("challenge") {
        guard (seen_mask & 1) == 0 && decode_challenge_b64_param(val, challenge_b64) else { return false; }
        seen_mask |= 1;
        return true;
    }
    if key.eq_ascii_fold("token-key") {
        guard (seen_mask & 2) == 0 && decode_token_key_param(val, temp_token_key) else { return false; }
        seen_mask |= 2;
        return true;
    }
    if key.eq_ascii_fold("max-age") {
        guard (seen_mask & 4) == 0 else { return false; }
        let secs, ok_sec = val.parse_i64_dec();
        guard ok_sec && secs >= 0 else { return false; }
        seen_mask |= 4;
        temp_max_age = secs;
        return true;
    }
    return true;
}

// Parses comma-separated PrivateToken challenge parameters starting at `idx`, stopping if a subsequent
// challenge scheme begins after a comma (RFC 9577 Section 2.1.2.1).
//
// Example:
//   raw = "challenge=\"AQIDBA==\", max-age=3600", idx = 0
//   returns: true, idx = 34, challenge_b64 = "AQIDBA=="
fn parse_challenge_params(
    raw:            const u8[:],
    idx:            i64&,
    challenge_b64:  u8[..1024]&,
    temp_token_key: u8[..1024]&,
    temp_max_age:   i64&,
) -> bool {
    guard idx >= 0 && idx <= raw.len else { return false; }
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        challenge_b64.clear();
        temp_token_key.clear();
        temp_max_age = 0;
    };

    challenge_b64.clear();
    temp_token_key.clear();
    temp_max_age = 0;

    var seen_mask: u8 = 0;
    var first_param = true;
    for _ in raw.len {
        let cur = idx;
        guard cur >= 0 && cur < raw.len else { break; }
        let rem = raw[cur..].trim_lws_start();
        guard rem.len > 0 && rem.len <= raw.len else { break; }
        let next_cur = raw.len - rem.len;
        idx = next_cur;
        if !first_param && is_next_auth_challenge_start(rem) {
            break;
        }
        first_param = false;

        let key = read_param_key(rem);
        guard is_valid_cors_token(key) && key.len <= raw.len - next_cur else { return false; }
        idx += key.len;

        var val_buf: u8[..1024] = [];
        guard parse_param_val(raw, idx, val_buf) else { return false; }
        guard apply_privacypass_param(
            key, val_buf[..], seen_mask, challenge_b64, temp_token_key, temp_max_age,
        ) else {
            return false;
        }
        guard consume_challenge_param_delimiter(raw, idx) else { return false; }
    }
    // RFC 9577 Section 2.1.2.1: Both challenge and token-key parameters are REQUIRED.
    guard (seen_mask & 1) != 0 && challenge_b64.len > 0 &&
          (seen_mask & 2) != 0 && temp_token_key.len > 0 else {
        return false;
    }
    committed = true;
    return true;
}

inline fn is_valid_token68_slice(s: const u8[:]) -> bool {
    guard s.len > 0 else { return false; }
    var seen_eq = false;
    for b in s {
        if b == '=' {
            seen_eq = true;
            continue;
        }
        guard !seen_eq else { return false; }
        let ok = goose_core::is_ascii_alphanumeric(b) || b == '-' || b == '.' || b == '_' ||
            b == '~' || b == '+' || b == '/';
        guard ok else { return false; }
    }
    return true;
}

inline fn try_skip_token68_challenge_param(
    raw:      const u8[:],
    rem_init: const u8[:],
    idx:      i64&,
) -> Token68SkipResult {
    let first_tok = read_param_key(rem_init);
    let flen = first_tok.len;
    guard flen >= 0 && flen <= rem_init.len else { return Token68SkipResult.Invalid; }
    let after_first = rem_init[flen..].trim_lws_start();
    let cand_len = goose_core::sub_sat_i64(rem_init.len, after_first.len);
    guard cand_len >= 0 && cand_len <= rem_init.len else { return Token68SkipResult.Invalid; }
    let tok68_cand = rem_init[..cand_len].trim_lws_end();
    let is_tok68 = after_first.len == 0 || (after_first[0] == ',' && is_valid_token68_slice(tok68_cand));
    guard is_tok68 else { return Token68SkipResult.NotToken68; }
    let tok68_end = goose_core::find_byteset(rem_init, ", \t");
    let tok68_slice = if tok68_end >= 0 && tok68_end <= rem_init.len { rem_init[..tok68_end] } else { rem_init };
    guard is_valid_token68_slice(tok68_slice) else { return Token68SkipResult.Invalid; }
    idx = goose_core::add_sat_i64(idx, tok68_slice.len);
    return if consume_challenge_param_delimiter(raw, idx) {
        Token68SkipResult.Skipped
    } else {
        Token68SkipResult.Invalid
    };
}

// Skips non-PrivateToken challenge parameters (or token68) up to the next challenge in `WWW-Authenticate`.
//
// Example:
//   raw = "realm=\"grease\", PrivateToken challenge=\"AQID\"", idx = 0
//   returns: true, idx = 16
fn skip_other_auth_challenge_params(raw: const u8[:], idx: i64&) -> bool {
    let start_idx = idx;
    guard start_idx >= 0 && start_idx <= raw.len else { return false; }
    let rem_init = raw[start_idx..].trim_lws_start();
    let cur_init = goose_core::sub_sat_i64(raw.len, rem_init.len);
    idx = cur_init;
    guard cur_init < raw.len else { return true; }

    let tok68_res = try_skip_token68_challenge_param(raw, rem_init, idx);
    if tok68_res != Token68SkipResult.NotToken68 {
        return tok68_res == Token68SkipResult.Skipped;
    }

    var first_param = true;
    for _ in raw.len {
        let cur = idx;
        guard cur >= 0 && cur < raw.len else { break; }
        let rem = raw[cur..].trim_lws_start();
        guard rem.len > 0 && rem.len <= raw.len else { break; }
        idx = raw.len - rem.len;
        if !first_param && is_next_auth_challenge_start(rem) {
            break;
        }
        first_param = false;
        let key = read_param_key(rem);
        guard is_valid_cors_token(key) && key.len <= raw.len - idx else { return false; }
        idx += key.len;
        var val_buf: u8[..1024] = [];
        guard parse_param_val(raw, idx, val_buf) else { return false; }
        guard consume_challenge_param_delimiter(raw, idx) else { return false; }
    }
    return true;
}

// Invariant(privacypass-perpetual-evict): Skips expires_at_sec == 0 when selecting expired or
// earliest-expiring slots so perpetual tokens are not evicted early.
fn find_free_token_slot(cache: const security::PrivateTokenCache&, now_sec: i64) -> i64, bool {
    var earliest_idx: i64 = 0;
    var earliest_exp: i64 = 9223372036854775807;
    for &entry, i in cache.entries {
        if entry.used || (entry.expires_at_sec > 0 && now_sec > entry.expires_at_sec) {
            return i, true;
        }
        if entry.expires_at_sec > 0 && entry.expires_at_sec < earliest_exp {
            earliest_exp = entry.expires_at_sec;
            earliest_idx = i;
        }
    }
    if cache.entries.len < cache.entries.cap {
        return 0, false;
    }
    return earliest_idx, true;
}

inline fn entry_matches_challenge(
    entry:   const security::CachedToken&,
    digest:  const u8[32]&,
    now_sec: i64,
) -> bool {
    guard !entry.used else { return false; }
    guard entry.expires_at_sec == 0 || now_sec <= entry.expires_at_sec else { return false; }
    // RFC 9577 Section 2.1.4: Token Caching - Cached tokens can only be redeemed when they match all of the fields in the TokenChallenge.
    return core::ct_eq_bytes(entry.challenge_digest[..], digest[..]);
}

inline fn header_contains_private_token_scheme(raw: const u8[:]) -> bool {
    let clean = raw.trim_lws();
    let scheme_len = rfc::SCHEME_PRIVATE_TOKEN.len;
    if clean.len >= scheme_len && clean[..scheme_len].eq_ascii_fold(rfc::SCHEME_PRIVATE_TOKEN) {
        if clean.len == scheme_len || goose_core::is_lws(clean[scheme_len]) || clean[scheme_len] == ',' {
            return true;
        }
    }
    var key: u8[..1024] = [];
    let _, _, ok = security::parse_private_token_challenge(clean, key);
    return ok;
}

// ---- Blind RSA Type 0x0002 (RFC 9474 / RFC 9578 §6) internal helpers -------

const BLIND_RSA_HASH_LEN:         i64 = 48; // SHA-384
const BLIND_RSA_SALT_LEN:         i64 = 48; // RFC 9578 Section 6.1: RSABSSA-SHA384-PSS salt length = 48
const BLIND_RSA_MIN_MOD_BYTES:    i64 = 256; // 2048-bit minimum RSA modulus
const BLIND_RSA_MAX_MOD_BYTES:    i64 = 512; // 4096-bit maximum RSA modulus
const BLIND_RSA_TOKEN_INPUT_LEN:  i64 = 98;  // token_type(2) + nonce(32) + challenge_digest(32) + token_key_id(32)
const BLIND_RSA_INV_MAX_ATTEMPTS: i64 = 64;

const ASN1_TAG_INTEGER:    u8 = 0x02;
const ASN1_TAG_BIT_STRING: u8 = 0x03;
const ASN1_TAG_NULL:       u8 = 0x05;
const ASN1_TAG_OID:        u8 = 0x06;
const ASN1_TAG_SEQUENCE:   u8 = 0x30;

const OID_RSA_ENCRYPTION: const u8[9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_MGF1:           const u8[9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
const OID_RSASSA_PSS:     const u8[9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_SHA384:         const u8[9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];

// Reads an ASN.1 DER OID TLV at `idx`, advancing `idx` past the OID value.
// Leaves `idx` unchanged on error.
//
// Example:
//   der = [0x06, 0x09, 0x60, 0x86, ...], idx = 0
//   returns: oid_bytes, ok = true, idx = 11
fn parse_der_oid_tlv(der: const u8[:], idx: i64&) -> const u8[:], bool {
    let saved = idx;
    let tag, len, ok = core::parse_der_tlv_header(der, idx);
    let cur = idx;
    guard ok && tag == ASN1_TAG_OID && len > 0 && cur >= 0 && cur <= der.len && len <= der.len - cur else {
        idx = saved;
        return der[..0], false;
    }
    let end = cur + len;
    guard end > cur && end <= der.len else {
        idx = saved;
        return der[..0], false;
    }
    let val = der[cur..end];
    idx = end;
    return val, true;
}

inline fn skip_optional_der_null(der: const u8[:], idx: i64&, end: i64) -> bool {
    guard idx < end else { return true; }
    let tag, len, ok = core::parse_der_tlv_header(der, idx);
    guard ok && tag == ASN1_TAG_NULL && len == 0 && idx == end else { return false; }
    return true;
}

inline fn verify_alg_id_sha384(der: const u8[:]) -> bool {
    var idx: i64 = 0;
    let seq_tag, seq_len, ok_seq = core::parse_der_tlv_header(der, idx);
    guard ok_seq && seq_tag == ASN1_TAG_SEQUENCE && idx + seq_len == der.len else { return false; }
    let oid, ok_oid = parse_der_oid_tlv(der, idx);
    guard ok_oid && oid == OID_SHA384[..] else { return false; }
    return skip_optional_der_null(der, idx, der.len);
}

inline fn verify_mgf1_sha384_params(der: const u8[:]) -> bool {
    var idx: i64 = 0;
    let seq_tag, seq_len, ok_seq = core::parse_der_tlv_header(der, idx);
    guard ok_seq && seq_tag == ASN1_TAG_SEQUENCE && idx + seq_len == der.len else { return false; }
    let oid, ok_oid = parse_der_oid_tlv(der, idx);
    let cur = idx;
    guard ok_oid && oid == OID_MGF1[..] && cur >= 0 && cur < der.len else { return false; }
    return verify_alg_id_sha384(der[cur..]);
}

inline fn verify_pss_sha384_params(params: const u8[:]) -> bool {
    var idx: i64 = 0;
    let seq_tag, seq_len, ok_seq = core::parse_der_tlv_header(params, idx);
    guard ok_seq && seq_tag == ASN1_TAG_SEQUENCE && idx + seq_len == params.len else { return false; }
    var seen_mask: u8 = 0;
    for _ in 4 {
        guard idx < params.len else { break; }
        let tag, len, ok = core::parse_der_tlv_header(params, idx);
        let cur = idx;
        guard ok && len >= 0 && cur >= 0 && cur <= params.len && len <= params.len - cur else { return false; }
        let end = cur + len;
        guard end >= cur && end <= params.len else { return false; }
        let body = params[cur..end];
        idx = end;
        if tag == 0xA0 && (seen_mask & 1) == 0 {
            guard verify_alg_id_sha384(body) else { return false; }
            seen_mask |= 1;
        } else if tag == 0xA1 && (seen_mask & 2) == 0 {
            guard verify_mgf1_sha384_params(body) else { return false; }
            seen_mask |= 2;
        } else if tag == 0xA2 && (seen_mask & 4) == 0 {
            var s_idx: i64 = 0;
            let itag, ilen, ok_i = core::parse_der_tlv_header(body, s_idx);
            let si = s_idx;
            guard ok_i && itag == ASN1_TAG_INTEGER && ilen == 1 && si >= 0 && si < body.len &&
                si + 1 == body.len && body[si] == (BLIND_RSA_SALT_LEN as u8) else { return false; }
            seen_mask |= 4;
        } else if tag == 0xA3 && (seen_mask & 8) == 0 {
            var t_idx: i64 = 0;
            let ttag, tlen, ok_t = core::parse_der_tlv_header(body, t_idx);
            let ti = t_idx;
            guard ok_t && ttag == ASN1_TAG_INTEGER && tlen == 1 && ti >= 0 && ti < body.len &&
                ti + 1 == body.len && body[ti] == 1 else { return false; }
            seen_mask |= 8;
        } else {
            return false;
        }
    }
    return idx == params.len && (seen_mask & 7) == 7;
}

const BLIND_RSA_TYPE0002_MOD_BYTES: i64 = 256;
const BLIND_RSA_PSS_ALG_ID_DER: const u8[67] = [
    0x30, 0x41,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A,
    0x30, 0x34,
    0xA0, 0x0F, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
    0xA1, 0x1C, 0x30, 0x1A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08,
    0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
    0xA2, 0x03, 0x02, 0x01, 0x30,
];

// Appends a DER TLV length prefix (short or 1/2-byte long form) to `out`.
inline fn append_der_len<B>(len: i64, out: B&) -> bool {
    guard len >= 0 && len <= 0xFFFF else { return false; }
    if len < 0x80 {
        return out.try_push(len as u8);
    }
    if len <= 0xFF {
        return out.try_push(0x81 as u8) && out.try_push(len as u8);
    }
    return out.try_push(0x82 as u8) &&
        out.try_push(((len >> 8) & 0xFF) as u8) &&
        out.try_push((len & 0xFF) as u8);
}

inline fn append_der_pos_int<B>(val_be: const u8[:], out: B&) -> bool {
    guard val_be.len > 0 else { return false; }
    let needs_pad = (val_be[0] & 0x80) != 0;
    let enc_len = goose_core::add_sat_i64(val_be.len, if needs_pad { 1 } else { 0 });
    guard out.try_push(ASN1_TAG_INTEGER) && append_der_len(enc_len, out) else { return false; }
    if needs_pad {
        guard out.try_push(0x00 as u8) else { return false; }
    }
    return out.try_append(val_be);
}

// Encodes canonical RFC 9578 §6.5 / §8.2.2 id-RSASSA-PSS SubjectPublicKeyInfo DER from `(n_be, e_be)`.
fn encode_blind_rsa_pss_spki_der<B>(n_be: const u8[:], e_be: const u8[:], out: B&) -> bool {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    var rsa_pub_body: u8[..320] = [];
    guard append_der_pos_int(n_be, rsa_pub_body) && append_der_pos_int(e_be, rsa_pub_body) else {
        return false;
    }
    var rsa_pub_seq: u8[..330] = [];
    guard rsa_pub_seq.try_push(ASN1_TAG_SEQUENCE) &&
        append_der_len(rsa_pub_body.len, rsa_pub_seq) &&
        rsa_pub_seq.try_append(rsa_pub_body[..]) else {
        return false;
    }
    let bs_len = goose_core::add_sat_i64(1, rsa_pub_seq.len);
    var spki_body: u8[..512] = [];
    guard spki_body.try_append(BLIND_RSA_PSS_ALG_ID_DER[..]) &&
        spki_body.try_push(ASN1_TAG_BIT_STRING) &&
        append_der_len(bs_len, spki_body) &&
        spki_body.try_push(0x00 as u8) &&
        spki_body.try_append(rsa_pub_seq[..]) else {
        return false;
    }
    guard out.try_push(ASN1_TAG_SEQUENCE) &&
        append_der_len(spki_body.len, out) &&
        out.try_append(spki_body[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses a Privacy Pass Type 0x0002 DER SubjectPublicKeyInfo (id-RSASSA-PSS with SHA-384) into (n_be, e_be).
//
// Example:
//   spki_der = [0x30, ..., RSAPublicKey BIT STRING]
//   returns: n_be, e_be, true
fn parse_blind_rsa_spki_der(spki_der: const u8[:]) -> const u8[:], const u8[:], bool {
    var idx: i64 = 0;
    let top_tag, top_len, ok_top = core::parse_der_tlv_header(spki_der, idx);
    guard ok_top && top_tag == ASN1_TAG_SEQUENCE && idx + top_len == spki_der.len else {
        return spki_der[..0], spki_der[..0], false;
    }
    let alg_tag, alg_len, ok_alg = core::parse_der_tlv_header(spki_der, idx);
    let alg_end = goose_core::add_sat_i64(idx, alg_len);
    guard ok_alg && alg_tag == ASN1_TAG_SEQUENCE && alg_end <= spki_der.len else {
        return spki_der[..0], spki_der[..0], false;
    }
    let oid, ok_oid = parse_der_oid_tlv(spki_der, idx);
    let cur = idx;
    guard ok_oid && oid == OID_RSASSA_PSS[..] && cur >= 0 && cur < alg_end && alg_end <= spki_der.len &&
        verify_pss_sha384_params(spki_der[cur..alg_end]) else {
        return spki_der[..0], spki_der[..0], false;
    }
    idx = alg_end;
    let bs_tag, bs_len, ok_bs = core::parse_der_tlv_header(spki_der, idx);
    let bs_cur = idx;
    guard ok_bs && bs_tag == ASN1_TAG_BIT_STRING && bs_len >= 2 && bs_cur >= 0 &&
        bs_cur < spki_der.len && bs_cur + bs_len == spki_der.len && spki_der[bs_cur] == 0x00 else {
        return spki_der[..0], spki_der[..0], false;
    }
    let n_be, e_be, ok_rsa = core::parse_rsa_public_key_der(spki_der[bs_cur + 1..]);
    guard ok_rsa && n_be.len == BLIND_RSA_TYPE0002_MOD_BYTES && blind_rsa_modulus_bits(n_be) == 2048 else {
        return spki_der[..0], spki_der[..0], false;
    }
    return n_be, e_be, true;
}

inline fn blind_rsa_modulus_bits(n_be: const u8[:]) -> i64 {
    guard n_be.len > 0 && n_be[0] != 0 else { return 0; }
    let lead_zeros = clz(n_be[0]) - 56;
    return goose_core::sub_sat_i64(goose_core::mul_sat_i64(n_be.len, 8), lead_zeros);
}

// Encodes 48-byte `mhash` using EMSA-PSS-ENCODE with SHA-384, MGF1-SHA384, and 48-byte salt (RFC 8017 §9.1.1).
//
// Example:
//   mhash = [48 bytes], mod_bits = 2048, k = 256, salt = [48 bytes]
//   returns: true, out_em = [256 bytes ending in 0xBC]
fn blind_rsa_emsa_pss_encode_digest(
    mhash:    const u8[:],
    mod_bits: i64,
    k:        i64,
    salt:     const u8[:],
    out_em:   u8[..512]&,
) -> bool {
    guard k >= BLIND_RSA_MIN_MOD_BYTES && k <= BLIND_RSA_MAX_MOD_BYTES &&
        mhash.len == BLIND_RSA_HASH_LEN && salt.len == BLIND_RSA_SALT_LEN &&
        mod_bits >= 2048 && mod_bits <= k * 8 else {
        out_em.clear();
        return false;
    }
    let embits = mod_bits - 1;
    let emlen = (embits + 7) / 8;
    guard emlen >= BLIND_RSA_HASH_LEN + BLIND_RSA_SALT_LEN + 2 && emlen <= k else {
        out_em.clear();
        return false;
    }
    var m_prime: u8[104] = [0; 104];
    defer core::secure_zeroize_slice(m_prime[..]);
    core::ct_copy_bytes(m_prime[8..56], mhash);
    core::ct_copy_bytes(m_prime[56..104], salt);
    var h = core::sha384(m_prime[..]);
    defer core::secure_zeroize_slice(h[..]);

    let dblen = emlen - BLIND_RSA_HASH_LEN - 1;
    let ps_len = dblen - BLIND_RSA_SALT_LEN - 1;
    var db: u8[..512] = [];
    defer core::secure_zeroize_slice(db[..]);
    db.resize(dblen, 0);
    db[ps_len] = 0x01;
    core::ct_copy_bytes(db[ps_len + 1..dblen], salt);
    bignum::mgf1(384, db[..], h[..]);
    let zbits = 8 * emlen - embits;
    db[0] = db[0] & ((0xFF >> zbits) as u8);

    out_em.resize(k, 0);
    let off = k - emlen;
    for i in off { out_em[i] = 0; }
    let mid = off + dblen;
    let end = mid + BLIND_RSA_HASH_LEN;
    guard out_em.len == k && off >= 0 && off <= mid && mid <= end && end <= out_em.len else {
        out_em.clear();
        return false;
    }
    core::ct_copy_bytes(out_em[off..mid], db[..]);
    core::ct_copy_bytes(out_em[mid..end], h[..]);
    out_em[k - 1] = 0xBC;
    return true;
}

inline fn sha384_prefixed(prefix: const u8[:], msg: const u8[:]) -> u8[48] {
    if prefix.len == 0 {
        return core::sha384(msg);
    }
    var ctx = core::Sha384Ctx { .. };
    defer core::zeroize_sha384_ctx(ctx);
    core::sha384_update(ctx, prefix);
    core::sha384_update(ctx, msg);
    return core::sha384_final(ctx);
}

inline fn verify_pss_sha384_digest(
    n_be:  const u8[:],
    e_be:  const u8[:],
    mhash: const u8[:],
    sig:   const u8[:],
) -> bool {
    guard n_be.len >= BLIND_RSA_MIN_MOD_BYTES && n_be.len <= BLIND_RSA_MAX_MOD_BYTES &&
        sig.len == n_be.len && core::is_valid_rsa_public_exponent(e_be, n_be) else {
        return false;
    }
    let pub_key, ok = bignum::rsa_public_from_bytes(n_be, e_be);
    guard ok else { return false; }
    return bignum::rsa_verify_pss_digest(pub_key, mhash, sig, 384, BLIND_RSA_SALT_LEN);
}

inline fn is_all_zero_bytes(buf: const u8[:]) -> bool {
    var acc: u8 = 0;
    for b in buf { acc |= b; }
    return acc == 0;
}

inline fn sample_mask_below_n(n_be: const u8[:], top_mask: u8, out_s: u8[..512]&) -> bool {
    let k = n_be.len;
    out_s.resize(k, 0);
    for _ in BLIND_RSA_INV_MAX_ATTEMPTS {
        guard core::csprng_fill(out_s[..k]) else { return false; }
        out_s[0] = out_s[0] & top_mask;
        if !is_all_zero_bytes(out_s[..k]) && core::rsa_be_cmp(out_s[..k], n_be) < 0 {
            return true;
        }
    }
    return false;
}

// Computes `out_inv = r^-1 mod n` via blinded modular inversion (`s / (r * s) mod n`).
fn blind_rsa_compute_inverse(r_be: const u8[:], n_be: const u8[:], out_inv: u8[..512]&) -> bool {
    defer core::secure_scrub_stack();
    let k = n_be.len;
    let nl = (k + 3) / 4;
    guard k >= BLIND_RSA_MIN_MOD_BYTES && k <= BLIND_RSA_MAX_MOD_BYTES &&
        nl > 0 && nl <= 128 && r_be.len == k && (n_be[k - 1] & 1) == 1 && n_be[0] != 0 else {
        out_inv.clear();
        return false;
    }
    guard !is_all_zero_bytes(r_be) && core::rsa_be_cmp(r_be, n_be) < 0 else {
        out_inv.clear();
        return false;
    }
    let lead_zeros = clz(n_be[0]) - 56;
    let top_mask = (0xFF >> lead_zeros) as u8;
    var s_be: u8[..512] = [];
    defer core::secure_zeroize_slice(s_be[..]);
    guard sample_mask_below_n(n_be, top_mask, s_be) && s_be.len >= k else {
        out_inv.clear();
        return false;
    }

    var n_l:   u32[128] = [0; 128];
    var r_l:   u32[128] = [0; 128];
    var s_l:   u32[128] = [0; 128];
    var r2:    u32[128] = [0; 128];
    var a_l:   u32[128] = [0; 128];
    var rs_l:  u32[128] = [0; 128];
    var inv_l: u32[128] = [0; 128];
    var out_l: u32[128] = [0; 128];
    var scr:   u32[130] = [0; 130];
    defer core::secure_zeroize_u32_slice(n_l[..]);
    defer core::secure_zeroize_u32_slice(r_l[..]);
    defer core::secure_zeroize_u32_slice(s_l[..]);
    defer core::secure_zeroize_u32_slice(r2[..]);
    defer core::secure_zeroize_u32_slice(a_l[..]);
    defer core::secure_zeroize_u32_slice(rs_l[..]);
    defer core::secure_zeroize_u32_slice(inv_l[..]);
    defer core::secure_zeroize_u32_slice(out_l[..]);
    defer core::secure_zeroize_u32_slice(scr[..]);

    let s_slice = s_be[..];
    guard k >= 0 && k <= s_slice.len else { out_inv.clear(); return false; }
    bignum::limbs_from_be(n_l[..nl], n_be);
    bignum::limbs_from_be(r_l[..nl], r_be);
    bignum::limbs_from_be(s_l[..nl], s_slice[..k]);
    let n0i = bignum::mont_m0i(n_l[0]);
    bignum::mont_r2(r2[..nl], n_l[..nl]);
    bignum::mont_mul(a_l[..nl], r_l[..nl], s_l[..nl], n_l[..nl], n0i, scr[..nl + 2]);
    bignum::mont_mul(rs_l[..nl], a_l[..nl], r2[..nl], n_l[..nl], n0i, scr[..nl + 2]);

    var inv_big, ok_inv = bignum::modinv(bignum::big_of(rs_l[..nl]), bignum::big_of(n_l[..nl]));
    defer core::secure_zeroize_u32_slice(inv_big.mag[..]);
    guard ok_inv && inv_big.mag.len <= nl else {
        out_inv.clear();
        return false;
    }
    for i in inv_big.mag.len { inv_l[i] = inv_big.mag[i]; }
    bignum::mont_mul(a_l[..nl], s_l[..nl], inv_l[..nl], n_l[..nl], n0i, scr[..nl + 2]);
    bignum::mont_mul(out_l[..nl], a_l[..nl], r2[..nl], n_l[..nl], n0i, scr[..nl + 2]);
    out_inv.resize(k, 0);
    bignum::be_from_limbs(out_inv[..k], out_l[..nl]);
    return true;
}

fn blind_rsa_blind_with_em(
    n_be:      const u8[:],
    e_be:      const u8[:],
    em:        const u8[:],
    r_be:      const u8[:],
    blind_msg: u8[..512]&,
    out_inv:   u8[..512]&,
) -> bool {
    defer core::secure_scrub_stack();
    let k = n_be.len;
    guard em.len == k && r_be.len == k && core::rsa_be_cmp(em, n_be) < 0 else {
        blind_msg.clear();
        out_inv.clear();
        return false;
    }
    guard blind_rsa_compute_inverse(r_be, n_be, out_inv) else {
        blind_msg.clear();
        return false;
    }
    var r_e: u8[..512] = [];
    defer core::secure_zeroize_slice(r_e[..]);
    guard core::rsa_mod_exp(r_be, e_be, n_be, r_e) else {
        core::secure_zeroize_slice(out_inv[..]);
        out_inv.clear();
        blind_msg.clear();
        return false;
    }
    core::rsa_be_mul_mod(em, r_e[..], n_be, blind_msg);
    guard blind_msg.len == k && core::rsa_be_cmp(blind_msg[..], n_be) < 0 else {
        core::secure_zeroize_slice(out_inv[..]);
        out_inv.clear();
        blind_msg.clear();
        return false;
    }
    return true;
}

fn blind_rsa_sample_and_blind(
    n_be:      const u8[:],
    e_be:      const u8[:],
    em:        const u8[:],
    blind_msg: u8[..512]&,
    out_inv:   u8[..512]&,
) -> bool {
    let k = n_be.len;
    guard k >= BLIND_RSA_MIN_MOD_BYTES && k <= BLIND_RSA_MAX_MOD_BYTES && n_be[0] != 0 else {
        return false;
    }
    let lead_zeros = clz(n_be[0]) - 56;
    let top_mask = (0xFF >> lead_zeros) as u8;
    var r_be: u8[..512] = [];
    defer core::secure_zeroize_slice(r_be[..]);
    for _ in BLIND_RSA_INV_MAX_ATTEMPTS {
        guard sample_mask_below_n(n_be, top_mask, r_be) else { return false; }
        let r_slice = r_be[..];
        guard k >= 0 && k <= r_slice.len else { return false; }
        if blind_rsa_blind_with_em(n_be, e_be, em, r_slice[..k], blind_msg, out_inv) {
            return true;
        }
    }
    return false;
}

// Builds the 98-byte RFC 9578 §6.3 TokenInput:
// token_type(2 BE) || nonce(32) || challenge_digest(32) || token_key_id(32).
//
// Example:
//   token_type = 0x0002, nonce = [32], challenge_digest = [32], token_key_id = [32]
//   returns: 98-byte array starting with [0x00, 0x02]
fn build_blind_rsa_token_input(
    token_type:       u16,
    nonce:            const u8[32]&,
    challenge_digest: const u8[32]&,
    token_key_id:     const u8[32]&,
) -> u8[98] {
    var out: u8[98] = [0; 98];
    out[0] = ((token_type >> 8) & 0xFF) as u8;
    out[1] = (token_type & 0xFF) as u8;
    core::ct_copy_bytes(out[2..34], nonce[..]);
    core::ct_copy_bytes(out[34..66], challenge_digest[..]);
    core::ct_copy_bytes(out[66..98], token_key_id[..]);
    return out;
}

inline fn zeroize_blind_rsa_private_key(k: bignum::RsaPrivateKey&) {
    core::secure_zeroize_u32_slice(k.d[..]);
    core::secure_zeroize_u32_slice(k.p[..]);
    core::secure_zeroize_u32_slice(k.q[..]);
    core::secure_zeroize_u32_slice(k.dp[..]);
    core::secure_zeroize_u32_slice(k.dq[..]);
    core::secure_zeroize_u32_slice(k.qinv[..]);
    core::secure_zeroize_u32_slice(k.r2p[..]);
    core::secure_zeroize_u32_slice(k.r2q[..]);
}

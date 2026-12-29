// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal Digest header serialization and challenge resolution helpers.
// ============================================================================
// Internal Digest Helpers (auth/digest_internal.goose, wing_auth_internal)
// ----------------------------------------------------------------------------
//   scheme/sep scan -> skip_{required_digest_scheme,digest_scheme,whitespace_and_commas}
//   param dispatch  -> apply_digest_{param,auth_param,auth_info_param}
//   stale/qop rules -> resolve_{active_qop,digest_user,stale_digest_algo}
//   header encode   -> append_escaped_digest_param / serialize_digest_*_kv
//
// Usage:
//   let qop = auth_internal::resolve_active_qop(chal.qop[..]);
// ============================================================================
namespace wing_auth_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import .types;
import .internal;
import .digest_core;

namespace auth = wing_auth;
namespace core = wing_core;
namespace rfc = wing_rfc;

inline fn try_mark_digest_param(seen_mask: u32&, bit: u32) -> bool {
    guard (seen_mask & bit) == 0 else { return false; }
    seen_mask = seen_mask | bit;
    return true;
}

// DigestParamStatus is the 3-way result from parsing a single HTTP Digest header parameter.
// Returning Unhandled lets callers fall through to optional/extension parameter parsers instead of
// confusing an unknown extension parameter with a malformed core parameter.
enum DigestParamStatus {
    // Parameter name is not handled by this parser; try the next parser or treat as an extension.
    Unhandled,
    // Parameter name matched and its value was validated and stored.
    Applied,
    // Parameter name matched, but its value was invalid, duplicated, or exceeded buffer capacity.
    Invalid,
}

inline fn set_unique_digest_buf<B>(
    dst:       B&,
    val:       const u8[:],
    seen_mask: u32&,
    bit:       u32,
) -> bool {
    return (seen_mask & bit) == 0 && dst.try_set(val) && try_mark_digest_param(seen_mask, bit);
}

inline fn digest_param_status_from_bool(ok: bool) -> DigestParamStatus {
    return if ok { DigestParamStatus.Applied } else { DigestParamStatus.Invalid };
}

// Defense(param-injection): Enforces unique Digest parameter names and non-empty qop; removing
// seen_mask lets duplicate algorithm=MD5 silently downgrade SHA-256 challenges (RFC 9110 Section
// 11.2).
fn apply_digest_core_param(
    chal:      auth::DigestChallenge&,
    key:       const u8[:],
    val:       const u8[:],
    seen_mask: u32&,
) -> DigestParamStatus {
    if key.eq_ascii_fold("realm") {
        return digest_param_status_from_bool(set_unique_digest_buf(chal.realm, val, seen_mask, 1));
    }
    if key.eq_ascii_fold("nonce") {
        return digest_param_status_from_bool(set_unique_digest_buf(chal.nonce, val, seen_mask, 2));
    }
    if key.eq_ascii_fold("algorithm") {
        guard set_unique_digest_buf(chal.algorithm, val, seen_mask, 4) else {
            return DigestParamStatus.Invalid;
        }
        chal.has_explicit_algo = true;
        return DigestParamStatus.Applied;
    }
    if key.eq_ascii_fold("qop") {
        return digest_param_status_from_bool(val.len > 0 && set_unique_digest_buf(chal.qop, val, seen_mask, 8));
    }
    return DigestParamStatus.Unhandled;
}

inline fn record_digest_ext_key(key: const u8[:], seen_mask: u32&, ext_keys: u8[..64][..16]&) -> bool {
    // RFC 9110 Section 11.2: Authentication Parameters - parameter names MUST NOT occur more than once per challenge
    for &seen_ext in ext_keys {
        if seen_ext[..].eq_ascii_fold(key) { return false; }
    }
    var kbuf: u8[..64] = [];
    guard kbuf.try_set(key) && ext_keys.try_push(kbuf) else { return false; }
    seen_mask = seen_mask | 512;
    return true;
}

fn apply_digest_opt_param(
    chal:      auth::DigestChallenge&,
    key:       const u8[:],
    val:       const u8[:],
    seen_mask: u32&,
    ext_keys:  u8[..64][..16]&,
) -> bool {
    if key.eq_ascii_fold("opaque") {
        return set_unique_digest_buf(chal.opaque, val, seen_mask, 16);
    }
    if key.eq_ascii_fold("domain") {
        return set_unique_digest_buf(chal.domain, val, seen_mask, 32);
    }
    if key.eq_ascii_fold("stale") {
        // RFC 7616 Section 3.3: The WWW-Authenticate Response Header Field - non-"true" stale values mean false
        guard val.len > 0 && try_mark_digest_param(seen_mask, 64) else { return false; }
        chal.stale = val.eq_ascii_fold("true");
        return true;
    }
    if key.eq_ascii_fold("userhash") {
        let is_true = val.eq_ascii_fold("true");
        guard (is_true || val.eq_ascii_fold("false")) && try_mark_digest_param(seen_mask, 128) else { return false; }
        chal.userhash = is_true;
        return true;
    }
    if key.eq_ascii_fold("charset") {
        return val.eq_ascii_fold("UTF-8") && try_mark_digest_param(seen_mask, 256);
    }
    return record_digest_ext_key(key, seen_mask, ext_keys);
}

fn apply_digest_param(
    chal:      auth::DigestChallenge&,
    key:       const u8[:],
    val:       const u8[:],
    seen_mask: u32&,
    ext_keys:  u8[..64][..16]&,
) -> bool {
    let core_st = apply_digest_core_param(chal, key, val, seen_mask);
    if core_st != DigestParamStatus.Unhandled {
        return core_st == DigestParamStatus.Applied;
    }
    return apply_digest_opt_param(chal, key, val, seen_mask, ext_keys);
}

// Advances `idx` past any leading whitespace, commas, or line breaks (RFC 7616 §3.3).
//
// Example:
//   raw = ",  realm=\"api\"", idx = 0
//   advances `idx` to 3 (pointing to 'r')
fn skip_whitespace_and_commas(raw: const u8[:], idx: i64&) {
    let start = idx;
    guard start >= 0 && start <= raw.len else { return; }
    let rem = raw[start..].trim_start_bytes(" \t,\r\n");
    idx = goose_core::sub_sat_i64(raw.len, rem.len);
}

// Advances `idx` past optional leading "Digest " scheme token (RFC 7616 §3.3).
//
// Example:
//   raw = "Digest realm=\"api\"", idx = 0
//   advances `idx` to 7 (pointing to 'r')
inline fn skip_digest_scheme(raw: const u8[:], idx: i64&) {
    let start = idx;
    guard start >= 0 && start <= raw.len else { return; }
    let rem = raw[start..];
    guard rem.len >= 7 else { return; }
    guard rem[..6].eq_ascii_fold("digest") else { return; }
    guard rem[6] == ' ' || rem[6] == '\t' else { return; }
    idx = goose_core::add_sat_i64(start, 7);
}

inline fn is_ascii_hex_str(s: const u8[:]) -> bool {
    guard s.len > 0 else { return false; }
    for b in s {
        guard goose_core::is_ascii_hexdigit(b) else { return false; }
    }
    return true;
}

fn append_escaped_digest_param<B>(out: B&, val: const u8[:]) -> bool {
    for b in val {
        guard (b >= 0x20 && b != 0x7F) || b == '\t' else { return false; }
        if b == '"' || b == '\\' {
            guard out.try_push('\\' as u8) else { return false; }
        }
        guard out.try_push(b) else { return false; }
    }
    return true;
}

fn serialize_digest_opt_kv<B>(
    out:        B&,
    active_qop: const u8[:],
    nc_str:     const u8[:],
    cnonce:     const u8[:],
    opaque:     const u8[:],
    userhash:   bool,
) -> bool {
    if active_qop.len > 0 {
        guard out.try_append(", qop=") && out.try_append(active_qop) else { return false; }
        guard out.try_append(", nc=") && out.try_append(nc_str) else { return false; }
        guard out.try_append(", cnonce=\"") && append_escaped_digest_param(out, cnonce) && out.try_push('"' as u8) else {
            return false;
        }
    } else if cnonce.len > 0 {
        guard out.try_append(", cnonce=\"") && append_escaped_digest_param(out, cnonce) && out.try_push('"' as u8) else {
            return false;
        }
    }

    if opaque.len > 0 {
        guard out.try_append(", opaque=\"") && append_escaped_digest_param(out, opaque) && out.try_push('"' as u8) else {
            return false;
        }
    }

    if userhash {
        guard out.try_append(", userhash=true") else { return false; }
    }

    return true;
}

inline fn sync_opt_buf<B>(dst: B&, src: const u8[:]) -> bool {
    guard src.len > 0 else { return true; }
    return dst.try_set(src);
}

inline fn is_md5_digest_algo(algo: const u8[:]) -> bool {
    return algo.eq_ascii_fold(rfc::DIGEST_ALGO_MD5) || algo.eq_ascii_fold(rfc::DIGEST_ALGO_MD5_SESS);
}

// Defense(alg-downgrade): Keeps stored_algo when stale=true omits algorithm and rejects explicit
// non-MD5 to MD5 downgrade; otherwise defaults silently downgrade SHA-256 to MD5 (RFC 7616
// Section 3.3).
fn resolve_stale_digest_algo(
    stored_algo: const u8[:],
    incoming:    const auth::DigestChallenge&,
) -> const u8[:], bool {
    let is_implicit_md5 = !incoming.has_explicit_algo && incoming.algorithm[..].eq_ascii_fold(rfc::DIGEST_ALGO_MD5);
    if is_implicit_md5 && stored_algo.len > 0 {
        return stored_algo, rfc::is_supported_digest_algo(stored_algo);
    }
    guard rfc::is_supported_digest_algo(incoming.algorithm[..]) else { return "", false; }
    if stored_algo.len > 0 && !is_md5_digest_algo(stored_algo) && is_md5_digest_algo(incoming.algorithm[..]) {
        return "", false;
    }
    return incoming.algorithm[..], true;
}

fn serialize_digest_core_kv<B>(
    out:            B&,
    effective_user: const u8[:],
    realm:          const u8[:],
    nonce:          const u8[:],
    uri:            const u8[:],
    algo:           const u8[:],
    response_hex:   const u8[:],
) -> bool {
    guard out.try_append("Digest username=\"") && append_escaped_digest_param(out, effective_user) else {
        return false;
    }
    guard out.try_append("\", realm=\"") && append_escaped_digest_param(out, realm) else { return false; }
    guard out.try_append("\", nonce=\"") && append_escaped_digest_param(out, nonce) else { return false; }
    guard out.try_append("\", uri=\"") && auth::append_digest_uri(out, uri) else { return false; }
    guard out.try_append("\", algorithm=") && out.try_append(algo) else { return false; }
    guard out.try_append(", response=\"") && append_escaped_digest_param(out, response_hex) else {
        return false;
    }
    return out.try_push('"' as u8);
}

fn resolve_digest_user(
    username: const u8[:],
    realm:    const u8[:],
    userhash: bool,
    algo:     const u8[:],
) -> u8[..128] {
    var effective: u8[..128] = [];
    if userhash {
        let hashed = auth::resolve_userhash(username, realm, algo);
        let _ = effective.try_set(hashed[..]);
        return effective;
    }
    let _ = effective.try_set(username);
    return effective;
}

// Selects preferred RFC 7616 protection quality ("auth" over "auth-int"; empty in legacy RFC 2069 mode).
inline fn resolve_active_qop(raw_qop: const u8[:]) -> const u8[:] {
    guard raw_qop.len > 0 else { return ""; }
    if auth::qop_list_has_token(raw_qop, rfc::DIGEST_QOP_AUTH) {
        return rfc::DIGEST_QOP_AUTH;
    }
    if auth::qop_list_has_token(raw_qop, rfc::DIGEST_QOP_AUTH_INT) {
        return rfc::DIGEST_QOP_AUTH_INT;
    }
    return "";
}

// Advances `idx` past the required "Digest " scheme prefix (RFC 7616 §3.4).
//
// Example:
//   raw = "Digest username=\"alice\"", idx = 0
//   returns: true, idx = 7 (pointing to 'u')
inline fn skip_required_digest_scheme(raw: const u8[:], idx: i64&) -> bool {
    let start = idx;
    guard start >= 0 && start <= raw.len else { return false; }
    let rem = raw[start..];
    guard rem.len >= 7 && rem[..6].eq_ascii_fold("digest") else { return false; }
    guard goose_core::is_lws(rem[6]) else { return false; }
    idx = goose_core::add_sat_i64(start, 7);
    return true;
}

inline fn expected_digest_hex_len(algo: const u8[:]) -> i64 {
    return if is_md5_digest_algo(algo) { 32 } else { 64 };
}

inline fn canonical_digest_qop(qop: const u8[:]) -> const u8[:] {
    if qop.eq_ascii_fold(rfc::DIGEST_QOP_AUTH) { return rfc::DIGEST_QOP_AUTH; }
    if qop.eq_ascii_fold(rfc::DIGEST_QOP_AUTH_INT) { return rfc::DIGEST_QOP_AUTH_INT; }
    return "";
}

// Advances `idx` past comma/LWS separators before the next auth-param (RFC 9110 §11.2).
//
// Example:
//   raw = ", realm=\"api\"", idx = 0, need_comma = true
//   returns: has_more = true, idx = 2, ok = true
fn advance_digest_param_sep(raw: const u8[:], idx: i64&, need_comma: bool) -> bool, bool {
    let start = idx;
    guard start >= 0 && start <= raw.len else { return false, false; }
    var saw_comma = false;
    for b in raw[start..] {
        if !goose_core::is_lws(b) && b != ',' { break; }
        if b == ',' { saw_comma = true; }
        idx++;
    }
    if idx >= raw.len { return false, true; }
    if need_comma { guard saw_comma else { return false, false; } }
    return true, true;
}

fn apply_digest_auth_core_param(
    auth_hdr:  auth::DigestAuthorization&,
    key:       const u8[:],
    val:       const u8[:],
    seen_mask: u32&,
) -> DigestParamStatus {
    if key.eq_ascii_fold("username") {
        let ok = val.len > 0 && set_unique_digest_buf(auth_hdr.username, val, seen_mask, 1);
        return digest_param_status_from_bool(ok);
    }
    if key.eq_ascii_fold("realm") {
        return digest_param_status_from_bool(val.len > 0 && set_unique_digest_buf(auth_hdr.realm, val, seen_mask, 2));
    }
    if key.eq_ascii_fold("nonce") {
        return digest_param_status_from_bool(val.len > 0 && set_unique_digest_buf(auth_hdr.nonce, val, seen_mask, 4));
    }
    if key.eq_ascii_fold("uri") {
        return digest_param_status_from_bool(val.len > 0 && set_unique_digest_buf(auth_hdr.uri, val, seen_mask, 8));
    }
    if key.eq_ascii_fold("response") {
        let ok = val.len > 0 && set_unique_digest_buf(auth_hdr.response, val, seen_mask, 16);
        return digest_param_status_from_bool(ok);
    }
    return DigestParamStatus.Unhandled;
}

fn apply_digest_auth_param(
    auth_hdr:  auth::DigestAuthorization&,
    key:       const u8[:],
    val:       const u8[:],
    seen_mask: u32&,
    ext_keys:  u8[..64][..16]&,
) -> bool {
    let core_st = apply_digest_auth_core_param(auth_hdr, key, val, seen_mask);
    if core_st != DigestParamStatus.Unhandled { return core_st == DigestParamStatus.Applied; }
    if key.eq_ascii_fold("algorithm") {
        return val.len > 0 && set_unique_digest_buf(auth_hdr.algorithm, val, seen_mask, 32);
    }
    if key.eq_ascii_fold("qop") {
        return canonical_digest_qop(val).len > 0 && set_unique_digest_buf(auth_hdr.qop, val, seen_mask, 64);
    }
    if key.eq_ascii_fold("nc") {
        return val.len == 8 && is_ascii_hex_str(val) && set_unique_digest_buf(auth_hdr.nc, val, seen_mask, 128);
    }
    if key.eq_ascii_fold("cnonce") {
        return val.len > 0 && set_unique_digest_buf(auth_hdr.cnonce, val, seen_mask, 256);
    }
    if key.eq_ascii_fold("opaque") {
        return set_unique_digest_buf(auth_hdr.opaque, val, seen_mask, 512);
    }
    if key.eq_ascii_fold("userhash") {
        let is_true = val.eq_ascii_fold("true");
        guard (is_true || val.eq_ascii_fold("false")) && try_mark_digest_param(seen_mask, 1024) else { return false; }
        auth_hdr.userhash = is_true;
        return true;
    }
    var ext_mask: u32 = 0;
    return record_digest_ext_key(key, ext_mask, ext_keys);
}

fn apply_digest_auth_info_param(
    info:      auth::DigestAuthInfo&,
    key:       const u8[:],
    val:       const u8[:],
    seen_mask: u32&,
    ext_keys:  u8[..64][..16]&,
) -> bool {
    if key.eq_ascii_fold("nextnonce") {
        return val.len > 0 && set_unique_digest_buf(info.nextnonce, val, seen_mask, 1);
    }
    if key.eq_ascii_fold("qop") {
        return canonical_digest_qop(val).len > 0 && set_unique_digest_buf(info.qop, val, seen_mask, 2);
    }
    if key.eq_ascii_fold("rspauth") {
        let hex_ok = is_ascii_hex_str(val) && (val.len == 32 || val.len == 64);
        return hex_ok && set_unique_digest_buf(info.rspauth, val, seen_mask, 4);
    }
    if key.eq_ascii_fold("cnonce") {
        return val.len > 0 && set_unique_digest_buf(info.cnonce, val, seen_mask, 8);
    }
    if key.eq_ascii_fold("nc") {
        return val.len == 8 && is_ascii_hex_str(val) && set_unique_digest_buf(info.nc, val, seen_mask, 16);
    }
    var ext_mask: u32 = 0;
    return record_digest_ext_key(key, ext_mask, ext_keys);
}

fn serialize_digest_challenge_opt_kv<B>(out: B&, chal: const auth::DigestChallenge&) -> bool {
    if chal.domain.len > 0 {
        guard out.try_append(", domain=\"") && append_escaped_digest_param(out, chal.domain[..])
            && out.try_push('"' as u8) else { return false; }
    }
    if chal.opaque.len > 0 {
        guard out.try_append(", opaque=\"") && append_escaped_digest_param(out, chal.opaque[..])
            && out.try_push('"' as u8) else { return false; }
    }
    if chal.stale {
        guard out.try_append(", stale=true") else { return false; }
    }
    if chal.qop.len > 0 {
        guard out.try_append(", qop=\"") && append_escaped_digest_param(out, chal.qop[..])
            && out.try_push('"' as u8) else { return false; }
    }
    if chal.userhash {
        guard out.try_append(", userhash=true") else { return false; }
    }
    return true;
}

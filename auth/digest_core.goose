// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP Digest parameter parsing and RFC 7616 cryptographic hash helpers.
// ============================================================================
// HTTP Digest Core Primitives (auth/digest_core.goose, RFC 7616)
// ----------------------------------------------------------------------------
//   auth-param lexer -> parse_digest_param_key / parse_quoted_param / parse_digest_param_val
//   hash pipeline    -> digest_hash_hex -> calculate_digest_{ha1,ha2,response}
//   identity/qop     -> resolve_userhash / qop_list_has_token / append_digest_uri
//
// Usage:
//   let ha1 = auth::calculate_digest_ha1("SHA-256", user, realm, pass, nonce, cnonce);
//   let ha2 = auth::calculate_digest_ha2("SHA-256", "GET", "/", false, "");
// ============================================================================
namespace wing_auth;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.http;
import .types;
import .internal;

namespace auth_internal = wing_auth_internal;
namespace core = wing_core;
namespace rfc = wing_rfc;

// Extracts an unquoted Digest parameter key up to OWS or '=' (RFC 7616 Section 3.3).
//
// Example:
//   raw = "realm=\"api\", nonce=\"xyz\"", idx = 0
//   returns: "realm", ok = true, idx = 5 (points to '=')
fn parse_digest_param_key(raw: const u8[:], idx: i64&) -> const u8[:], bool {
    let start = idx;
    guard start >= 0 && start < raw.len else { return "", false; }
    var pos = start;
    for b in raw[start..] {
        if !goose_core::is_tchar(b) { break; }
        pos++;
    }
    guard start >= 0 && pos > start && pos <= raw.len else { return "", false; }
    idx = pos;
    return raw[start..pos], true;
}

// Parses an RFC 9110 quoted-string starting at s[0] == '"' into `out`, unescaping quoted-pairs.
//
// Example:
//   s = "\"a\\\"b\", next=1"
//   returns: consumed = 6, ok = true, out = "a\"b"
fn parse_quoted_param<B>(s: const u8[:], out: B&) -> i64, bool {
    var committed = false;
    defer if !committed { out.resize(0); };
    guard s.len >= 2 && s[0] == '"' else { return 0, false; }

    out.clear();
    var pos: i64 = 1;
    for _ in s.len {
        guard pos >= 1 && pos < s.len else { break; }
        if s[pos] == '"' {
            committed = true;
            return pos + 1, true;
        }
        guard auth_internal::try_consume_quoted_char(s, pos, out) else { return 0, false; }
    }
    return 0, false;
}

// Parses an RFC 7616 Digest parameter value (`=...`) starting from optional OWS before '=' into `out`.
//
// Example:
//   raw = "realm=\"api\"", idx = 5
//   returns: true, idx = 11, out = "api"
fn parse_digest_param_val<B>(raw: const u8[:], idx: i64&, out: B&) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };
    let s0 = idx;
    guard s0 >= 0 && s0 < raw.len else { return false; }

    var pos = s0;
    for b in raw[s0..] {
        if !goose_core::is_lws(b) { break; }
        pos++;
    }
    guard pos >= 0 && pos < raw.len else { return false; }
    guard raw[pos] == '=' else { return false; }
    let s1 = pos + 1;
    guard s1 >= 0 && s1 < raw.len else { return false; }
    pos = s1;
    for b in raw[s1..] {
        if !goose_core::is_lws(b) { break; }
        pos++;
    }
    let val_start = pos;
    guard val_start >= 0 && val_start < raw.len else { return false; }

    if raw[val_start] == '"' {
        let consumed, ok_q = parse_quoted_param(raw[val_start..], out);
        guard ok_q else { return false; }
        idx = goose_core::add_sat_i64(val_start, consumed);
        committed = true;
        return true;
    }
    let tok_len = auth_internal::scan_digest_token_len(raw[val_start..]);
    guard tok_len > 0 else { return false; }
    let end = goose_core::add_sat_i64(val_start, tok_len);
    guard end >= val_start && end <= raw.len else { return false; }
    guard out.try_set(raw[val_start..end]) else { return false; }
    idx = end;
    committed = true;
    return true;
}

// RFC 7616 Section 3.4: Computes lowercase hex digest for MD5, SHA-256, or SHA-512-256 (incl. -sess).
fn digest_hash_hex(algorithm: const u8[:], data: const u8[:]) -> u8[..64] {
    var out: u8[..64] = [];
    if algorithm.eq_ascii_fold(rfc::DIGEST_ALGO_MD5) || algorithm.eq_ascii_fold(rfc::DIGEST_ALGO_MD5_SESS) {
        var d = core::md5(data); // nosec G401 - RFC 7616 MD5 Digest
        defer core::secure_zeroize_16(d);
        for b in d { goose_core::format_u8_hex(b, out, false); }
        return out;
    }
    if algorithm.eq_ascii_fold(rfc::DIGEST_ALGO_SHA256) || algorithm.eq_ascii_fold(rfc::DIGEST_ALGO_SHA256_SESS) {
        var d = core::sha256(data);
        defer core::secure_zeroize_32(d);
        for b in d { goose_core::format_u8_hex(b, out, false); }
        return out;
    }
    if algorithm.eq_ascii_fold(rfc::DIGEST_ALGO_SHA512_256) ||
        algorithm.eq_ascii_fold(rfc::DIGEST_ALGO_SHA512_256_SESS) {
        // RFC 7616 Section 3.9.2 & FIPS 180-4 §5.3.6.2: SHA-512/256 uses distinct IVs, not truncated SHA-512.
        var d = core::sha512_256(data);
        defer core::secure_zeroize_32(d);
        for b in d { goose_core::format_u8_hex(b, out, false); }
        return out;
    }
    return out;
}

// RFC 7616 Section 3.4.2: A1 calculation for MD5/SHA-256/SHA-512-256 and -sess variants.
fn calculate_digest_ha1(
    algo:     const u8[:],
    username: const u8[:],
    realm:    const u8[:],
    password: const u8[:],
    nonce:    const u8[:],
    cnonce:   const u8[:],
) -> u8[..64] {
    guard username.len > 0 && realm.len > 0 else { return []; }
    let a1_len = goose_core::add_sat_i64(
        goose_core::add_sat_i64(username.len, realm.len),
        goose_core::add_sat_i64(password.len, 2),
    );
    var ha1_base: u8[..64] = [];
    defer core::secure_zeroize_slice(ha1_base[..]);
    if a1_len <= auth_internal::DIGEST_STACK_FAST_CAP {
        var a1: u8[..1024] = [];
        defer core::secure_zeroize_slice(a1[..]);
        auth_internal::append_digest_triple(a1, username, realm, password);
        ha1_base = digest_hash_hex(algo, a1[..]);
    } else {
        var a1: u8[>..] = [];
        defer core::secure_zeroize_slice(a1[..]);
        auth_internal::append_digest_triple(a1, username, realm, password);
        ha1_base = digest_hash_hex(algo, a1[..]);
    }
    guard ha1_base.len > 0 else { return []; }
    if !rfc::is_sess_digest_algo(algo) {
        return ha1_base;
    }

    guard nonce.len > 0 && cnonce.len > 0 else { return []; }
    let sess_len = goose_core::add_sat_i64(
        goose_core::add_sat_i64(ha1_base.len, nonce.len),
        goose_core::add_sat_i64(cnonce.len, 2),
    );
    if sess_len <= auth_internal::DIGEST_STACK_FAST_CAP {
        var a1_sess: u8[..1024] = [];
        defer core::secure_zeroize_slice(a1_sess[..]);
        auth_internal::append_digest_triple(a1_sess, ha1_base[..], nonce, cnonce);
        return digest_hash_hex(algo, a1_sess[..]);
    }
    var a1_sess: u8[>..] = [];
    defer core::secure_zeroize_slice(a1_sess[..]);
    auth_internal::append_digest_triple(a1_sess, ha1_base[..], nonce, cnonce);
    return digest_hash_hex(algo, a1_sess[..]);
}

// RFC 7616 Section 3.4.3: A2 calculation for standard and "auth-int" qop modes.
fn calculate_digest_ha2(
    algo:        const u8[:],
    method:      const u8[:],
    uri:         const u8[:],
    is_auth_int: bool,
    body:        const u8[:],
) -> u8[..64] {
    guard method.len > 0 && uri.len > 0 else { return []; }
    var body_hex: u8[..64] = [];
    defer core::secure_zeroize_slice(body_hex[..]);
    var a2_len = goose_core::add_sat_i64(goose_core::add_sat_i64(method.len, uri.len), 1);
    if is_auth_int {
        body_hex = digest_hash_hex(algo, body);
        guard body_hex.len > 0 else { return []; }
        a2_len = goose_core::add_sat_i64(a2_len, goose_core::add_sat_i64(body_hex.len, 1));
    }
    if a2_len <= auth_internal::DIGEST_STACK_FAST_CAP {
        var a2: u8[..1024] = [];
        defer core::secure_zeroize_slice(a2[..]);
        if is_auth_int {
            auth_internal::append_digest_triple(a2, method, uri, body_hex[..]);
        } else {
            auth_internal::append_digest_pair(a2, method, uri);
        }
        return digest_hash_hex(algo, a2[..]);
    }
    var a2: u8[>..] = [];
    defer core::secure_zeroize_slice(a2[..]);
    if is_auth_int {
        auth_internal::append_digest_triple(a2, method, uri, body_hex[..]);
    } else {
        auth_internal::append_digest_pair(a2, method, uri);
    }
    return digest_hash_hex(algo, a2[..]);
}

// RFC 7616 Section 3.4.1: Request-digest KD computation with optional qop/nc/cnonce binding.
fn calculate_digest_response(
    algo:       const u8[:],
    ha1_hex:    const u8[:],
    nonce:      const u8[:],
    nc_str:     const u8[:],
    cnonce:     const u8[:],
    active_qop: const u8[:],
    ha2_hex:    const u8[:],
) -> u8[..64] {
    guard ha1_hex.len > 0 && nonce.len > 0 && ha2_hex.len > 0 else { return []; }
    var kd_len = goose_core::add_sat_i64(
        goose_core::add_sat_i64(ha1_hex.len, nonce.len),
        goose_core::add_sat_i64(ha2_hex.len, 2),
    );
    if active_qop.len > 0 {
        guard nc_str.len > 0 && cnonce.len > 0 else { return []; }
        let qop_extra = goose_core::add_sat_i64(
            goose_core::add_sat_i64(nc_str.len, cnonce.len),
            goose_core::add_sat_i64(active_qop.len, 3),
        );
        kd_len = goose_core::add_sat_i64(kd_len, qop_extra);
    }
    if kd_len <= auth_internal::DIGEST_STACK_FAST_CAP {
        var kd: u8[..1024] = [];
        defer core::secure_zeroize_slice(kd[..]);
        auth_internal::append_digest_kd_parts(kd, ha1_hex, nonce, nc_str, cnonce, active_qop, ha2_hex);
        return digest_hash_hex(algo, kd[..]);
    }
    var kd: u8[>..] = [];
    defer core::secure_zeroize_slice(kd[..]);
    auth_internal::append_digest_kd_parts(kd, ha1_hex, nonce, nc_str, cnonce, active_qop, ha2_hex);
    return digest_hash_hex(algo, kd[..]);
}

// Appends a digest URI without backslash escaping, rejecting CTLs, quotes, and backslashes (RFC 7616 §3.4).
fn append_digest_uri<B>(out: B&, uri: const u8[:]) -> bool {
    guard uri.len > 0 else { return false; }
    for b in uri {
        guard goose_core::is_ascii_vchar(b) && b != '"' && b != '\\' else { return false; }
    }
    return out.try_append(uri);
}

// RFC 7616 Section 3.4.4: Computes H(username ":" realm) when `userhash=true` is negotiated.
fn resolve_userhash(username: const u8[:], realm: const u8[:], algo: const u8[:]) -> u8[..64] {
    guard username.len > 0 && realm.len > 0 else { return []; }
    let total_len = goose_core::add_sat_i64(goose_core::add_sat_i64(username.len, realm.len), 1);
    if total_len <= auth_internal::DIGEST_STACK_FAST_CAP {
        var buf: u8[..1024] = [];
        defer core::secure_zeroize_slice(buf[..]);
        auth_internal::append_digest_pair(buf, username, realm);
        return digest_hash_hex(algo, buf[..]);
    }
    var buf: u8[>..] = [];
    defer core::secure_zeroize_slice(buf[..]);
    auth_internal::append_digest_pair(buf, username, realm);
    return digest_hash_hex(algo, buf[..]);
}

// Checks whether a comma-separated RFC 7616 `qop` list contains `target` and validates all list tokens.
// Defense(qop-validation): Validates every token in raw_qop instead of returning on first match;
// early return accepts trailing malformed tokens (RFC 7616 Section 3.3).
fn qop_list_has_token(raw_qop: const u8[:], target: const u8[:]) -> bool {
    guard target.len > 0 else { return false; }
    var rem = raw_qop;
    var found: bool = false;
    for _ in raw_qop.len {
        rem = rem.trim_start_bytes(" \t,\"");
        guard rem.len > 0 else { break; }
        let tok_len = auth_internal::scan_qop_token_len(rem);
        guard tok_len > 0 && tok_len <= rem.len else { return false; }
        let tok = rem[..tok_len];
        let after_tok = rem[tok_len..].trim_start_bytes(" \t\"");
        guard after_tok.len == 0 || after_tok[0] == ',' else { return false; }
        if tok.eq_ascii_fold(target) {
            found = true;
        }
        rem = if after_tok.len > 0 { after_tok[1..] } else { after_tok };
    }
    return found;
}

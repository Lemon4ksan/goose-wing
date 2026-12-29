// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP Digest Access Authentication (RFC 7616) challenge parser, stale sync, and response builder.
// ============================================================================
// HTTP Digest Auth (auth/digest.goose, RFC 7616)
// ----------------------------------------------------------------------------
//   WWW-Authenticate     -> parse_digest_challenge -> format_digest_challenge
//   stale nonce retry    -> sync_digest_stale_challenge / refresh_digest_stale_nonce
//   Authorization header -> compute_digest_response / serialize_digest_auth
//   server verify        -> parse_digest_authorization / verify_digest_authorization
//   Authentication-Info  -> parse_digest_auth_info
//
// Usage:
//   let chal, ok = auth::parse_digest_challenge(www_auth);
//   var out: u8[..512] = [];
//   let built = auth::compute_digest_response(chal, creds, "GET", "/", 1, cnonce, "", out);
// ============================================================================
namespace wing_auth;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import .types;
import .internal;
import .digest_core;
import .digest_internal;

namespace auth_internal = wing_auth_internal;
namespace core = wing_core;
namespace rfc = wing_rfc;

// RFC 7616 Section 3.3: The WWW-Authenticate Response Header Field - parses challenge parameters.
//
// Example:
//   raw_header = "Digest realm=\"api\", nonce=\"abcd\", qop=\"auth\""
//   returns: DigestChallenge { realm: "api", valid: true, .. }, ok = true
fn parse_digest_challenge(raw_header: const u8[:]) -> DigestChallenge, bool {
    var chal = DigestChallenge { .. };
    var idx: i64 = 0;
    auth_internal::skip_whitespace_and_commas(raw_header, idx);
    auth_internal::skip_digest_scheme(raw_header, idx);

    var seen_mask: u32            = 0;
    var ext_keys:  u8[..64][..16] = [];
    var need_comma = false;
    for _ in raw_header.len {
        guard idx >= 0 && idx < raw_header.len else { break; }
        var saw_comma = false;
        for b in raw_header[idx..] {
            if !goose_core::is_lws(b) && b != ',' { break; }
            if b == ',' { saw_comma = true; }
            idx++;
        }
        if idx >= raw_header.len { break; }
        if need_comma { guard saw_comma else { return DigestChallenge { .. }, false; } }

        let key, ok_k = parse_digest_param_key(raw_header, idx);
        guard ok_k else { return DigestChallenge { .. }, false; }

        var val: u8[..128] = [];
        guard parse_digest_param_val(raw_header, idx, val) else { return DigestChallenge { .. }, false; }
        guard auth_internal::apply_digest_param(chal, key, val[..], seen_mask, ext_keys) else {
            return DigestChallenge { .. }, false;
        }
        need_comma = true;
    }

    guard (seen_mask & 3) == 3 && chal.realm.len > 0 && chal.nonce.len > 0 else {
        return DigestChallenge { .. }, false;
    }
    guard rfc::is_supported_digest_algo(chal.algorithm[..]) else { return DigestChallenge { .. }, false; }
    if chal.qop.len > 0 {
        let has_auth = qop_list_has_token(chal.qop[..], rfc::DIGEST_QOP_AUTH);
        let has_int = qop_list_has_token(chal.qop[..], rfc::DIGEST_QOP_AUTH_INT);
        guard has_auth || has_int else { return DigestChallenge { .. }, false; }
    }
    chal.valid = true;
    return chal, true;
}

// Serializes an HTTP Authorization Digest header value into `out`, escaping quotes and rejecting CRLF.
fn serialize_digest_auth<B>(
    effective_user: const u8[:],
    realm:          const u8[:],
    nonce:          const u8[:],
    uri:            const u8[:],
    algo:           const u8[:],
    response_hex:   const u8[:],
    active_qop:     const u8[:],
    nc_str:         const u8[:],
    cnonce:         const u8[:],
    opaque:         const u8[:],
    userhash:       bool,
    out:            B&,
) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };

    guard effective_user.len > 0 && realm.len > 0 && nonce.len > 0 else { return false; }
    guard uri.len > 0 && rfc::is_supported_digest_algo(algo) else { return false; }
    guard auth_internal::is_ascii_hex_str(response_hex) && (response_hex.len == 32 || response_hex.len == 64) else {
        return false;
    }
    if active_qop.len > 0 {
        let valid_qop = active_qop.eq_ascii_fold(rfc::DIGEST_QOP_AUTH)
            || active_qop.eq_ascii_fold(rfc::DIGEST_QOP_AUTH_INT);
        guard valid_qop && nc_str.len == 8 && auth_internal::is_ascii_hex_str(nc_str) && cnonce.len > 0 else {
            return false;
        }
    }

    out.clear();
    guard auth_internal::serialize_digest_core_kv(out, effective_user, realm, nonce, uri, algo, response_hex) else {
        return false;
    }
    guard auth_internal::serialize_digest_opt_kv(out, active_qop, nc_str, cnonce, opaque, userhash) else {
        return false;
    }
    committed = true;
    return true;
}

// RFC 7616 Section 3.3: Updates stored with an already-parsed incoming challenge carrying
// stale=true and resets nc to 1 (rejecting realm mismatches and auth-int -> auth downgrades).
// Use refresh_digest_stale_nonce when starting from a raw WWW-Authenticate header string.
// Defense(rfc-parity): Allows empty creds.password during stale-nonce sync; requiring
// password.len > 0 breaks RFC 7616 Section 3.4 passwd = *OCTET accounts accepted by
// compute_digest_response.
fn sync_digest_stale_challenge(
    stored:   DigestChallenge&,
    incoming: const DigestChallenge&,
    creds:    const DigestCredentials&,
    nc:       u32&,
) -> bool {
    guard stored.valid && incoming.valid && incoming.stale else { return false; }
    guard creds.username.len > 0 && incoming.nonce.len > 0 else { return false; }
    if stored.realm.len > 0 && incoming.realm.len > 0 && incoming.realm[..] != stored.realm[..] {
        return false;
    }
    if stored.userhash && !incoming.userhash {
        return false;
    }

    let resolved_algo, algo_ok = auth_internal::resolve_stale_digest_algo(stored.algorithm[..], incoming);
    // RFC 7616 Section 5: Reject stale-challenge qop downgrade from auth-int to auth-only.
    let stored_is_auth_int = auth_internal::resolve_active_qop(stored.qop[..]) == rfc::DIGEST_QOP_AUTH_INT;
    if stored_is_auth_int
        && incoming.qop.len > 0
        && !qop_list_has_token(incoming.qop[..], rfc::DIGEST_QOP_AUTH_INT) {
        return false;
    }
    var next = copy(stored);
    guard algo_ok && next.algorithm.try_set(resolved_algo) else { return false; }
    guard next.nonce.try_set(incoming.nonce[..]) else { return false; }
    guard auth_internal::sync_opt_buf(next.opaque, incoming.opaque[..]) else { return false; }
    guard auth_internal::sync_opt_buf(next.realm, incoming.realm[..]) else { return false; }
    guard auth_internal::sync_opt_buf(next.domain, incoming.domain[..]) else { return false; }
    if stored_is_auth_int {
        guard next.qop.try_set(rfc::DIGEST_QOP_AUTH_INT) else { return false; }
    } else {
        guard auth_internal::sync_opt_buf(next.qop, incoming.qop[..]) else { return false; }
    }
    next.userhash = incoming.userhash;
    next.stale = false;
    next.valid = true;
    stored = copy(next);
    nc = 1;
    return true;
}

// Parses a raw WWW-Authenticate header on a 401 stale=true retry and delegates to
// sync_digest_stale_challenge to update stored and reset nc to 1.
fn refresh_digest_stale_nonce(
    stored:     DigestChallenge&,
    raw_header: const u8[:],
    creds:      const DigestCredentials&,
    nc:         u32&,
) -> bool {
    let incoming, ok = parse_digest_challenge(raw_header);
    guard ok else { return false; }
    return sync_digest_stale_challenge(stored, incoming, creds, nc);
}

// Computes and serializes an RFC 7616 `Authorization: Digest ...` header value into `out`.
// Defense(digest-wipe-atomic): Clears out_header on failure and zeroizes HA1/A3 intermediates
// before return.
fn compute_digest_response<B>(
    challenge: const DigestChallenge&,
    creds:     const DigestCredentials&,
    method:    const u8[:],
    uri:       const u8[:],
    nc:        u32,
    cnonce:    const u8[:],
    body:      const u8[:],
    out:       B&,
) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };

    guard challenge.valid && creds.username.len > 0 && method.len > 0 && uri.len > 0 else { return false; }
    let active_qop = auth_internal::resolve_active_qop(challenge.qop[..]);
    if challenge.qop.len > 0 {
        guard active_qop.len > 0 && nc >= 1 && cnonce.len > 0 else { return false; }
    } else if rfc::is_sess_digest_algo(challenge.algorithm[..]) {
        guard cnonce.len > 0 else { return false; }
    }

    var nc_str: u8[..16] = [];
    if active_qop.len > 0 {
        goose_core::format_u64_hex_fixed(nc as! u64, 8, nc_str, false);
    }

    var ha1_hex = calculate_digest_ha1(
        challenge.algorithm[..],
        creds.username[..],
        challenge.realm[..],
        creds.password[..],
        challenge.nonce[..],
        cnonce,
    );
    defer core::secure_zeroize_slice(ha1_hex[..]);
    guard ha1_hex.len > 0 else { return false; }

    let is_auth_int = active_qop.eq_ascii_fold(rfc::DIGEST_QOP_AUTH_INT);
    let ha2_hex = calculate_digest_ha2(challenge.algorithm[..], method, uri, is_auth_int, body);
    guard ha2_hex.len > 0 else { return false; }

    let response_hex = calculate_digest_response(
        challenge.algorithm[..],
        ha1_hex[..],
        challenge.nonce[..],
        nc_str[..],
        cnonce,
        active_qop,
        ha2_hex[..],
    );
    guard response_hex.len > 0 else { return false; }

    var effective_user = auth_internal::resolve_digest_user(
        creds.username[..],
        challenge.realm[..],
        challenge.userhash,
        challenge.algorithm[..],
    );
    defer core::secure_zeroize_slice(effective_user[..]);
    guard effective_user.len > 0 else { return false; }

    guard serialize_digest_auth(
        effective_user[..],
        challenge.realm[..],
        challenge.nonce[..],
        uri,
        challenge.algorithm[..],
        response_hex[..],
        active_qop,
        nc_str[..],
        cnonce,
        challenge.opaque[..],
        challenge.userhash,
        out,
    ) else {
        return false;
    }
    committed = true;
    return true;
}

// RFC 7616 Section 3.3: Formats a server-side `WWW-Authenticate: Digest` challenge header value.
fn format_digest_challenge<B>(challenge: const DigestChallenge&, out: B&) -> bool {
    guard challenge.realm.len > 0 && challenge.nonce.len > 0 else { return false; }
    let algo = if challenge.algorithm.len > 0 { challenge.algorithm[..] } else { rfc::DIGEST_ALGO_MD5 };
    guard rfc::is_supported_digest_algo(algo) else { return false; }
    if challenge.qop.len > 0 {
        let has_auth = qop_list_has_token(challenge.qop[..], rfc::DIGEST_QOP_AUTH);
        let has_int = qop_list_has_token(challenge.qop[..], rfc::DIGEST_QOP_AUTH_INT);
        guard has_auth || has_int else { return false; }
    }

    var committed = false;
    defer if !committed { out.resize(0); };

    out.clear();
    guard out.try_append("Digest realm=\"")
        && auth_internal::append_escaped_digest_param(out, challenge.realm[..]) else { return false; }
    guard out.try_append("\", nonce=\"")
        && auth_internal::append_escaped_digest_param(out, challenge.nonce[..]) else { return false; }
    guard out.try_append("\", algorithm=") && out.try_append(algo) else { return false; }
    guard auth_internal::serialize_digest_challenge_opt_kv(out, challenge) else { return false; }
    committed = true;
    return true;
}

// RFC 7616 Section 3.4: The Authorization Request Header Field - parses client Digest credentials.
//
// Example:
//   raw_header = "Digest username=\"alice\", realm=\"api\", nonce=\"n1\", uri=\"/\", response=\"0123...\""
//   returns: DigestAuthorization { username: "alice", valid: true, .. }, ok = true
fn parse_digest_authorization(raw_header: const u8[:]) -> DigestAuthorization, bool {
    var auth_hdr = DigestAuthorization { .. };
    var idx: i64 = 0;
    auth_internal::skip_whitespace_and_commas(raw_header, idx);
    guard auth_internal::skip_required_digest_scheme(raw_header, idx) else {
        return DigestAuthorization { .. }, false;
    }

    var seen_mask: u32            = 0;
    var ext_keys:  u8[..64][..16] = [];
    var need_comma = false;
    for _ in raw_header.len {
        let has_more, ok_sep = auth_internal::advance_digest_param_sep(raw_header, idx, need_comma);
        guard ok_sep else { return DigestAuthorization { .. }, false; }
        if !has_more { break; }

        let key, ok_k = parse_digest_param_key(raw_header, idx);
        guard ok_k else { return DigestAuthorization { .. }, false; }
        var val: u8[..512] = [];
        guard parse_digest_param_val(raw_header, idx, val) else { return DigestAuthorization { .. }, false; }
        guard auth_internal::apply_digest_auth_param(auth_hdr, key, val[..], seen_mask, ext_keys) else {
            return DigestAuthorization { .. }, false;
        }
        need_comma = true;
    }

    guard (seen_mask & 31) == 31 && rfc::is_supported_digest_algo(auth_hdr.algorithm[..]) else {
        return DigestAuthorization { .. }, false;
    }
    let exp_hex_len = auth_internal::expected_digest_hex_len(auth_hdr.algorithm[..]);
    guard auth_internal::is_ascii_hex_str(auth_hdr.response[..])
        && auth_hdr.response.len == exp_hex_len else {
        return DigestAuthorization { .. }, false;
    }
    if auth_hdr.qop.len > 0 {
        guard auth_hdr.nc.len == 8 && auth_hdr.cnonce.len > 0 else { return DigestAuthorization { .. }, false; }
    } else if auth_hdr.algorithm[..].ends_with_fold("-sess") {
        guard auth_hdr.cnonce.len > 0 else { return DigestAuthorization { .. }, false; }
    }
    auth_hdr.valid = true;
    return auth_hdr, true;
}

// RFC 7616 Section 3.4: Verifies an incoming `Authorization: Digest` header against an issued challenge.
fn verify_digest_authorization(
    auth_header:  const u8[:],
    expected:     const DigestChallenge&,
    creds:        const DigestCredentials&,
    method:       const u8[:],
    expected_uri: const u8[:],
    body:         const u8[:] = "",
) -> bool {
    guard expected.valid && creds.username.len > 0 && method.len > 0 && expected_uri.len > 0 else { return false; }
    let auth_hdr, ok = parse_digest_authorization(auth_header);
    guard ok else { return false; }

    guard auth_hdr.realm[..] == expected.realm[..] && auth_hdr.uri[..] == expected_uri else { return false; }
    guard core::ct_eq_bytes(auth_hdr.nonce[..], expected.nonce[..]) else { return false; }
    if expected.opaque.len > 0 {
        guard core::ct_eq_bytes(auth_hdr.opaque[..], expected.opaque[..]) else { return false; }
    }
    let exp_algo = if expected.algorithm.len > 0 { expected.algorithm[..] } else { rfc::DIGEST_ALGO_MD5 };
    guard auth_hdr.algorithm[..].eq_ascii_fold(exp_algo) else { return false; }

    let active_qop = auth_internal::canonical_digest_qop(auth_hdr.qop[..]);
    if expected.qop.len > 0 {
        guard active_qop.len > 0 && qop_list_has_token(expected.qop[..], active_qop) else { return false; }
    } else {
        guard auth_hdr.qop.len == 0 else { return false; }
    }

    if auth_hdr.userhash {
        let exp_userhash = resolve_userhash(creds.username[..], expected.realm[..], auth_hdr.algorithm[..]);
        guard exp_userhash.len > 0 && core::ct_eq_bytes(auth_hdr.username[..], exp_userhash[..]) else { return false; }
    } else {
        guard core::ct_eq_bytes(auth_hdr.username[..], creds.username[..]) else { return false; }
    }

    var ha1 = calculate_digest_ha1(
        auth_hdr.algorithm[..],
        creds.username[..],
        expected.realm[..],
        creds.password[..],
        auth_hdr.nonce[..],
        auth_hdr.cnonce[..],
    );
    defer core::secure_zeroize_slice(ha1[..]);
    guard ha1.len > 0 else { return false; }

    let is_auth_int = active_qop.eq_ascii_fold(rfc::DIGEST_QOP_AUTH_INT);
    var ha2 = calculate_digest_ha2(auth_hdr.algorithm[..], method, auth_hdr.uri[..], is_auth_int, body);
    defer core::secure_zeroize_slice(ha2[..]);
    guard ha2.len > 0 else { return false; }

    let exp_resp = calculate_digest_response(
        auth_hdr.algorithm[..],
        ha1[..],
        auth_hdr.nonce[..],
        auth_hdr.nc[..],
        auth_hdr.cnonce[..],
        active_qop,
        ha2[..],
    );
    guard exp_resp.len > 0 else { return false; }

    var got_resp: u8[..64] = [];
    auth_hdr.response[..].to_lower_ascii(got_resp);
    return core::ct_eq_bytes(exp_resp[..], got_resp[..]);
}

// RFC 7616 Section 3.5: The Authentication-Info Header Field - parses server mutual-auth parameters.
//
// Example:
//   raw_header = "nextnonce=\"next1\", qop=auth, rspauth=\"0123...\", cnonce=\"c1\", nc=00000001"
//   returns: DigestAuthInfo { nextnonce: "next1", valid: true, .. }, ok = true
fn parse_digest_auth_info(raw_header: const u8[:]) -> DigestAuthInfo, bool {
    var info = DigestAuthInfo { .. };
    var idx: i64 = 0;
    auth_internal::skip_whitespace_and_commas(raw_header, idx);

    var seen_mask: u32            = 0;
    var ext_keys:  u8[..64][..16] = [];
    var need_comma = false;
    for _ in raw_header.len {
        let has_more, ok_sep = auth_internal::advance_digest_param_sep(raw_header, idx, need_comma);
        guard ok_sep else { return DigestAuthInfo { .. }, false; }
        if !has_more { break; }

        let key, ok_k = parse_digest_param_key(raw_header, idx);
        guard ok_k else { return DigestAuthInfo { .. }, false; }
        var val: u8[..128] = [];
        guard parse_digest_param_val(raw_header, idx, val) else { return DigestAuthInfo { .. }, false; }
        guard auth_internal::apply_digest_auth_info_param(info, key, val[..], seen_mask, ext_keys) else {
            return DigestAuthInfo { .. }, false;
        }
        need_comma = true;
    }

    guard seen_mask != 0 || ext_keys.len > 0 else { return DigestAuthInfo { .. }, false; }
    if info.qop.len > 0 {
        guard info.cnonce.len > 0 && info.nc.len == 8 else { return DigestAuthInfo { .. }, false; }
    }
    info.valid = true;
    return info, true;
}

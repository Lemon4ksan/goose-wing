// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 8555 ACME v2 wire codecs: RFC 7638 P-256 thumbprint, Flattened JWS ES256 signing,
// and structured JSON parsers for Directory, Order, HTTP-01/DNS-01/TLS-ALPN-01 Challenges,
// certificate revocation, and account key rollover.
// ============================================================================
// ACME v2 Wire Codecs (auth/acme_wire.goose, RFC 8555)
// ----------------------------------------------------------------------------
//   P-256 key      -> acme_make_p256_jwk / acme_jwk_thumbprint_p256
//   JWS ES256      -> acme_sign_jws_es256 / acme_sign_{revoke_cert,key_change}_jws
//   JSON resources -> acme_parse_{directory,order,authz_http01,authz_dns01,authz_tls_alpn01}
//   proof builders -> build_acme_{dns01_record_name,tls_alpn01_ext_der}
//
// Usage:
//   var jwk_thumb: u8[..64] = [];
//   let ok = auth::acme_jwk_thumbprint_p256(account_sk, jwk_thumb);
// ============================================================================
namespace wing_auth;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import json;
import core;
import .types;
import .internal;
import .oauth_internal;
import .jwk;
import .acme;

namespace auth_internal = wing_auth_internal;
namespace core = wing_core;

// ---- ACME Wire Types (RFC 8555 Section 7.1) --------------------------------

// RFC 8555 Section 7.1.1: Directory endpoints required for account, order, revocation, and rollover.
struct AcmeDirectory {
    new_nonce:   u8[..256] = [],
    new_account: u8[..256] = [],
    new_order:   u8[..256] = [],
    revoke_cert: u8[..256] = [],
    key_change:  u8[..256] = [],
}

// AcmeOrderStatus represents the lifecycle state of an ACME order or individual challenge
// (RFC 8555 Section 7.1.6). Compare with AcmeAuthzStatus, which tracks the parent authorization
// object and has additional states (Deactivated, Expired, Revoked).
enum AcmeOrderStatus {
    // Waiting on authorizations (for orders) or waiting for the client to trigger validation (for challenges).
    Pending,
    // All authorizations on the order are valid; ready to POST the CSR to finalize_url.
    Ready,
    // CA is actively issuing the certificate or verifying the challenge. Poll again after Retry-After.
    Processing,
    // Order certificate is issued (fetch certificate_url), or the challenge succeeded.
    Valid,
    // Order or challenge permanently failed. Inspect the CA error problem detail and create a new order.
    Invalid,
    // Status string was missing or unrecognized. parse_acme_{order,challenge}_status returns Unknown.
    Unknown,
}

// RFC 8555 Section 7.1.3: Order Objects - parsed order metadata and authorization URLs.
struct AcmeOrder {
    order_url:       u8[..256]       = [],
    status:          AcmeOrderStatus = AcmeOrderStatus.Unknown,
    authz_urls:      u8[..256][..8]  = [],
    finalize_url:    u8[..256]       = [],
    certificate_url: u8[..256]       = [],
}

// AcmeAuthzStatus represents the lifecycle state of an ACME authorization object (RFC 8555
// Section 7.1.6). Unlike AcmeOrderStatus (used for orders and individual challenges), an
// authorization has no Ready state and can also end as Deactivated, Expired, or Revoked.
enum AcmeAuthzStatus {
    // Waiting for one of the authorization's challenges (HTTP-01, DNS-01, or TLS-ALPN-01) to succeed.
    Pending,
    // Domain control is proven for this authorization.
    Valid,
    // Challenge validation failed permanently.
    Invalid,
    // Client explicitly deactivated the authorization (for example, to drop an unused identifier).
    Deactivated,
    // Authorization passed its expiry timestamp before becoming valid (or after validity lapsed).
    Expired,
    // CA revoked the authorization.
    Revoked,
    // Status string was missing or unrecognized. parse_acme_authz_status returns Unknown.
    Unknown,
}

// RFC 8555 Section 7.1.5 / 8.3: HTTP-01 challenge metadata and precomputed key authorization.
struct AcmeHttp01Challenge {
    url:          u8[..256]       = [],
    token:        u8[..64]        = [],
    key_auth:     u8[..256]       = [],
    status:       AcmeOrderStatus = AcmeOrderStatus.Unknown,
    authz_status: AcmeAuthzStatus = AcmeAuthzStatus.Unknown,
}

// RFC 8555 Section 7.1.5 / 8.4: DNS-01 challenge metadata, key authorization, and `_acme-challenge` TXT value.
struct AcmeDns01Challenge {
    url:          u8[..256]       = [],
    token:        u8[..64]        = [],
    key_auth:     u8[..256]       = [],
    txt_value:    u8[..64]        = [],
    status:       AcmeOrderStatus = AcmeOrderStatus.Unknown,
    authz_status: AcmeAuthzStatus = AcmeAuthzStatus.Unknown,
}

// RFC 8737 Section 3: TLS-ALPN-01 challenge metadata, key authorization, and acmeIdentifier SHA-256 digest.
struct AcmeTlsAlpn01Challenge {
    url:            u8[..256]       = [],
    token:          u8[..64]        = [],
    key_auth:       u8[..256]       = [],
    acme_id_digest: u8[32]          = [0; 32],
    status:         AcmeOrderStatus = AcmeOrderStatus.Unknown,
    authz_status:   AcmeAuthzStatus = AcmeAuthzStatus.Unknown,
}

// AcmeNonceMode controls whether an ACME JWS protected header includes the Replay-Nonce ("nonce")
// member (RFC 8555 Section 6.5.2).
enum AcmeNonceMode {
    // Include "nonce" in the protected header. Required for all outer HTTP requests to the ACME CA.
    Required,
    // Omit "nonce". Used only for the nested inner JWS inside keyChange account rollover
    // (RFC 8555 Section 7.3.5), where the outer JWS already carries the replay nonce.
    Omit,
}

// RFC 8737 Section 3: id-pe-acmeIdentifier OID (1.3.6.1.5.5.7.1.31) critical extension DER prefix.
const ACME_TLS_ALPN01_EXT_PREFIX: u8[17] = [
    0x30, 0x31,
    0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1F,
    0x01, 0x01, 0xFF,
    0x04, 0x22,
];

// ---- Internal Key, URL, and Status Helpers ---------------------------------

fn acme_make_p256_jwk(priv_key: const u8[32]&) -> JwksKey, bool {
    guard core::is_valid_p256_private_key(priv_key) else { return JwksKey { .. }, false; }
    let pub_key = core::ecdsa_p256_public_key(priv_key);
    guard pub_key[0] == 0x04 else { return JwksKey { .. }, false; }
    var jwk = JwksKey {
        kty:   JwkKeyType.EC,
        crv:   "P-256",
        valid: true,
        ..
    };
    guard jwk.ec_x.try_set(pub_key[1..33]) && jwk.ec_y.try_set(pub_key[33..65]) else {
        return JwksKey { .. }, false;
    }
    return jwk, true;
}

// RFC 8555 Section 6.5.1: Replay-Nonce MUST be an unpadded base64url token (`[A-Za-z0-9_-]+`).
inline fn is_valid_acme_replay_nonce(nonce: const u8[:]) -> bool {
    guard nonce.len > 0 && nonce.len <= 256 else { return false; }
    for b in nonce {
        guard goose_core::is_ascii_alphanumeric(b) || b == '-' || b == '_' else { return false; }
    }
    return true;
}

// RFC 8555 Section 6.1: HTTPS URL enforcement for ACME endpoints (`allow_http` only for explicit local test opt-in).
inline fn is_valid_acme_http_url(url: const u8[:], allow_http: bool = false) -> bool {
    guard url.len > 0 && url.len <= 256 else { return false; }
    guard goose_core::swar_find_ctl(url) == url.len && !url.contains_byte(0x7F) &&
        !url.contains_byte(' ') && !url.contains_byte('\\') else {
        return false;
    }
    let parsed, err = url::parse(url);
    guard err == url::ParseError.None && parsed.hostname().len > 0 && !parsed.has_credentials() else {
        return false;
    }
    return parsed.scheme().eq_ascii_fold("https") || (allow_http && parsed.scheme().eq_ascii_fold("http"));
}

// Parses an RFC 8555 Section 7.1.6 order status string, failing closed to `Unknown`.
//
// Example:
//   raw = "ready"
//   returns: AcmeOrderStatus.Ready
fn parse_acme_order_status(raw: const u8[:]) -> AcmeOrderStatus {
    if raw == "pending" { return AcmeOrderStatus.Pending; }
    if raw == "ready" { return AcmeOrderStatus.Ready; }
    if raw == "processing" { return AcmeOrderStatus.Processing; }
    if raw == "valid" { return AcmeOrderStatus.Valid; }
    if raw == "invalid" { return AcmeOrderStatus.Invalid; }
    return AcmeOrderStatus.Unknown;
}

// Parses an RFC 8555 Section 7.1.6 challenge status string, failing closed to `Unknown`.
//
// Example:
//   raw = "pending"
//   returns: AcmeOrderStatus.Pending
fn parse_acme_challenge_status(raw: const u8[:]) -> AcmeOrderStatus {
    if raw == "pending" { return AcmeOrderStatus.Pending; }
    if raw == "processing" { return AcmeOrderStatus.Processing; }
    if raw == "valid" { return AcmeOrderStatus.Valid; }
    if raw == "invalid" { return AcmeOrderStatus.Invalid; }
    return AcmeOrderStatus.Unknown;
}

// Parses an RFC 8555 Section 7.1.6 authorization status string, failing closed to `Unknown`.
//
// Example:
//   raw = "deactivated"
//   returns: AcmeAuthzStatus.Deactivated
fn parse_acme_authz_status(raw: const u8[:]) -> AcmeAuthzStatus {
    if raw == "pending" { return AcmeAuthzStatus.Pending; }
    if raw == "valid" { return AcmeAuthzStatus.Valid; }
    if raw == "invalid" { return AcmeAuthzStatus.Invalid; }
    if raw == "deactivated" { return AcmeAuthzStatus.Deactivated; }
    if raw == "expired" { return AcmeAuthzStatus.Expired; }
    if raw == "revoked" { return AcmeAuthzStatus.Revoked; }
    return AcmeAuthzStatus.Unknown;
}

inline fn read_acme_url_field<B>(
    reader:     json::Reader&,
    dst:        B&,
    had_err:    bool&,
    allow_http: bool = false,
) {
    if json::peek(reader) != '"' {
        json::skip(reader);
        had_err = true;
        return;
    }
    if !goose_core::read_json_string_into(reader, dst) || !is_valid_acme_http_url(dst[..], allow_http) {
        had_err = true;
    }
}

inline fn mark_acme_key_seen(seen_mask: u32&, bit: u32, had_err: bool&) {
    if (seen_mask & bit) != 0 {
        had_err = true;
    }
    seen_mask = seen_mask | bit;
}

// ---- RFC 7638 Thumbprint & RFC 8555 §6.2 Flattened JWS ES256 Signing -------

// RFC 7638 Section 3: JSON Web Key (JWK) Thumbprint - writes 43-char Base64URL SHA-256 P-256 thumbprint to `out_b64`.
fn acme_jwk_thumbprint_p256(priv_key: const u8[32]&, out_b64: u8[..64]&) -> bool {
    out_b64.clear();
    let jwk, ok = acme_make_p256_jwk(priv_key);
    guard ok else { return false; }
    return compute_jwk_thumbprint(jwk, out_b64);
}

// Builds RFC 8555 Section 6.2 JWS Protected Header JSON (with `jwk` or `kid`, optional `nonce`, and `url`).
fn build_acme_protected_header_json(
    jwk:        const JwksKey&,
    url:        const u8[:],
    nonce:      const u8[:],
    kid:        const u8[:],
    out:        u8[>..]&,
    nonce_mode: AcmeNonceMode = AcmeNonceMode.Required,
) -> bool {
    out.append("{\"alg\":\"ES256\",");
    if kid.len == 0 {
        var jwk_json: u8[..512] = [];
        guard compute_canonical_jwk(jwk, jwk_json) else { return false; }
        out.append("\"jwk\":");
        out.append(jwk_json[..]);
    } else {
        out.append("\"kid\":");
        goose_core::format_json_string(out, kid);
    }
    if nonce_mode == AcmeNonceMode.Required {
        out.append(",\"nonce\":");
        goose_core::format_json_string(out, nonce);
    }
    out.append(",\"url\":");
    goose_core::format_json_string(out, url);
    out.push('}');
    return true;
}

fn sign_acme_jws_es256_core(
    priv_key:     const u8[32]&,
    url:          const u8[:],
    nonce:        const u8[:],
    kid:          const u8[:],
    nonce_mode:   AcmeNonceMode,
    payload_json: const u8[:],
    out_jws:      u8[>..]&,
    allow_http:   bool = false,
) -> bool {
    out_jws.clear();
    var committed = false;
    defer if !committed { out_jws.clear(); };
    guard is_valid_acme_http_url(url, allow_http) else { return false; }
    if nonce_mode == AcmeNonceMode.Required {
        guard is_valid_acme_replay_nonce(nonce) else { return false; }
    } else {
        guard nonce.len == 0 && kid.len == 0 else { return false; }
    }
    guard url.validate_utf8() && kid.validate_utf8() else { return false; }
    let jwk, ok_jwk = acme_make_p256_jwk(priv_key);
    guard ok_jwk else { return false; }

    var prot_json: u8[>..] = [];
    defer core::secure_zeroize_slice(prot_json[..]);
    guard build_acme_protected_header_json(jwk, url, nonce, kid, prot_json, nonce_mode) else { return false; }

    var signing_input: u8[>..] = [];
    defer core::secure_zeroize_slice(signing_input[..]);
    core::base64url_encode(prot_json[..], signing_input);
    let prot_b64_len = signing_input.len;
    signing_input.push('.');
    if payload_json.len > 0 {
        core::base64url_encode(payload_json, signing_input);
    }
    let pay_b64_start = goose_core::add_sat_i64(prot_b64_len, 1);

    // RFC 8555 Section 6.2: ES256 signs UTF-8 bytes of ASCII(protected_b64 || "." || payload_b64).
    var raw_sig = core::ecdsa_p256_sign(priv_key, signing_input[..]);
    defer core::secure_zeroize_slice(raw_sig[..]);
    var sig_b64: u8[..128] = [];
    defer core::secure_zeroize_slice(sig_b64[..]);
    core::base64url_encode(raw_sig[..], sig_b64);

    // RFC 7515 Section 7.2.2: Flattened JWS JSON Serialization Syntax.
    guard prot_b64_len >= 0 && prot_b64_len <= signing_input.len else { return false; }
    guard pay_b64_start >= 0 && pay_b64_start <= signing_input.len else { return false; }
    let prot_b64 = signing_input[..prot_b64_len];
    let pay_b64 = signing_input[pay_b64_start..];
    out_jws.clear();
    out_jws.append("{\"protected\":\"");
    out_jws.append(prot_b64);
    out_jws.append("\",\"payload\":\"");
    out_jws.append(pay_b64);
    out_jws.append("\",\"signature\":\"");
    out_jws.append(sig_b64[..]);
    out_jws.append("\"}");
    committed = true;
    return true;
}

// RFC 8555 Section 6.2: Request Authentication - signs `payload_json` (or POST-as-GET empty payload)
// as RFC 7515 Section 7.2.2 Flattened JWS JSON Serialization with ES256 into `out_jws`.
//
// Example:
//   url = "https://acme.example/new-acct", nonce = "n1", kid = "", payload_json = "{}"
//   returns: true, out_jws = "{\"protected\":\"...\",\"payload\":\"e30\",\"signature\":\"...\"}"
fn acme_sign_jws_es256(
    priv_key:     const u8[32]&,
    url:          const u8[:],
    nonce:        const u8[:],
    kid:          const u8[:],
    payload_json: const u8[:],
    out_jws:      u8[>..]&,
    allow_http:   bool = false,
) -> bool {
    return sign_acme_jws_es256_core(
        priv_key,
        url,
        nonce,
        kid,
        AcmeNonceMode.Required,
        payload_json,
        out_jws,
        allow_http,
    );
}

// ---- RFC 8555 JSON Resource Parsers ----------------------------------------

// Parses one member of an RFC 8555 Section 7.1.1 Directory JSON object.
//
// Example:
//   key = "newNonce", reader at "\"https://ex/n\""
//   sets: dir.new_nonce = "https://ex/n", seen_mask |= 1
inline fn parse_acme_directory_member(
    key:        const u8[:],
    reader:     json::Reader&,
    dir:        AcmeDirectory&,
    seen_mask:  u32&,
    had_err:    bool&,
    allow_http: bool = false,
) {
    if key.contains('\\') {
        had_err = true;
        json::skip(reader);
        return;
    }
    if key == "newNonce" {
        mark_acme_key_seen(seen_mask, 1, had_err);
        read_acme_url_field(reader, dir.new_nonce, had_err, allow_http);
        return;
    }
    if key == "newAccount" {
        mark_acme_key_seen(seen_mask, 2, had_err);
        read_acme_url_field(reader, dir.new_account, had_err, allow_http);
        return;
    }
    if key == "newOrder" {
        mark_acme_key_seen(seen_mask, 4, had_err);
        read_acme_url_field(reader, dir.new_order, had_err, allow_http);
        return;
    }
    if key == "revokeCert" {
        mark_acme_key_seen(seen_mask, 8, had_err);
        read_acme_url_field(reader, dir.revoke_cert, had_err, allow_http);
        return;
    }
    if key == "keyChange" {
        mark_acme_key_seen(seen_mask, 16, had_err);
        read_acme_url_field(reader, dir.key_change, had_err, allow_http);
        return;
    }
    json::skip(reader);
}

// RFC 8555 Section 7.1.1: Directory - parses `newNonce`, `newAccount`, `newOrder`, `revokeCert`, and `keyChange` URLs.
// Resets `out_dir` on error.
//
// Example:
//   raw_json = "{\"newNonce\":\"https://ex/n\",\"newAccount\":\"https://ex/a\",\"newOrder\":\"https://ex/o\"}"
//   returns: true, out_dir populated
fn acme_parse_directory(
    raw_json:   const u8[:],
    out_dir:    AcmeDirectory&,
    allow_http: bool = false,
) -> bool {
    out_dir = AcmeDirectory { .. };
    guard raw_json.validate_utf8() else { return false; }
    var reader = json::reader(raw_json);
    guard json::peek(reader) == '{' else { return false; }

    var dir = AcmeDirectory { .. };
    var seen_mask: u32 = 0;
    var had_err = false;
    json::each_member(reader) { key =>
        parse_acme_directory_member(key, reader, dir, seen_mask, had_err, allow_http);
    };
    guard json::finish(reader) && !had_err && (seen_mask & 7) == 7 else { return false; }
    out_dir = dir;
    return true;
}

// Parses the `"authorizations"` JSON URL array of an RFC 8555 Section 7.1.3 Order object.
//
// Example:
//   reader at "[\"https://ex/az/1\"]"
//   pushes: "https://ex/az/1" into ord.authz_urls
inline fn parse_acme_order_authz_array(
    reader:     json::Reader&,
    ord:        AcmeOrder&,
    had_err:    bool&,
    allow_http: bool = false,
) {
    guard json::peek(reader) == '[' else {
        json::skip(reader);
        had_err = true;
        return;
    }
    json::each_element(reader) {
        var url_buf: u8[..256] = [];
        if json::peek(reader) != '"' {
            json::skip(reader);
            had_err = true;
        } else if !goose_core::read_json_string_into(reader, url_buf) ||
            !is_valid_acme_http_url(url_buf[..], allow_http) || !ord.authz_urls.try_push(url_buf) {
            had_err = true;
        }
    };
}

// Parses one member of an RFC 8555 Section 7.1.3 Order JSON object.
//
// Example:
//   key = "finalize", reader at "\"https://ex/fin\""
//   sets: ord.finalize_url = "https://ex/fin", seen_mask |= 4
inline fn parse_acme_order_member(
    key:        const u8[:],
    reader:     json::Reader&,
    ord:        AcmeOrder&,
    seen_mask:  u32&,
    had_err:    bool&,
    allow_http: bool = false,
) {
    if key.contains('\\') {
        had_err = true;
        json::skip(reader);
        return;
    }
    if key == "status" {
        mark_acme_key_seen(seen_mask, 1, had_err);
        var st_buf: u8[..32] = [];
        if json::peek(reader) != '"' {
            json::skip(reader);
            had_err = true;
            return;
        }
        if !goose_core::read_json_string_into(reader, st_buf) {
            had_err = true;
            return;
        }
        ord.status = parse_acme_order_status(st_buf[..]);
        if ord.status == AcmeOrderStatus.Unknown { had_err = true; }
        return;
    }
    if key == "authorizations" {
        mark_acme_key_seen(seen_mask, 2, had_err);
        parse_acme_order_authz_array(reader, ord, had_err, allow_http);
        return;
    }
    if key == "finalize" {
        mark_acme_key_seen(seen_mask, 4, had_err);
        read_acme_url_field(reader, ord.finalize_url, had_err, allow_http);
        return;
    }
    if key == "certificate" {
        mark_acme_key_seen(seen_mask, 8, had_err);
        if json::peek(reader) == 'n' {
            json::skip(reader);
        } else {
            read_acme_url_field(reader, ord.certificate_url, had_err, allow_http);
        }
        return;
    }
    json::skip(reader);
}

// RFC 8555 Section 7.1.3: Order Objects - parses order `status`, `authorizations`, `finalize`, and `certificate`.
// Resets `out_ord` on error or unknown status.
//
// Example:
//   raw_json = "{\"status\":\"pending\",\"authorizations\":[\"https://ex/az/1\"],\"finalize\":\"https://ex/fin\"}"
//   returns: true, out_ord.status = AcmeOrderStatus.Pending
fn acme_parse_order(
    raw_json:   const u8[:],
    out_ord:    AcmeOrder&,
    allow_http: bool = false,
) -> bool {
    out_ord = AcmeOrder { .. };
    guard raw_json.validate_utf8() else { return false; }
    var reader = json::reader(raw_json);
    guard json::peek(reader) == '{' else { return false; }

    var ord = AcmeOrder { .. };
    var seen_mask: u32 = 0;
    var had_err = false;
    json::each_member(reader) { key =>
        parse_acme_order_member(key, reader, ord, seen_mask, had_err, allow_http);
    };
    guard json::finish(reader) && !had_err && (seen_mask & 7) == 7 else { return false; }
    out_ord = ord;
    return true;
}

struct AcmeChallengeCandidate {
    ch_type:   u8[..32]        = [],
    type_ok:   bool            = false,
    url:       u8[..256]       = [],
    url_ok:    bool            = false,
    status:    AcmeOrderStatus = AcmeOrderStatus.Unknown,
    status_ok: bool            = false,
    token:     u8[..64]        = [],
    token_ok:  bool            = false,
    seen_mask: u32             = 0,
    had_err:   bool            = false,
}

inline fn read_challenge_type_field(reader: json::Reader&, cand: AcmeChallengeCandidate&) {
    if json::peek(reader) != '"' {
        json::skip(reader);
        cand.had_err = true;
        return;
    }
    let ok_str = goose_core::read_json_string_into(reader, cand.ch_type);
    if ok_str && cand.ch_type.len == 0 {
        cand.had_err = true;
        return;
    }
    cand.type_ok = ok_str;
}

inline fn read_challenge_url_candidate(
    reader:     json::Reader&,
    cand:       AcmeChallengeCandidate&,
    allow_http: bool = false,
) {
    if json::peek(reader) != '"' {
        json::skip(reader);
        cand.url_ok = false;
        return;
    }
    cand.url_ok = goose_core::read_json_string_into(reader, cand.url)
        && is_valid_acme_http_url(cand.url[..], allow_http);
}

inline fn read_challenge_status_candidate(reader: json::Reader&, cand: AcmeChallengeCandidate&) {
    if json::peek(reader) != '"' {
        json::skip(reader);
        cand.status_ok = false;
        return;
    }
    var st_buf: u8[..32] = [];
    if goose_core::read_json_string_into(reader, st_buf) {
        cand.status = parse_acme_challenge_status(st_buf[..]);
        cand.status_ok = cand.status != AcmeOrderStatus.Unknown;
    } else {
        cand.status_ok = false;
    }
}

inline fn read_challenge_token_candidate(reader: json::Reader&, cand: AcmeChallengeCandidate&) {
    if json::peek(reader) != '"' {
        json::skip(reader);
        cand.token_ok = false;
        return;
    }
    cand.token_ok = goose_core::read_json_string_into(reader, cand.token);
}

// Parses one member of an RFC 8555 Section 7.1.5 Challenge JSON object without failing
// on sibling challenge token/url/status sizes or unknown sibling challenge statuses.
//
// Example:
//   key = "type", reader at "\"http-01\""
//   sets: cand.ch_type = "http-01", cand.seen_mask |= 1
inline fn parse_acme_challenge_member(
    key:        const u8[:],
    reader:     json::Reader&,
    cand:       AcmeChallengeCandidate&,
    allow_http: bool = false,
) {
    if key.contains('\\') {
        cand.had_err = true;
        json::skip(reader);
        return;
    }
    if key == "type" {
        mark_acme_key_seen(cand.seen_mask, 1, cand.had_err);
        read_challenge_type_field(reader, cand);
        return;
    }
    if key == "url" {
        mark_acme_key_seen(cand.seen_mask, 2, cand.had_err);
        read_challenge_url_candidate(reader, cand, allow_http);
        return;
    }
    if key == "status" {
        mark_acme_key_seen(cand.seen_mask, 4, cand.had_err);
        read_challenge_status_candidate(reader, cand);
        return;
    }
    if key == "token" {
        mark_acme_key_seen(cand.seen_mask, 8, cand.had_err);
        read_challenge_token_candidate(reader, cand);
        return;
    }
    json::skip(reader);
}

const ACME_AUTHZ_SEEN_STATUS:     u32 = 1;
const ACME_AUTHZ_SEEN_CHALLENGES: u32 = 2;
const ACME_AUTHZ_FOUND_CHALLENGE: u32 = 4;
const ACME_AUTHZ_HAD_ERROR:       u32 = 8;

// Parses a single object from the `"challenges"` array, keeping the matching `target_type` challenge.
//
// Example:
//   reader at "{\"type\":\"http-01\",\"url\":\"https://ex/c\",\"status\":\"pending\",\"token\":\"<22+ chars>\"}"
//   sets: ACME_AUTHZ_FOUND_CHALLENGE in state_mask, out_ch populated
inline fn parse_single_acme_challenge_obj(
    reader:      json::Reader&,
    target_type: const u8[:],
    thumbprint:  const u8[:],
    out_ch:      AcmeHttp01Challenge&,
    state_mask:  u32&,
    allow_http:  bool = false,
) {
    guard json::peek(reader) == '{' else {
        json::skip(reader);
        state_mask |= ACME_AUTHZ_HAD_ERROR;
        return;
    }
    var cand = AcmeChallengeCandidate { .. };
    json::each_member(reader) { key =>
        parse_acme_challenge_member(key, reader, cand, allow_http);
    };
    if cand.had_err || (cand.seen_mask & 1) == 0 {
        state_mask |= ACME_AUTHZ_HAD_ERROR;
        return;
    }
    if !cand.type_ok || cand.ch_type[..] != target_type {
        return;
    }
    if (state_mask & ACME_AUTHZ_FOUND_CHALLENGE) != 0 ||
        (cand.seen_mask & 15) != 15 ||
        !cand.url_ok ||
        !cand.status_ok ||
        !cand.token_ok {
        state_mask |= ACME_AUTHZ_HAD_ERROR;
        return;
    }
    guard build_acme_key_authorization(cand.token[..], thumbprint, out_ch.key_auth) else {
        state_mask |= ACME_AUTHZ_HAD_ERROR;
        return;
    }
    out_ch.url = cand.url;
    out_ch.token = cand.token;
    out_ch.status = cand.status;
    state_mask |= ACME_AUTHZ_FOUND_CHALLENGE;
}

inline fn read_acme_authz_status_field(
    reader:     json::Reader&,
    out_status: AcmeAuthzStatus&,
    state_mask: u32&,
) {
    if json::peek(reader) != '"' {
        json::skip(reader);
        state_mask |= ACME_AUTHZ_HAD_ERROR;
        return;
    }
    var st_buf: u8[..32] = [];
    if !goose_core::read_json_string_into(reader, st_buf) {
        state_mask |= ACME_AUTHZ_HAD_ERROR;
        return;
    }
    out_status = parse_acme_authz_status(st_buf[..]);
    if out_status == AcmeAuthzStatus.Unknown {
        state_mask |= ACME_AUTHZ_HAD_ERROR;
    }
}

// Parses one member of an RFC 8555 Section 7.1.4 Authorization JSON object.
//
// Example:
//   key = "status", reader at "\"pending\""
//   sets: ACME_AUTHZ_SEEN_STATUS in state_mask, ch.authz_status = Pending
inline fn parse_acme_authz_member(
    key:         const u8[:],
    reader:      json::Reader&,
    target_type: const u8[:],
    thumbprint:  const u8[:],
    ch:          AcmeHttp01Challenge&,
    state_mask:  u32&,
    allow_http:  bool = false,
) {
    if key.contains('\\') {
        state_mask |= ACME_AUTHZ_HAD_ERROR;
        json::skip(reader);
        return;
    }
    if key == "status" {
        if (state_mask & ACME_AUTHZ_SEEN_STATUS) != 0 { state_mask |= ACME_AUTHZ_HAD_ERROR; }
        state_mask |= ACME_AUTHZ_SEEN_STATUS;
        read_acme_authz_status_field(reader, ch.authz_status, state_mask);
        return;
    }
    if key == "challenges" {
        if (state_mask & ACME_AUTHZ_SEEN_CHALLENGES) != 0 || json::peek(reader) != '[' {
            json::skip(reader);
            state_mask |= ACME_AUTHZ_HAD_ERROR;
            return;
        }
        state_mask |= ACME_AUTHZ_SEEN_CHALLENGES;
        json::each_element(reader) {
            parse_single_acme_challenge_obj(reader, target_type, thumbprint, ch, state_mask, allow_http);
        };
        return;
    }
    json::skip(reader);
}

fn acme_parse_authz_challenge_core(
    raw_json:    const u8[:],
    target_type: const u8[:],
    thumbprint:  const u8[:],
    out_ch:      AcmeHttp01Challenge&,
    allow_http:  bool = false,
) -> bool {
    out_ch = AcmeHttp01Challenge { .. };
    guard auth_internal::is_valid_acme_thumbprint(thumbprint) && raw_json.validate_utf8() else {
        return false;
    }
    var reader = json::reader(raw_json);
    guard json::peek(reader) == '{' else { return false; }

    var ch = AcmeHttp01Challenge { .. };
    var state_mask: u32 = 0;
    json::each_member(reader) { key =>
        parse_acme_authz_member(key, reader, target_type, thumbprint, ch, state_mask, allow_http);
    };
    let want_mask = ACME_AUTHZ_SEEN_STATUS | ACME_AUTHZ_SEEN_CHALLENGES | ACME_AUTHZ_FOUND_CHALLENGE;
    guard json::finish(reader) && (state_mask & (want_mask | ACME_AUTHZ_HAD_ERROR)) == want_mask else {
        return false;
    }
    out_ch = ch;
    return true;
}

// RFC 8555 Section 7.1.4 / Section 8.3: Authorization Objects - extracts the HTTP-01 challenge
// and derives `key_auth = "<token>.<thumbprint>"`. Resets `out_ch` on error.
//
// Example:
//   raw_json = "{\"status\":\"pending\",\"challenges\":[{\"type\":\"http-01\",\"url\":\"https://ex/c\",\"status\":\"pending\",\"token\":\"<22+ chars>\"}]}"
//   returns: true, out_ch populated
fn acme_parse_authz_http01(
    raw_json:   const u8[:],
    thumbprint: const u8[:],
    out_ch:     AcmeHttp01Challenge&,
    allow_http: bool = false,
) -> bool {
    return acme_parse_authz_challenge_core(raw_json, "http-01", thumbprint, out_ch, allow_http);
}

// RFC 8555 Section 8.4: DNS Challenge - formats `_acme-challenge.<domain>` (stripping any `*.` wildcard prefix).
//
// Example:
//   domain = "*.example.com"
//   returns: true, out = "_acme-challenge.example.com"
fn build_acme_dns01_record_name<B>(domain: const u8[:], out: B&) -> bool {
    var base = domain.trim_end_byte('.');
    if base.starts_with("*.") && base.len >= 2 {
        base = base[2..];
    }
    // "_acme-challenge." is 16 bytes; complete DNS name must be <= 253 bytes with 1..63-byte labels (RFC 1035).
    guard base.len > 0 && base.len <= 237 else { return false; }
    var label_len: i64 = 0;
    for b in base {
        if b == '.' {
            guard label_len > 0 && label_len <= 63 else { return false; }
            label_len = 0;
        } else {
            guard goose_core::is_ascii_alphanumeric(b) || b == '-' || b == '_' else { return false; }
            label_len += 1;
            guard label_len <= 63 else { return false; }
        }
    }
    guard label_len > 0 && label_len <= 63 else { return false; }
    var committed = false;
    defer if !committed { out.resize(0); };
    out.clear();
    guard out.try_append("_acme-challenge.") && out.try_append(base) else { return false; }
    committed = true;
    return true;
}

// RFC 8555 Section 8.4: DNS Challenge - computes `base64url(SHA-256(key_auth))` TXT record value.
fn compute_acme_dns01_txt_value<B>(key_auth: const u8[:], out_b64: B&) -> bool {
    guard key_auth.len > 0 else { return false; }
    var committed = false;
    defer if !committed { out_b64.resize(0); };
    let digest = core::sha256(key_auth);
    out_b64.clear();
    var encoded: u8[..64] = [];
    core::base64url_encode(digest[..], encoded);
    guard out_b64.try_append(encoded[..]) else { return false; }
    committed = true;
    return true;
}

// RFC 8555 Section 7.1.4 / Section 8.4: Authorization Objects - extracts the DNS-01 challenge
// and computes its TXT record value `base64url(SHA-256(key_auth))`. Resets `out_ch` on error.
//
// Example:
//   raw_json = "{\"status\":\"pending\",\"challenges\":[{\"type\":\"dns-01\",\"url\":\"https://ex/c\",\"status\":\"pending\",\"token\":\"<22+ chars>\"}]}"
//   returns: true, out_ch populated with `txt_value`
fn acme_parse_authz_dns01(
    raw_json:   const u8[:],
    thumbprint: const u8[:],
    out_ch:     AcmeDns01Challenge&,
    allow_http: bool = false,
) -> bool {
    out_ch = AcmeDns01Challenge { .. };
    var base = AcmeHttp01Challenge { .. };
    guard acme_parse_authz_challenge_core(raw_json, "dns-01", thumbprint, base, allow_http) else {
        return false;
    }
    var ch = AcmeDns01Challenge {
        url:          base.url,
        token:        base.token,
        key_auth:     base.key_auth,
        status:       base.status,
        authz_status: base.authz_status,
        ..
    };
    guard compute_acme_dns01_txt_value(ch.key_auth[..], ch.txt_value) else { return false; }
    out_ch = ch;
    return true;
}

// RFC 8737 Section 3: ACME with TLS-ALPN-01 - computes the 32-byte SHA-256 acmeIdentifier digest.
fn compute_acme_tls_alpn01_digest(key_auth: const u8[:]) -> u8[32], bool {
    guard key_auth.len > 0 else { return [0; 32], false; }
    return core::sha256(key_auth), true;
}

// RFC 8737 Section 3: Encodes the critical `id-pe-acmeIdentifier` (1.3.6.1.5.5.7.1.31) X.509 extension DER.
//
// Example:
//   key_auth = "<token>.<thumbprint>"
//   returns: true, out_der = 51-byte DER Extension wrapping SHA-256(key_auth)
fn build_acme_tls_alpn01_ext_der<B>(key_auth: const u8[:], out_der: B&) -> bool {
    let digest, ok = compute_acme_tls_alpn01_digest(key_auth);
    guard ok else { return false; }
    var committed = false;
    defer if !committed { out_der.resize(0); };
    out_der.clear();
    guard out_der.try_append(ACME_TLS_ALPN01_EXT_PREFIX[..])
        && out_der.try_push(0x04 as u8)
        && out_der.try_push(0x20 as u8)
        && out_der.try_append(digest[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// RFC 8555 Section 7.1.4 / RFC 8737 Section 3: Extracts the `tls-alpn-01` challenge
// and computes `acme_id_digest = SHA-256(key_auth)`. Resets `out_ch` on error.
//
// Example:
//   raw_json = "{\"status\":\"pending\",\"challenges\":[{\"type\":\"tls-alpn-01\",\"url\":\"https://ex/c\",\"status\":\"pending\",\"token\":\"<22+ chars>\"}]}"
//   returns: true, out_ch populated with `acme_id_digest`
fn acme_parse_authz_tls_alpn01(
    raw_json:   const u8[:],
    thumbprint: const u8[:],
    out_ch:     AcmeTlsAlpn01Challenge&,
    allow_http: bool = false,
) -> bool {
    out_ch = AcmeTlsAlpn01Challenge { .. };
    var base = AcmeHttp01Challenge { .. };
    guard acme_parse_authz_challenge_core(raw_json, "tls-alpn-01", thumbprint, base, allow_http) else {
        return false;
    }
    let digest, ok = compute_acme_tls_alpn01_digest(base.key_auth[..]);
    guard ok else { return false; }
    out_ch = AcmeTlsAlpn01Challenge {
        url:            base.url,
        token:          base.token,
        key_auth:       base.key_auth,
        acme_id_digest: digest,
        status:         base.status,
        authz_status:   base.authz_status,
    };
    return true;
}

// RFC 8555 Section 7.6: Certificate Revocation - builds `{"certificate":"<b64url>"[, "reason":N]}`.
// Pass `reason = -1` to omit the optional RFC 5280 CRLReason code.
//
// Example:
//   cert_der = [0x30, 0x03, ...], reason = 4
//   returns: true, out_json = "{\"certificate\":\"...\",\"reason\":4}"
fn acme_build_revoke_cert_payload<B>(
    cert_der: const u8[:],
    out_json: B&,
    reason:   i64 = -1,
) -> bool {
    guard cert_der.len > 0 else { return false; }
    guard reason == -1 || (reason >= 0 && reason <= 10 && reason != 7) else { return false; }
    var committed = false;
    defer if !committed { out_json.resize(0); };
    out_json.clear();
    guard out_json.try_append("{\"certificate\":\"") else { return false; }
    var cert_b64: u8[>..] = [];
    core::base64url_encode(cert_der, cert_b64);
    guard out_json.try_append(cert_b64[..]) && out_json.try_push('"' as u8) else { return false; }
    if reason >= 0 {
        guard out_json.try_append(",\"reason\":") else { return false; }
        var rbuf: u8[..16] = [];
        reason.format_i64_dec(rbuf);
        guard out_json.try_append(rbuf[..]) else { return false; }
    }
    guard out_json.try_push('}' as u8) else { return false; }
    committed = true;
    return true;
}

// RFC 8555 Section 7.6: Certificate Revocation - signs a `revokeCert` Flattened JWS request.
fn acme_sign_revoke_cert_jws(
    priv_key:   const u8[32]&,
    revoke_url: const u8[:],
    nonce:      const u8[:],
    kid:        const u8[:],
    cert_der:   const u8[:],
    out_jws:    u8[>..]&,
    reason:     i64  = -1,
    allow_http: bool = false,
) -> bool {
    var payload: u8[>..] = [];
    guard acme_build_revoke_cert_payload(cert_der, payload, reason) else { return false; }
    return acme_sign_jws_es256(priv_key, revoke_url, nonce, kid, payload[..], out_jws, allow_http);
}

// RFC 8555 Section 7.3.5: Account Key Rollover - builds nested inner (`new_priv_key`, no nonce)
// and outer (`old_priv_key`, `kid = account_url`, `nonce`) Flattened JWS payload for `keyChange`.
fn acme_sign_key_change_jws(
    old_priv_key:   const u8[32]&,
    new_priv_key:   const u8[32]&,
    key_change_url: const u8[:],
    nonce:          const u8[:],
    account_url:    const u8[:],
    out_jws:        u8[>..]&,
    allow_http:     bool = false,
) -> bool {
    guard is_valid_acme_http_url(key_change_url, allow_http) else { return false; }
    guard is_valid_acme_http_url(account_url, allow_http) else { return false; }
    let old_jwk, ok_old = acme_make_p256_jwk(old_priv_key);
    guard ok_old else { return false; }
    var old_jwk_json: u8[..512] = [];
    guard compute_canonical_jwk(old_jwk, old_jwk_json) else { return false; }

    var inner_payload: u8[>..] = [];
    defer core::secure_zeroize_slice(inner_payload[..]);
    inner_payload.append("{\"account\":");
    goose_core::format_json_string(inner_payload, account_url);
    inner_payload.append(",\"oldKey\":");
    inner_payload.append(old_jwk_json[..]);
    inner_payload.push('}');

    var inner_jws: u8[>..] = [];
    defer core::secure_zeroize_slice(inner_jws[..]);
    guard sign_acme_jws_es256_core(
        new_priv_key,
        key_change_url,
        "",
        "",
        AcmeNonceMode.Omit,
        inner_payload[..],
        inner_jws,
        allow_http,
    ) else {
        return false;
    }
    return acme_sign_jws_es256(
        old_priv_key,
        key_change_url,
        nonce,
        account_url,
        inner_jws[..],
        out_jws,
        allow_http,
    );
}

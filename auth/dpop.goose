// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// OAuth 2.0 DPoP proof creation, request attachment, and replay protection (RFC 9449).
// ============================================================================
// OAuth 2.0 DPoP Proofs (auth/dpop.goose, RFC 9449)
// ----------------------------------------------------------------------------
//   mint   -> create_dpop_proof / create_dpop_proof_es256
//   attach -> try_attach_dpop{,_with_prev} / attach_dpop / extract_dpop_nonce{,_spill}
//   verify -> verify_dpop_{proof,token_request}{,_with_replay_cache}
//   replay -> check_and_record_dpop_jti{,_for_jkt} (DPoPReplayCache)
//
// Usage:
//   var proof: u8[..2048] = [];
//   let ok = auth::create_dpop_proof(sk, "POST", uri, tok, nonce, now_sec, jti, proof);
// ============================================================================
namespace wing_auth;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import http.headers;
import http.request;
import rfc.http;
import .types;
import .internal;
import .dpop_leaf_internal;
import .dpop_claims;
import .dpop_internal;

namespace auth_internal = wing_auth_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// RFC 9449 Section 4.2: Creates an Ed25519 DPoP proof JWT with embedded JWK into `out`.
fn create_dpop_proof<B>(
    key:          const u8[:],
    method:       const u8[:],
    target_uri:   const u8[:],
    access_token: const u8[:],
    nonce:        const u8[:],
    now_sec:      i64,
    jti:          const u8[:],
    out:          B&,
) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };

    guard key.len == 32 || key.len == 64 else { return false; }
    guard key.len >= 32 else { return false; }
    var seed: u8[32] = [0; 32];
    defer core::secure_zeroize_32(seed);
    for i in 32 { seed[i] = key[i]; }
    var pub_key = core::ed25519_public_key(seed);
    if key.len == 64 {
        guard core::ct_eq_bytes(pub_key[..], key[32..64]) else { return false; }
    }

    var norm_uri: u8[..2048] = [];
    guard normalize_dpop_target_uri(target_uri, norm_uri) else { return false; }

    var x_b64: u8[..64] = [];
    core::base64url_encode(pub_key[..], x_b64);
    var hdr_json: u8[..256] = [];
    hdr_json.append("{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"");
    hdr_json.append(x_b64[..]);
    hdr_json.append("\"}}");

    var clm_json: u8[..4096] = [];
    defer core::secure_zeroize_slice(clm_json[..]);
    guard build_dpop_claims_json(method, norm_uri[..], access_token, nonce, now_sec, jti, clm_json) else {
        return false;
    }

    var signing_input: u8[..8192] = [];
    defer core::secure_zeroize_slice(signing_input[..]);
    core::base64url_encode(hdr_json[..], signing_input);
    signing_input.push('.');
    core::base64url_encode(clm_json[..], signing_input);

    var sig = core::ed25519_sign_with_pub(seed, pub_key, signing_input[..]);
    defer core::secure_zeroize_64(sig);
    var sig_b64: u8[..128] = [];
    defer core::secure_zeroize_slice(sig_b64[..]);
    core::base64url_encode(sig[..], sig_b64);

    out.clear();
    guard out.try_append(signing_input[..]) && out.try_push('.' as u8) && out.try_append(sig_b64[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// RFC 9449 Section 4.2: Creates an ECDSA P-256 (ES256) DPoP proof JWT with embedded JWK into `out`.
fn create_dpop_proof_es256<B>(
    priv_key:     const u8[32]&,
    method:       const u8[:],
    target_uri:   const u8[:],
    access_token: const u8[:],
    nonce:        const u8[:],
    now_sec:      i64,
    jti:          const u8[:],
    out:          B&,
) -> bool {
    var committed = false;
    defer if !committed { out.resize(0); };

    guard core::is_valid_p256_private_key(priv_key) else { return false; }
    var norm_uri: u8[..2048] = [];
    guard normalize_dpop_target_uri(target_uri, norm_uri) else { return false; }

    let pub_uncomp = core::ecdsa_p256_public_key(priv_key);
    guard pub_uncomp[0] == 0x04 else { return false; }
    var x_b64: u8[..64] = [];
    var y_b64: u8[..64] = [];
    core::base64url_encode(pub_uncomp[1..33], x_b64);
    core::base64url_encode(pub_uncomp[33..65], y_b64);

    var hdr_json: u8[..512] = [];
    hdr_json.append("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"");
    hdr_json.append(x_b64[..]);
    hdr_json.append("\",\"y\":\"");
    hdr_json.append(y_b64[..]);
    hdr_json.append("\"}}");

    var clm_json: u8[..4096] = [];
    defer core::secure_zeroize_slice(clm_json[..]);
    guard build_dpop_claims_json(method, norm_uri[..], access_token, nonce, now_sec, jti, clm_json) else {
        return false;
    }

    var signing_input: u8[..8192] = [];
    defer core::secure_zeroize_slice(signing_input[..]);
    core::base64url_encode(hdr_json[..], signing_input);
    signing_input.push('.');
    core::base64url_encode(clm_json[..], signing_input);

    var sig = core::ecdsa_p256_sign(priv_key, signing_input[..]);
    defer core::secure_zeroize_64(sig);
    var sig_b64: u8[..128] = [];
    defer core::secure_zeroize_slice(sig_b64[..]);
    core::base64url_encode(sig[..], sig_b64);

    out.clear();
    guard out.try_append(signing_input[..]) && out.try_push('.' as u8) && out.try_append(sig_b64[..]) else {
        return false;
    }
    committed = true;
    return true;
}

// RFC 9449 Section 4.3: Verifies a DPoP proof JWT against key/jkt binding, method, normalized URI, nonce, ath, and iat.
// Verifies a DPoP proof JWT on a resource server (against a known client public key), without
// replay tracking. Use verify_dpop_proof_with_replay_cache in production to reject replayed jti
// values, or verify_dpop_token_request* on the AS token endpoint where the proof is self-bound
// and has no ath claim.
// Defense(dpop-jti-iat-strict): Rejects missing/empty jti, non-positive iat, symmetric algs, and
// private-seed keys (RFC 9449 Section 4.3).
fn verify_dpop_proof(
    jwt:             const u8[:],
    key:             const u8[:],
    expected_method: const u8[:],
    expected_uri:    const u8[:],
    access_token:    const u8[:] = "",
    expected_nonce:  const u8[:] = "",
    now_sec:         i64         = 0,
    max_age_sec:     i64         = 300,
    max_skew_sec:    i64         = 60,
    expected_jkt:    const u8[:] = "",
    expected_alg:    const u8[:] = "EdDSA",
) -> bool {
    var parsed_claims = DPoPClaims { .. };
    let ctx = auth_internal::DpopVerifyCtx {
        jwt:             jwt,
        key:             key,
        expected_method: expected_method,
        expected_uri:    expected_uri,
        access_token:    access_token,
        expected_nonce:  expected_nonce,
        now_sec:         now_sec,
        max_age_sec:     max_age_sec,
        max_skew_sec:    max_skew_sec,
        expected_jkt:    expected_jkt,
        expected_alg:    expected_alg,
        ..
    };
    return auth_internal::verify_dpop_proof_into_claims(ctx, parsed_claims);
}

// RFC 9449 Section 5: Verifies a self-bound DPoP proof on an authorization server token endpoint
// (no expected key or ath claim) and writes the RFC 7638 thumbprint to out_jkt.
// Use verify_dpop_token_request_with_replay_cache in production to reject replayed jti values;
// use verify_dpop_proof* on resource servers where the client key is already bound to the token.
fn verify_dpop_token_request<B>(
    jwt:             const u8[:],
    expected_method: const u8[:],
    expected_uri:    const u8[:],
    now_sec:         i64,
    out_jkt:         B&,
    expected_nonce:  const u8[:] = "",
    max_age_sec:     i64         = 300,
    max_skew_sec:    i64         = 60,
    expected_alg:    const u8[:] = "",
) -> bool {
    var jkt_buf: u8[..64] = [];
    var parsed_claims = DPoPClaims { .. };
    let ctx = auth_internal::DpopVerifyCtx {
        jwt:              jwt,
        expected_method:  expected_method,
        expected_uri:     expected_uri,
        expected_nonce:   expected_nonce,
        now_sec:          now_sec,
        max_age_sec:      max_age_sec,
        max_skew_sec:     max_skew_sec,
        expected_alg:     expected_alg,
        allow_self_bound: true,
        ..
    };
    guard auth_internal::verify_dpop_proof_core(ctx, jkt_buf, parsed_claims) else {
        out_jkt.resize(0);
        return false;
    }
    guard out_jkt.try_set(jkt_buf[..]) else {
        out_jkt.resize(0);
        return false;
    }
    return true;
}

inline fn is_all_ascii_vchar(s: const u8[:]) -> bool {
    for b in s {
        guard goose_core::is_ascii_vchar(b) else { return false; }
    }
    return true;
}

fn try_attach_dpop_with_prev<R>(
    req:          R&,
    prev:         const u8[:],
    proof:        const u8[:],
    access_token: const u8[:] = "",
) -> bool {
    guard proof.len > 0 && proof.len <= 4096 && is_all_ascii_vchar(proof) else { return false; }
    var auth_val: u8[..4096] = [];
    defer core::secure_zeroize_slice(auth_val[..]);
    var prev_dpop: u8[..4096] = [];
    defer core::secure_zeroize_slice(prev_dpop[..]);
    var had_prev_dpop = false;
    if access_token.len > 0 {
        guard access_token.len <= 4091 && is_all_ascii_vchar(access_token) else { return false; }
        if prev.len > 0 {
            guard prev_dpop.try_set(prev) else { return false; }
            had_prev_dpop = true;
        }
        guard auth_val.try_append("DPoP ") && auth_val.try_append(access_token) else { return false; }
    }
    guard http::try_set_header(req, rfc::DPOP_HEADER, proof) else { return false; }
    if access_token.len > 0 {
        if !http::try_set_header(req, "Authorization", auth_val[..]) {
            if had_prev_dpop {
                let _ = http::try_set_header(req, rfc::DPOP_HEADER, prev_dpop[..]);
            } else {
                let _ = http::remove_header(req, rfc::DPOP_HEADER);
            }
            return false;
        }
    }
    return true;
}

// RFC 9449 Section 7.1: Attaches `DPoP: <proof>` and optional `Authorization: DPoP <access_token>`
// headers to `req` using checked header insertion so oversized values fail closed.
// Defense(dpop-attach-vchar-rollback): Requires strict VCHAR (0x21..0x7E) on proof and token,
// rejecting spaces and non-ASCII bytes, and restores/removes DPoP if setting Authorization fails.
fn try_attach_dpop(req: http::Request&, proof: const u8[:], access_token: const u8[:] = "") -> bool {
    var prev_buf: u8[..4096] = [];
    defer core::secure_zeroize_slice(prev_buf[..]);
    let prev = http::header(req, rfc::DPOP_HEADER);
    if prev.len > 0 {
        guard prev_buf.try_set(prev) else { return false; }
    }
    return try_attach_dpop_with_prev(req, prev_buf[..], proof, access_token);
}

fn try_attach_dpop(req: http::HeaderMap&, proof: const u8[:], access_token: const u8[:] = "") -> bool {
    var prev_buf: u8[..4096] = [];
    defer core::secure_zeroize_slice(prev_buf[..]);
    let prev = http::get_header(req, rfc::DPOP_HEADER);
    if prev.len > 0 {
        guard prev_buf.try_set(prev) else { return false; }
    }
    return try_attach_dpop_with_prev(req, prev_buf[..], proof, access_token);
}

// RFC 9449 Section 7.1: Attaches `DPoP: <proof>` and optional `Authorization: DPoP <access_token>` headers to `req`.
fn attach_dpop<R>(req: R&, proof: const u8[:], access_token: const u8[:] = "") {
    let _ = try_attach_dpop(req, proof, access_token);
}

// RFC 9449 Section 8.1: Extracts a unique, syntactically valid `DPoP-Nonce` header from `headers`.
//
// Example:
//   headers contains "DPoP-Nonce: server_nonce_retry_456"
//   returns: "server_nonce_retry_456", ok = true
fn extract_dpop_nonce(headers: const http::HeaderMap&) -> const u8[:], bool {
    var found_idx: i64 = -1;
    for &e, i in headers.entries {
        if http::entry_name(headers, e).eq_ascii_fold(rfc::DPOP_NONCE_HEADER) {
            guard found_idx < 0 else { return "", false; }
            found_idx = i;
        }
    }
    guard found_idx >= 0 && found_idx < headers.entries.len else { return "", false; }
    let val = http::entry_value(headers, headers.entries[found_idx]);
    guard rfc::is_valid_dpop_nonce(val) else { return "", false; }
    return val, true;
}

// Extracts a unique `DPoP-Nonce` header value into `out`.
//
// Example:
//   headers contains "DPoP-Nonce: server_nonce_retry_456"
//   returns: true, out = "server_nonce_retry_456"
fn extract_dpop_nonce<B>(headers: const http::HeaderMap&, out: B&) -> bool {
    let val, ok = extract_dpop_nonce(headers);
    guard ok && out.try_set(val) else {
        out.resize(0);
        return false;
    }
    return true;
}

// RFC 9449 Section 8.1: Extracts a unique, syntactically valid `DPoP-Nonce` header across `headers` and `arena`.
//
// Example:
//   headers + arena contain a single "DPoP-Nonce: server_nonce_retry_456"
//   returns: "server_nonce_retry_456", ok = true
fn extract_dpop_nonce_spill(
    headers: const http::HeaderMap&,
    arena:   const http::OverflowArena&,
) -> const u8[:], bool {
    var val: const u8[:] = headers.raw_buf[..0];
    var seen = false;
    for i in http::header_count_spill(headers, arena) {
        let e, ok = http::header_entry_at_spill(headers, arena, i);
        guard ok && http::entry_name_spill(headers, arena, e).eq_ascii_fold(rfc::DPOP_NONCE_HEADER) else {
            continue;
        }
        guard !seen else { return "", false; }
        val = http::entry_value_spill(headers, arena, e);
        seen = true;
    }
    guard seen && rfc::is_valid_dpop_nonce(val) else { return "", false; }
    return val, true;
}

// Extracts a unique `DPoP-Nonce` header value across `headers` and `arena` into `out`.
//
// Example:
//   headers + arena contain "DPoP-Nonce: server_nonce_retry_456"
//   returns: true, out = "server_nonce_retry_456"
fn extract_dpop_nonce_spill<B>(
    headers: const http::HeaderMap&,
    arena:   const http::OverflowArena&,
    out:     B&,
) -> bool {
    let val, ok = extract_dpop_nonce_spill(headers, arena);
    guard ok && out.try_set(val) else {
        out.resize(0);
        return false;
    }
    return true;
}

inline fn dpop_purge_and_scan_jti(
    cache:          DPoPReplayCache&,
    jkt_hash:       const u8[32]&,
    jti_hash:       const u8[32]&,
    now_sec:        i64,
    tick:           u64,
    same_jkt_count: i64&,
    same_lru_idx:   i64&,
    global_lru_idx: i64&,
) -> bool {
    var write_idx: i64 = 0;
    var is_dup = false;
    var same_lru_seq = goose_core::U64_MAX;
    var global_lru_seq = goose_core::U64_MAX;
    same_jkt_count = 0;
    same_lru_idx = -1;
    global_lru_idx = -1;

    for i in cache.entries.len {
        var e .= cache.entries[i];
        guard e.expires_at_sec >= now_sec else { continue; }
        let same_jkt = core::ct_eq_tag32(e.jkt_hash, jkt_hash);
        if same_jkt && core::ct_eq_tag32(e.jti_hash, jti_hash) {
            e.last_used_seq = tick;
            is_dup = true;
        }
        guard write_idx >= 0 && write_idx < cache.entries.len else { break; }
        if write_idx != i {
            cache.entries[write_idx] = e;
        }
        if same_jkt {
            same_jkt_count++;
            if e.last_used_seq <= same_lru_seq {
                same_lru_seq = e.last_used_seq;
                same_lru_idx = write_idx;
            }
        }
        if e.last_used_seq <= global_lru_seq {
            global_lru_seq = e.last_used_seq;
            global_lru_idx = write_idx;
        }
        write_idx++;
    }
    cache.entries.resize(write_idx);
    return !is_dup;
}

const DPOP_MAX_ENTRIES_PER_JKT: i64 = 64;

// RFC 9449 Section 4.3: Checks for JTI replay in `cache` scoped per-`jkt` with LRU eviction on saturation.
fn check_and_record_dpop_jti_for_jkt(
    cache:        DPoPReplayCache&,
    jkt:          const u8[:],
    jti:          const u8[:],
    now_sec:      i64,
    ttl_sec:      i64 = 300,
    max_skew_sec: i64 = 60,
    iat_sec:      i64 = 0,
) -> bool {
    guard now_sec > 0 && ttl_sec >= 0 && max_skew_sec >= 0 else { return false; }
    guard jkt.len > 0 && jkt.len <= 128 && jti.len > 0 && jti.len <= 512 else { return false; }

    cache.next_seq = goose_core::add_sat_u64(cache.next_seq, 1);
    let tick = cache.next_seq;
    let jkt_hash = core::sha256(jkt);
    let jti_hash = core::sha256(jti);

    var same_count:     i64 = 0;
    var same_lru_idx:   i64 = -1;
    var global_lru_idx: i64 = -1;
    guard dpop_purge_and_scan_jti(
        cache, jkt_hash, jti_hash, now_sec, tick, same_count, same_lru_idx, global_lru_idx,
    ) else {
        return false;
    }

    let base_sec = if iat_sec > now_sec { iat_sec } else { now_sec };
    let entry = DPoPJtiEntry {
        jkt_hash:       jkt_hash,
        jti_hash:       jti_hash,
        expires_at_sec: goose_core::add_sat_i64(base_sec, goose_core::add_sat_i64(ttl_sec, max_skew_sec)),
        last_used_seq:  tick,
    };
    // RFC 9449 Section 11.1: Fail closed on saturation rather than evicting unexpired JTI entries.
    guard same_count < DPOP_MAX_ENTRIES_PER_JKT && cache.entries.len < cache.entries.cap else {
        return false;
    }
    return cache.entries.try_push(entry);
}

// RFC 9449 Section 4.3: Checks for JTI replay in `cache`, purges expired entries, and fails closed if full.
fn check_and_record_dpop_jti(
    cache:        DPoPReplayCache&,
    jti:          const u8[:],
    now_sec:      i64,
    ttl_sec:      i64 = 300,
    max_skew_sec: i64 = 60,
    iat_sec:      i64 = 0,
) -> bool {
    guard now_sec > 0 && ttl_sec >= 0 && max_skew_sec >= 0 else { return false; }
    guard jti.len > 0 && jti.len <= 512 else { return false; }

    cache.next_seq = goose_core::add_sat_u64(cache.next_seq, 1);
    let tick = cache.next_seq;
    let zero_jkt: u8[32] = [0; 32];
    let jti_hash = core::sha256(jti);

    var same_count:     i64 = 0;
    var same_lru_idx:   i64 = -1;
    var global_lru_idx: i64 = -1;
    guard dpop_purge_and_scan_jti(
        cache, zero_jkt, jti_hash, now_sec, tick, same_count, same_lru_idx, global_lru_idx,
    ) else {
        return false;
    }

    // RFC 9449 Section 11.1: Fail closed when unscoped cache is saturated with unexpired JTIs.
    guard cache.entries.len < cache.entries.cap else { return false; }

    let base_sec = if iat_sec > now_sec { iat_sec } else { now_sec };
    let entry = DPoPJtiEntry {
        jkt_hash:       zero_jkt,
        jti_hash:       jti_hash,
        expires_at_sec: goose_core::add_sat_i64(base_sec, goose_core::add_sat_i64(ttl_sec, max_skew_sec)),
        last_used_seq:  tick,
    };
    return cache.entries.try_push(entry);
}

// Same as verify_dpop_proof, plus atomic per-jkt jti replay rejection using cache (RFC 9449 §4.3).
// Requires now_sec > 0. Prefer this over verify_dpop_proof on resource servers.
fn verify_dpop_proof_with_replay_cache(
    cache:           DPoPReplayCache&,
    jwt:             const u8[:],
    key:             const u8[:],
    expected_method: const u8[:],
    expected_uri:    const u8[:],
    now_sec:         i64,
    access_token:    const u8[:] = "",
    expected_nonce:  const u8[:] = "",
    max_age_sec:     i64         = 300,
    max_skew_sec:    i64         = 60,
    expected_jkt:    const u8[:] = "",
    expected_alg:    const u8[:] = "EdDSA",
) -> bool {
    guard now_sec > 0 else { return false; }
    var jkt_buf: u8[..64] = [];
    var parsed_claims = DPoPClaims { .. };
    let ctx = auth_internal::DpopVerifyCtx {
        jwt:             jwt,
        key:             key,
        expected_method: expected_method,
        expected_uri:    expected_uri,
        access_token:    access_token,
        expected_nonce:  expected_nonce,
        now_sec:         now_sec,
        max_age_sec:     max_age_sec,
        max_skew_sec:    max_skew_sec,
        expected_jkt:    expected_jkt,
        expected_alg:    expected_alg,
        ..
    };
    guard auth_internal::verify_dpop_proof_core(ctx, jkt_buf, parsed_claims) else { return false; }
    return check_and_record_dpop_jti_for_jkt(
        cache, jkt_buf[..], parsed_claims.jti[..], now_sec, max_age_sec, max_skew_sec, parsed_claims.iat,
    );
}

// Same as verify_dpop_token_request, plus atomic per-jkt jti replay rejection using cache.
// Requires now_sec > 0. Prefer this over verify_dpop_token_request on AS token endpoints.
fn verify_dpop_token_request_with_replay_cache<B>(
    cache:           DPoPReplayCache&,
    jwt:             const u8[:],
    expected_method: const u8[:],
    expected_uri:    const u8[:],
    now_sec:         i64,
    out_jkt:         B&,
    expected_nonce:  const u8[:] = "",
    max_age_sec:     i64         = 300,
    max_skew_sec:    i64         = 60,
    expected_alg:    const u8[:] = "",
) -> bool {
    guard now_sec > 0 else {
        out_jkt.resize(0);
        return false;
    }
    var jkt_buf: u8[..64] = [];
    var parsed_claims = DPoPClaims { .. };
    let ctx = auth_internal::DpopVerifyCtx {
        jwt:              jwt,
        expected_method:  expected_method,
        expected_uri:     expected_uri,
        expected_nonce:   expected_nonce,
        now_sec:          now_sec,
        max_age_sec:      max_age_sec,
        max_skew_sec:     max_skew_sec,
        expected_alg:     expected_alg,
        allow_self_bound: true,
        ..
    };
    guard auth_internal::verify_dpop_proof_core(ctx, jkt_buf, parsed_claims) else {
        out_jkt.resize(0);
        return false;
    }
    guard out_jkt.try_set(jkt_buf[..]) else {
        out_jkt.resize(0);
        return false;
    }
    guard check_and_record_dpop_jti_for_jkt(
        cache, jkt_buf[..], parsed_claims.jti[..], now_sec, max_age_sec, max_skew_sec, parsed_claims.iat,
    ) else {
        out_jkt.resize(0);
        return false;
    }
    return true;
}

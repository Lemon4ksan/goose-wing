// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ===
// Standalone RFC 8725 / JOSE / DPoP / RFC 9530 / RFC 9421 conformance vector verifier.
//
//   vectors.json ---> json::reader ---> suite dispatch ---> wing_auth / wing_http
//                                            |
//                                            +--> exit(1) on parse error or mismatch
// ===

import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;

struct SuiteStats {
    passed: i64 = 0,
    failed: i64 = 0,
}

struct VectorRunner {
    jwt_stats:    SuiteStats = SuiteStats { .. },
    dpop_stats:   SuiteStats = SuiteStats { .. },
    digest_stats: SuiteStats = SuiteStats { .. },
    sig_stats:    SuiteStats = SuiteStats { .. },
    parse_errors: i64        = 0,
}

struct JwtVector {
    id:                u8[..64]   = [],
    rfc:               u8[..64]   = [],
    mode:              u8[..32]   = [],
    polarity:          u8[..16]   = [],
    token:             u8[..2048] = [],
    secret:            u8[..128]  = [],
    expected_alg:      u8[..16]   = [],
    expected_issuer:   u8[..128]  = [],
    expected_audience: u8[..128]  = [],
    expected_subject:  u8[..128]  = [],
    expected_typ:      u8[..32]   = [],
    supported_crit:    u8[..32]   = [],
    expected_error:    u8[..32]   = [],
    alg:               u8[..16]   = [],
    key_b64u:          u8[..128]  = [],
    signing_input:     u8[..512]  = [],
    sig_b64u:          u8[..512]  = [],
    n_b64u:            u8[..512]  = [],
    e_b64u:            u8[..32]   = [],
    seed_b64u:         u8[..64]   = [],
    pub_b64u:          u8[..64]   = [],
    kid:               u8[..64]   = [],
    iss:               u8[..128]  = [],
    sub:               u8[..128]  = [],
    aud:               u8[..128]  = [],
    now_sec:           i64        = 0,
    leeway_seconds:    i64        = 0,
    exp:               i64        = 0,
    flip_sig_bit:      bool       = false,
    expected_ok:       bool       = false,
    require_exp:       bool       = true,
    require_nbf:       bool       = false,
    has_expected_ok:   bool       = false,
    has_leeway:        bool       = false,
    has_require_exp:   bool       = false,
    has_require_nbf:   bool       = false,
}

struct DpopVector {
    id:              u8[..64]  = [],
    rfc:             u8[..64]  = [],
    mode:            u8[..32]  = [],
    polarity:        u8[..16]  = [],
    seed_b64u:       u8[..64]  = [],
    pub_b64u:        u8[..64]  = [],
    header_json:     u8[..512] = [],
    claims_json:     u8[..512] = [],
    method:          u8[..16]  = [],
    uri:             u8[..256] = [],
    expected_method: u8[..16]  = [],
    expected_uri:    u8[..256] = [],
    access_token:    u8[..128] = [],
    nonce:           u8[..128] = [],
    jti:             u8[..128] = [],
    alt_jti:         u8[..128] = [],
    expected_jkt:    u8[..64]  = [],
    expected_alg:    u8[..16]  = [],
    now_sec:         i64       = 0,
    use_seed_as_key: bool      = false,
    expected_ok:     bool      = false,
    has_expected_ok: bool      = false,
}

struct DigestVector {
    id:              u8[..64]       = [],
    rfc:             u8[..64]       = [],
    mode:            u8[..32]       = [],
    polarity:        u8[..16]       = [],
    alg:             u8[..16]       = [],
    body:            u8[..256]      = [],
    header_value:    u8[..256]      = [],
    chunks:          u8[..128][..8] = [],
    check_format:    bool           = false,
    expected_ok:     bool           = false,
    has_expected_ok: bool           = false,
}

struct SigVector {
    id:                  u8[..64]       = [],
    rfc:                 u8[..64]       = [],
    mode:                u8[..32]       = [],
    polarity:            u8[..16]       = [],
    method:              u8[..16]       = [],
    url:                 u8[..256]      = [],
    content_type:        u8[..64]       = [],
    label:               u8[..32]       = [],
    key_id:              u8[..64]       = [],
    alg:                 u8[..32]       = [],
    created:             i64            = 0,
    expires:             i64            = 0,
    components:          u8[..96][..16] = [],
    key:                 u8[..128]      = [],
    verify_key:          u8[..128]      = [],
    seed_b64u:           u8[..64]       = [],
    signature_input:     u8[..512]      = [],
    signature:           u8[..256]      = [],
    expected_sig_base:   u8[..1024]     = [],
    tamper_content_type: u8[..64]       = [],
    tamper_method:       u8[..16]       = [],
    now_sec:             i64            = 0,
    expected_ok:         bool           = false,
    has_expected_ok:     bool           = false,
}

fn record_result(
    stats:  SuiteStats&,
    suite:  const u8[:],
    id:     const u8[:],
    ok:     bool,
    detail: const u8[:],
) {
    if ok {
        stats.passed++;
        return;
    }
    stats.failed++;
    print("FAIL ", suite, "/", id, ": ", detail);
}

// Parses a JOSE algorithm name into `auth::JwtAlg` without falling back to a valid variant.
//
// Example:
//   name = "HS256"
//   returns: JwtAlg.HS256, ok = true
fn parse_jwt_alg_strict(name: const u8[:]) -> auth::JwtAlg, bool {
    if name == "none" { return auth::JwtAlg.None, true; }
    if name == "HS256" { return auth::JwtAlg.HS256, true; }
    if name == "HS384" { return auth::JwtAlg.HS384, true; }
    if name == "HS512" { return auth::JwtAlg.HS512, true; }
    if name == "EdDSA" { return auth::JwtAlg.EdDSA, true; }
    if name == "ES256" { return auth::JwtAlg.ES256, true; }
    if name == "ES384" { return auth::JwtAlg.ES384, true; }
    if name == "RS256" { return auth::JwtAlg.RS256, true; }
    if name == "RS384" { return auth::JwtAlg.RS384, true; }
    if name == "RS512" { return auth::JwtAlg.RS512, true; }
    if name == "PS256" { return auth::JwtAlg.PS256, true; }
    if name == "PS384" { return auth::JwtAlg.PS384, true; }
    if name == "PS512" { return auth::JwtAlg.PS512, true; }
    return auth::JwtAlg.Unknown, false;
}

// Parses a `wing_auth::JwtError` variant name strictly without silent fallback.
//
// Example:
//   name = "AlgorithmMismatch"
//   returns: JwtError.AlgorithmMismatch, ok = true
fn parse_jwt_error_strict(name: const u8[:]) -> auth::JwtError, bool {
    if name == "None" { return auth::JwtError.None, true; }
    if name == "MalformedToken" { return auth::JwtError.MalformedToken, true; }
    if name == "InvalidBase64" { return auth::JwtError.InvalidBase64, true; }
    if name == "InvalidHeaderJson" { return auth::JwtError.InvalidHeaderJson, true; }
    if name == "InvalidClaimsJson" { return auth::JwtError.InvalidClaimsJson, true; }
    if name == "UnsupportedAlgorithm" { return auth::JwtError.UnsupportedAlgorithm, true; }
    if name == "AlgorithmMismatch" { return auth::JwtError.AlgorithmMismatch, true; }
    if name == "SignatureInvalid" { return auth::JwtError.SignatureInvalid, true; }
    if name == "TokenExpired" { return auth::JwtError.TokenExpired, true; }
    if name == "TokenNotYetValid" { return auth::JwtError.TokenNotYetValid, true; }
    if name == "IssuerMismatch" { return auth::JwtError.IssuerMismatch, true; }
    if name == "AudienceMismatch" { return auth::JwtError.AudienceMismatch, true; }
    if name == "SubjectMismatch" { return auth::JwtError.SubjectMismatch, true; }
    if name == "KeyNotFound" { return auth::JwtError.KeyNotFound, true; }
    if name == "CriticalHeaderUnsupported" {
        return auth::JwtError.CriticalHeaderUnsupported, true;
    }
    if name == "TypeMismatch" { return auth::JwtError.TypeMismatch, true; }
    return auth::JwtError.MalformedToken, false;
}

fn read_json_i64(reader: json::Reader&, out_val: i64&) -> bool {
    let p = json::peek(reader);
    guard p == '-' || goose_core::is_ascii_digit(p) else {
        json::skip(reader);
        return false;
    }
    let num = json::read_number(reader);
    guard num >= -9223372036854774784.0 && num <= 9223372036854774784.0 else {
        return false;
    }
    out_val = num as! i64;
    return true;
}

fn read_json_bool(reader: json::Reader&, out_val: bool&) -> bool {
    let p = json::peek(reader);
    guard p == 't' || p == 'f' else {
        json::skip(reader);
        return false;
    }
    out_val = json::read_bool(reader);
    return true;
}

// Decodes an unpadded Base64URL string into an exact 32-byte array.
//
// Example:
//   b64u = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
//   returns: true, out populated with 32 decoded bytes
fn decode_exact_32_b64u(b64u: const u8[:], out: u8[32]&) -> bool {
    var buf: u8[..64] = [];
    guard core::base64url_decode(b64u, buf) && buf.len == 32 else { return false; }
    for i in 32 { out[i] = buf[i]; }
    return true;
}

fn build_jwt_opts(vec: const JwtVector&, opts: auth::JwtValidationOptions&) -> bool {
    let exp_alg, ok_alg = parse_jwt_alg_strict(vec.expected_alg[..]);
    guard ok_alg else { return false; }
    opts = auth::default_jwt_validation_options(exp_alg);
    guard opts.expected_issuer.try_set(vec.expected_issuer[..]) &&
          opts.expected_audience.try_set(vec.expected_audience[..]) &&
          opts.expected_subject.try_set(vec.expected_subject[..]) &&
          opts.expected_typ.try_set(vec.expected_typ[..]) else {
        return false;
    }
    if vec.has_leeway { opts.leeway_seconds = vec.leeway_seconds; }
    if vec.has_require_exp { opts.require_exp = vec.require_exp; }
    if vec.has_require_nbf { opts.require_nbf = vec.require_nbf; }
    if vec.supported_crit.len > 0 {
        guard auth::add_supported_crit(opts, vec.supported_crit[..]) else { return false; }
    }
    return true;
}

fn eval_jwt_hmac_mode(vec: const JwtVector&, stats: SuiteStats&) {
    var opts = auth::JwtValidationOptions { .. };
    let want_err, ok_err = parse_jwt_error_strict(vec.expected_error[..]);
    guard build_jwt_opts(vec, opts) && ok_err else {
        record_result(stats, "rfc8725_jwt", vec.id[..], false, "invalid options or expected_error");
        return;
    }
    var out_hdr = auth::JwtHeader { .. };
    var out_clm = auth::JwtClaims { .. };
    let got_err = auth::verify_jwt_hmac(
        vec.token[..],
        vec.secret[..],
        opts,
        vec.now_sec,
        out_hdr,
        out_clm,
    );
    record_result(stats, "rfc8725_jwt", vec.id[..], got_err == want_err, "JwtError mismatch");
}

fn eval_jwt_sig_mode(vec: const JwtVector&, stats: SuiteStats&) {
    guard vec.has_expected_ok else {
        record_result(stats, "rfc8725_jwt", vec.id[..], false, "missing expected_ok");
        return;
    }
    if vec.mode == "verify_jwt_hmac_sig" {
        let alg, ok_alg = parse_jwt_alg_strict(vec.alg[..]);
        var key_b: u8[..128] = [];
        var sig_b: u8[..128] = [];
        guard ok_alg &&
              core::base64url_decode(vec.key_b64u[..], key_b) &&
              core::base64url_decode(vec.sig_b64u[..], sig_b) else {
            record_result(stats, "rfc8725_jwt", vec.id[..], false, "decode error");
            return;
        }
        if vec.flip_sig_bit && sig_b.len > 0 { sig_b[0] ^= 0x80; }
        let ok = auth::verify_jwt_hmac_signature(alg, key_b[..], vec.signing_input[..], sig_b[..]);
        record_result(stats, "rfc8725_jwt", vec.id[..], ok == vec.expected_ok, "hmac sig mismatch");
        return;
    }
    if vec.mode == "verify_jwt_rsa_sig" {
        let alg, ok_alg = parse_jwt_alg_strict(vec.alg[..]);
        var n_b:   u8[..512] = [];
        var e_b:   u8[..16]  = [];
        var sig_b: u8[..512] = [];
        guard ok_alg &&
              core::base64url_decode(vec.n_b64u[..], n_b) &&
              core::base64url_decode(vec.e_b64u[..], e_b) &&
              core::base64url_decode(vec.sig_b64u[..], sig_b) else {
            record_result(stats, "rfc8725_jwt", vec.id[..], false, "rsa decode error");
            return;
        }
        if vec.flip_sig_bit && sig_b.len > 0 { sig_b[0] ^= 0x01; }
        let ok = auth::verify_jwt_rsa_signature(
            alg,
            n_b[..],
            e_b[..],
            vec.signing_input[..],
            sig_b[..],
        );
        record_result(stats, "rfc8725_jwt", vec.id[..], ok == vec.expected_ok, "rsa sig mismatch");
        return;
    }
    var pub_k: u8[32]    = [0; 32];
    var sig_b: u8[..128] = [];
    guard decode_exact_32_b64u(vec.pub_b64u[..], pub_k) &&
          core::base64url_decode(vec.sig_b64u[..], sig_b) else {
        record_result(stats, "rfc8725_jwt", vec.id[..], false, "eddsa decode error");
        return;
    }
    if vec.flip_sig_bit && sig_b.len > 0 { sig_b[0] ^= 0x01; }
    let ok = auth::verify_jwt_eddsa_signature(pub_k, vec.signing_input[..], sig_b[..]);
    record_result(stats, "rfc8725_jwt", vec.id[..], ok == vec.expected_ok, "eddsa sig mismatch");
}

fn eval_jwt_asym_or_unencoded(vec: const JwtVector&, stats: SuiteStats&) {
    if vec.mode == "verify_jws_unencoded_hs256" {
        var key_b: u8[..128] = [];
        guard vec.has_expected_ok && core::base64url_decode(vec.key_b64u[..], key_b) else {
            record_result(stats, "rfc8725_jwt", vec.id[..], false, "bad unencoded vector");
            return;
        }
        let ok = auth::verify_jws_unencoded_hs256(vec.token[..], key_b[..]);
        record_result(stats, "rfc8725_jwt", vec.id[..], ok == vec.expected_ok, "rfc7797 mismatch");
        return;
    }
    let want_err, ok_err = parse_jwt_error_strict(vec.expected_error[..]);
    var opts = auth::JwtValidationOptions { .. };
    var out_h = auth::JwtHeader { .. };
    var out_c = auth::JwtClaims { .. };
    if vec.mode == "verify_jwt_eddsa" {
        var pub_k: u8[32] = [0; 32];
        guard ok_err && build_jwt_opts(vec, opts) &&
              decode_exact_32_b64u(vec.pub_b64u[..], pub_k) else {
            record_result(stats, "rfc8725_jwt", vec.id[..], false, "bad verify_jwt_eddsa input");
            return;
        }
        let got = auth::verify_jwt_eddsa(vec.token[..], pub_k, opts, vec.now_sec, out_h, out_c);
        record_result(stats, "rfc8725_jwt", vec.id[..], got == want_err, "eddsa JwtError mismatch");
        return;
    }
    if vec.mode == "verify_jwt_rsa" {
        var n_b: u8[..512] = [];
        var e_b: u8[..16]  = [];
        guard ok_err && build_jwt_opts(vec, opts) &&
              core::base64url_decode(vec.n_b64u[..], n_b) &&
              core::base64url_decode(vec.e_b64u[..], e_b) else {
            record_result(stats, "rfc8725_jwt", vec.id[..], false, "bad verify_jwt_rsa input");
            return;
        }
        let got = auth::verify_jwt_rsa(
            vec.token[..],
            n_b[..],
            e_b[..],
            opts,
            vec.now_sec,
            out_h,
            out_c,
        );
        record_result(stats, "rfc8725_jwt", vec.id[..], got == want_err, "rsa JwtError mismatch");
        return;
    }
    record_result(stats, "rfc8725_jwt", vec.id[..], false, "unknown jwt mode");
}

fn eval_jwt_sign_verify_eddsa(vec: const JwtVector&, stats: SuiteStats&) {
    var seed:  u8[32] = [0; 32];
    var pub_k: u8[32] = [0; 32];
    let want_err, ok_err = parse_jwt_error_strict(vec.expected_error[..]);
    guard ok_err && decode_exact_32_b64u(vec.seed_b64u[..], seed) &&
          decode_exact_32_b64u(vec.pub_b64u[..], pub_k) else {
        record_result(stats, "rfc8725_jwt", vec.id[..], false, "bad eddsa roundtrip input");
        return;
    }
    let derived = core::ed25519_public_key(seed);
    guard core::ct_eq_bytes(derived[..], pub_k[..]) else {
        record_result(stats, "rfc8725_jwt", vec.id[..], false, "ed25519 pubkey mismatch");
        return;
    }
    let hdr = auth::new_jwt_header(auth::JwtAlg.EdDSA, vec.kid[..]);
    var clm = auth::JwtClaims { exp: vec.exp, .. };
    guard clm.iss.try_set(vec.iss[..]) && clm.sub.try_set(vec.sub[..]) &&
          auth::set_audience(clm, vec.aud[..]) else {
        record_result(stats, "rfc8725_jwt", vec.id[..], false, "claim setup failed");
        return;
    }
    var token: u8[..2048] = [];
    guard auth::sign_jwt_eddsa(hdr, clm, seed, token) else {
        record_result(stats, "rfc8725_jwt", vec.id[..], false, "sign_jwt_eddsa failed");
        return;
    }
    var opts = auth::default_jwt_validation_options(auth::JwtAlg.EdDSA);
    guard opts.expected_issuer.try_set(vec.iss[..]) &&
          opts.expected_audience.try_set(vec.aud[..]) &&
          opts.expected_subject.try_set(vec.sub[..]) else {
        record_result(stats, "rfc8725_jwt", vec.id[..], false, "opts setup failed");
        return;
    }
    var out_h = auth::JwtHeader { .. };
    var out_c = auth::JwtClaims { .. };
    let got = auth::verify_jwt_eddsa(token[..], pub_k, opts, vec.now_sec, out_h, out_c);
    let ok = got == want_err && out_h.alg == auth::JwtAlg.EdDSA &&
        out_h.kid[..] == vec.kid[..] && out_c.sub[..] == vec.sub[..];
    record_result(stats, "rfc8725_jwt", vec.id[..], ok, "eddsa roundtrip mismatch");
}

fn eval_jwt_vector(vec: const JwtVector&, runner: VectorRunner&) {
    if vec.mode == "verify_jwt_hmac" {
        eval_jwt_hmac_mode(vec, runner.jwt_stats);
        return;
    }
    if vec.mode == "verify_jwt_hmac_sig" || vec.mode == "verify_jwt_rsa_sig" ||
       vec.mode == "verify_jwt_eddsa_sig" {
        eval_jwt_sig_mode(vec, runner.jwt_stats);
        return;
    }
    if vec.mode == "sign_verify_eddsa" {
        eval_jwt_sign_verify_eddsa(vec, runner.jwt_stats);
        return;
    }
    eval_jwt_asym_or_unencoded(vec, runner.jwt_stats);
}

fn assign_jwt_field(reader: json::Reader&, key: const u8[:], vec: JwtVector&, bad: bool&) {
    let _ = json::peek(reader);
    if key == "id" { if !goose_core::read_json_string_into(reader, vec.id) { bad = true; } return; }
    if key == "rfc" { if !goose_core::read_json_string_into(reader, vec.rfc) { bad = true; } return; }
    if key == "mode" { if !goose_core::read_json_string_into(reader, vec.mode) { bad = true; } return; }
    if key == "polarity" {
        if !goose_core::read_json_string_into(reader, vec.polarity) { bad = true; }
        return;
    }
    if key == "token" { if !goose_core::read_json_string_into(reader, vec.token) { bad = true; } return; }
    if key == "secret" {
        if !goose_core::read_json_string_into(reader, vec.secret) { bad = true; }
        return;
    }
    if key == "expected_alg" {
        if !goose_core::read_json_string_into(reader, vec.expected_alg) { bad = true; }
        return;
    }
    if key == "expected_issuer" {
        if !goose_core::read_json_string_into(reader, vec.expected_issuer) { bad = true; }
        return;
    }
    if key == "expected_audience" {
        if !goose_core::read_json_string_into(reader, vec.expected_audience) { bad = true; }
        return;
    }
    if key == "expected_subject" {
        if !goose_core::read_json_string_into(reader, vec.expected_subject) { bad = true; }
        return;
    }
    if key == "expected_typ" {
        if !goose_core::read_json_string_into(reader, vec.expected_typ) { bad = true; }
        return;
    }
    if key == "supported_crit" {
        if !goose_core::read_json_string_into(reader, vec.supported_crit) { bad = true; }
        return;
    }
    if key == "expected_error" {
        if !goose_core::read_json_string_into(reader, vec.expected_error) { bad = true; }
        return;
    }
    if key == "alg" { if !goose_core::read_json_string_into(reader, vec.alg) { bad = true; } return; }
    if key == "key_b64u" {
        if !goose_core::read_json_string_into(reader, vec.key_b64u) { bad = true; }
        return;
    }
    if key == "signing_input" {
        if !goose_core::read_json_string_into(reader, vec.signing_input) { bad = true; }
        return;
    }
    if key == "sig_b64u" {
        if !goose_core::read_json_string_into(reader, vec.sig_b64u) { bad = true; }
        return;
    }
    if key == "n_b64u" {
        if !goose_core::read_json_string_into(reader, vec.n_b64u) { bad = true; }
        return;
    }
    if key == "e_b64u" {
        if !goose_core::read_json_string_into(reader, vec.e_b64u) { bad = true; }
        return;
    }
    if key == "seed_b64u" {
        if !goose_core::read_json_string_into(reader, vec.seed_b64u) { bad = true; }
        return;
    }
    if key == "pub_b64u" {
        if !goose_core::read_json_string_into(reader, vec.pub_b64u) { bad = true; }
        return;
    }
    if key == "kid" { if !goose_core::read_json_string_into(reader, vec.kid) { bad = true; } return; }
    if key == "iss" { if !goose_core::read_json_string_into(reader, vec.iss) { bad = true; } return; }
    if key == "sub" { if !goose_core::read_json_string_into(reader, vec.sub) { bad = true; } return; }
    if key == "aud" { if !goose_core::read_json_string_into(reader, vec.aud) { bad = true; } return; }
    if key == "now_sec" { if !read_json_i64(reader, vec.now_sec) { bad = true; } return; }
    if key == "exp" { if !read_json_i64(reader, vec.exp) { bad = true; } return; }
    if key == "leeway_seconds" {
        vec.has_leeway = true;
        if !read_json_i64(reader, vec.leeway_seconds) { bad = true; }
        return;
    }
    if key == "flip_sig_bit" { if !read_json_bool(reader, vec.flip_sig_bit) { bad = true; } return; }
    if key == "expected_ok" {
        vec.has_expected_ok = true;
        if !read_json_bool(reader, vec.expected_ok) { bad = true; }
        return;
    }
    if key == "require_exp" {
        vec.has_require_exp = true;
        if !read_json_bool(reader, vec.require_exp) { bad = true; }
        return;
    }
    if key == "require_nbf" {
        vec.has_require_nbf = true;
        if !read_json_bool(reader, vec.require_nbf) { bad = true; }
        return;
    }
    json::skip(reader);
    bad = true;
}

fn sign_crafted_dpop(
    seed:        const u8[32]&,
    header_json: const u8[:],
    claims_json: const u8[:],
    out:         u8[..2048]&,
) -> bool {
    out.clear();
    var h_b64: u8[..1024] = [];
    var c_b64: u8[..1024] = [];
    core::base64url_encode(header_json, h_b64);
    core::base64url_encode(claims_json, c_b64);
    var signing_in: u8[..2048] = [];
    guard signing_in.try_append(h_b64[..]) && signing_in.try_push('.' as u8) &&
          signing_in.try_append(c_b64[..]) else {
        return false;
    }
    let sig = core::ed25519_sign(seed, signing_in[..]);
    var sig_b64: u8[..128] = [];
    core::base64url_encode(sig[..], sig_b64);
    return out.try_append(signing_in[..]) && out.try_push('.' as u8) &&
        out.try_append(sig_b64[..]);
}

fn eval_dpop_vector(vec: const DpopVector&, runner: VectorRunner&) {
    guard vec.has_expected_ok else {
        record_result(runner.dpop_stats, "rfc9449_dpop", vec.id[..], false, "missing expected_ok");
        return;
    }
    if vec.mode == "verify_header" {
        let got = auth::verify_dpop_header(vec.header_json[..], vec.expected_alg[..]);
        record_result(
            runner.dpop_stats,
            "rfc9449_dpop",
            vec.id[..],
            got == vec.expected_ok,
            "verify_dpop_header mismatch",
        );
        return;
    }
    if vec.mode == "verify_jkt" {
        var pub_k: u8[32] = [0; 32];
        guard decode_exact_32_b64u(vec.pub_b64u[..], pub_k) else {
            record_result(runner.dpop_stats, "rfc9449_dpop", vec.id[..], false, "bad pub_b64u");
            return;
        }
        let key_obj = auth::JwksKey {
            kty:        auth::JwkKeyType.OKP,
            crv:        "Ed25519",
            public_key: pub_k,
            valid:      true,
            ..
        };
        var tp: u8[..64] = [];
        let ok = auth::compute_jwk_thumbprint(key_obj, tp) && tp[..] == vec.expected_jkt[..];
        record_result(
            runner.dpop_stats,
            "rfc9449_dpop",
            vec.id[..],
            ok == vec.expected_ok,
            "jkt thumbprint mismatch",
        );
        return;
    }
    eval_dpop_proof_mode(vec, runner.dpop_stats);
}

fn eval_dpop_proof_mode(vec: const DpopVector&, stats: SuiteStats&) {
    var seed: u8[32] = [0; 32];
    guard decode_exact_32_b64u(vec.seed_b64u[..], seed) else {
        record_result(stats, "rfc9449_dpop", vec.id[..], false, "bad seed_b64u");
        return;
    }
    let pub_k = core::ed25519_public_key(seed);
    var proof: u8[..2048] = [];
    if vec.mode == "create_and_verify" {
        guard auth::create_dpop_proof(
            seed[..],
            vec.method[..],
            vec.uri[..],
            vec.access_token[..],
            vec.nonce[..],
            vec.now_sec,
            vec.jti[..],
            proof,
        ) else {
            record_result(stats, "rfc9449_dpop", vec.id[..], false, "create_dpop_proof failed");
            return;
        }
        let verify_key: const u8[:] = if vec.use_seed_as_key { seed[..] } else { pub_k[..] };
        let got = auth::verify_dpop_proof(
            proof[..],
            verify_key,
            vec.expected_method[..],
            vec.expected_uri[..],
            vec.access_token[..],
            vec.nonce[..],
            vec.now_sec,
            300,
            60,
            vec.expected_jkt[..],
        );
        record_result(
            stats,
            "rfc9449_dpop",
            vec.id[..],
            got == vec.expected_ok,
            "verify_dpop_proof mismatch",
        );
        return;
    }
    if vec.mode == "crafted_proof" {
        guard sign_crafted_dpop(seed, vec.header_json[..], vec.claims_json[..], proof) else {
            record_result(stats, "rfc9449_dpop", vec.id[..], false, "sign_crafted_dpop failed");
            return;
        }
        let got = auth::verify_dpop_proof(
            proof[..],
            pub_k[..],
            vec.expected_method[..],
            vec.expected_uri[..],
            "",
            "",
            vec.now_sec,
        );
        record_result(
            stats,
            "rfc9449_dpop",
            vec.id[..],
            got == vec.expected_ok,
            "crafted proof mismatch",
        );
        return;
    }
    if vec.mode == "replay_check" {
        var proof2: u8[..2048] = [];
        guard auth::create_dpop_proof(
            seed[..],
            vec.method[..],
            vec.uri[..],
            "",
            "",
            vec.now_sec,
            vec.jti[..],
            proof,
        ) && auth::create_dpop_proof(
            seed[..],
            vec.method[..],
            vec.uri[..],
            "",
            "",
            vec.now_sec,
            vec.alt_jti[..],
            proof2,
        ) else {
            record_result(stats, "rfc9449_dpop", vec.id[..], false, "replay proof build failed");
            return;
        }
        var cache = auth::DPoPReplayCache { .. };
        let first = auth::verify_dpop_proof_with_replay_cache(
            cache, proof[..], pub_k[..], vec.method[..], vec.uri[..], vec.now_sec,
        );
        let replay = auth::verify_dpop_proof_with_replay_cache(
            cache, proof[..], pub_k[..], vec.method[..], vec.uri[..], vec.now_sec + 5,
        );
        let fresh = auth::verify_dpop_proof_with_replay_cache(
            cache, proof2[..], pub_k[..], vec.method[..], vec.uri[..], vec.now_sec + 6,
        );
        let ok = first && replay == vec.expected_ok && fresh;
        record_result(stats, "rfc9449_dpop", vec.id[..], ok, "replay cache check failed");
        return;
    }
    record_result(stats, "rfc9449_dpop", vec.id[..], false, "unknown dpop mode");
}

fn assign_dpop_field(reader: json::Reader&, key: const u8[:], vec: DpopVector&, bad: bool&) {
    let _ = json::peek(reader);
    if key == "id" { if !goose_core::read_json_string_into(reader, vec.id) { bad = true; } return; }
    if key == "rfc" { if !goose_core::read_json_string_into(reader, vec.rfc) { bad = true; } return; }
    if key == "mode" { if !goose_core::read_json_string_into(reader, vec.mode) { bad = true; } return; }
    if key == "polarity" {
        if !goose_core::read_json_string_into(reader, vec.polarity) { bad = true; }
        return;
    }
    if key == "seed_b64u" {
        if !goose_core::read_json_string_into(reader, vec.seed_b64u) { bad = true; }
        return;
    }
    if key == "pub_b64u" {
        if !goose_core::read_json_string_into(reader, vec.pub_b64u) { bad = true; }
        return;
    }
    if key == "header_json" {
        if !goose_core::read_json_string_into(reader, vec.header_json) { bad = true; }
        return;
    }
    if key == "claims_json" {
        if !goose_core::read_json_string_into(reader, vec.claims_json) { bad = true; }
        return;
    }
    if key == "method" {
        if !goose_core::read_json_string_into(reader, vec.method) { bad = true; }
        return;
    }
    if key == "uri" { if !goose_core::read_json_string_into(reader, vec.uri) { bad = true; } return; }
    if key == "expected_method" {
        if !goose_core::read_json_string_into(reader, vec.expected_method) { bad = true; }
        return;
    }
    if key == "expected_uri" {
        if !goose_core::read_json_string_into(reader, vec.expected_uri) { bad = true; }
        return;
    }
    if key == "access_token" {
        if !goose_core::read_json_string_into(reader, vec.access_token) { bad = true; }
        return;
    }
    if key == "nonce" { if !goose_core::read_json_string_into(reader, vec.nonce) { bad = true; } return; }
    if key == "jti" { if !goose_core::read_json_string_into(reader, vec.jti) { bad = true; } return; }
    if key == "alt_jti" {
        if !goose_core::read_json_string_into(reader, vec.alt_jti) { bad = true; }
        return;
    }
    if key == "expected_jkt" {
        if !goose_core::read_json_string_into(reader, vec.expected_jkt) { bad = true; }
        return;
    }
    if key == "expected_alg" {
        if !goose_core::read_json_string_into(reader, vec.expected_alg) { bad = true; }
        return;
    }
    if key == "now_sec" { if !read_json_i64(reader, vec.now_sec) { bad = true; } return; }
    if key == "use_seed_as_key" {
        if !read_json_bool(reader, vec.use_seed_as_key) { bad = true; }
        return;
    }
    if key == "expected_ok" {
        vec.has_expected_ok = true;
        if !read_json_bool(reader, vec.expected_ok) { bad = true; }
        return;
    }
    json::skip(reader);
    bad = true;
}

fn eval_digest_vector(vec: const DigestVector&, runner: VectorRunner&) {
    guard vec.has_expected_ok else {
        record_result(
            runner.digest_stats,
            "rfc9530_digest",
            vec.id[..],
            false,
            "missing expected_ok",
        );
        return;
    }
    if vec.mode == "verify_digest" {
        if vec.check_format {
            var formatted: u8[..256] = [];
            let fmt_ok = http::format_digest_field_value(vec.alg[..], vec.body[..], formatted);
            guard fmt_ok && formatted[..] == vec.header_value[..] else {
                record_result(
                    runner.digest_stats,
                    "rfc9530_digest",
                    vec.id[..],
                    false,
                    "format_digest_field_value mismatch",
                );
                return;
            }
        }
        let got = http::verify_digest_field(vec.header_value[..], vec.body[..]);
        record_result(
            runner.digest_stats,
            "rfc9530_digest",
            vec.id[..],
            got == vec.expected_ok,
            "verify_digest_field mismatch",
        );
        return;
    }
    if vec.mode == "verify_streaming" {
        var ver, ok_init = http::begin_streaming_digest(vec.header_value[..]);
        guard ok_init else {
            record_result(
                runner.digest_stats,
                "rfc9530_digest",
                vec.id[..],
                !vec.expected_ok,
                "unexpected streaming init failure",
            );
            return;
        }
        for &ch in vec.chunks {
            guard http::update_streaming_digest(ver, ch[..]) else {
                record_result(
                    runner.digest_stats,
                    "rfc9530_digest",
                    vec.id[..],
                    false,
                    "update_streaming_digest failed",
                );
                return;
            }
        }
        let len_ok = ver.bytes_fed == (vec.body.len as u64);
        let fin_ok = http::finish_streaming_digest(ver);
        let second_fin = http::finish_streaming_digest(ver);
        let ok = len_ok && (fin_ok == vec.expected_ok) && !second_fin;
        record_result(
            runner.digest_stats,
            "rfc9530_digest",
            vec.id[..],
            ok,
            "streaming digest mismatch",
        );
        return;
    }
    record_result(runner.digest_stats, "rfc9530_digest", vec.id[..], false, "unknown digest mode");
}

fn assign_digest_field(reader: json::Reader&, key: const u8[:], vec: DigestVector&, bad: bool&) {
    let _ = json::peek(reader);
    if key == "id" { if !goose_core::read_json_string_into(reader, vec.id) { bad = true; } return; }
    if key == "rfc" { if !goose_core::read_json_string_into(reader, vec.rfc) { bad = true; } return; }
    if key == "mode" { if !goose_core::read_json_string_into(reader, vec.mode) { bad = true; } return; }
    if key == "polarity" {
        if !goose_core::read_json_string_into(reader, vec.polarity) { bad = true; }
        return;
    }
    if key == "alg" { if !goose_core::read_json_string_into(reader, vec.alg) { bad = true; } return; }
    if key == "body" { if !goose_core::read_json_string_into(reader, vec.body) { bad = true; } return; }
    if key == "header_value" {
        if !goose_core::read_json_string_into(reader, vec.header_value) { bad = true; }
        return;
    }
    if key == "chunks" {
        guard json::peek(reader) == '[' else { json::skip(reader); bad = true; return; }
        json::each_element(reader) {
            let _ = json::peek(reader);
            var ch: u8[..128] = [];
            if !goose_core::read_json_string_into(reader, ch) || !vec.chunks.try_push(ch) {
                bad = true;
            }
        };
        return;
    }
    if key == "check_format" { if !read_json_bool(reader, vec.check_format) { bad = true; } return; }
    if key == "expected_ok" {
        vec.has_expected_ok = true;
        if !read_json_bool(reader, vec.expected_ok) { bad = true; }
        return;
    }
    json::skip(reader);
    bad = true;
}

fn fill_sig_params(vec: const SigVector&, params: http::SignatureParams&) -> bool {
    params = http::SignatureParams {
        created: vec.created,
        expires: vec.expires,
        ..
    };
    if vec.label.len > 0 {
        guard params.label.try_set(vec.label[..]) else { return false; }
    }
    if vec.key_id.len > 0 {
        guard params.key_id.try_set(vec.key_id[..]) else { return false; }
    }
    if vec.alg.len > 0 {
        guard params.alg.try_set(vec.alg[..]) else { return false; }
    }
    for &c in vec.components {
        guard params.components.try_push(c) else { return false; }
    }
    return true;
}

fn eval_sig_vector(vec: const SigVector&, runner: VectorRunner&) {
    var params = http::SignatureParams { .. };
    guard vec.has_expected_ok && fill_sig_params(vec, params) else {
        record_result(runner.sig_stats, "rfc9421_signatures", vec.id[..], false, "bad params");
        return;
    }
    var req = http::new_request(vec.method[..], vec.url[..]);
    if vec.content_type.len > 0 {
        http::set_header(req, "content-type", vec.content_type[..]);
    }
    if vec.mode == "build_base" {
        var sig_base: u8[..1024] = [];
        let got = http::build_signature_base(req, params, sig_base);
        record_result(
            runner.sig_stats,
            "rfc9421_signatures",
            vec.id[..],
            got == vec.expected_ok,
            "build_signature_base mismatch",
        );
        return;
    }
    if vec.mode == "verify_hmac_known" {
        var sig_base: u8[..1024] = [];
        guard http::build_signature_base(req, params, sig_base) &&
              sig_base[..] == vec.expected_sig_base[..] else {
            record_result(
                runner.sig_stats,
                "rfc9421_signatures",
                vec.id[..],
                false,
                "signature base mismatch",
            );
            return;
        }
        http::set_header(req, "Signature-Input", vec.signature_input[..]);
        http::set_header(req, "Signature", vec.signature[..]);
        if vec.tamper_content_type.len > 0 {
            http::set_header(req, "content-type", vec.tamper_content_type[..]);
        }
        if vec.tamper_method.len > 0 {
            guard req.method.try_set(vec.tamper_method[..]) else {
                record_result(runner.sig_stats, "rfc9421_signatures", vec.id[..], false, "bad m");
                return;
            }
        }
        let got = http::verify_signature(
            req,
            vec.label[..],
            params,
            vec.verify_key[..],
            vec.now_sec,
        );
        record_result(
            runner.sig_stats,
            "rfc9421_signatures",
            vec.id[..],
            got == vec.expected_ok,
            "hmac verify_signature mismatch",
        );
        return;
    }
    if vec.mode == "sign_verify_ed25519" {
        var seed: u8[32] = [0; 32];
        guard decode_exact_32_b64u(vec.seed_b64u[..], seed) else {
            record_result(runner.sig_stats, "rfc9421_signatures", vec.id[..], false, "bad seed");
            return;
        }
        let pub_k = core::ed25519_public_key(seed);
        guard http::sign_request(req, params, seed[..]) else {
            record_result(runner.sig_stats, "rfc9421_signatures", vec.id[..], false, "sign fail");
            return;
        }
        if vec.tamper_method.len > 0 {
            guard req.method.try_set(vec.tamper_method[..]) else {
                record_result(runner.sig_stats, "rfc9421_signatures", vec.id[..], false, "bad m");
                return;
            }
        }
        let got = http::verify_signature(req, vec.label[..], params, pub_k[..], vec.now_sec);
        record_result(
            runner.sig_stats,
            "rfc9421_signatures",
            vec.id[..],
            got == vec.expected_ok,
            "ed25519 verify_signature mismatch",
        );
        return;
    }
    record_result(runner.sig_stats, "rfc9421_signatures", vec.id[..], false, "unknown sig mode");
}

fn assign_sig_field(reader: json::Reader&, key: const u8[:], vec: SigVector&, bad: bool&) {
    let _ = json::peek(reader);
    if key == "id" { if !goose_core::read_json_string_into(reader, vec.id) { bad = true; } return; }
    if key == "rfc" { if !goose_core::read_json_string_into(reader, vec.rfc) { bad = true; } return; }
    if key == "mode" { if !goose_core::read_json_string_into(reader, vec.mode) { bad = true; } return; }
    if key == "polarity" {
        if !goose_core::read_json_string_into(reader, vec.polarity) { bad = true; }
        return;
    }
    if key == "method" {
        if !goose_core::read_json_string_into(reader, vec.method) { bad = true; }
        return;
    }
    if key == "url" { if !goose_core::read_json_string_into(reader, vec.url) { bad = true; } return; }
    if key == "content_type" {
        if !goose_core::read_json_string_into(reader, vec.content_type) { bad = true; }
        return;
    }
    if key == "label" { if !goose_core::read_json_string_into(reader, vec.label) { bad = true; } return; }
    if key == "key_id" {
        if !goose_core::read_json_string_into(reader, vec.key_id) { bad = true; }
        return;
    }
    if key == "alg" { if !goose_core::read_json_string_into(reader, vec.alg) { bad = true; } return; }
    if key == "key" { if !goose_core::read_json_string_into(reader, vec.key) { bad = true; } return; }
    if key == "verify_key" {
        if !goose_core::read_json_string_into(reader, vec.verify_key) { bad = true; }
        return;
    }
    if key == "seed_b64u" {
        if !goose_core::read_json_string_into(reader, vec.seed_b64u) { bad = true; }
        return;
    }
    if key == "signature_input" {
        if !goose_core::read_json_string_into(reader, vec.signature_input) { bad = true; }
        return;
    }
    if key == "signature" {
        if !goose_core::read_json_string_into(reader, vec.signature) { bad = true; }
        return;
    }
    if key == "expected_sig_base" {
        if !goose_core::read_json_string_into(reader, vec.expected_sig_base) { bad = true; }
        return;
    }
    if key == "tamper_content_type" {
        if !goose_core::read_json_string_into(reader, vec.tamper_content_type) { bad = true; }
        return;
    }
    if key == "tamper_method" {
        if !goose_core::read_json_string_into(reader, vec.tamper_method) { bad = true; }
        return;
    }
    if key == "components" {
        guard json::peek(reader) == '[' else { json::skip(reader); bad = true; return; }
        json::each_element(reader) {
            let _ = json::peek(reader);
            var comp: u8[..96] = [];
            if !goose_core::read_json_string_into(reader, comp) || !vec.components.try_push(comp) {
                bad = true;
            }
        };
        return;
    }
    if key == "created" { if !read_json_i64(reader, vec.created) { bad = true; } return; }
    if key == "expires" { if !read_json_i64(reader, vec.expires) { bad = true; } return; }
    if key == "now_sec" { if !read_json_i64(reader, vec.now_sec) { bad = true; } return; }
    if key == "expected_ok" {
        vec.has_expected_ok = true;
        if !read_json_bool(reader, vec.expected_ok) { bad = true; }
        return;
    }
    json::skip(reader);
    bad = true;
}

fn run_jwt_suite(reader: json::Reader&, runner: VectorRunner&) {
    guard json::peek(reader) == '[' else { json::skip(reader); runner.parse_errors++; return; }
    var vec = JwtVector { .. };
    json::each_element(reader) {
        if json::peek(reader) != '{' {
            json::skip(reader);
            runner.parse_errors++;
        } else {
            vec = JwtVector { .. };
            var bad = false;
            json::each_member(reader) { key =>
                assign_jwt_field(reader, key, vec, bad);
            };
            if bad {
                runner.parse_errors++;
                record_result(runner.jwt_stats, "rfc8725_jwt", vec.id[..], false, "parse error");
            } else {
                eval_jwt_vector(vec, runner);
            }
        }
    };
}

fn run_dpop_suite(reader: json::Reader&, runner: VectorRunner&) {
    guard json::peek(reader) == '[' else { json::skip(reader); runner.parse_errors++; return; }
    var vec = DpopVector { .. };
    json::each_element(reader) {
        if json::peek(reader) != '{' {
            json::skip(reader);
            runner.parse_errors++;
        } else {
            vec = DpopVector { .. };
            var bad = false;
            json::each_member(reader) { key =>
                assign_dpop_field(reader, key, vec, bad);
            };
            if bad {
                runner.parse_errors++;
                record_result(runner.dpop_stats, "rfc9449_dpop", vec.id[..], false, "parse error");
            } else {
                eval_dpop_vector(vec, runner);
            }
        }
    };
}

fn run_digest_suite(reader: json::Reader&, runner: VectorRunner&) {
    guard json::peek(reader) == '[' else { json::skip(reader); runner.parse_errors++; return; }
    var vec = DigestVector { .. };
    json::each_element(reader) {
        if json::peek(reader) != '{' {
            json::skip(reader);
            runner.parse_errors++;
        } else {
            vec = DigestVector { .. };
            var bad = false;
            json::each_member(reader) { key =>
                assign_digest_field(reader, key, vec, bad);
            };
            if bad {
                runner.parse_errors++;
                record_result(
                    runner.digest_stats,
                    "rfc9530_digest",
                    vec.id[..],
                    false,
                    "parse error",
                );
            } else {
                eval_digest_vector(vec, runner);
            }
        }
    };
}

fn run_sig_suite(reader: json::Reader&, runner: VectorRunner&) {
    guard json::peek(reader) == '[' else { json::skip(reader); runner.parse_errors++; return; }
    var vec = SigVector { .. };
    json::each_element(reader) {
        if json::peek(reader) != '{' {
            json::skip(reader);
            runner.parse_errors++;
        } else {
            vec = SigVector { .. };
            var bad = false;
            json::each_member(reader) { key =>
                assign_sig_field(reader, key, vec, bad);
            };
            if bad {
                runner.parse_errors++;
                record_result(
                    runner.sig_stats,
                    "rfc9421_signatures",
                    vec.id[..],
                    false,
                    "parse error",
                );
            } else {
                eval_sig_vector(vec, runner);
            }
        }
    };
}

fn run_suites_object(reader: json::Reader&, runner: VectorRunner&) {
    guard json::peek(reader) == '{' else { json::skip(reader); runner.parse_errors++; return; }
    json::each_member(reader) { suite_name =>
        if suite_name == "rfc8725_jwt" {
            run_jwt_suite(reader, runner);
        } else if suite_name == "rfc9449_dpop" {
            run_dpop_suite(reader, runner);
        } else if suite_name == "rfc9530_digest" {
            run_digest_suite(reader, runner);
        } else if suite_name == "rfc9421_signatures" {
            run_sig_suite(reader, runner);
        } else {
            runner.parse_errors++;
            json::skip(reader);
        }
    };
}

fn run_vectors_json(raw_json: const u8[:], runner: VectorRunner&) -> bool {
    guard raw_json.validate_utf8() else { return false; }
    var reader = json::reader(raw_json);
    guard json::peek(reader) == '{' else { return false; }
    var saw_schema = false;
    var saw_suites = false;
    json::each_member(reader) { key =>
        if key == "schema_version" {
            var ver: i64 = 0;
            if read_json_i64(reader, ver) && ver == 1 {
                saw_schema = true;
            } else {
                runner.parse_errors++;
            }
        } else if key == "suites" {
            saw_suites = true;
            run_suites_object(reader, runner);
        } else {
            runner.parse_errors++;
            json::skip(reader);
        }
    };
    return json::finish(reader) && saw_schema && saw_suites;
}

fn main() {
    let a = args();
    var raw_json: u8[>..] = [];
    var loaded = false;
    if a.len >= 2 {
        loaded = read_file(a[1], raw_json);
    } else {
        loaded = read_file("tools/auth_vectors/vectors.json", raw_json);
    }
    guard loaded else {
        print("ERR: failed to read vectors.json");
        exit(2);
    }
    var runner = VectorRunner { .. };
    let ok_parse = run_vectors_json(raw_json[..], runner);
    let total_passed = runner.jwt_stats.passed + runner.dpop_stats.passed +
        runner.digest_stats.passed + runner.sig_stats.passed;
    let total_failed = runner.jwt_stats.failed + runner.dpop_stats.failed +
        runner.digest_stats.failed + runner.sig_stats.failed;
    print("rfc8725_jwt: passed=", runner.jwt_stats.passed, " failed=", runner.jwt_stats.failed);
    print("rfc9449_dpop: passed=", runner.dpop_stats.passed, " failed=", runner.dpop_stats.failed);
    print(
        "rfc9530_digest: passed=",
        runner.digest_stats.passed,
        " failed=",
        runner.digest_stats.failed,
    );
    print(
        "rfc9421_signatures: passed=",
        runner.sig_stats.passed,
        " failed=",
        runner.sig_stats.failed,
    );
    print("total: passed=", total_passed, " failed=", total_failed);
    let all_nonempty = runner.jwt_stats.passed + runner.jwt_stats.failed > 0 &&
        runner.dpop_stats.passed + runner.dpop_stats.failed > 0 &&
        runner.digest_stats.passed + runner.digest_stats.failed > 0 &&
        runner.sig_stats.passed + runner.sig_stats.failed > 0;
    if !ok_parse || runner.parse_errors > 0 || !all_nonempty || total_failed > 0 {
        exit(1);
    }
}

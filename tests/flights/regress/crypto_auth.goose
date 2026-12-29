// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated Crypto/Auth/TLS/Cookie Security Regression Flight (Cycles 1 & 2).
// --- verify_regression_crypto_auth_c1.goose ---
// Cycle 1 Security Regression Suite (crypto_auth_breaker):
// 1. security/csrf.goose: Fetch Metadata SameSite sensitive navigation / embedding bypass,
//    empty Sec-Fetch-Site header smuggling, and duplicate conflicting Origin headers.
// 2. auth/dpop.goose & auth/introspection.goose: Malformed non-object / duplicate "jwk"
//    header validation bypass and enterprise 4096-byte token buffer truncation/rejection.
// 3. tls/session.goose, tls/crl.goose & tls/ticket.goose: TLS 1.3 CRL signature & issuer DN
//    verification bypass, CRL inner/outer signatureAlgorithm OID mismatch, and session ticket
//    RFC 8446 §4.6.1 lifetime cap + transactional lookup out-buffer hygiene.
// 4. auth/digest.goose: Non-transactional out_header on compute_digest_response failure
//    and secret zeroization of intermediate HA1 / A3 buffers.
//
// Folded Wave-1A flight module from tests/lit/verify_regression_crypto_auth_c1.goose.
// --- verify_regression_crypto_auth_c2.goose ---
// Goose LIT Regression Suite: Cycle 2 Crypto, Auth, TLS & Cookie Security Bugs (CAB-C2-01..04)
// Folded Wave-1A flight module from tests/lit/verify_regression_crypto_auth_c2.goose.

namespace flight_crypto_auth;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.chacha20;
import crypto.bignum.hpke;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "../../..";

namespace auth = wing_auth;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace http = wing_http;
namespace security = wing_security;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

// =============================================================================
// cycle1
// =============================================================================

fn test_bug1_csrf_fetch_metadata_bypasses() {
    var guard_cfg = security::CrossOriginGuard { .. };
    guard_cfg.allow_same_site = false;
    guard_cfg.require_user_activation_on_sensitive_nav = true;

    // 1A. Same-site GET navigation to sensitive route (/oauth/authorize) without user activation (?1)
    // must be rejected both via evaluate_request_csrf and evaluate_fetch_metadata.
    var req_sens = http::new_request("GET", "https://app.example.com/oauth/authorize?client_id=1");
    http::set_header(req_sens, "Sec-Fetch-Site", "same-site");
    http::set_header(req_sens, "Sec-Fetch-Mode", "navigate");
    http::set_header(req_sens, "Sec-Fetch-Dest", "document");

    let dec_req_sens = security::evaluate_request_csrf(guard_cfg, req_sens, "app.example.com", true);
    let ctx_sens = security::extract_fetch_context(req_sens, "app.example.com", true);
    let dec_ctx_sens = security::evaluate_fetch_metadata(guard_cfg, ctx_sens);

    // 1B. Same-site iframe embedding when allow_same_site = false must be rejected.
    var req_embed = http::new_request("GET", "https://app.example.com/dashboard");
    http::set_header(req_embed, "Sec-Fetch-Site", "same-site");
    http::set_header(req_embed, "Sec-Fetch-Mode", "navigate");
    http::set_header(req_embed, "Sec-Fetch-Dest", "iframe");
    let dec_req_embed = security::evaluate_request_csrf(guard_cfg, req_embed, "app.example.com", false);

    // 1C. Empty Sec-Fetch-Site header followed by same-origin duplicate must not smuggle SameOrigin.
    var req_smuggle = http::new_request("POST", "https://app.example.com/transfer");
    http::append_header(req_smuggle.headers, "Sec-Fetch-Site", "");
    http::append_header(req_smuggle.headers, "Sec-Fetch-Site", "same-origin");
    let ctx_smuggle = security::extract_fetch_context(req_smuggle, "app.example.com", false);
    let dec_smuggle = security::evaluate_request_csrf(guard_cfg, req_smuggle, "app.example.com", false);

    // 1D. Duplicate conflicting Origin headers in fallback mode must fail closed.
    var req_dup_orig = http::new_request("POST", "https://app.example.com/transfer");
    http::append_header(req_dup_orig.headers, "Origin", "https://app.example.com");
    http::append_header(req_dup_orig.headers, "Origin", "https://evil.attacker.example");
    let dec_dup_orig = security::evaluate_request_csrf(guard_cfg, req_dup_orig, "app.example.com", false);

    let ok = !security::is_allowed(dec_req_sens) &&
             !security::is_allowed(dec_ctx_sens) &&
             !security::is_allowed(dec_req_embed) &&
             ctx_smuggle.site == security::SecFetchSite.CrossSite &&
             !security::is_allowed(dec_smuggle) &&
             !security::is_allowed(dec_dup_orig);
    print("BUG1_CSRF_FETCH_METADATA_DEFENSE: ", ok, "\n");
    assert(ok);
}

fn test_bug2_dpop_jwk_and_enterprise_token_buffers() {
    // 2A. DPoP JOSE header with valid "jwk" followed by duplicate non-object "jwk" or
    // non-object "jwk" with pre-populated DPoPJwkInfo must set out_jwk.valid = false and fail.
    let dup_non_obj_hdr =
        "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"1111111111111111111111111111111111111111111\"},\"jwk\":\"not-an-object\"}";
    let single_non_obj_hdr =
        "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":\"not-an-object\"}";

    var out_alg: u8[..16] = [];
    var out_jwk = auth::DPoPJwkInfo { .. };
    let ok_parse_non_obj = auth::parse_dpop_header_jwk_info(single_non_obj_hdr, out_alg, out_jwk);
    let ok_verify_non_obj = auth::verify_dpop_header(single_non_obj_hdr, "EdDSA");
    let ok_verify_dup = auth::verify_dpop_header(dup_non_obj_hdr, "EdDSA");

    // 2B. Enterprise-scale DPoP proof (3000 bytes) and access token (3000 bytes) up to 4096 bytes
    // (Invariant 17: MAX_AUTH_TOKEN_LEN = 4096) must be accepted by attach_dpop and encode_token_endpoint_form.
    var big_proof: u8[..4096] = [];
    var big_token: u8[..4096] = [];
    for _ in 3000 {
        big_proof.push('a');
        big_token.push('b');
    }
    var req = http::Request { .. };
    auth::attach_dpop(req, big_proof[..], big_token[..]);
    let attached_dpop = http::header(req, "DPoP");
    let attached_auth = http::header(req, "Authorization");

    var form_out: u8[..8192] = [];
    let ok_form = auth::encode_token_endpoint_form(big_token[..], auth::TokenTypeHint.AccessToken, form_out);

    let ok = !ok_parse_non_obj &&
             !out_jwk.valid &&
             !ok_verify_non_obj &&
             !ok_verify_dup &&
             attached_dpop.len == 3000 &&
             attached_auth.len == 3005 &&
             ok_form;
    print("BUG2_DPOP_AND_ENTERPRISE_TOKEN_BUFFERS: ", ok, "\n");
    assert(ok);
}

fn test_bug3_tls_crl_verification_and_tickets() {
    // 3A. Build a valid self-signed Ed25519 certificate for example.com (serial = 1).
    let ca_seed: u8[32] = [0x42; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(ca_seed, "example.com", "example.com", "127.0.0.1", cert_der));
    var parsed_cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(cert_der[..], parsed_cert));

    var chain_parsed: tls::ParsedCert[..8] = [];
    chain_parsed.push(parsed_cert);
    var chain_slices: (const u8[:])[..8] = [];
    chain_slices.push(cert_der[..]);

    // Build an unsigned/forged CRL whose signature is invalid (all-zero 64-byte signature)
    // and whose serial list does not revoke serial 1. verify_crl_for_chain MUST reject it!
    let leaf_issuer = tls::span_slice(cert_der[..], parsed_cert.issuer_raw);
    var b_tbs = core::builder_init();
    b_tbs.buf.push(0x30);
    assert(core::start_u8_prefix(b_tbs));
    let sig_der: u8[7] = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70]; // Ed25519
    core::put_bytes(b_tbs, sig_der[..]);
    b_tbs.buf.push(0x30);
    b_tbs.buf.push(leaf_issuer.len as u8);
    core::put_bytes(b_tbs, leaf_issuer);
    let time_der: u8[15] = [0x17, 0x0D, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'];
    let next_der: u8[15] = [0x17, 0x0D, '3', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'];
    core::put_bytes(b_tbs, time_der[..]);
    core::put_bytes(b_tbs, next_der[..]);
    assert(core::finish_u8_prefix(b_tbs));

    var forged_body: u8[..256] = [];
    forged_body.append(b_tbs.buf[..]);
    forged_body.append(sig_der[..]);
    forged_body.push(0x03);
    forged_body.push(0x41);
    forged_body.push(0x00);
    for _ in 64 { forged_body.push(0xAA); }
    var forged_crl: u8[..256] = [];
    forged_crl.push(0x30);
    if forged_body.len >= 128 { forged_crl.push(0x81); }
    forged_crl.push(forged_body.len as u8);
    forged_crl.append(forged_body[..]);

    let forged_crl_accepted = tls_internal::verify_crl_for_chain(forged_crl[..], chain_parsed, chain_slices);

    // Build a validly signed CRL using ca_seed -> verify_crl_for_chain MUST accept it (serial 1 not revoked).
    let valid_crl_sig = core::ed25519_sign(ca_seed, b_tbs.buf[..]);
    var valid_body: u8[..256] = [];
    valid_body.append(b_tbs.buf[..]);
    valid_body.append(sig_der[..]);
    valid_body.push(0x03);
    valid_body.push(0x41);
    valid_body.push(0x00);
    valid_body.append(valid_crl_sig[..]);
    var valid_crl: u8[..256] = [];
    valid_crl.push(0x30);
    if valid_body.len >= 128 { valid_crl.push(0x81); }
    valid_crl.push(valid_body.len as u8);
    valid_crl.append(valid_body[..]);

    let valid_crl_accepted = tls_internal::verify_crl_for_chain(valid_crl[..], chain_parsed, chain_slices);

    // 3B. CRL with mismatched inner TBSCertList.signature OID vs outer signatureAlgorithm OID must fail parse_x509_crl.
    var mismatch_crl = core::builder_init();
    mismatch_crl.buf.push(0x30);
    assert(core::start_u8_prefix(mismatch_crl));
    core::put_bytes(mismatch_crl, b_tbs.buf[..]);
    let rsa_sig_der: u8[13] = [0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    core::put_bytes(mismatch_crl, rsa_sig_der[..]);
    mismatch_crl.buf.push(0x03);
    mismatch_crl.buf.push(0x02);
    mismatch_crl.buf.push(0x00);
    mismatch_crl.buf.push(0x01);
    assert(core::finish_u8_prefix(mismatch_crl));

    var parsed_mismatch = tls::ParsedCrl { .. };
    let mismatch_parsed_ok = tls::parse_x509_crl(mismatch_crl.buf[..], parsed_mismatch);

    // 3C. TLS 1.3 session ticket cache must reject lifetime > MAX_TICKET_LIFETIME_SECS (604800)
    // and clear out_ticket / out_psk on lookup miss.
    tls::clear_session_tickets();
    let psk32: u8[32] = [0x77; 32];
    tls::store_session_ticket("overlife.example.com", "ticket-over", psk32[..], 1, 604801);
    var out_t:   u8[..256] = [];
    var out_p:   u8[..48]  = [];
    var out_age: u32       = 99;
    var out_cs:  u16       = 0x1301;
    out_t.append("stale_ticket");
    out_p.append("stale_psk");
    let found_over = tls::lookup_session_ticket_full("overlife.example.com", out_t, out_p, out_age, out_cs);

    let ok = !forged_crl_accepted &&
             valid_crl_accepted &&
             !mismatch_parsed_ok &&
             !found_over &&
             out_t.len == 0 &&
             out_p.len == 0;
    print("BUG3_TLS_CRL_AND_TICKETS: ", ok, "\n");
    assert(ok);
}

fn test_bug4_digest_transactional_out_buffer() {
    var chal = auth::DigestChallenge {
        valid:     true,
        algorithm: "SHA-256",
        qop:       "auth",
        ..
    };
    chal.realm.append("api@example.com");
    chal.nonce.append("dcd98b7102dd2f0e8b11d0f600bfb0c093");

    var creds = auth::DigestCredentials { .. };
    creds.username.append("Mufasa");
    creds.password.append("Circle Of Life");

    var out_header: u8[..1024] = [];
    out_header.append("Digest username=\"stale_admin\", response=\"deadbeef\"");

    // Failing call (nc == 0 when qop="auth") must clear pre-populated out_header (Invariant 18).
    let ok_fail = auth::compute_digest_response(chal, creds, "GET", "/dir/index.html", 0, "0a4f113b", "", out_header);

    // Failing HA1-sess without cnonce must return empty slice cleanly.
    let ha1_bad_sess = auth::calculate_digest_ha1("SHA-256-sess", "Mufasa", "api@example.com", "secret", "nonce1", "");

    var tiny_sink: u8[..48] = [];
    let ok_tiny = auth::serialize_digest_auth(
        "Mufasa",
        "api@example.com",
        "dcd98b7102dd2f0e8b11d0f600bfb0c093",
        "/dir/index.html",
        "SHA-256",
        "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
        "auth",
        "00000001",
        "0a4f113b",
        "",
        false,
        tiny_sink,
    );

    let ok = !ok_fail && out_header.len == 0 && ha1_bad_sess.len == 0 && !ok_tiny && tiny_sink.len == 0;
    print("BUG4_DIGEST_TRANSACTIONAL_HYGIENE: ", ok, "\n");
    assert(ok);
}

fn run_cycle1() -> i32 {
    print("=== CYCLE 1 CRYPTO AUTH BREAKER REGRESSION SUITE ===\n");
    test_bug1_csrf_fetch_metadata_bypasses();
    test_bug2_dpop_jwk_and_enterprise_token_buffers();
    test_bug3_tls_crl_verification_and_tickets();
    test_bug4_digest_transactional_out_buffer();
    return 0;
}

// =============================================================================
// cycle2
// =============================================================================

// CAB-C2-01: X.509 ParsedCert struct reuse state leak, unverified self-issued trust anchor
// signature forgery, unvalidated SAN extension in verify_certificate_chain, and duplicate AKID/SKID.
fn test_cab_c2_01_x509_chain_and_parser() {
    let seed: u8[32] = [0x7A; 32];
    var valid_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "example.com", "example.com", "127.0.0.1", valid_der));

    var cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(valid_der[..], cert));

    // 1. Reusing a dirty ParsedCert across parse_x509_certificate calls must not leak state
    // or trigger false-positive duplicate extension errors on the second parse.
    var reused_cert = cert;
    reused_cert.is_ca = true;
    reused_cert.path_len_constraint = 3;
    reused_cert.has_must_staple = true;
    let reparse_ok = tls::parse_x509_certificate(valid_der[..], reused_cert);
    let reuse_clean = reparse_ok &&
        !reused_cert.has_unsupported_critical &&
        reused_cert.path_len_constraint == -1 &&
        !reused_cert.has_must_staple;

    // 2. Self-issued trust anchor signature forgery: corrupt the Ed25519 signature byte in valid_der
    // while keeping Subject DN and SPKI intact so matches_trust_anchor returns true.
    var forged_der: u8[..2048] = [];
    assert(forged_der.try_set(valid_der[..]));
    let last_idx = forged_der.len - 1;
    forged_der[last_idx] = forged_der[last_idx] ^ 0xFF;

    var forged_cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(forged_der[..], forged_cert));

    var store = tls::TrustAnchorStore { .. };
    assert(tls::add_trust_anchor_cert_der(store, valid_der[..]));

    var chain_forged: tls::ParsedCert[..8] = [];
    var raw_forged:   (const u8[:])[..8]   = [];
    let _ = chain_forged.try_push(forged_cert);
    let _ = raw_forged.try_push(forged_der[..]);
    let forged_alert = tls::verify_certificate_chain(
        chain_forged, raw_forged, store, cert.validity_not_before + 10,
    );
    let forged_rejected = (forged_alert == tls::Alert.BadCertificate);

    // 3. Certificate with corrupted SAN extension bytes must be rejected by verify_certificate_chain
    // even when no CA in the chain has NameConstraints.
    var bad_san_cert = cert;
    bad_san_cert.has_san = true;
    bad_san_cert.san_raw = tls::Span16 { offset: 0, length: 2 };
    var chain_bad_san: tls::ParsedCert[..8] = [];
    var raw_bad_san:   (const u8[:])[..8]   = [];
    let _ = chain_bad_san.try_push(bad_san_cert);
    let _ = raw_bad_san.try_push(valid_der[..]);
    let bad_san_alert = tls::verify_certificate_chain(
        chain_bad_san, raw_bad_san, store, cert.validity_not_before + 10,
    );
    let bad_san_rejected = (bad_san_alert == tls::Alert.BadCertificate);

    print("CAB_C2_01: ", reuse_clean && forged_rejected && bad_san_rejected);
}

// CAB-C2-02: Cookie SameSite & SiteForCookies public-suffix / empty-host / opaque-URL bypass
// and >128-byte registrable domain buffer safety.
fn test_cab_c2_02_cookie_samesite_and_psl() {
    // 1. Empty hosts, invalid hosts, or bare public suffixes must NOT be schemefully same-site.
    let empty_same = cookie::is_schemeful_same_site("https", "", "https", "");
    let dots_same = cookie::is_schemeful_same_site("https", "...", "https", "...");
    let psl_same1 = cookie::is_schemeful_same_site("https", "github.io", "https", "github.io");
    let psl_same2 = cookie::is_schemeful_same_site("https", "co.uk", "https", "co.uk");

    // 2. site_for_cookies_from_url on opaque/empty/public-suffix URLs must produce is_null = true,
    // and compute_site_for_cookies_with_ancestors must reject uppercase DATA:/ABOUT:/javascript:/blob:.
    let sfc_empty = cookie::site_for_cookies_from_url("");
    let sfc_psl = cookie::site_for_cookies_from_url("https://github.io/login");
    let sfc_data_upper = cookie::compute_site_for_cookies_with_ancestors("DATA:text/html,hi", []);
    let sfc_about_upper = cookie::compute_site_for_cookies_with_ancestors("ABOUT:blank", []);
    let sfc_js = cookie::compute_site_for_cookies_with_ancestors("javascript:alert(1)", []);

    let psl_first_party = cookie::is_first_party(sfc_psl, "https://github.io/api", true);

    // 3. Long hostname (180 bytes > 128 bytes) must not panic in is_schemeful_same_site or site_for_cookies.
    var long_host: u8[..256] = [];
    for _ in 3 {
        for _ in 50 { long_host.push('a'); }
        long_host.push('.');
    }
    long_host.append("com");
    let long_same = cookie::is_schemeful_same_site("https", long_host[..], "https", long_host[..]);

    let ok = !empty_same && !dots_same && !psl_same1 && !psl_same2 &&
        sfc_empty.is_null && sfc_psl.is_null &&
        sfc_data_upper.is_null && sfc_about_upper.is_null && sfc_js.is_null &&
        !psl_first_party && long_same;
    print("CAB_C2_02: ", ok);
}

// CAB-C2-03: PrivateJar expired cookie decrypted plaintext leak in generic <B> out_plaintext under -O2,
// revoked KeySlot acceptance in add_key, and CORS wildcard credentials / Authorization preflight bypass.
fn test_cab_c2_03_crypto_jar_and_cors() {
    // 1. Revoked KeySlot must be rejected by add_key.
    var store = security::KeyStore { max_age_sec: 60, clock_skew_tolerance_sec: 10, .. };
    let raw_key: u8[32] = [0x42; 32];
    let active_slot = security::KeySlot { key_id: 1, master_key: raw_key, created_at_sec: 1700000000, .. };
    assert(security::add_key(store, active_slot));

    var revoked_slot = security::KeySlot { key_id: 99, master_key: raw_key, created_at_sec: 1700000000, .. };
    revoked_slot.revoked = true;
    let revoked_added = security::add_key(store, revoked_slot);

    // 2. Expired cookie in PrivateJar (both XChaCha20 and HKDF-AES) must NOT leave decrypted
    // plaintext in out_plaintext when private_jar_open / private_jar_open_binary returns false!
    let pjar_x = security::new_private_jar(store, false);
    let pjar_aes = security::new_private_jar(store, true);

    var wire_x:   u8[..256] = [];
    var wire_aes: u8[..256] = [];
    assert(security::seal_binary(pjar_x, "sid", "TOP_SECRET_COOKIE_VAL", 1700000000, 111, wire_x));
    assert(security::seal_binary(pjar_aes, "sid", "TOP_SECRET_COOKIE_VAL", 1700000000, 222, wire_aes));

    var leaked_x:   u8[..256] = [];
    var leaked_aes: u8[..256] = [];
    let open_exp_x = security::open_binary(pjar_x, "sid", wire_x[..], 1700001000, leaked_x);
    let open_exp_aes = security::open_binary(pjar_aes, "sid", wire_aes[..], 1700001000, leaked_aes);
    let no_plaintext_leak = !open_exp_x && leaked_x.len == 0 && !open_exp_aes && leaked_aes.len == 0;

    // 3. CORS: wildcard "*" in allowed_headers must NOT cover "Authorization" without explicit listing,
    // and wildcard "*" in allowed_methods / allowed_headers must NOT match when allow_credentials = true.
    let auth_wild_allowed = security::are_cors_request_headers_allowed("*", "Authorization");
    let empty_req_hdrs_allowed = security::are_cors_request_headers_allowed("X-Custom", " , ");

    var cred_cors = security::CorsPolicy {
        allow_credentials: true,
        allowed_methods:   "*",
        allowed_headers:   "*",
        ..
    };
    assert(security::add_allowed_origin(cred_cors, "https://app.example.com"));
    var pre_req = http::new_request("OPTIONS", "/api/data");
    http::set_header(pre_req, "Origin", "https://app.example.com");
    http::set_header(pre_req, "Access-Control-Request-Method", "DELETE");
    var pre_res = http::Response { .. };
    let pre_res_code = security::evaluate_cors(cred_cors, pre_req, pre_res);
    let cred_wild_rejected = (pre_res_code != security::CorsResult.AllowedPreflight);

    print("CAB_C2_03: ", !revoked_added && no_plaintext_leak && !auth_wild_allowed && !empty_req_hdrs_allowed && cred_wild_rejected);
}

// CAB-C2-04: JWE direct A256GCM unvalidated protected header bypass, ConcatKDF PartyInfo
// truncation collision, and OAuth Device Grant duplicate key / unsafe URI injection.
fn test_cab_c2_04_jwe_and_device_grant() {
    let z:  u8[32] = [0x55; 32];
    let iv: u8[12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    // 1. ConcatKDF with 300-byte PartyUInfo must not silently drop PartyVInfo or key_bits.
    var big_apu: u8[..320] = [];
    for _ in 300 { big_apu.push('U'); }
    let kdf_bob, ok_bob = auth::concat_kdf_sha256(z, "A256GCM", big_apu[..], "Bob", 256);
    let kdf_mallory, ok_mal = auth::concat_kdf_sha256(z, "A256GCM", big_apu[..], "Mallory", 256);
    assert(ok_bob && ok_mal);
    let kdf_no_collision = !core::ct_eq_tag32(kdf_bob, kdf_mallory);

    // 2. JWE must reject protected_b64 headers that are not valid JSON with alg="dir" and enc="A256GCM".
    // "eyJhbGciOiJub25lIiwiZW5jIjoiQTI1NkdDTSJ9" = {"alg":"none","enc":"A256GCM"}
    let bad_hdr_b64 = "eyJhbGciOiJub25lIiwiZW5jIjoiQTI1NkdDTSJ9";
    var bad_jwe: u8[..512] = [];
    let sealed_bad_hdr = auth::jwe_seal_dir_a256gcm(bad_hdr_b64, kdf_bob, iv, "secret", bad_jwe);

    // Also test opening a manually constructed JWE with {"alg":"none","enc":"A256GCM"} as AAD:
    var forged_ct: u8[64] = [0; 64];
    let tag, ct_len, ok_gcm = core::aes256_gcm_seal(kdf_bob, iv, "secret", bad_hdr_b64, forged_ct[..]);
    assert(ok_gcm);
    var forged_token: u8[..512] = [];
    forged_token.append(bad_hdr_b64);
    forged_token.append("..");
    core::base64url_encode(iv[..], forged_token);
    forged_token.push('.');
    core::base64url_encode(forged_ct[..ct_len], forged_token);
    forged_token.push('.');
    core::base64url_encode(tag[..], forged_token);

    var out_plain: u8[..128] = [];
    let opened_bad_hdr = auth::jwe_open_dir_a256gcm(forged_token[..], kdf_bob, out_plain);

    // 3. OAuth Device Grant must reject javascript: verification_uri and duplicate JSON keys.
    let js_dev_json = "{\"device_code\":\"dc1\",\"user_code\":\"uc1\",\"verification_uri\":\"javascript:alert(1)\",\"expires_in\":600}";
    let _, ok_js_dev = auth::parse_device_auth_response(js_dev_json);

    let dup_dev_json = "{\"device_code\":\"dc1\",\"device_code\":\"dc2\",\"user_code\":\"uc1\",\"verification_uri\":\"https://example.com/dev\",\"expires_in\":600}";
    let _, ok_dup_dev = auth::parse_device_auth_response(dup_dev_json);

    print("CAB_C2_04: ", kdf_no_collision && !sealed_bad_hdr && !opened_bad_hdr && !ok_js_dev && !ok_dup_dev);
}

fn test_v08_chacha20_xor_inplace_and_append() {
    let key:   u8[32] = [0x42; 32];
    let nonce: u8[12] = [0x24; 12];
    var src: u8[16384] = [0x5A; 16384];
    for i in 16384 { src[i] = ((i * 13 + 7) & 0xFF) as u8; }

    var ref_buf: u8[16384] = src;
    assert(bignum::chacha20_try_xor(key[..], 7, nonce[..], ref_buf[..]));

    // 1. chacha20_xor appends directly in tail of out (>2048 B) preserving any existing prefix.
    var out: u8[>..] = [];
    out.append("PRE:");
    let ok_app = core::chacha20_xor(key, 7, nonce, src[..], out);
    let prefix_ok = ok_app && out.len == 4 + 16384 && out[..4] == "PRE:";
    let body_ok = prefix_ok && core::ct_eq_bytes(out[4..], ref_buf[..]);

    // 2. Counter overflow and destination capacity overflow leave out untouched.
    var bounded: u8[..80] = [];
    bounded.append("keep");
    let ok_ovf = core::chacha20_xor(key, 0xFFFFFFFF, nonce, src[..80], bounded);
    let ovf_clean = !ok_ovf && bounded.len == 4 && bounded[..] == "keep";

    var tiny: u8[..10] = [];
    tiny.append("stay");
    let ok_cap = core::chacha20_xor(key, 1, nonce, src[..80], tiny);
    let cap_clean = !ok_cap && tiny.len == 4 && tiny[..] == "stay";

    // 3. chacha20_xor_inplace matches reference and leaves buffer unchanged on counter wrap.
    var inp: u8[16384] = src;
    let ok_inp = core::chacha20_xor_inplace(key, 7, nonce, inp[..]);
    let inp_match = ok_inp && core::ct_eq_bytes(inp[..], ref_buf[..]);
    let ok_dec = core::chacha20_xor_inplace(key, 7, nonce, inp[..]);
    let dec_match = ok_dec && core::ct_eq_bytes(inp[..], src[..]);

    var wrap_buf: u8[80] = [0x33; 80];
    let ok_wrap = core::chacha20_xor_inplace(key, 0xFFFFFFFF, nonce, wrap_buf[..]);
    let wrap_clean = !ok_wrap && wrap_buf[0] == 0x33 && wrap_buf[79] == 0x33;

    let ok = body_ok && ovf_clean && cap_clean && inp_match && dec_match && wrap_clean;
    print("V08_CHACHA20_XOR: ", ok, "\n");
    assert(ok);
}

fn blake3_feed_1k(h: core::Blake3Hasher&, data: const u8[:]) {
    var off: i64 = 0;
    while off < data.len {
        let take = min(1024, data.len - off);
        core::blake3_update(h, data[off..off + take]);
        off += take;
    }
}

fn test_simd_blake3_and_ct_eq() {
    let lens: i64[7] = [1024, 8191, 8192, 8193, 16384, 16385, 65536];
    let key:  u8[32] = [0x42; 32];
    let ctx = "goose-wing simd blake3 derive test";
    var data: u8[>..] = [];
    for sz in lens {
        data.resize(sz, 0);
        for i in sz { data[i] = ((i * 37 + 13) % 251) as u8; }

        let d_fast = core::blake3(data[..]);
        var h_ref = core::blake3_hasher_new();
        blake3_feed_1k(h_ref, data[..]);
        let d_ref = core::blake3_finalize(h_ref);
        assert(core::ct_eq_tag32(d_fast, d_ref));

        let k_fast = core::blake3_keyed_hash(key, data[..]);
        var hk_ref = core::blake3_hasher_new_keyed(key);
        blake3_feed_1k(hk_ref, data[..]);
        let k_ref = core::blake3_finalize(hk_ref);
        assert(core::ct_eq_tag32(k_fast, k_ref));

        let dk_fast = core::blake3_derive_key(ctx, data[..]);
        var hd_ref = core::blake3_hasher_new_derive_key(ctx);
        blake3_feed_1k(hd_ref, data[..]);
        let dk_ref = core::blake3_finalize(hd_ref);
        assert(core::ct_eq_tag32(dk_fast, dk_ref));
    }

    // Unaligned multi-chunk streaming (100 + 20000 + 500) matches 1 KiB reference feed.
    data.resize(20600, 0);
    for i in data.len { data[i] = ((i * 19 + 7) % 251) as u8; }
    var h_un = core::blake3_hasher_new();
    core::blake3_update(h_un, data[..100]);
    core::blake3_update(h_un, data[100..20100]);
    core::blake3_update(h_un, data[20100..]);
    var h_ref2 = core::blake3_hasher_new();
    blake3_feed_1k(h_ref2, data[..]);
    let u_fast = core::blake3_finalize(h_un);
    let u_ref = core::blake3_finalize(h_ref2);
    assert(core::ct_eq_tag32(u_fast, u_ref));

    // CT equality SIMD: equal and single-bit mismatch across lengths and offsets.
    let ct_lens:  i64[10] = [0, 1, 31, 32, 33, 63, 64, 65, 128, 256];
    let bad_idxs: i64[8]  = [0, 15, 31, 32, 63, 64, 127, 255];
    var a: u8[>..] = [];
    var b: u8[>..] = [];
    for sz in ct_lens {
        a.resize(sz, 0);
        b.resize(sz, 0);
        for i in sz {
            let v = ((i * 11 + 5) & 0xFF) as u8;
            a[i] = v;
            b[i] = v;
        }
        assert(core::ct_eq_bytes(a[..], b[..]));
        for idx in bad_idxs {
            if idx < sz {
                b[idx] ^= 0x01;
                assert(!core::ct_eq_bytes(a[..], b[..]));
                b[idx] ^= 0x01;
            }
        }
    }
    print("SIMD_BLAKE3_AND_CT_EQ: true\n");
}

fn hpke_diff_setup_and_export(
    aead_id: u16,
    ctx_sc:  core::HpkeContext&,
    ctx_rc:  core::HpkeContext&,
) -> bignum::HpkeContext, bignum::HpkeContext {
    var ikm_r: u8[32] = [0; 32];
    var ikm_e: u8[32] = [0; 32];
    for i in 32 {
        ikm_r[i] = ((i * 7 + aead_id as i64 * 13 + 3) & 0xFF) as u8;
        ikm_e[i] = ((i * 11 + aead_id as i64 * 17 + 9) & 0xFF) as u8;
    }
    let sk_r_v, pk_r_v = bignum::hpke_derive_key_pair(bignum::HPKE_DHKEM_X25519, ikm_r[..]);
    let sk_e_v, _ = bignum::hpke_derive_key_pair(bignum::HPKE_DHKEM_X25519, ikm_e[..]);
    var sk_r: u8[32] = [0; 32];
    var pk_r: u8[32] = [0; 32];
    var sk_e: u8[32] = [0; 32];
    for i in 32 {
        sk_r[i] = sk_r_v[i];
        pk_r[i] = pk_r_v[i];
        sk_e[i] = sk_e_v[i];
    }

    let info:    const u8[:] = "wing-hpke-diff-oracle";
    let exp_ctx: const u8[:] = "exporter-check";
    let kem = core::HPKE_KEM_DHKEM_X25519_HKDF_SHA256;
    let kdf = core::HPKE_KDF_HKDF_SHA256;
    var enc_c: u8[32] = [0; 32];
    let enc_b, ctx_sb, ok_sb = bignum::hpke_sender_with(
        bignum::HPKE_DHKEM_X25519, bignum::HPKE_HKDF_SHA256, aead_id, pk_r_v[..], info, ikm_e[..],
    );
    assert(ok_sb && enc_b.len == 32);
    let ctx_rb, ok_rb = bignum::hpke_recipient(
        bignum::HPKE_DHKEM_X25519, bignum::HPKE_HKDF_SHA256, aead_id, sk_r_v[..], enc_b[..], info,
    );
    assert(ok_rb);
    assert(core::hpke_setup_base_s(pk_r, info, kem, kdf, aead_id, sk_e, enc_c, ctx_sc));
    assert(core::hpke_setup_base_r(enc_c, sk_r, info, kem, kdf, aead_id, ctx_rc));
    assert(core::ct_eq_bytes(enc_c[..], enc_b[..]));

    var exp_sc: u8[32] = [0; 32];
    var exp_rc: u8[32] = [0; 32];
    assert(core::hpke_export(ctx_sc, exp_ctx, exp_sc[..]));
    assert(core::hpke_export(ctx_rc, exp_ctx, exp_rc[..]));
    let exp_sb, ok_esb = bignum::hpke_export(ctx_sb, exp_ctx, 32);
    let exp_rb, ok_erb = bignum::hpke_export(ctx_rb, exp_ctx, 32);
    assert(ok_esb && ok_erb);
    assert(core::ct_eq_bytes(exp_sc[..], exp_sb[..]));
    assert(core::ct_eq_bytes(exp_rc[..], exp_rb[..]));
    return ctx_sb, ctx_rb;
}

fn hpke_diff_check_aead(aead_id: u16) {
    var ctx_sc = core::HpkeContext { .. };
    var ctx_rc = core::HpkeContext { .. };
    var ctx_sb, ctx_rb = hpke_diff_setup_and_export(aead_id, ctx_sc, ctx_rc);

    let pts:  const u8[:][3] = ["", "hello-hpke-seq1", "0123456789abcdef0123456789abcdef"];
    let aads: const u8[:][3] = ["aad-0", "", "aad-2-diff"];
    var ct_c: u8[..256] = [];
    var pt_c: u8[..256] = [];
    for m in 3 {
        ct_c.clear();
        assert(core::hpke_seal(ctx_sc, aads[m], pts[m], ct_c));
        let ct_b, ok_seal_b = bignum::hpke_seal(ctx_sb, aads[m], pts[m]);
        assert(ok_seal_b && ct_c[..] == ct_b[..]);

        // Tampered ciphertext and wrong AAD must fail without advancing seq.
        var bad_ct = copy(ct_b);
        bad_ct[0] ^= 0x01;
        let _, ok_bad_b = bignum::hpke_open(ctx_rb, aads[m], bad_ct[..]);
        let _, ok_aad_b = bignum::hpke_open(ctx_rb, "wrong-aad", ct_b[..]);
        pt_c.clear();
        let ok_bad_c = core::hpke_open(ctx_rc, aads[m], bad_ct[..], pt_c);
        let ok_aad_c = core::hpke_open(ctx_rc, "wrong-aad", ct_b[..], pt_c);
        assert(!ok_bad_b && !ok_aad_b && !ok_bad_c && !ok_aad_c);
        assert(ctx_rb.seq == (m as u64) && ctx_rc.seq == (m as u64));

        // Cross-open: core->bignum and bignum->core.
        let pt_b, ok_open_b = bignum::hpke_open(ctx_rb, aads[m], ct_c[..]);
        assert(ok_open_b && pt_b[..] == pts[m]);
        pt_c.clear();
        assert(core::hpke_open(ctx_rc, aads[m], ct_b[..], pt_c));
        assert(pt_c[..] == pts[m]);
    }
    core::zeroize_hpke_context(ctx_sc);
    core::zeroize_hpke_context(ctx_rc);
}

fn test_hpke_diff_oracle() {
    hpke_diff_check_aead(core::HPKE_AEAD_AES_128_GCM);
    hpke_diff_check_aead(core::HPKE_AEAD_AES_256_GCM);
    hpke_diff_check_aead(core::HPKE_AEAD_CHACHA20_POLY1305);
    print("HPKE_DIFF_ORACLE: true\n");
}

fn run_cycle2() -> i32 {
    test_cab_c2_01_x509_chain_and_parser();
    test_cab_c2_02_cookie_samesite_and_psl();
    test_cab_c2_03_crypto_jar_and_cors();
    test_cab_c2_04_jwe_and_device_grant();
    test_v08_chacha20_xor_inplace_and_append();
    test_simd_blake3_and_ct_eq();
    test_hpke_diff_oracle();
    return 0;
}

fn run() -> i32 {
    let rc1 = run_cycle1();
    if rc1 != 0 {
        return rc1;
    }
    return run_cycle2();
}

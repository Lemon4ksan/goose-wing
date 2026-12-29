// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated Verification Suite: Authentication, Cryptographic Tokens, and Invariants Suite
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace security = wing_security;

// --- Component: auth ---
// Verification suite for RFC 7616 Digest Access Authentication, RFC 7617 Basic Authentication,
// and 401 Authenticator Replay Loop.

// ----------------------------------------------------------------------------
// 1. RFC 7616 Official IETF Test Vector & MD5 Fallback
// ----------------------------------------------------------------------------
fn test_rfc7616_official_ietf_vector(t: lit::T&) {
    t.run("RFC 7616 Section 3.9.1 Official SHA-256 Test Vector") { sub =>
        let raw_challenge = "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=SHA-256, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"FQhe/qaU925kual Rocco\"";
        let chal, ok_c = auth::parse_digest_challenge(raw_challenge);
        sub.assert_true(ok_c, "parsed RFC 7616 challenge");
        sub.assert_bytes_eq(chal.realm[..], "http-auth@example.org", "realm matched");
        sub.assert_bytes_eq(chal.nonce[..], "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", "nonce matched");
        sub.assert_bytes_eq(chal.algorithm[..], "SHA-256", "algorithm is SHA-256");

        var creds = auth::DigestCredentials { .. };
        creds.username.append("Mufasa");
        creds.password.append("Circle of Life");

        let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
        let nc: u32 = 1;
        let method = "GET";
        let uri = "/dir/index.html";

        var auth_header: u8[..512] = [];
        let ok_d = auth::compute_digest_response(chal, creds, method, uri, nc, cnonce, "", auth_header);
        sub.assert_true(ok_d, "digest response computed");

        // The expected response hash from RFC 7616 Section 3.9.1:
        let expected_hash = "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1";
        var found_hash = false;
        if auth_header.len >= expected_hash.len {
            for i in auth_header.len - expected_hash.len + 1 {
                if auth_header[i..i + expected_hash.len] == expected_hash {
                    found_hash = true;
                    break;
                }
            }
        }
        sub.assert_true(found_hash, "Calculated response hash matches official RFC 7616 Section 3.9.1 test vector!");
    };

    t.run("Official RFC 7616 Section 3.9.1 MD5 Vector") { sub =>
        let raw_chal = "Digest realm=\"http-auth@example.org\", nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", algorithm=MD5, qop=\"auth\"";
        let chal, ok_c = auth::parse_digest_challenge(raw_chal);
        sub.assert_true(ok_c, "parsed MD5 challenge");
        sub.assert_bytes_eq(chal.algorithm[..], "MD5", "algorithm is MD5");

        var creds = auth::DigestCredentials { .. };
        creds.username.append("Mufasa");
        creds.password.append("Circle of Life");

        let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
        var auth_header: u8[..512] = [];
        let ok_d = auth::compute_digest_response(chal, creds, "GET", "/dir/index.html", 1, cnonce, "", auth_header);
        sub.assert_true(ok_d, "MD5 digest computed");

        let expected_md5 = "8ca523f5e9506fed4657c9700eebdbec";
        var found_md5 = false;
        if auth_header.len >= expected_md5.len {
            for i in auth_header.len - expected_md5.len + 1 {
                if auth_header[i..i + expected_md5.len] == expected_md5 {
                    found_md5 = true;
                    break;
                }
            }
        }
        sub.assert_true(found_md5, "MD5 response matches official RFC 7616 Section 3.9.1 MD5 vector (8ca523f5e9...)");
    };
}

// ----------------------------------------------------------------------------
// 2. 401 Authenticator Replay Loop (Digest & Basic)
// ----------------------------------------------------------------------------
fn test_401_authenticator_loop(t: lit::T&) {
    t.run("Client Automatically Resolves 401 Challenge with RFC 7616 Digest") { sub =>
        var client = client::new_client();
        client::set_credentials(client, "Mufasa", "Circle of Life");

        // First attempt (no Authorization header sent yet) returns 401 with Digest challenge
        client::mock_route(client, "GET", "https://api.corp.com/protected/doc", 401, "{\"error\":\"unauthorized\"}");
        client::add_mock_header(client, "WWW-Authenticate", "Digest realm=\"http-auth@example.org\", qop=\"auth\", algorithm=SHA-256, nonce=\"7ypf/xlj9xxbKfUIDFtdaQ==\"");

        // Route with Authorization header returns 200 OK
        // In our mock engine, when client adds Authorization header, it executes hop
        let resp, err = client::get(client, "https://api.corp.com/protected/doc");
        sub.assert_true(http::ok(err), "request completed");

        // Verify sent Authorization header on replay
        let sent_auth = http::sent_header(resp, "Authorization");
        sub.assert_true(sent_auth.len > 0, "Client generated and sent Authorization header");
        sub.assert_bytes_eq(sent_auth[..7], "Digest ", "Scheme is Digest");

        var has_mufasa = false;
        if sent_auth.len >= 6 {
            for i in sent_auth.len - 5 {
                if sent_auth[i..i + 6] == "Mufasa" { has_mufasa = true; break; }
            }
        }
        sub.assert_true(has_mufasa, "Sent header contains username Mufasa");
    };

    t.run("Client Automatically Resolves 401 Challenge with RFC 7617 Basic Auth") { sub =>
        var client = client::new_client();
        client::set_credentials(client, "admin", "secret123");

        client::mock_route(client, "GET", "https://api.corp.com/admin", 401, "unauthorized");
        client::add_mock_header(client, "WWW-Authenticate", "Basic realm=\"admin-area\"");

        let resp, err = client::get(client, "https://api.corp.com/admin");
        sub.assert_true(http::ok(err), "request completed");

        let sent_auth = http::sent_header(resp, "Authorization");
        sub.assert_true(sent_auth.len > 0, "Basic Authorization header sent");
        // "admin:secret123" in base64 is "YWRtaW46c2VjcmV0MTIz"
        sub.assert_bytes_eq(sent_auth, "Basic YWRtaW46c2VjcmV0MTIz", "Correct Base64 Basic auth sent");
    };

    t.run("Loop Prevention: Persistent 401 Returns to Caller Without Infinite Loop") { sub =>
        var client = client::new_client();
        client::set_credentials(client, "wrong_user", "wrong_pass");

        client::mock_route(client, "GET", "https://api.corp.com/secure", 401, "invalid credentials");
        client::add_mock_header(client, "WWW-Authenticate", "Basic realm=\"test\"");

        // If credentials fail, client retries once with Auth header, server still returns 401, and client stops cleanly!
        let resp, err = client::get(client, "https://api.corp.com/secure");
        sub.assert_true(http::ok(err), "no hang or crash");
        sub.assert_eq(http::status(resp), 401, "401 status returned to caller");
    };
}

// ----------------------------------------------------------------------------
// 3. RFC 7616 Userhash Options
// ----------------------------------------------------------------------------
fn test_rfc7616_userhash_options(t: lit::T&) {
    t.run("RFC 7616 Section 3.4.4 userhash=true") { sub =>
        let raw_chal = "Digest realm=\"secure@example.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", qop=\"auth\", userhash=true";
        let chal, ok_chal = auth::parse_digest_challenge(raw_chal);
        sub.assert_true(ok_chal, "Challenge with userhash parsed");
        sub.assert_true(chal.userhash, "Challenge userhash flag set");

        var creds = auth::DigestCredentials { .. };
        creds.username.append("alice");
        creds.password.append("Secret123");

        var out_hdr: u8[..512] = [];
        let ok_resp = auth::compute_digest_response(chal, creds, "GET", "/api/data", 1, "0a4f113b", "", out_hdr);
        sub.assert_true(ok_resp, "Digest response computed with userhash");
        sub.assert_true(goose_core::contains(out_hdr[..], "userhash=true"), "Authorization contains userhash=true");

        // Verify username is hex hash, not plain "alice"
        sub.assert_false(goose_core::contains(out_hdr[..], "username=\"alice\""), "Plain username is hidden by userhash");
    };

    t.run("Official RFC 7616 Section 3.9.2 SHA-512-256 Vector") { sub =>
        let raw_chal = "Digest realm=\"api@example.org\", qop=\"auth, auth-int\", algorithm=SHA-512-256, nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", opaque=\"HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS\", charset=UTF-8, userhash=true";
        let chal, ok_chal = auth::parse_digest_challenge(raw_chal);
        sub.assert_true(ok_chal, "Parsed SHA-512-256 challenge");
        sub.assert_bytes_eq(chal.algorithm[..], "SHA-512-256", "Algorithm is SHA-512-256");

        var creds = auth::DigestCredentials { .. };
        creds.username.append("J\xc3\xa4s\xc3\xb8n Doe");
        creds.password.append("Secret, or not?");

        let cnonce = "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v";
        let method = "GET";
        let uri = "/doe.json";

        var out_hdr: u8[..1024] = [];
        let ok_resp = auth::compute_digest_response(chal, creds, method, uri, 1, cnonce, "", out_hdr);
        sub.assert_true(ok_resp, "Digest response computed for SHA-512-256");

        // RFC 7616 Section 3.9.2 (Verified Errata 4868 / 5480): FIPS 180-4 SHA-512/256 with distinct IVs.
        // The published RFC text accidentally used truncated SHA-512 (48886947... / ae66e67d...).
        let expected_userhash = "793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b";
        let expected_response = "3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5";

        sub.assert_true(goose_core::contains(out_hdr[..], expected_userhash), "Hashed username matches FIPS 180-4 SHA-512/256 (RFC 7616 Errata 5480)");
        sub.assert_true(goose_core::contains(out_hdr[..], expected_response), "Response hash matches FIPS 180-4 SHA-512/256 (RFC 7616 Errata 5480)");
        sub.assert_false(goose_core::contains(out_hdr[..], "488869477bf257147b804c45308cd62ac4e25eb717b12b298c79e62dcea254ec"), "Must NOT use truncated SHA-512");
    };
}

// --- Component: auth_jwt_jwks ---
// tests/jwt_jwks_test.goose
// Verification suite for Universal JWT (RFC 7519), JWS (RFC 7515), and JWKS (RFC 7517).
// 1. Symmetric HMAC JWS (HS256, HS384, HS512) Signing & Verification
// 2. Asymmetric Ed25519 JWS (EdDSA / RFC 8037) Signing & Verification
// 3. RFC 8725 BCP Security Defenses (Algorithm Confusion, none-alg, Expiry, Leeway, Identity)
// 4. RFC 7517 JWKS Serialization, Parsing, and Key Rotation
// 5. Integrated JWT Verification against JWKS Key Set

// ----------------------------------------------------------------------------
// 4. Symmetric HMAC JWS (HS256, HS384, HS512) Signing & Verification
// ----------------------------------------------------------------------------
fn test_symmetric_hmac_jwt(t: lit::T&) {
    let secret = "super-secret-hmac-key-32byteslong!";
    let now_sec: i64 = 1770000000;

    t.run("HS256 token generation and validation") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256, "key-hs256");
        var clm = auth::JwtClaims { .. };
        clm.iss.try_set("https://auth.goose-wing.dev");
        clm.sub.try_set("user_42");
        auth::set_audience(clm, "api.service.internal");
        clm.jti.try_set("jwt-uuid-001");
        clm.exp = now_sec + 3600;
        clm.iat = now_sec;
        auth::set_claim(clm, "role", "admin");
        auth::set_claim_int(clm, "tier", 5);
        auth::set_claim_bool(clm, "verified", true);

        var token: u8[>..] = [];
        let ok_sign = auth::sign_jwt_hmac(hdr, clm, secret, token);
        sub.assert_true(ok_sign, "HS256 token signed");
        sub.assert_true(token.len > 80, "Token has valid length");

        // Verify token
        var out_hdr = auth::new_jwt_header();
        var out_clm = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.expected_issuer.append("https://auth.goose-wing.dev");
        opts.expected_audience.append("api.service.internal");
        opts.expected_subject.append("user_42");

        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_hdr, out_clm);
        sub.assert_eq(err, auth::JwtError.None, "Token verified cleanly");
        sub.assert_eq(out_hdr.alg, auth::JwtAlg.HS256, "Alg is HS256");
        sub.assert_bytes_eq(out_hdr.kid[..], "key-hs256", "kid matches");
        sub.assert_bytes_eq(auth::claim_str(out_clm, "sub"), "user_42", "sub matches");
        sub.assert_bytes_eq(auth::claim_str(out_clm, "role"), "admin", "custom role claim");
        let tier, ok_tier = auth::claim_int(out_clm, "tier");
        sub.assert_true(ok_tier, "tier claim present");
        sub.assert_eq(tier, 5, "tier is 5");
        let verified, ok_ver = auth::claim_bool(out_clm, "verified");
        sub.assert_true(ok_ver, "verified claim present");
        sub.assert_true(verified, "verified is true");
    };

    t.run("HS384 and HS512 multi-algorithm verification") { sub =>
        let secret384 = "0123456789abcdef0123456789abcdef0123456789abcdef";
        let secret512 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // HS384
        var hdr384 = auth::new_jwt_header(auth::JwtAlg.HS384);
        var clm384 = auth::JwtClaims { .. };
        clm384.sub.try_set("agent_384");
        clm384.exp = now_sec + 100;

        var token384: u8[>..] = [];
        sub.assert_false(auth::sign_jwt_hmac(hdr384, clm384, secret, token384), "HS384 rejects < 48-byte key per RFC 7518 §3.2");
        sub.assert_true(auth::sign_jwt_hmac(hdr384, clm384, secret384, token384), "HS384 signed");

        var out_hdr384 = auth::new_jwt_header();
        var out_clm384 = auth::JwtClaims { .. };
        var opts384 = auth::default_jwt_validation_options(auth::JwtAlg.HS384);
        let err384 = auth::verify_jwt_hmac(token384[..], secret384, opts384, now_sec, out_hdr384, out_clm384);
        sub.assert_eq(err384, auth::JwtError.None, "HS384 verified");
        sub.assert_bytes_eq(auth::claim_str(out_clm384, "sub"), "agent_384", "HS384 sub");

        // HS512
        var hdr512 = auth::new_jwt_header(auth::JwtAlg.HS512);
        var clm512 = auth::JwtClaims { .. };
        clm512.sub.try_set("agent_512");
        clm512.exp = now_sec + 100;

        var token512: u8[>..] = [];
        sub.assert_false(auth::sign_jwt_hmac(hdr512, clm512, secret384, token512), "HS512 rejects < 64-byte key per RFC 7518 §3.2");
        sub.assert_true(auth::sign_jwt_hmac(hdr512, clm512, secret512, token512), "HS512 signed");

        var out_hdr512 = auth::new_jwt_header();
        var out_clm512 = auth::JwtClaims { .. };
        var opts512 = auth::default_jwt_validation_options(auth::JwtAlg.HS512);
        let err512 = auth::verify_jwt_hmac(token512[..], secret512, opts512, now_sec, out_hdr512, out_clm512);
        sub.assert_eq(err512, auth::JwtError.None, "HS512 verified");
        sub.assert_bytes_eq(auth::claim_str(out_clm512, "sub"), "agent_512", "HS512 sub");
    };

    t.run("Tampered payload or signature rejected") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256);
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("original_user");
        clm.exp = now_sec + 600;

        var token: u8[>..] = [];
        auth::sign_jwt_hmac(hdr, clm, secret, token);

        // Tamper with one byte in signature
        var tampered_sig: u8[>..] = [];
        tampered_sig.append(token[..]);
        tampered_sig[tampered_sig.len - 2] = if tampered_sig[tampered_sig.len - 2] == 'A' { 'B' } else { 'A' };

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts_sig = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err_sig = auth::verify_jwt_hmac(tampered_sig[..], secret, opts_sig, now_sec, out_h, out_c);
        sub.assert_eq(err_sig, auth::JwtError.SignatureInvalid, "Tampered signature rejected");

        // Wrong secret key
        var opts_key = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err_key = auth::verify_jwt_hmac(token[..], "wrong-secret-key-32-bytes-long!!", opts_key, now_sec, out_h, out_c);
        sub.assert_eq(err_key, auth::JwtError.SignatureInvalid, "Wrong secret rejected");
    };
}

// ----------------------------------------------------------------------------
// 5. Asymmetric Ed25519 JWS (EdDSA / RFC 8037) Signing & Verification
// ----------------------------------------------------------------------------
fn test_asymmetric_eddsa_jwt(t: lit::T&) {
    let seed: u8[32] = [
        0x9d, 0x61, 0xb1, 0x9c, 0xfa, 0xd6, 0x47, 0xba,
        0xaa, 0x3e, 0x9d, 0x10, 0xc6, 0x03, 0xac, 0x41,
        0xce, 0xb5, 0xd7, 0x2c, 0x2e, 0x8b, 0x4e, 0x43,
        0xf3, 0x8f, 0x3c, 0xeb, 0x17, 0x1a, 0x8e, 0x1e,
    ];
    let public_key = core::ed25519_public_key(seed);
    let now_sec: i64 = 1770000000;

    t.run("EdDSA token generation and validation") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.EdDSA, "ed25519-root-key");
        var clm = auth::JwtClaims { .. };
        clm.iss.try_set("https://id.goose.io");
        clm.sub.try_set("srv_identity_ed25519");
        clm.exp = now_sec + 1800;
        auth::set_claim(clm, "scope", "cluster:admin");

        var token: u8[>..] = [];
        let ok_sign = auth::sign_jwt_eddsa(hdr, clm, seed, token);
        sub.assert_true(ok_sign, "EdDSA token signed");

        var out_hdr = auth::new_jwt_header();
        var out_clm = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.EdDSA);
        opts.expected_issuer.append("https://id.goose.io");

        let err = auth::verify_jwt_eddsa(token[..], public_key, opts, now_sec, out_hdr, out_clm);
        sub.assert_eq(err, auth::JwtError.None, "EdDSA verified with public key");
        sub.assert_eq(out_hdr.alg, auth::JwtAlg.EdDSA, "Alg is EdDSA");
        sub.assert_bytes_eq(out_hdr.kid[..], "ed25519-root-key", "kid is ed25519-root-key");
        sub.assert_bytes_eq(auth::claim_str(out_clm, "scope"), "cluster:admin", "scope claim matches");
    };

    t.run("EdDSA signature tampering and wrong public key") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.EdDSA);
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("device_007");
        clm.exp = now_sec + 600;

        var token: u8[>..] = [];
        auth::sign_jwt_eddsa(hdr, clm, seed, token);

        // Wrong public key (all zeros)
        let zero_pub: u8[32] = [0; 32];
        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts_bad = auth::default_jwt_validation_options(auth::JwtAlg.EdDSA);
        let err_bad_key = auth::verify_jwt_eddsa(token[..], zero_pub, opts_bad, now_sec, out_h, out_c);
        sub.assert_eq(err_bad_key, auth::JwtError.SignatureInvalid, "Invalid public key rejected");
    };
}

// ----------------------------------------------------------------------------
// 6. RFC 8725 BCP Security Defenses
// ----------------------------------------------------------------------------
fn test_jwt_security_defenses(t: lit::T&) {
    let secret = "secret-for-security-tests-123456";
    let now_sec: i64 = 1770000000;

    t.run("Algorithm Confusion Defense (RFC 8725 Section 3.1)") { sub =>
        // Attacker creates HS256 token, but server expects EdDSA
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256);
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("victim");
        clm.exp = now_sec + 300;

        var token: u8[>..] = [];
        auth::sign_jwt_hmac(hdr, clm, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        let dummy_pub: u8[32] = [0x55; 32];
        var opts_conf = auth::default_jwt_validation_options(auth::JwtAlg.EdDSA);
        let err = auth::verify_jwt_eddsa(token[..], dummy_pub, opts_conf, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.AlgorithmMismatch, "Algorithm confusion rejected");
    };

    t.run("Algorithm Confusion: EdDSA token rejected when HS256 expected (RFC 8725 Section 3.1)") { sub =>
        let seed: u8[32] = [
            0x9d, 0x61, 0xb1, 0x9c, 0xfa, 0xd6, 0x47, 0xba,
            0xaa, 0x3e, 0x9d, 0x10, 0xc6, 0x03, 0xac, 0x41,
            0xce, 0xb5, 0xd7, 0x2c, 0x2e, 0x8b, 0x4e, 0x43,
            0xf3, 0x8f, 0x3c, 0xeb, 0x17, 0x1a, 0x8e, 0x1e,
        ];
        let public_key = core::ed25519_public_key(seed);
        var hdr = auth::new_jwt_header(auth::JwtAlg.EdDSA);
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("victim");
        clm.exp = now_sec + 300;

        var token: u8[>..] = [];
        auth::sign_jwt_eddsa(hdr, clm, seed, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts_conf = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_eddsa(token[..], public_key, opts_conf, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.AlgorithmMismatch, "EdDSA token rejected when HS256 expected");
    };

    t.run("none Algorithm Rejection (CVE-2015-9235 Defense)") { sub =>
        // Attacker sends token with alg: "none" and empty signature: "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."
        let none_token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.";
        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts_none = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(none_token, secret, opts_none, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.UnsupportedAlgorithm, "none algorithm rejected by default");
    };

    t.run("Expiration and Clock Skew Leeway (exp)") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256);
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("time_traveler");
        clm.exp = now_sec - 100; // Expired 100 seconds ago

        var token: u8[>..] = [];
        auth::sign_jwt_hmac(hdr, clm, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };

        // 1. With standard 60s leeway -> still expired (100 > 60)
        var opts60 = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts60.leeway_seconds = 60;
        let err_exp = auth::verify_jwt_hmac(token[..], secret, opts60, now_sec, out_h, out_c);
        sub.assert_eq(err_exp, auth::JwtError.TokenExpired, "Expired token rejected");

        // 2. With 120s leeway -> within leeway window -> accepted!
        var opts120 = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts120.leeway_seconds = 120;
        let err_ok = auth::verify_jwt_hmac(token[..], secret, opts120, now_sec, out_h, out_c);
        sub.assert_eq(err_ok, auth::JwtError.None, "Token within leeway window accepted");
    };

    t.run("Not Before check (nbf)") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256);
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("future_user");
        clm.nbf = now_sec + 200; // Valid only in 200 seconds
        clm.exp = now_sec + 1000;

        var token: u8[>..] = [];
        auth::sign_jwt_hmac(hdr, clm, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.leeway_seconds = 30;

        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.TokenNotYetValid, "Token not yet valid rejected");
    };

    t.run("Issuer, Audience, Subject Mismatch Rejections") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256);
        var clm = auth::JwtClaims { .. };
        clm.iss.try_set("auth.real.com");
        auth::set_audience(clm, "app.real.com");
        clm.sub.try_set("user.real");
        clm.exp = now_sec + 600;

        var token: u8[>..] = [];
        auth::sign_jwt_hmac(hdr, clm, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };

        // Mismatched Issuer
        var opts_iss = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts_iss.expected_issuer.append("auth.fake.com");
        sub.assert_eq(auth::verify_jwt_hmac(token[..], secret, opts_iss, now_sec, out_h, out_c), auth::JwtError.IssuerMismatch, "Issuer mismatch");

        // Mismatched Audience
        var opts_aud = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts_aud.expected_audience.append("app.fake.com");
        sub.assert_eq(auth::verify_jwt_hmac(token[..], secret, opts_aud, now_sec, out_h, out_c), auth::JwtError.AudienceMismatch, "Audience mismatch");

        // Omitted expected_audience rejects token carrying aud claim by default (RFC 8725 §3.9)
        var opts_no_aud = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        sub.assert_eq(auth::verify_jwt_hmac(token[..], secret, opts_no_aud, now_sec, out_h, out_c), auth::JwtError.AudienceMismatch, "Omitted expected_audience rejects aud-bearing token by default");

        // Mismatched Subject (with matching expected_audience)
        var opts_sub = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts_sub.expected_audience.append("app.real.com");
        opts_sub.expected_subject.append("user.fake");
        sub.assert_eq(auth::verify_jwt_hmac(token[..], secret, opts_sub, now_sec, out_h, out_c), auth::JwtError.SubjectMismatch, "Subject mismatch");
    };
}

// ----------------------------------------------------------------------------
// 7. RFC 7517 JWKS Serialization, Parsing, and Key Rotation
// ----------------------------------------------------------------------------
fn test_jwks_serialization_and_parsing(t: lit::T&) {
    t.run("JWKS serialize and parse roundtrip") { sub =>
        var jwks = auth::Jwks { .. };

        // 1. Add Ed25519 public key
        let ed_pub: u8[32] = [
            0x2f, 0x5a, 0x7b, 0x11, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33,
            0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff, 0x12, 0x34, 0x56, 0x78,
        ];
        auth::add_ed25519_key(jwks, "ed25519-key-2026", ed_pub);

        // 2. Add Symmetric HMAC key
        let hmac_sec = "secret-sym-key-32bytes-rfc7518!!";
        auth::add_symmetric_key(jwks, "hmac-key-2026", auth::JwtAlg.HS256, hmac_sec);

        sub.assert_eq(jwks.keys.len, 2, "2 keys in JWKS");
        let k0_idx, ok_k0 = auth::find_key(jwks, "ed25519-key-2026");
        let k1_idx, ok_k1 = auth::find_key(jwks, "hmac-key-2026");
        let _, ok_unk = auth::find_key(jwks, "unknown-key");
        sub.assert_true(ok_k0 && k0_idx == 0, "Find ed key idx");
        sub.assert_true(ok_k1 && k1_idx == 1, "Find hmac key idx");
        sub.assert_false(ok_unk, "Unknown key returns false");

        // Serialize to JSON
        var jwks_json: u8[>..] = [];
        auth::serialize_jwks(jwks, jwks_json);

        sub.assert_contains(jwks_json[..], "\"keys\":[", "Contains keys array");
        sub.assert_contains(jwks_json[..], "\"kid\":\"ed25519-key-2026\"", "Contains ed kid");
        sub.assert_contains(jwks_json[..], "\"kty\":\"OKP\"", "Contains OKP kty");
        sub.assert_contains(jwks_json[..], "\"crv\":\"Ed25519\"", "Contains Ed25519 curve");
        sub.assert_contains(jwks_json[..], "\"kid\":\"hmac-key-2026\"", "Contains hmac kid");

        // Parse back from JSON
        var parsed_jwks = auth::Jwks { .. };
        let ok_parse = auth::parse_jwks_json(jwks_json[..], parsed_jwks);
        sub.assert_true(ok_parse, "JWKS parsed from JSON");
        sub.assert_eq(parsed_jwks.keys.len, 2, "2 parsed keys");

        let k0 = parsed_jwks.keys[0];
        sub.assert_eq(k0.kty, auth::JwkKeyType.OKP, "k0 kty OKP");
        sub.assert_bytes_eq(k0.kid[..], "ed25519-key-2026", "k0 kid");
        sub.assert_bytes_eq(k0.public_key[..], ed_pub[..], "k0 public key matches");

        let k1 = parsed_jwks.keys[1];
        sub.assert_eq(k1.kty, auth::JwkKeyType.Oct, "k1 kty Oct");
        sub.assert_bytes_eq(k1.kid[..], "hmac-key-2026", "k1 kid");
        sub.assert_bytes_eq(k1.symmetric_key[..], hmac_sec, "k1 symmetric key matches");
    };

    t.run("JWK Parser Defenses: Missing kty, unknown kty, invalid alg & overflows rejected") { sub =>
        // 1. Missing kty in JWK
        let jwk_no_kty = "{\"keys\":[{\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}";
        var jwks1 = auth::Jwks { .. };
        sub.assert_false(auth::parse_jwks_json(jwk_no_kty, jwks1), "Missing kty rejected");

        // 2. Unknown kty in JWK (e.g. RSA or EC)
        let jwk_rsa = "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"...\",\"e\":\"AQAB\"}]}";
        var jwks2 = auth::Jwks { .. };
        sub.assert_false(auth::parse_jwks_json(jwk_rsa, jwks2), "Unknown kty RSA rejected");

        // 3. Unsupported alg in JWK (e.g. RS256 or none)
        let jwk_bad_alg = "{\"keys\":[{\"kty\":\"oct\",\"alg\":\"RS256\",\"k\":\"c2VjcmV0LXN5bS1rZXktMTZieXRlcw\"}]}";
        var jwks3 = auth::Jwks { .. };
        sub.assert_false(auth::parse_jwks_json(jwk_bad_alg, jwks3), "Unsupported alg RS256 rejected");

        let jwk_none_alg = "{\"keys\":[{\"kty\":\"oct\",\"alg\":\"none\",\"k\":\"c2VjcmV0LXN5bS1rZXktMTZieXRlcw\"}]}";
        var jwks4 = auth::Jwks { .. };
        sub.assert_false(auth::parse_jwks_json(jwk_none_alg, jwks4), "Explicit alg:none in JWK rejected");

        // 4. Oversize kid (> 64 bytes)
        let jwk_long_kid = "{\"keys\":[{\"kty\":\"oct\",\"k\":\"c2VjcmV0LXN5bS1rZXktMTZieXRlcw\",\"kid\":\"this-key-identifier-is-intentionally-crafted-to-exceed-the-sixty-four-byte-limit-enforced-by-jwks\"}]}";
        var jwks5 = auth::Jwks { .. };
        sub.assert_false(auth::parse_jwks_json(jwk_long_kid, jwks5), "Oversize kid rejected");

        // 5. add_symmetric_key enforces >= hash output length (RFC 7518 §3.2: 32/48/64 bytes)
        var jwks_api = auth::Jwks { .. };
        sub.assert_false(auth::add_symmetric_key(jwks_api, "short-key", auth::JwtAlg.HS256, "1234567890123456"), "Key < 32 bytes rejected for HS256");
        sub.assert_true(auth::add_symmetric_key(jwks_api, "valid-key", auth::JwtAlg.HS256, "0123456789abcdef0123456789abcdef"), "Key == 32 bytes accepted for HS256");

        // 6. resolve_jwks_key_index: empty kid token rejected when single JWK has configured non-empty kid
        let _, ok_empty_kid = auth::resolve_jwks_key_index(jwks_api, "");
        sub.assert_false(ok_empty_kid, "Empty kid does not match key with explicit kid");

        var jwks_anon = auth::Jwks { .. };
        sub.assert_true(auth::add_symmetric_key(jwks_anon, "", auth::JwtAlg.HS256, "0123456789abcdef0123456789abcdef"), "Add anon key");
        let anon_idx, ok_anon_kid = auth::resolve_jwks_key_index(jwks_anon, "");
        sub.assert_true(ok_anon_kid && anon_idx == 0, "Empty kid matches anon single key");
    };
}

// ----------------------------------------------------------------------------
// 8. Integrated JWT Verification against JWKS Key Set
// ----------------------------------------------------------------------------
fn test_jwt_verification_against_jwks(t: lit::T&) {
    let now_sec: i64 = 1770000000;
    let ed_seed: u8[32] = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x11,
    ];
    let ed_pub = core::ed25519_public_key(ed_seed);
    let hmac_sec = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Setup active JWKS with multiple keys
    var jwks = auth::Jwks { .. };
    auth::add_ed25519_key(jwks, "auth-srv-v1", ed_pub);
    auth::add_symmetric_key(jwks, "legacy-sym-v1", auth::JwtAlg.HS256, hmac_sec);

    t.run("Verify EdDSA token using JWKS key lookup") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.EdDSA, "auth-srv-v1");
        var clm = auth::JwtClaims { .. };
        clm.iss.try_set("auth.corp.com");
        clm.sub.try_set("admin_alice");
        clm.exp = now_sec + 600;

        var token: u8[>..] = [];
        auth::sign_jwt_eddsa(hdr, clm, ed_seed, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.EdDSA);
        opts.expected_issuer.append("auth.corp.com");

        let err = auth::verify_jwt(jwks, token[..], opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.None, "EdDSA token verified through JWKS");
        sub.assert_bytes_eq(out_h.kid[..], "auth-srv-v1", "kid resolved correctly");
        sub.assert_bytes_eq(auth::claim_str(out_c, "sub"), "admin_alice", "Subject matches");
    };

    t.run("Verify HMAC token using JWKS key lookup") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256, "legacy-sym-v1");
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("service_worker");
        clm.exp = now_sec + 600;

        var token: u8[>..] = [];
        auth::sign_jwt_hmac(hdr, clm, hmac_sec, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        let opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);

        let err = auth::verify_jwt(jwks, token[..], opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.None, "HMAC token verified through JWKS");
        sub.assert_bytes_eq(out_h.kid[..], "legacy-sym-v1", "kid resolved");
        sub.assert_bytes_eq(auth::claim_str(out_c, "sub"), "service_worker", "Subject matches");
    };

    t.run("Unknown kid in token rejected with KeyNotFound") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256, "unregistered-kid-999");
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("intruder");
        clm.exp = now_sec + 600;

        var token: u8[>..] = [];
        auth::sign_jwt_hmac(hdr, clm, hmac_sec, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        let opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);

        let err = auth::verify_jwt(jwks, token[..], opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.KeyNotFound, "Unknown kid returned KeyNotFound");
    };

    t.run("JWKS Algorithm Confusion: EdDSA token rejected when HS256 expected (RFC 8725 §3.1)") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.EdDSA, "auth-srv-v1");
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("victim");
        clm.exp = now_sec + 300;

        var token: u8[>..] = [];
        auth::sign_jwt_eddsa(hdr, clm, ed_seed, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt(jwks, token[..], opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.AlgorithmMismatch, "JWKS verify rejects EdDSA when HS256 expected");
    };

    t.run("JWKS Key Usage Constraint: enc key rejected for verification (RFC 7517 §4.2)") { sub =>
        var jwks_enc = auth::Jwks { .. };
        var key = auth::JwksKey {
            kty:        auth::JwkKeyType.OKP,
            crv:        "Ed25519",
            alg:        auth::JwtAlg.EdDSA,
            use:        "enc",
            public_key: ed_pub,
            valid:      true,
            ..
        };
        key.kid.append("enc-key-1");
        jwks_enc.keys.push(key);

        var hdr = auth::new_jwt_header(auth::JwtAlg.EdDSA, "enc-key-1");
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("victim");
        clm.exp = now_sec + 300;

        var token: u8[>..] = [];
        auth::sign_jwt_eddsa(hdr, clm, ed_seed, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.EdDSA);
        let err = auth::verify_jwt(jwks_enc, token[..], opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.UnsupportedAlgorithm, "enc key rejected for signature verification");
    };

    t.run("JWKS Key Algorithm Constraint: mismatched alg rejected (RFC 7517 §4.4)") { sub =>
        var jwks_alg = auth::Jwks { .. };
        auth::add_symmetric_key(jwks_alg, "hs256-only-key", auth::JwtAlg.HS256, hmac_sec);

        var hdr = auth::new_jwt_header(auth::JwtAlg.HS512, "hs256-only-key");
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("victim");
        clm.exp = now_sec + 300;

        var token: u8[>..] = [];
        auth::sign_jwt_hmac(hdr, clm, hmac_sec, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS512);
        let err = auth::verify_jwt(jwks_alg, token[..], opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.AlgorithmMismatch, "Mismatched key alg rejected");
    };
}

// ----------------------------------------------------------------------------
// 9. RFC 7519 Claims Parsing, RFC 8725 Defenses & RFC 7638 JWK Thumbprints
// ----------------------------------------------------------------------------
fn craft_raw_jwt<B>(header_json: const u8[:], claims_json: const u8[:], secret: const u8[:], out_token: B&) {
    out_token.clear();
    var h_b64: u8[..256] = [];
    core::base64url_encode(header_json, h_b64);
    var c_b64: u8[..512] = [];
    core::base64url_encode(claims_json, c_b64);
    out_token.append(h_b64[..]);
    out_token.push('.');
    out_token.append(c_b64[..]);
    let sig = core::hmac_sha256(secret, out_token[..]);
    var sig_b64: u8[..64] = [];
    core::base64url_encode(sig[..], sig_b64);
    out_token.push('.');
    out_token.append(sig_b64[..]);
}

fn test_jwt_rfc7519_claims_and_thumbprint(t: lit::T&) {
    let secret = "audit-rfc7519-secret-key-32bytes";
    let now_sec: i64 = 1770000000;

    t.run("Duplicate exp claim rejected with InvalidClaimsJson (RFC 7519 §4 / RFC 8725 §2.2)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        // First exp is expired (1000), duplicate exp is future (9999999999)
        let clm_json = "{\"sub\":\"user1\",\"exp\":1000,\"exp\":9999999999}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.InvalidClaimsJson, "Token with duplicate exp claim MUST be rejected");
    };

    t.run("Duplicate sub claim rejected with InvalidClaimsJson (RFC 7519 §4)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        let clm_json = "{\"sub\":\"alice\",\"sub\":\"bob\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.InvalidClaimsJson, "Token with duplicate sub claim MUST be rejected");
    };

    t.run("Duplicate custom claim rejected with InvalidClaimsJson (RFC 7519 §4)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        let clm_json = "{\"sub\":\"alice\",\"role\":\"user\",\"role\":\"admin\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.InvalidClaimsJson, "Token with duplicate custom claim MUST be rejected");
    };

    t.run("Duplicate header alg rejected with InvalidHeaderJson (RFC 7515 §4 / RFC 8725 §2.2)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"alg\":\"HS512\"}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.InvalidHeaderJson, "Header with duplicate alg MUST be rejected");
    };

    t.run("Negative timestamp in exp rejected with InvalidClaimsJson (RFC 7519 §2 NumericDate)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":-10}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.require_exp = false; // Even if exp not required, invalid negative timestamp must be rejected
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.InvalidClaimsJson, "Negative timestamp MUST be rejected during claims parsing");
    };

    t.run("Negative leeway rejected in expiration validation (RFC 8725 §2.5)") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256);
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("alice");
        clm.exp = 1000;

        var token: u8[..1024] = [];
        auth::sign_jwt_hmac(hdr, clm, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.leeway_seconds = -1; // Negative leeway must not trigger signed overflow
        let err = auth::verify_jwt_hmac(token[..], secret, opts, 1005, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.TokenExpired, "Negative leeway triggers TokenExpired, preventing signed overflow bypass");
    };

    t.run("RFC 7638 JWK Thumbprint calculation canonical JSON ordering (OKP / Ed25519 & Oct)") { sub =>
        // OKP Key (RFC 8037 §4): canonical order "crv", "kty", "x"
        var okp_key = auth::JwksKey {
            kty:   auth::JwkKeyType.OKP,
            crv:   "Ed25519",
            alg:   auth::JwtAlg.EdDSA, // optional member - must be excluded from canonical JSON
            use:   "sig",           // optional member - must be excluded from canonical JSON
            valid: true,
            ..
        };
        okp_key.kid.append("test-key-id-ignored");
        for i in 32 {
            okp_key.public_key[i] = (i + 1) as u8;
        }

        var okp_canonical: u8[..256] = [];
        let ok1 = auth::compute_canonical_jwk(okp_key, okp_canonical);
        sub.assert_true(ok1, "OKP canonical JSON computed");
        // Lexicographical ordering: "crv", then "kty", then "x"
        sub.assert_true(goose_core::starts_with(okp_canonical[..], "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\""), "OKP canonical members ordered crv, kty, x");
        sub.assert_false(goose_core::contains(okp_canonical[..], "alg"), "Canonical JSON excludes alg");
        sub.assert_false(goose_core::contains(okp_canonical[..], "use"), "Canonical JSON excludes use");
        sub.assert_false(goose_core::contains(okp_canonical[..], "kid"), "Canonical JSON excludes kid");

        var okp_thumbprint: u8[..64] = [];
        let ok_tp1 = auth::compute_jwk_thumbprint(okp_key, okp_thumbprint);
        sub.assert_true(ok_tp1, "OKP thumbprint computed");
        sub.assert_eq(okp_thumbprint.len, 43, "Thumbprint is 43 chars (unpadded base64url of SHA-256)");

        // Oct Key (RFC 7638 §3.2): canonical order "k", "kty"
        var oct_key = auth::JwksKey {
            kty:   auth::JwkKeyType.Oct,
            alg:   auth::JwtAlg.HS256,
            valid: true,
            ..
        };
        oct_key.symmetric_key.append("test-secret-oct-32bytes-padding!");

        var oct_canonical: u8[..256] = [];
        let ok2 = auth::compute_canonical_jwk(oct_key, oct_canonical);
        sub.assert_true(ok2, "Oct canonical JSON computed");
        // Lexicographical ordering: "k" before "kty"
        sub.assert_true(goose_core::starts_with(oct_canonical[..], "{\"k\":\""), "Oct canonical members start with k");
        sub.assert_true(goose_core::ends_with(oct_canonical[..], "\",\"kty\":\"oct\"}"), "Oct canonical members end with kty");
        sub.assert_false(goose_core::contains(oct_canonical[..], "alg"), "Oct canonical JSON excludes alg");

        var oct_thumbprint: u8[..64] = [];
        let ok_tp2 = auth::compute_jwk_thumbprint(oct_key, oct_thumbprint);
        sub.assert_true(ok_tp2, "Oct thumbprint computed");
        sub.assert_eq(oct_thumbprint.len, 43, "Oct thumbprint is 43 chars");
    };
}

// ----------------------------------------------------------------------------
// 10. RFC 7515 §4.1.11 / RFC 8725 §3.8 Critical Headers & RFC 8725 §3.11 Explicit Typ
// ----------------------------------------------------------------------------
fn test_jwt_crit_and_typ_validation(t: lit::T&) {
    let secret = "audit-crit-typ-secret-key-32byte";
    let now_sec: i64 = 1770000000;

    t.run("Critical Header (crit) rejected when unsupported (RFC 7515 §4.1.11 / RFC 8725 §3.8)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"crit\":[\"custom_ext\"],\"custom_ext\":\"confidential\"}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.CriticalHeaderUnsupported, "Unsupported crit parameter MUST fail verification");
    };

    t.run("Critical Header (crit) accepted when explicitly supported (RFC 7515 §4.1.11)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"crit\":[\"custom_ext\"],\"custom_ext\":\"confidential\"}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        sub.assert_true(auth::add_supported_crit(opts, "custom_ext"), "Added supported crit parameter");
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.None, "Supported crit parameter passes verification");
        sub.assert_eq(out_h.crit.len, 1, "Parsed crit header length is 1");
        sub.assert_bytes_eq(out_h.crit[0].name[..], "custom_ext", "Parsed crit name matches");
    };

    t.run("Standard header parameter in crit rejected with InvalidHeaderJson (RFC 7515 §4.1.11)") { sub =>
        // RFC 7515 §4.1.11 forbids 'alg', 'typ', 'kid', 'crit', etc. inside 'crit'
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"crit\":[\"alg\"]}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.InvalidHeaderJson, "Standard parameter 'alg' in crit array MUST be rejected");
    };

    t.run("Parameter listed in crit but missing from header rejected with InvalidHeaderJson (RFC 7515 §4.1.11)") { sub =>
        // 'ext_missing' is listed in crit, but not present as a member in the header
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"crit\":[\"ext_missing\"]}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.InvalidHeaderJson, "Missing crit member in header MUST be rejected");
    };

    t.run("Empty crit array rejected with InvalidHeaderJson (RFC 7515 §4.1.11)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"crit\":[]}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.InvalidHeaderJson, "Empty crit array MUST be rejected");
    };

    t.run("Explicit JWT typ verification succeeds on exact match (RFC 8725 §3.11 & RFC 9068)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"at+jwt\"}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.expected_typ.try_set("at+jwt");
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.None, "Expected typ 'at+jwt' matches token typ");
        sub.assert_bytes_eq(out_h.typ[..], "at+jwt", "Parsed typ matches");
    };

    t.run("Explicit JWT typ verification succeeds with application/ prefix equivalence (RFC 8725 §3.11)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"application/at+jwt\"}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.expected_typ.try_set("at+jwt"); // expected without prefix, header has prefix
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.None, "'application/at+jwt' equivalent to 'at+jwt'");

        // Inverse: expected with prefix, header without prefix
        var opts2 = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts2.expected_typ.try_set("application/at+jwt");
        let hdr_json2 = "{\"alg\":\"HS256\",\"typ\":\"at+jwt\"}";
        var token2: u8[..1024] = [];
        craft_raw_jwt(hdr_json2, clm_json, secret, token2);
        let err2 = auth::verify_jwt_hmac(token2[..], secret, opts2, now_sec, out_h, out_c);
        sub.assert_eq(err2, auth::JwtError.None, "'at+jwt' equivalent to 'application/at+jwt'");
    };

    t.run("Token type confusion attack rejected (RFC 8725 §3.11)") { sub =>
        // ID token presented to an endpoint expecting an access token (at+jwt)
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"id+jwt\"}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.expected_typ.try_set("at+jwt"); // expecting access token
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.TypeMismatch, "Type confusion between id+jwt and at+jwt rejected");
    };

    t.run("Case-insensitive typ verification (RFC 8725 §3.11)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"AT+JWT\"}";
        let clm_json = "{\"sub\":\"alice\",\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.expected_typ.try_set("at+jwt");
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.None, "Case-insensitive typ comparison succeeds");
    };

    t.run("Multi-audience array claims parsing & verification (RFC 7519 §4.1.3)") { sub =>
        let hdr_json = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        let clm_json = "{\"sub\":\"alice\",\"aud\":[\"https://api.one.com\",\"https://api.two.com\"],\"exp\":2000000000}";
        var token: u8[..1024] = [];
        craft_raw_jwt(hdr_json, clm_json, secret, token);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts.expected_audience.append("https://api.two.com");
        let err = auth::verify_jwt_hmac(token[..], secret, opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.None, "Multi-audience array matches second audience");

        // Fails when requesting unlisted audience
        var opts_bad = auth::default_jwt_validation_options(auth::JwtAlg.HS256);
        opts_bad.expected_audience.append("https://api.three.com");
        let err_bad = auth::verify_jwt_hmac(token[..], secret, opts_bad, now_sec, out_h, out_c);
        sub.assert_eq(err_bad, auth::JwtError.AudienceMismatch, "Unlisted audience fails validation");
    };

    t.run("JWKS oct key without alg rejects alg:none attack") { sub =>
        var jwks = auth::Jwks { .. };
        let key_json = "{\"keys\":[{\"kty\":\"oct\",\"k\":\"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\",\"kid\":\"k-sym-01\"}]}";
        let ok_parse = auth::parse_jwks_json(key_json, jwks);
        sub.assert_true(ok_parse, "JWKS parsed");

        let hdr_none = "eyJhbGciOiJub25lIiwia2lkIjoiay1zeW0tMDEiLCJ0eXAiOiJKV1QifQ";
        let clm_none = "eyJzdWIiOiJhbGljZSIsImV4cCI6MjAwMDAwMDAwMH0";
        var token_none: u8[..256] = [];
        token_none.append(hdr_none);
        token_none.push('.' as u8);
        token_none.append(clm_none);
        token_none.push('.' as u8);

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.None);
        opts.allow_none_alg = false;
        let err = auth::verify_jwt(jwks, token_none[..], opts, now_sec, out_h, out_c);
        sub.assert_true(err == auth::JwtError.UnsupportedAlgorithm || err == auth::JwtError.KeyNotFound, "alg:none against JWKS oct key rejected");
    };

    t.run("Hardened RFC 7515/7519 edge cases and defenses") { sub =>
        // 1. audiences.clear() contract on repeated parsing
        let clm_json_auds = "{\"sub\":\"alice\",\"aud\":[\"aud-1\",\"aud-2\",\"aud-3\"],\"exp\":2000000000}";
        var clm_repeated = auth::JwtClaims { .. };
        sub.assert_true(auth::parse_jwt_claims_json(clm_json_auds, clm_repeated), "Claims parsed first time");
        sub.assert_eq(clm_repeated.audiences.len, 3, "Exactly 3 audiences first time");
        sub.assert_true(auth::parse_jwt_claims_json(clm_json_auds, clm_repeated), "Claims parsed second time (reused struct)");
        sub.assert_eq(clm_repeated.audiences.len, 3, "audiences cleared on re-parsing (not 6!)");

        // 2. parse_aud_claim: empty array [] rejected per RFC 7519 §4.1.3
        var clm_empty_aud = auth::JwtClaims { .. };
        sub.assert_false(auth::parse_jwt_claims_json("{\"aud\":[]}", clm_empty_aud), "Empty aud array rejected");

        // 2b. parse_aud_claim: non-string element in aud array rejected
        var clm_num_aud = auth::JwtClaims { .. };
        sub.assert_false(auth::parse_jwt_claims_json("{\"aud\":[123]}", clm_num_aud), "Non-string aud element rejected");

        // 3. parse_jwt_alg: unknown alg parses as Unknown and rejects even with allow_none_alg = true
        let alg_unk = auth::parse_jwt_alg("ES256K");
        sub.assert_eq(alg_unk, auth::JwtAlg.Unknown, "ES256K parses as Unknown");
        var opts_allow_none = auth::default_jwt_validation_options(auth::JwtAlg.None);
        opts_allow_none.allow_none_alg = true;
        let err_unknown = auth::verify_jwt_algorithm(alg_unk, auth::JwtAlg.None, opts_allow_none.allow_none_alg);
        sub.assert_eq(err_unknown, auth::JwtError.UnsupportedAlgorithm, "Unknown alg cannot bypass as none");

        // 4. claim_str ignores numeric/boolean claims, and set_claim_int clears val_str
        var clm_types = auth::JwtClaims { .. };
        auth::set_claim(clm_types, "tier", "gold");
        sub.assert_bytes_eq(auth::claim_str(clm_types, "tier"), "gold", "tier is string 'gold'");
        auth::set_claim_int(clm_types, "tier", 42);
        sub.assert_bytes_eq(auth::claim_str(clm_types, "tier"), "", "claim_str returns empty for numeric claim");
        let tier_val, ok_tier = auth::claim_int(clm_types, "tier");
        sub.assert_true(ok_tier, "tier is present as int");
        sub.assert_eq(tier_val, 42, "tier value is 42");

        // 5. Duplicate custom claim detection when initial value is skipped (array/object)
        var clm_dup = auth::JwtClaims { .. };
        let clm_dup_json = "{\"sub\":\"alice\",\"roles\":[\"admin\"],\"roles\":\"admin\"}";
        sub.assert_false(auth::parse_jwt_claims_json(clm_dup_json, clm_dup), "Duplicate custom claim key with mixed types rejected");

        // 6. Duplicate crit parameter rejected per RFC 7515 §4.1.11
        var hdr_crit_dup = auth::new_jwt_header();
        let hdr_crit_dup_json = "{\"alg\":\"HS256\",\"crit\":[\"custom\",\"custom\"],\"custom\":\"value\"}";
        sub.assert_false(auth::parse_jwt_header_json(hdr_crit_dup_json, hdr_crit_dup), "Duplicate parameter inside crit list rejected");

        // 7. NumericDate & custom numeric claims: fractional float truncation safe under --debug (RFC 7519 §2)
        var clm_float = auth::JwtClaims { .. };
        let clm_float_json = "{\"sub\":\"alice\",\"iat\":1770000000.456,\"exp\":1770003600.789,\"ver\":1.1}";
        sub.assert_true(auth::parse_jwt_claims_json(clm_float_json, clm_float), "Float NumericDate and custom claims parsed");
        sub.assert_eq(clm_float.iat, 1770000000, "iat parsed and truncated to whole seconds");
        sub.assert_eq(clm_float.exp, 1770003600, "exp parsed and truncated to whole seconds");

        let intro_flt, ok_intro_flt = auth::parse_introspection_response("{\"active\":true,\"exp\":1770003600.9}");
        sub.assert_true(ok_intro_flt, "Introspection fractional exp parsed safely");
        sub.assert_eq(intro_flt.exp, 1770003600, "Introspection fractional exp truncated cleanly");

        var prob_flt = http::ProblemDetails { .. };
        sub.assert_true(
            http::parse_problem_details("{\"status\":404.5,\"title\":\"bad\"}", prob_flt),
            "ProblemDetails fractional status does not trap",
        );
        sub.assert_eq(prob_flt.status, 0, "ProblemDetails fractional status ignored");
        var prob_oor = http::ProblemDetails { .. };
        sub.assert_true(
            http::parse_problem_details("{\"status\":1e20,\"title\":\"oor\"}", prob_oor),
            "ProblemDetails out-of-range status does not trap",
        );
        sub.assert_eq(prob_oor.status, 0, "ProblemDetails out-of-range status ignored");

        // 8. SSRF Protection on Remote JWKS URLs (RFC 8725 §3.12)
        sub.assert_true(
            auth::is_safe_remote_jwks_url("https://auth.example.com/.well-known/jwks.json"),
            "Valid public HTTPS JWKS URL accepted",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("http://auth.example.com/jwks.json"),
            "Insecure HTTP scheme rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://127.0.0.1/jwks.json"),
            "Loopback 127.0.0.1 rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://localhost/jwks.json"),
            "Localhost rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://169.254.169.254/latest/meta-data/"),
            "Cloud metadata IP 169.254.169.254 rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://metadata.google.internal/computeMetadata/v1/"),
            "Cloud metadata hostname rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://10.0.0.1/jwks.json"),
            "RFC 1918 10.0.0.0/8 rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://192.168.1.1/jwks.json"),
            "RFC 1918 192.168.0.0/16 rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://user:pass@example.com/jwks.json"),
            "Embedded credentials in URL rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://example.com:8080/jwks.json"),
            "Non-standard port 8080 rejected",
        );
        sub.assert_true(
            auth::is_safe_remote_jwks_url("https://auth.example.com./jwks.json"),
            "Trailing dot on public domain accepted",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://localhost./jwks.json"),
            "Trailing dot on localhost rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://[::ffff:127.0.0.1]/jwks.json"),
            "IPv4-mapped IPv6 rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://[::1]/jwks.json"),
            "IPv6 loopback [::1] rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://[0:0:0:0:0:0:0:1]/jwks.json"),
            "IPv6 loopback [0:0:0:0:0:0:0:1] rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://2130706433/jwks.json"),
            "Integer IPv4 rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://0x7f000001/jwks.json"),
            "Hex IPv4 rejected",
        );
        sub.assert_false(
            auth::is_safe_remote_jwks_url("https://0177.0.0.1/jwks.json"),
            "Octal IPv4 rejected",
        );

        // 9. Oversized token DoS bounds
        var huge_token: u8[>..] = [];
        for i in 8200 { huge_token.push('a' as u8); }
        let _, _, ok_huge = auth::split_jwt_parts(huge_token[..]);
        sub.assert_false(
            ok_huge,
            "Token exceeding MAX_JWT_TOKEN_LEN (8192) rejected immediately",
        );

        // 10. Zeroization of secret keys in JWKS
        var test_jwks = auth::Jwks { .. };
        let sym_sec = "test_zeroize_secret_32bytes_long";
        auth::add_symmetric_key(test_jwks, "zero-key", auth::JwtAlg.HS256, sym_sec);
        sub.assert_eq(test_jwks.keys.len, 1, "Key added to JWKS");
        sub.assert_true(test_jwks.keys[0].valid, "Key is initially valid");
        sub.assert_eq(test_jwks.keys[0].symmetric_key.len, 32, "Symmetric key has 32 bytes");

        auth::zeroize_jwks(test_jwks);
        sub.assert_eq(test_jwks.keys.len, 0, "Keys cleared from JWKS after zeroize");
    };
}

// --- Component: auth_dpop_pkce ---
// Verification suite for OAuth 2.0 PKCE (RFC 7636) and DPoP (RFC 9449):
// - PKCE code verifier charset and length invariants (43..128 chars)
// - PKCE S256 and plain code challenge computation and constant-time validation
// - DPoP target URI normalization (strips query/fragments, lowercases scheme/host)
// - DPoP ATH (Access Token Hash) SHA-256 base64url generation
// - DPoP Proof JWT creation (JOSE header framing, claims payload, HMAC-SHA256 signature)
// - DPoP Proof verification against expected method, URI, access token, and nonce
// - Request header attachment and response DPoP-Nonce extraction

// ----------------------------------------------------------------------------
// 11. OAuth 2.0 PKCE (RFC 7636)
// ----------------------------------------------------------------------------
fn test_pkce_rfc7636(t: lit::T&) {
    t.run("PKCE Verifier Generation & Invariants") { sub =>
        var verifier: u8[..128] = [];
        let ok = auth::generate_code_verifier(verifier);
        sub.assert_true(ok, "Verifier generated");
        sub.assert_ge(verifier.len, 43, "Verifier length >= 43");
        sub.assert_le(verifier.len, 128, "Verifier length <= 128");
        sub.assert_true(auth::is_valid_code_verifier(verifier[..]), "Verifier contains only unreserved chars");

        // Edge case: too short / too long verifiers
        sub.assert_false(auth::is_valid_code_verifier("short_verifier"), "Rejects length < 43");
        var huge_str: u8[..150] = [];
        for i in 140 { huge_str.push('a' as u8); }
        sub.assert_false(auth::is_valid_code_verifier(huge_str[..]), "Rejects length > 128");

        // Edge case: illegal characters (+ and / not allowed in PKCE verifiers)
        let invalid_chars = "dBjftJeZ4CVP+mB92K27uhbUJU1p1r/wW1gFWFOEjXk123";
        sub.assert_false(auth::is_valid_code_verifier(invalid_chars), "Rejects + and / in verifier");
    };

    t.run("PKCE Challenge Computation (S256 & Plain)") { sub =>
        // RFC 7636 Appendix B test vector
        let rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        var challenge_s256: u8[..128] = [];
        let ok_s256 = auth::compute_code_challenge(rfc_verifier, "S256", challenge_s256);
        sub.assert_true(ok_s256, "S256 challenge computed");
        sub.assert_bytes_eq(challenge_s256[..], "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "RFC 7636 Appendix B S256 vector matches exactly");

        // Plain method (RFC 7636 §4.2)
        var challenge_plain: u8[..128] = [];
        let ok_plain = auth::compute_code_challenge(rfc_verifier, "plain", challenge_plain);
        sub.assert_true(ok_plain, "Plain challenge computed");
        sub.assert_bytes_eq(challenge_plain[..], rfc_verifier, "Plain challenge matches verifier verbatim");

        // Validate API
        sub.assert_true(auth::validate_code_challenge(rfc_verifier, challenge_s256[..], "S256"), "Validation succeeds for valid S256");
        sub.assert_false(auth::validate_code_challenge(rfc_verifier, "invalid_challenge_hash_123456789012345678901", "S256"), "Validation fails for wrong challenge");

        // OAuth 2.1 / RFC 9700: omitted code_challenge_method defaults safely to S256 (not plain)
        sub.assert_true(auth::validate_code_challenge(rfc_verifier, challenge_s256[..]), "Validation defaults to S256 when method omitted");
        sub.assert_false(auth::validate_code_challenge(rfc_verifier, challenge_plain[..]), "Plain challenge rejected when method omitted (defaults to S256)");
        sub.assert_true(auth::validate_code_challenge(rfc_verifier, challenge_plain[..], "plain"), "Explicit plain method validates plain challenge");
        sub.assert_true(auth::is_valid_code_challenge(challenge_s256[..]), "is_valid_code_challenge defaults to S256 when method omitted");
        sub.assert_true(auth::is_valid_code_challenge(challenge_plain[..], "plain"), "is_valid_code_challenge accepts explicit plain method");

        // RFC 7636 §4.2: S256 challenge MUST be unpadded base64url (no '=' padding)
        let padded_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM=";
        sub.assert_false(auth::is_valid_code_challenge(padded_challenge, "S256"), "Padded S256 challenge rejected by is_valid_code_challenge");
        sub.assert_false(auth::validate_code_challenge(rfc_verifier, padded_challenge, "S256"), "Padded S256 challenge rejected by validate_code_challenge");

        // RFC 7636 §4.3: code_challenge_method is case-sensitive
        sub.assert_false(auth::compute_code_challenge(rfc_verifier, "s256", challenge_s256), "Lowercase method s256 rejected");
        sub.assert_false(auth::validate_code_challenge(rfc_verifier, challenge_s256[..], "s256"), "Validation rejects lowercase s256 method");
        sub.assert_false(auth::validate_code_challenge(rfc_verifier, challenge_plain[..], "Plain"), "Validation rejects capitalized Plain method");

        // Invalid challenge length and charset
        sub.assert_false(auth::is_valid_code_challenge("too_short", "S256"), "Short S256 challenge rejected");
        let illegal_char_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM"; // '+' instead of '-'
        sub.assert_false(auth::is_valid_code_challenge(illegal_char_challenge, "S256"), "Illegal char in S256 challenge rejected");

        // RFC 7636 §4.2 / RFC 4648 §3.5: 43rd character MUST have zero padding bits (bits 1..0 == 00)
        // 'M' (001100) has bits 1..0 == 00 (valid). 'B' (000001) has bits 1..0 == 01 (invalid non-zero padding bits)
        let non_canonical_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cB";
        sub.assert_false(auth::is_valid_code_challenge(non_canonical_challenge, "S256"), "Non-zero padding bits in 43rd char rejected");
    };

    t.run("PKCE Create Challenge Pair Helper & Security Invariants") { sub =>
        // 1. Valid pair generation with default dynamic entropy
        let pair, ok_pair = auth::create_pkce_pair("", "S256");
        sub.assert_true(ok_pair, "PKCE pair created successfully");
        sub.assert_ge(pair.verifier.len, 43, "Pair verifier length >= 43");
        sub.assert_le(pair.verifier.len, 128, "Pair verifier length <= 128");
        sub.assert_true(auth::validate_code_challenge(pair.verifier[..], pair.challenge[..], "S256"), "Pair challenge matches verifier");

        // 2. Dynamic entropy prevents static replay when entropy is omitted (invariant 16)
        var v1: u8[..128] = [];
        var v2: u8[..128] = [];
        sub.assert_true(auth::generate_code_verifier(v1), "Verifier 1 generated");
        sub.assert_true(auth::generate_code_verifier(v2), "Verifier 2 generated");
        sub.assert_false(core::ct_eq_bytes(v1[..], v2[..]), "Consecutive verifiers with omitted entropy are distinct");

        // 3. Insufficient entropy (< 32 bytes) returns false (RFC 7636 §4.1)
        var v_short: u8[..128] = [];
        sub.assert_false(auth::generate_code_verifier(v_short, "short_entropy_16b"), "Entropy < 32 bytes rejected");
        let pair_bad_ent, ok_ent = auth::create_pkce_pair("short_entropy_16b", "S256");
        sub.assert_false(ok_ent, "create_pkce_pair rejects entropy < 32 bytes");

        // 4. Large entropy (> 96 bytes) properly caps at 128 chars without buffer overflow
        var large_entropy: u8[..150] = [];
        for i in 120 { large_entropy.push((i & 0xFF) as u8); }
        var v_large: u8[..128] = [];
        sub.assert_true(auth::generate_code_verifier(v_large, large_entropy[..]), "Large entropy accepted");
        sub.assert_eq(v_large.len, 128, "Large entropy capped to exactly 128 characters");

        // 5. Invalid method returns false in create_pkce_pair
        let pair_bad_m, ok_m = auth::create_pkce_pair("", "invalid_method");
        sub.assert_false(ok_m, "create_pkce_pair rejects invalid method");
    };
}

// Helper to construct a signed EdDSA DPoP proof token with RFC 9449 compliant JWK header.
fn make_test_dpop_token<B>(
    key:           const u8[:],
    claims_json:   const u8[:],
    out:           B&,
    custom_header: const u8[:] = "",
) {
    out.clear();
    var seed: u8[32] = [0; 32];
    for i in 32 {
        if i < key.len {
            seed[i] = key[i];
        }
    }
    let pub_key = core::ed25519_public_key(seed);
    var x_b64: u8[..64] = [];
    core::base64url_encode(pub_key[..], x_b64);

    var h_b64: u8[..384] = [];
    if custom_header.len > 0 {
        core::base64url_encode(custom_header, h_b64);
    } else {
        var header_json: u8[..256] = [];
        header_json.append("{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"");
        header_json.append(x_b64[..]);
        header_json.append("\"}}");
        core::base64url_encode(header_json[..], h_b64);
    }

    var c_b64: u8[..768] = [];
    core::base64url_encode(claims_json, c_b64);

    var signing_input: u8[..1152] = [];
    signing_input.append(h_b64[..]);
    signing_input.push('.' as u8);
    signing_input.append(c_b64[..]);

    let sig = core::ed25519_sign(seed, signing_input[..]);
    var sig_b64: u8[..128] = [];
    core::base64url_encode(sig[..], sig_b64);

    out.append(signing_input[..]);
    out.push('.' as u8);
    out.append(sig_b64[..]);
}

// ----------------------------------------------------------------------------
// 12. OAuth 2.0 DPoP (RFC 9449)
// ----------------------------------------------------------------------------
fn test_dpop_rfc9449(t: lit::T&) {
    t.run("DPoP URI Normalization") { sub =>
        var norm: u8[..256] = [];
        let ok1 = auth::normalize_dpop_target_uri("https://API.Example.COM/resource/items?page=1&limit=10#section", norm);
        sub.assert_true(ok1, "URI normalized");
        sub.assert_bytes_eq(norm[..], "https://api.example.com/resource/items", "Strips query and fragment, lowercases host");

        var norm2: u8[..256] = [];
        auth::normalize_dpop_target_uri("http://myhost:8080/data", norm2);
        sub.assert_bytes_eq(norm2[..], "http://myhost:8080/data", "Preserves port in authority");

        var norm3: u8[..256] = [];
        auth::normalize_dpop_target_uri("https://api.example.com:443/resource", norm3);
        sub.assert_bytes_eq(norm3[..], "https://api.example.com/resource", "Removes default HTTPS port 443 per RFC 3986 §6.2.3");

        var norm4: u8[..256] = [];
        auth::normalize_dpop_target_uri("http://api.example.com:80/resource", norm4);
        sub.assert_bytes_eq(norm4[..], "http://api.example.com/resource", "Removes default HTTP port 80 per RFC 3986 §6.2.3");
    };

    t.run("DPoP ATH Access Token Hash") { sub =>
        let token = "K50_K72qJ101BgsoCIeQ21cmP5CQ3L80mgW85GLp16U";
        var ath: u8[..64] = [];
        auth::compute_dpop_ath(token, ath);
        sub.assert_true(ath.len > 0, "ATH generated");
        // Base64url encoded SHA-256 of token
        let expected_sha = core::sha256(token);
        var expected_b64: u8[..64] = [];
        core::base64url_encode(expected_sha[..], expected_b64);
        sub.assert_bytes_eq(ath[..], expected_b64[..], "ATH matches SHA-256 base64url");
    };

    t.run("DPoP Proof JWT Generation and Verification") { sub =>
        let key = "super_secret_dpop_key_32_bytes!!";
        var dpop_seed: u8[32] = [0; 32];
        for i in 32 { dpop_seed[i] = key[i]; }
        let dpop_pub = core::ed25519_public_key(dpop_seed);
        let method = "POST";
        let uri = "https://resource.example.org/protected/resource?query=1";
        let token = "access_token_xyz_987";
        let nonce = "server_nonce_abc123";
        let now_sec: i64 = 1714000000;
        let jti = "custom-unique-jti-001";

        var proof_jwt: u8[>..] = [];
        let ok_gen = auth::create_dpop_proof(key, method, uri, token, nonce, now_sec, jti, proof_jwt);
        sub.assert_true(ok_gen, "DPoP proof generated");
        sub.assert_true(proof_jwt.len > 50, "JWT has substantial length");

        // Verify valid proof using Ed25519 public key (private seed MUST be rejected per AUTH-01)
        let ok_ver = auth::verify_dpop_proof(
            proof_jwt[..],
            dpop_pub[..],
            "POST",
            "https://resource.example.org/protected/resource",
            token,
            nonce,
            now_sec,
        );
        sub.assert_true(ok_ver, "DPoP proof successfully verified");

        let seed_rejected = auth::verify_dpop_proof(
            proof_jwt[..],
            key,
            "POST",
            "https://resource.example.org/protected/resource",
            token,
            nonce,
            now_sec,
        );
        sub.assert_false(seed_rejected, "Private seed MUST be rejected by verify_dpop_proof (AUTH-01)");

        // Verify failure on mismatched method
        let fail_method = auth::verify_dpop_proof(
            proof_jwt[..],
            dpop_pub[..],
            "GET", // Expected GET but proof was for POST
            "https://resource.example.org/protected/resource",
            token,
            nonce,
            now_sec,
        );
        sub.assert_false(fail_method, "Verification fails on method mismatch");

        // Verify failure on wrong access token
        let fail_token = auth::verify_dpop_proof(
            proof_jwt[..],
            dpop_pub[..],
            "POST",
            "https://resource.example.org/protected/resource",
            "different_token",
            nonce,
            now_sec,
        );
        sub.assert_false(fail_token, "Verification fails on ATH mismatch");

        // Verify failure on wrong nonce
        let fail_nonce = auth::verify_dpop_proof(
            proof_jwt[..],
            dpop_pub[..],
            "POST",
            "https://resource.example.org/protected/resource",
            token,
            "stale_nonce",
            now_sec,
        );
        sub.assert_false(fail_nonce, "Verification fails on nonce mismatch");

        // Verify failure on tampered signature / wrong key
        let fail_key = auth::verify_dpop_proof(
            proof_jwt[..],
            "wrong_key_that_does_not_match!",
            "POST",
            "https://resource.example.org/protected/resource",
            token,
            nonce,
            now_sec,
        );
        sub.assert_false(fail_key, "Verification fails on bad signature");
    };

    t.run("DPoP Request Header Attachment & Nonce Extraction") { sub =>
        var req = http::Request { .. };
        auth::attach_dpop(req, "eyJhbGciOi...", "token_xyz");

        sub.assert_true(req.has_header("DPoP"), "Request contains DPoP header");
        sub.assert_bytes_eq(req.header("DPoP"), "eyJhbGciOi...", "DPoP header value matches");
        sub.assert_true(req.has_header("Authorization"), "Request contains Authorization header");
        sub.assert_bytes_eq(req.header("Authorization"), "DPoP token_xyz", "Authorization header has DPoP scheme");

        // Nonce extraction from response headers
        var resp_headers = http::HeaderMap { .. };
        http::append_header(resp_headers, "Content-Type", "application/json");
        http::append_header(resp_headers, "DPoP-Nonce", "server_nonce_retry_456");

        var extracted_nonce: u8[..128] = [];
        let ok_nonce = auth::extract_dpop_nonce(resp_headers, extracted_nonce);
        sub.assert_true(ok_nonce, "DPoP-Nonce extracted");
        sub.assert_bytes_eq(extracted_nonce[..], "server_nonce_retry_456", "Extracted nonce matches header");
    };

    t.run("DPoP Proof Replay: missing iat claim must be rejected (RFC 9449 §4.2)") { sub =>
        let key = "super_secret_dpop_key_32_bytes!!";
        let c_json = "{\"jti\":\"jti-no-iat-01\",\"htm\":\"GET\",\"htu\":\"https://api.example.com/data\"}";
        var token: u8[..1024] = [];
        make_test_dpop_token(key, c_json, token);

        let ok = auth::verify_dpop_proof(token[..], key, "GET", "https://api.example.com/data", "", "", 1714000000);
        sub.assert_false(ok, "Proof without iat MUST be rejected when now_sec > 0");
    };

    t.run("DPoP Nonce Substring Injection: expected nonce in jti must not bypass missing nonce claim (RFC 9449 §4.3)") { sub =>
        let key = "super_secret_dpop_key_32_bytes!!";
        let c_json = "{\"jti\":\"expected_srv_nonce_999\",\"htm\":\"GET\",\"htu\":\"https://api.example.com/data\",\"iat\":1714000000}";
        var token: u8[..1024] = [];
        make_test_dpop_token(key, c_json, token);

        let ok = auth::verify_dpop_proof(token[..], key, "GET", "https://api.example.com/data", "", "expected_srv_nonce_999", 1714000000);
        sub.assert_false(ok, "Proof with nonce in jti instead of nonce claim MUST be rejected");
    };

    t.run("DPoP ATH Substring Injection: expected ATH in jti must not bypass missing ath claim (RFC 9449 §4.3)") { sub =>
        let key = "super_secret_dpop_key_32_bytes!!";
        let access_tok = "tok_victim_12345";
        var exp_ath: u8[..64] = [];
        auth::compute_dpop_ath(access_tok, exp_ath);

        var c_json: u8[..512] = [];
        c_json.append("{\"jti\":\"");
        c_json.append(exp_ath[..]);
        c_json.append("\",\"htm\":\"GET\",\"htu\":\"https://api.example.com/data\",\"iat\":1714000000}");

        var token: u8[..1024] = [];
        make_test_dpop_token(key, c_json[..], token);

        let ok = auth::verify_dpop_proof(token[..], key, "GET", "https://api.example.com/data", access_tok, "", 1714000000);
        sub.assert_false(ok, "Proof with ath in jti instead of ath claim MUST be rejected");
    };

    t.run("DPoP Proof JWK Thumbprint Confirmation (jkt / RFC 9449 §6.1)") { sub =>
        let key = "super_secret_dpop_key_32_bytes!!";
        var seed: u8[32] = [0; 32];
        for i in 32 {
            if i < key.len {
                seed[i] = key[i];
            }
        }
        let pub_key = core::ed25519_public_key(seed);
        var x_b64: u8[..64] = [];
        core::base64url_encode(pub_key[..], x_b64);
        var canonical: u8[..128] = [];
        canonical.append("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"");
        canonical.append(x_b64[..]);
        canonical.append("\"}");
        let digest = core::sha256(canonical[..]);
        var real_jkt: u8[..64] = [];
        core::base64url_encode(digest[..], real_jkt);

        var c_json: u8[..512] = [];
        c_json.append("{\"jti\":\"jti-jkt-01\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/token\",\"iat\":1714000000,\"jkt\":\"");
        c_json.append(real_jkt[..]);
        c_json.append("\"}");

        var token: u8[..1024] = [];
        make_test_dpop_token(key, c_json[..], token);

        // Direct claim verification
        sub.assert_true(auth::verify_dpop_jkt(c_json[..], real_jkt[..]), "verify_dpop_jkt succeeds on matching thumbprint");
        sub.assert_false(auth::verify_dpop_jkt(c_json[..], "wrong_thumbprint_value_12345678901234567890"), "verify_dpop_jkt fails on wrong thumbprint");

        // Proof verification with expected_jkt
        let ok_proof = auth::verify_dpop_proof(token[..], pub_key[..], "POST", "https://api.example.com/token", "", "", 1714000000, 300, 60, real_jkt[..]);
        sub.assert_true(ok_proof, "verify_dpop_proof succeeds when jkt matches");

        let fail_proof = auth::verify_dpop_proof(token[..], pub_key[..], "POST", "https://api.example.com/token", "", "", 1714000000, 300, 60, "wrong_thumbprint_value_12345678901234567890");
        sub.assert_false(fail_proof, "verify_dpop_proof fails when jkt does not match");
    };

    t.run("DPoP Method Validation: exact case-sensitive HTTP method token required (RFC 9449 §4.2 & RFC 9110 §9.1)") { sub =>
        let key = "super_secret_dpop_key_32_bytes!!";

        // Direct claims json method checks
        sub.assert_false(auth::verify_dpop_method("{\"htm\":\"post\"}", "POST"), "Lowercase htm in proof rejected against uppercase expected");
        sub.assert_false(auth::verify_dpop_method("{\"htm\":\"POST\"}", "post"), "Lowercase expected method rejected against uppercase htm");
        sub.assert_false(auth::verify_dpop_method("{\"htm\":\"GET\"}", "POST"), "Method mismatch rejected");
        sub.assert_true(auth::verify_dpop_method("{\"htm\":\"POST\"}", "POST"), "Uppercase matching method accepted");
        sub.assert_true(auth::verify_dpop_method("{\"htm\":\"Proppatch\"}", "Proppatch"), "Case-sensitive RFC 9110 token method accepted");
        sub.assert_false(auth::verify_dpop_method("{\"htm\":\"Proppatch\"}", "PROPPATCH"), "Case-mismatched RFC 9110 token method rejected");

        // Proof with lowercase method MUST be rejected
        var token: u8[..1024] = [];
        make_test_dpop_token(key, "{\"jti\":\"jti-lc-method\",\"htm\":\"post\",\"htu\":\"https://api.example.com/data\",\"iat\":1714000000}", token);

        let fail_lc = auth::verify_dpop_proof(token[..], key, "POST", "https://api.example.com/data", "", "", 1714000000);
        sub.assert_false(fail_lc, "Proof with lowercase htm MUST be rejected");

        // Header with alg:none or fake typ must be rejected (RFC 9449 §4.2)
        var tok_bad: u8[..1024] = [];
        make_test_dpop_token(key, "{\"jti\":\"jti-fake-typ\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/data\",\"iat\":1714000000}", tok_bad, "{\"typ\":\"jwt\",\"alg\":\"EdDSA\",\"p\":\"dpop+jwt\"}");
        let ok_fake_typ = auth::verify_dpop_proof(tok_bad[..], key, "POST", "https://api.example.com/data", "", "", 1714000000);
        sub.assert_false(ok_fake_typ, "Proof with fake typ must be rejected even if dpop+jwt is in extra property");
    };

    t.run("DPoP JTI dynamic entropy fallback (RFC 9449 §4.2)") { sub =>
        var jti1: u8[..64] = [];
        var jti2: u8[..64] = [];
        auth::generate_dpop_jti(jti1);
        for i in 100000 {
            // spin loop to advance nanosecond clock
        }
        auth::generate_dpop_jti(jti2);
        sub.assert_eq(jti1.len, 22, "Fallback JTI length is 22");
        sub.assert_eq(jti2.len, 22, "Fallback JTI length is 22");
        let are_equal = (jti1[..] == jti2[..]);
        sub.assert_false(are_equal, "Successive JTI generations must produce distinct values");
    };

    t.run("DPoP Nonce NQCHAR syntax & injection rejection (RFC 9449 §8)") { sub =>
        sub.assert_true(rfc::is_valid_dpop_nonce("valid-server-nonce_123.456"), "Valid nonce accepted");
        sub.assert_false(rfc::is_valid_dpop_nonce(""), "Empty nonce rejected");
        sub.assert_false(rfc::is_valid_dpop_nonce("nonce\"with_quote"), "Quote in nonce rejected");
        sub.assert_false(rfc::is_valid_dpop_nonce("nonce\\with_backslash"), "Backslash in nonce rejected");
        sub.assert_false(rfc::is_valid_dpop_nonce("nonce with space"), "Space in nonce rejected");
        sub.assert_false(rfc::is_valid_dpop_nonce("nonce\r\ninjection"), "CRLF in nonce rejected");
    };

    t.run("DPoP URI normalization rejects quotes and control characters") { sub =>
        var norm: u8[..256] = [];
        sub.assert_false(auth::normalize_dpop_target_uri("https://example.com/api\"evil", norm), "Quote in URI rejected");
        sub.assert_false(auth::normalize_dpop_target_uri("https://example.com/api space", norm), "Space in URI rejected");
    };

    t.run("DPoP Claims JSON Parser defends against duplicate keys & claim smuggling") { sub =>
        let key = "super_secret_dpop_key_32_bytes!!";
        var dpop_seed: u8[32] = [0; 32];
        for i in 32 { dpop_seed[i] = key[i]; }
        let dpop_pub = core::ed25519_public_key(dpop_seed);

        // Duplicate htm claim
        let c_dup_htm = "{\"jti\":\"jti-dup\",\"htm\":\"POST\",\"htm\":\"GET\",\"htu\":\"https://api.example.com/data\",\"iat\":1714000000}";
        var tok_dup: u8[..1024] = [];
        make_test_dpop_token(key, c_dup_htm, tok_dup);

        let ok_dup = auth::verify_dpop_proof(tok_dup[..], dpop_pub[..], "POST", "https://api.example.com/data", "", "", 1714000000);
        sub.assert_false(ok_dup, "Proof with duplicate htm claim MUST be rejected (JSON smuggling defense)");

        // Substring spoofing in custom claim value
        let c_spoof = "{\"jti\":\"jti-spoof\",\"custom\":\"hello \\\"htm\\\":\\\"GET\\\"\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/data\",\"iat\":1714000000}";
        var tok_spoof: u8[..1024] = [];
        make_test_dpop_token(key, c_spoof, tok_spoof);

        let ok_spoof_get = auth::verify_dpop_proof(tok_spoof[..], dpop_pub[..], "GET", "https://api.example.com/data", "", "", 1714000000);
        sub.assert_false(ok_spoof_get, "Fake htm inside custom string value MUST NOT fool method verification");

        let ok_spoof_post = auth::verify_dpop_proof(tok_spoof[..], dpop_pub[..], "POST", "https://api.example.com/data", "", "", 1714000000);
        sub.assert_true(ok_spoof_post, "Real htm claim matches correctly despite custom field noise");
    };

    t.run("DPoP Attach access token into Authorization header") { sub =>
        var req = http::Request { .. };
        var token_bytes: u8[..350] = [];
        for i in 300 {
            token_bytes.push(('a' as u8) + ((i % 26) as u8));
        }
        auth::attach_dpop(req, "proof_signature_sample", token_bytes[..]);
        sub.assert_true(req.has_header("Authorization"), "Authorization header attached with access token");
        sub.assert_ge(req.header("Authorization").len, 300, "Access token preserved without truncation");
    };

    t.run("DPoP Replay Cache & DoS Bounds (RFC 9449 §4.3 Rule 4)") { sub =>
        let key = "super_secret_dpop_key_32_bytes!!";
        var dpop_seed: u8[32] = [0; 32];
        for i in 32 { dpop_seed[i] = key[i]; }
        let dpop_pub = core::ed25519_public_key(dpop_seed);
        let now_sec: i64 = 1714000000;
        var cache = auth::DPoPReplayCache { .. };

        var proof_valid: u8[..1024] = [];
        let ok_create = auth::create_dpop_proof(
            key,
            "POST",
            "https://api.example.com/data",
            "",
            "",
            now_sec,
            "jti_test_1",
            proof_valid,
        );
        sub.assert_true(ok_create, "DPoP proof generated");

        // First verification with replay cache succeeds and records jti
        let ok_first = auth::verify_dpop_proof_with_replay_cache(
            cache,
            proof_valid[..],
            dpop_pub[..],
            "POST",
            "https://api.example.com/data",
            now_sec,
        );
        sub.assert_true(ok_first, "First verification succeeds and registers JTI");

        // Replay of the identical proof MUST be rejected
        let ok_replay = auth::verify_dpop_proof_with_replay_cache(
            cache,
            proof_valid[..],
            dpop_pub[..],
            "POST",
            "https://api.example.com/data",
            now_sec + 5,
        );
        sub.assert_false(ok_replay, "Replayed DPoP proof MUST be rejected by replay cache");

        // Different JTI succeeds
        var proof_diff: u8[..1024] = [];
        auth::create_dpop_proof(key, "POST", "https://api.example.com/data", "", "", now_sec, "jti_test_2", proof_diff);
        let ok_diff = auth::verify_dpop_proof_with_replay_cache(
            cache,
            proof_diff[..],
            dpop_pub[..],
            "POST",
            "https://api.example.com/data",
            now_sec + 6,
        );
        sub.assert_true(ok_diff, "Distinct JTI succeeds cleanly");

        // Oversized proof (> 4096 bytes) rejected immediately before decoding
        var huge_proof: u8[>..] = [];
        for i in 4100 { huge_proof.push('A' as u8); }
        sub.assert_false(
            auth::verify_dpop_proof(huge_proof[..], dpop_pub[..], "POST", "https://api.example.com/data"),
            "Oversized DPoP proof (> 4096) rejected without decoding",
        );
    };
}

// --- Component: auth_privacypass ---
// Verification suite for RFC 9576 Privacy Pass Architecture,
// RFC 9577 PrivateToken HTTP Authentication Scheme, and RFC 9578 Blind RSA Tokens:
// - TokenChallenge binary wire serialization and deserialization (RFC 9577 §2.1.1)
// - Token binary wire serialization and deserialization (RFC 9577 §2.2.1)
// - Challenge digest SHA-256 computation (RFC 9577 §2.2.1)
// - WWW-Authenticate: PrivateToken header parsing (challenge, token-key, max-age)
// - Authorization: PrivateToken token="..." header formatting (RFC 9577 §2.2.2)
// - Sec-Private-State-Token W3C header formatting
// - PrivateTokenCache storage, expiration, and single-use redemption enforcement
// - Request header attachment and response 401 PrivateToken challenge detection
// - RFC 9577 §6.2.1 GREASE token type verification

// ----------------------------------------------------------------------------
// 13. TokenChallenge Wire Codec
// ----------------------------------------------------------------------------
fn test_token_challenge_roundtrip(t: lit::T&) {
    t.run("TokenChallenge with 32-byte Redemption Context") { sub =>
        var ch = security::TokenChallenge {
            token_type: rfc::TOKEN_TYPE_BLIND_RSA,
            ..
        };
        ch.issuer_name.append("issuer.example.com");
        for i in 32 { ch.redemption_context.push(0x42); }
        ch.origin_info.append("origin.example.com");

        var wire: u8[>..] = [];
        security::marshal_token_challenge(ch, wire);
        sub.assert_gt(wire.len, 7, "Wire length > 7");

        let parsed, ok = security::unmarshal_token_challenge(wire[..]);
        sub.assert_true(ok, "Unmarshal succeeded");
        sub.assert_eq(parsed.token_type, rfc::TOKEN_TYPE_BLIND_RSA, "Token type matches");
        sub.assert_bytes_eq(parsed.issuer_name[..], "issuer.example.com", "Issuer name matches");
        sub.assert_eq(parsed.redemption_context.len, 32, "Redemption context is 32 bytes");
        sub.assert_bytes_eq(parsed.origin_info[..], "origin.example.com", "Origin info matches");

        // Challenge digest
        let digest = security::compute_challenge_digest(ch);
        var zero_cnt = 0;
        for b in digest {
            if b == 0 { zero_cnt += 1; }
        }
        sub.assert_true(zero_cnt < 32, "Challenge digest is non-zero SHA-256");
    };

    t.run("TokenChallenge with Empty Context and Multiple Origins") { sub =>
        var ch = security::TokenChallenge {
            token_type: rfc::TOKEN_TYPE_PUBLICLY_VERIFIABLE,
            ..
        };
        ch.issuer_name.append("turnstile.cloudflare.com");
        ch.origin_info.append("site1.com,site2.com,site3.com");

        var wire: u8[>..] = [];
        security::marshal_token_challenge(ch, wire);

        let parsed, ok = security::unmarshal_token_challenge(wire[..]);
        sub.assert_true(ok, "Unmarshal succeeded");
        sub.assert_eq(parsed.token_type, rfc::TOKEN_TYPE_PUBLICLY_VERIFIABLE, "Token type matches");
        sub.assert_eq(parsed.redemption_context.len, 0, "Redemption context is empty");
        sub.assert_bytes_eq(parsed.origin_info[..], "site1.com,site2.com,site3.com", "Origins preserved");
    };
}

// ----------------------------------------------------------------------------
// 14. Token Binary Wire Codec
// ----------------------------------------------------------------------------
fn test_token_wire_roundtrip(t: lit::T&) {
    t.run("Token Binary Wire Codec (RFC 9577 §2.2.1)") { sub =>
        var tok = security::Token {
            token_type: rfc::TOKEN_TYPE_BLIND_RSA,
            ..
        };
        for i in 32 { tok.nonce[i] = (i + 1) as u8; }
        for i in 32 { tok.challenge_digest[i] = (i + 50) as u8; }
        for i in 32 { tok.token_key_id.push(0x01); }
        for i in 64 { tok.authenticator.push(0x99); }

        var wire: u8[>..] = [];
        security::marshal_token(tok, wire);
        // 2 + 32 + 32 + 32 + 64 = 162 bytes
        sub.assert_eq(wire.len, 162, "Token wire is exactly 162 bytes");

        let parsed, ok = security::unmarshal_token(wire[..], 32, 64);
        sub.assert_true(ok, "Token unmarshaled");
        sub.assert_eq(parsed.token_type, rfc::TOKEN_TYPE_BLIND_RSA, "Token type matches");
        sub.assert_bytes_eq(parsed.nonce[..], tok.nonce[..], "Nonce matches");
        sub.assert_bytes_eq(parsed.challenge_digest[..], tok.challenge_digest[..], "Challenge digest matches");
        sub.assert_bytes_eq(parsed.token_key_id[..], tok.token_key_id[..], "Token key id matches");
        sub.assert_bytes_eq(parsed.authenticator[..], tok.authenticator[..], "Authenticator matches");
    };
}

// ----------------------------------------------------------------------------
// 15. Privacy Pass Headers & Cache
// ----------------------------------------------------------------------------
fn test_privacypass_headers_and_cache(t: lit::T&) {
    t.run("WWW-Authenticate PrivateToken Challenge Parsing") { sub =>
        // Construct challenge wire and base64url
        var ch = security::TokenChallenge {
            token_type: rfc::TOKEN_TYPE_BLIND_RSA,
            ..
        };
        ch.issuer_name.append("issuer.example.com");
        ch.origin_info.append("origin.example.com");

        var ch_wire: u8[>..] = [];
        security::marshal_token_challenge(ch, ch_wire);

        var ch_b64: u8[..512] = [];
        core::base64url_encode(ch_wire[..], ch_b64);
        while (ch_b64.len % 4) != 0 { ch_b64.push('='); }

        var header_val: u8[..1024] = [];
        header_val.append("PrivateToken challenge=\"");
        header_val.append(ch_b64[..]);
        header_val.append("\", token-key=\"AQIDBA==\", max-age=3600");

        var token_key: u8[..128] = [];
        let parsed_ch, max_age, ok = security::parse_private_token_challenge(header_val[..], token_key);
        sub.assert_true(ok, "PrivateToken challenge header parsed");
        sub.assert_bytes_eq(parsed_ch.issuer_name[..], "issuer.example.com", "Issuer name parsed");
        sub.assert_bytes_eq(parsed_ch.origin_info[..], "origin.example.com", "Origin info parsed");
        sub.assert_eq(max_age, 3600, "max-age parsed as 3600 seconds");
    };

    t.run("Authorization Header Formatting") { sub =>
        let raw_token = "mock_privacy_token_bytes_xyz_12345";
        var auth_hdr: u8[..512] = [];
        security::format_private_token_authorization(raw_token, auth_hdr);
        sub.assert_true(goose_core::eq_ascii_fold(auth_hdr[..19], "PrivateToken token="), "Starts with PrivateToken token=");

        var sec_hdr: u8[..512] = [];
        security::format_sec_private_state_token(raw_token, sec_hdr);
        sub.assert_gt(sec_hdr.len, 0, "Sec-Private-State-Token formatted");
    };

    t.run("PrivateTokenCache Storage and Single-Use Enforcement") { sub =>
        var cache = security::PrivateTokenCache { .. };
        var ch = security::TokenChallenge { .. };
        ch.issuer_name.append("issuer.example.com");
        ch.origin_info.append("example.com");

        var tok = security::Token { .. };
        tok.token_key_id.append("key1");
        let raw = "raw_token_data_stream";

        let now_sec: i64 = 1714000000;
        let put_ok = security::put_private_token(cache, ch, tok, raw, 3600, now_sec);
        sub.assert_true(put_ok, "Token cached");

        // Spend token 1st time (should succeed)
        var got_raw: u8[..512] = [];
        let got_tok, get1_ok = security::get_private_token(cache, ch, now_sec + 10, got_raw);
        sub.assert_true(get1_ok, "1st spend succeeds");
        sub.assert_bytes_eq(got_raw[..], raw, "Got matching raw token");

        // Spend token 2nd time (should FAIL - RFC 9577 single-use spend)
        var got_raw2: u8[..512] = [];
        let got_tok2, get2_ok = security::get_private_token(cache, ch, now_sec + 20, got_raw2);
        sub.assert_false(get2_ok, "2nd spend fails (token already redeemed)");
    };

    t.run("Client Response Challenge Detection and GREASE Types") { sub =>
        var resp = http::Response { status_code: 401, .. };
        http::set_header(resp, "WWW-Authenticate", "PrivateToken challenge=\"abc\"");
        sub.assert_true(security::has_private_token_challenge(resp), "Detects 401 PrivateToken challenge");

        var resp_200 = http::Response { status_code: 200, .. };
        sub.assert_false(security::has_private_token_challenge(resp_200), "Rejects non-401 response");

        // GREASE verification (RFC 9577 §6.2.1)
        sub.assert_true(rfc::is_grease_token_type(0x02AA), "0x02AA is GREASE");
        sub.assert_true(rfc::is_grease_token_type(0xF057), "0xF057 is GREASE");
        sub.assert_false(rfc::is_grease_token_type(0x0001), "0x0001 is NOT GREASE (Blind RSA)");
        sub.assert_false(rfc::is_grease_token_type(0x0002), "0x0002 is NOT GREASE (Publicly Verifiable)");
    };
}

// --- Component: auth_ed25519 ---
// tests/ed25519_test.goose
// Verification test suite for Ed25519 (RFC 8032) and SHA-512 (FIPS 180-4).

// ----------------------------------------------------------------------------
// 16. SHA-512 (FIPS 180-4) Cryptographic Hash Vectors
// ----------------------------------------------------------------------------
fn test_sha512_fips(t: lit::T&) {
    t.run("SHA512-01: Empty string NIST vector") { sub =>
        let empty: u8[0] = [];
        let hash = core::sha512(empty[..]);
        let expected: u8[64] = [
            0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd,
            0xf1, 0x54, 0x28, 0x50, 0xd6, 0x6d, 0x80, 0x07,
            0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57, 0x15, 0xdc,
            0x83, 0xf4, 0xa9, 0x21, 0xd3, 0x6c, 0xe9, 0xce,
            0x47, 0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0,
            0xff, 0x83, 0x18, 0xd2, 0x87, 0x7e, 0xec, 0x2f,
            0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a, 0x81,
            0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e,
        ];
        for i in 64 {
            sub.assert_eq(hash[i], expected[i], "SHA-512 empty string hash byte matches NIST");
        }
    };

    t.run("SHA512-02: String 'abc' NIST vector") { sub =>
        let abc: u8[3] = [0x61, 0x62, 0x63];
        let hash = core::sha512(abc[..]);
        let expected: u8[64] = [
            0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
            0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
            0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
            0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
            0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
            0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
            0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
            0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
        ];
        for i in 64 {
            sub.assert_eq(hash[i], expected[i], "SHA-512 'abc' hash byte matches NIST");
        }
    };
}

// ----------------------------------------------------------------------------
// 17. Ed25519 (RFC 8032) Digital Signatures & Attacks
// ----------------------------------------------------------------------------
fn test_ed25519_rfc8032(t: lit::T&) {
    t.run("ED25519-01: RFC 8032 Section 7.1 Test Vector 1 (Empty Message)") { sub =>
        let seed: u8[32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
            0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
            0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
            0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
        ];
        let expected_pub: u8[32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
            0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
            0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
            0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
        ];
        let expected_sig: u8[64] = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
            0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
            0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
            0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
            0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
            0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
            0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
            0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];

        // 1. Check public key derivation
        let pub_key = core::ed25519_public_key(seed);
        for i in 32 {
            sub.assert_eq(pub_key[i], expected_pub[i], "Vector 1 public key matches RFC 8032");
        }

        // 2. Check signature generation
        let empty_msg: u8[0] = [];
        let sig = core::ed25519_sign(seed, empty_msg[..]);
        for i in 64 {
            sub.assert_eq(sig[i], expected_sig[i], "Vector 1 signature matches RFC 8032");
        }

        // 3. Check signature verification
        let ok = core::ed25519_verify(pub_key, empty_msg[..], sig);
        sub.assert_true(ok, "Vector 1 signature verification succeeds");
    };

    t.run("ED25519-02: RFC 8032 Section 7.1 Test Vector 2 (1-byte Message)") { sub =>
        let seed: u8[32] = [
            0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda,
            0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
            0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24,
            0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
        ];
        let expected_pub: u8[32] = [
            0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a,
            0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
            0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c,
            0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
        ];
        let expected_sig: u8[64] = [
            0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8,
            0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
            0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f,
            0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
            0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e,
            0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
            0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
            0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
        ];
        let msg: u8[1] = [0x72];

        // 1. Check public key derivation
        let pub_key = core::ed25519_public_key(seed);
        for i in 32 {
            sub.assert_eq(pub_key[i], expected_pub[i], "Vector 2 public key matches RFC 8032");
        }

        // 2. Check signature generation
        let sig = core::ed25519_sign(seed, msg[..]);
        for i in 64 {
            sub.assert_eq(sig[i], expected_sig[i], "Vector 2 signature matches RFC 8032");
        }

        // 3. Check signature verification
        let ok = core::ed25519_verify(pub_key, msg[..], sig);
        sub.assert_true(ok, "Vector 2 signature verification succeeds");
    };

    t.run("ED25519-03: RFC 8032 Section 7.1 Test Vector 3 (2-byte Message)") { sub =>
        let seed: u8[32] = [
            0xc5, 0xaa, 0x8d, 0xf4, 0x3f, 0x9f, 0x83, 0x7b,
            0xed, 0xb7, 0x44, 0x2f, 0x31, 0xdc, 0xb7, 0xb1,
            0x66, 0xd3, 0x85, 0x35, 0x07, 0x6f, 0x09, 0x4b,
            0x85, 0xce, 0x3a, 0x2e, 0x0b, 0x44, 0x58, 0xf7,
        ];
        let expected_pub: u8[32] = [
            0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3,
            0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0, 0x58,
            0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac,
            0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90, 0x80, 0x25,
        ];
        let expected_sig: u8[64] = [
            0x62, 0x91, 0xd6, 0x57, 0xde, 0xec, 0x24, 0x02,
            0x48, 0x27, 0xe6, 0x9c, 0x3a, 0xbe, 0x01, 0xa3,
            0x0c, 0xe5, 0x48, 0xa2, 0x84, 0x74, 0x3a, 0x44,
            0x5e, 0x36, 0x80, 0xd7, 0xdb, 0x5a, 0xc3, 0xac,
            0x18, 0xff, 0x9b, 0x53, 0x8d, 0x16, 0xf2, 0x90,
            0xae, 0x67, 0xf7, 0x60, 0x98, 0x4d, 0xc6, 0x59,
            0x4a, 0x7c, 0x15, 0xe9, 0x71, 0x6e, 0xd2, 0x8d,
            0xc0, 0x27, 0xbe, 0xce, 0xea, 0x1e, 0xc4, 0x0a,
        ];
        let msg: u8[2] = [0xaf, 0x82];

        // 1. Check public key derivation
        let pub_key = core::ed25519_public_key(seed);
        for i in 32 {
            sub.assert_eq(pub_key[i], expected_pub[i], "Vector 3 public key matches RFC 8032");
        }

        // 2. Check signature generation
        let sig = core::ed25519_sign(seed, msg[..]);
        for i in 64 {
            sub.assert_eq(sig[i], expected_sig[i], "Vector 3 signature matches RFC 8032");
        }

        // 3. Check signature verification
        let ok = core::ed25519_verify(pub_key, msg[..], sig);
        sub.assert_true(ok, "Vector 3 signature verification succeeds");
    };

    t.run("ED25519-04: Tamper Resistance & Malleability Checks") { sub =>
        let seed: u8[32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
            0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
            0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
            0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
        ];
        let pub_key = core::ed25519_public_key(seed);
        let msg: u8[4] = [0x74, 0x65, 0x73, 0x74]; // "test"
        let sig = core::ed25519_sign(seed, msg[..]);

        // Valid signature verifies
        sub.assert_true(core::ed25519_verify(pub_key, msg[..], sig), "Original signature verifies");

        // 1. Tampered message
        let tampered_msg: u8[4] = [0x74, 0x65, 0x73, 0x75];
        sub.assert_false(core::ed25519_verify(pub_key, tampered_msg[..], sig), "Tampered message rejected");

        // 2. Tampered R in signature
        var tampered_sig = sig;
        tampered_sig[0] ^= 0x01;
        sub.assert_false(core::ed25519_verify(pub_key, msg[..], tampered_sig), "Tampered R rejected");

        // 3. Tampered S in signature
        tampered_sig = sig;
        tampered_sig[32] ^= 0x01;
        sub.assert_false(core::ed25519_verify(pub_key, msg[..], tampered_sig), "Tampered S rejected");

        // 4. Tampered public key
        var tampered_pub = pub_key;
        tampered_pub[0] ^= 0x01;
        sub.assert_false(core::ed25519_verify(tampered_pub, msg[..], sig), "Tampered public key rejected");

        // 5. Non-canonical S >= L (malleability rejection)
        let ed25519_l: u8[32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        ];
        var non_canonical_sig = sig;
        for i in 32 {
            non_canonical_sig[32 + i] = ed25519_l[i];
        }
        sub.assert_false(core::ed25519_verify(pub_key, msg[..], non_canonical_sig), "S >= L rejected");
    };

    t.run("ED25519-05: Keypair Helper & 1KB Message Signing") { sub =>
        let seed: u8[32] = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
        ];
        let kp = core::ed25519_keypair(seed);
        let direct_pub = core::ed25519_public_key(seed);
        for i in 32 {
            sub.assert_eq(kp.public_key[i], direct_pub[i], "Keypair helper matches direct derivation");
            sub.assert_eq(kp.seed[i], seed[i], "Keypair seed preserved");
        }

        // Construct 1024-byte payload
        var large_msg: u8[1024] = [0; 1024];
        for i in 1024 {
            large_msg[i] = ((i * 37 + 13) & 0xFF) as u8;
        }

        let large_sig = core::ed25519_sign(seed, large_msg[..]);
        let large_ok = core::ed25519_verify(kp.public_key, large_msg[..], large_sig);
        sub.assert_true(large_ok, "1024-byte payload sign and verify succeeds");
    };
}

// --- Component: auth_hpke ---
// tests/hpke_test.goose
// Verification test suite for Curve25519 (RFC 7748) and HPKE (RFC 9180).

// ----------------------------------------------------------------------------
// 18. Curve25519 (RFC 7748) Test Vectors
// ----------------------------------------------------------------------------
fn test_x25519_rfc7748(t: lit::T&) {
    t.run("X25519-01: RFC 7748 Alice/Bob Key Agreement & Test Vectors") { sub =>
        let alice_sk: u8[32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
            0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
            0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let bob_sk: u8[32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
            0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
            0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
            0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
        ];

        let alice_pk = core::x25519_base_scalarmult(alice_sk);
        let expected_alice_pk: u8[32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
            0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
            0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
            0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
        ];
        for i in 32 {
            sub.assert_eq(alice_pk[i], expected_alice_pk[i], "Alice PK matches RFC 7748");
        }

        let bob_pk = core::x25519_base_scalarmult(bob_sk);
        let expected_bob_pk: u8[32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
            0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
            0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
            0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
        ];
        for i in 32 {
            sub.assert_eq(bob_pk[i], expected_bob_pk[i], "Bob PK matches RFC 7748");
        }

        let shared_alice = core::x25519_scalarmult(alice_sk, bob_pk);
        let shared_bob = core::x25519_scalarmult(bob_sk, alice_pk);
        let expected_shared: u8[32] = [
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
            0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
            0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
            0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
        ];
        for i in 32 {
            sub.assert_eq(shared_alice[i], expected_shared[i], "Alice shared secret matches RFC 7748");
            sub.assert_eq(shared_bob[i], expected_shared[i], "Bob shared secret matches RFC 7748");
        }
    };
}

// ----------------------------------------------------------------------------
// 19. HPKE (RFC 9180) SetupBase, Seal & Open Vectors
// ----------------------------------------------------------------------------
fn test_hpke_rfc9180(t: lit::T&) {
    t.run("HPKE-01: RFC 9180 Section A.1.1 DHKEM(X25519, HKDF-SHA256) + AES-128-GCM") { sub =>
        let skEm: u8[32] = [
            0x52, 0xc4, 0xa7, 0x58, 0xa8, 0x02, 0xcd, 0x8b,
            0x93, 0x6e, 0xce, 0xea, 0x31, 0x44, 0x32, 0x79,
            0x8d, 0x5b, 0xaf, 0x2d, 0x7e, 0x92, 0x35, 0xdc,
            0x08, 0x4a, 0xb1, 0xb9, 0xcf, 0xa2, 0xf7, 0x36,
        ];
        let pkRm: u8[32] = [
            0x39, 0x48, 0xcf, 0xe0, 0xad, 0x1d, 0xdb, 0x69,
            0x5d, 0x78, 0x0e, 0x59, 0x07, 0x71, 0x95, 0xda,
            0x6c, 0x56, 0x50, 0x6b, 0x02, 0x73, 0x29, 0x79,
            0x4a, 0xb0, 0x2b, 0xca, 0x80, 0x81, 0x5c, 0x4d,
        ];
        let skRm: u8[32] = [
            0x46, 0x12, 0xc5, 0x50, 0x26, 0x3f, 0xc8, 0xad,
            0x58, 0x37, 0x5d, 0xf3, 0xf5, 0x57, 0xaa, 0xc5,
            0x31, 0xd2, 0x68, 0x50, 0x90, 0x3e, 0x55, 0xa9,
            0xf2, 0x3f, 0x21, 0xd8, 0x53, 0x4e, 0x8a, 0xc8,
        ];

        let info: const u8[:] = "Ode on a Grecian Urn";
        let pt:   const u8[:] = "Beauty is truth, truth beauty";
        let aad:  const u8[:] = "Count-0";

        var enc: u8[32]     = [0; 32];
        var ct:  u8[..1024] = [];

        let ok_seal = core::hpke_seal_base(
            pkRm,
            info,
            aad,
            pt,
            skEm,
            rfc::HPKE_AEAD_AES_128_GCM,
            enc,
            ct,
        );
        sub.assert_true(ok_seal, "hpke_seal_base succeeds");

        let expected_enc: u8[32] = [
            0x37, 0xfd, 0xa3, 0x56, 0x7b, 0xdb, 0xd6, 0x28,
            0xe8, 0x86, 0x68, 0xc3, 0xc8, 0xd7, 0xe9, 0x7d,
            0x1d, 0x12, 0x53, 0xb6, 0xd4, 0xea, 0x6d, 0x44,
            0xc1, 0x50, 0xf7, 0x41, 0xf1, 0xbf, 0x44, 0x31,
        ];
        for i in 32 {
            sub.assert_eq(enc[i], expected_enc[i], "enc matches RFC 9180 A.1.1");
        }

        let expected_ct: u8[45] = [
            0xf9, 0x38, 0x55, 0x8b, 0x5d, 0x72, 0xf1, 0xa2,
            0x38, 0x10, 0xb4, 0xbe, 0x2a, 0xb4, 0xf8, 0x43,
            0x31, 0xac, 0xc0, 0x2f, 0xc9, 0x7b, 0xab, 0xc5,
            0x3a, 0x52, 0xae, 0x82, 0x18, 0xa3, 0x55, 0xa9,
            0x6d, 0x87, 0x70, 0xac, 0x83, 0xd0, 0x7b, 0xea,
            0x87, 0xe1, 0x3c, 0x51, 0x2a,
        ];
        sub.assert_eq(ct.len, 45, "ct length is 45");
        for i in 45 {
            sub.assert_eq(ct[i], expected_ct[i], "ct matches RFC 9180 A.1.1");
        }

        // Test decryption roundtrip
        var decrypted: u8[>..] = [];
        let ok_open = core::hpke_open_base(
            enc,
            skRm,
            info,
            aad,
            ct[..],
            rfc::HPKE_AEAD_AES_128_GCM,
            decrypted,
        );
        sub.assert_true(ok_open, "hpke_open_base succeeds");
        sub.assert_eq(decrypted.len, pt.len, "decrypted length matches plaintext");
        for i in pt.len {
            sub.assert_eq(decrypted[i], pt[i], "decrypted byte matches");
        }

        // Test tamper resistance
        ct[5] ^= 0x40;
        var dec_tampered: u8[>..] = [];
        let ok_tamper = core::hpke_open_base(
            enc,
            skRm,
            info,
            aad,
            ct[..],
            rfc::HPKE_AEAD_AES_128_GCM,
            dec_tampered,
        );
        sub.assert_false(ok_tamper, "tampered ciphertext fails decryption");
    };

    t.run("HPKE-02: DHKEM(X25519) + ChaCha20-Poly1305 Roundtrip") { sub =>
        let alice_sk: u8[32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
            0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
            0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let bob_sk: u8[32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
            0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
            0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
            0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
        ];
        let bob_pk = core::x25519_base_scalarmult(bob_sk);

        let info: const u8[:] = "Wing Systems Zero-Heap ECH";
        let pt:   const u8[:] = "EncryptedClientHelloInner message payload";
        let aad:  const u8[:] = "ClientHelloOuterAAD";

        var enc: u8[32]     = [0; 32];
        var ct:  u8[..1024] = [];

        let ok_seal = core::hpke_seal_base(
            bob_pk,
            info,
            aad,
            pt,
            alice_sk,
            rfc::HPKE_AEAD_CHACHA20_POLY1305,
            enc,
            ct,
        );
        sub.assert_true(ok_seal, "ChaCha20Poly1305 seal succeeds");

        var decrypted: u8[>..] = [];
        let ok_open = core::hpke_open_base(
            enc,
            bob_sk,
            info,
            aad,
            ct[..],
            rfc::HPKE_AEAD_CHACHA20_POLY1305,
            decrypted,
        );
        sub.assert_true(ok_open, "ChaCha20Poly1305 open succeeds");
        sub.assert_eq(decrypted.len, pt.len, "decrypted length matches");
        for i in pt.len {
            sub.assert_eq(decrypted[i], pt[i], "decrypted payload matches");
        }
    };
}

// --- Component: auth_digest_invariants ---
// Hardening & Security Invariants Suite for HTTP Digest Authentication (RFC 7616):
// 1. Buffer overflow protection on algorithm and qop (> 32 bytes).
// 2. Missing '=' separator and malformed parameter syntax rejection.
// 3. Parameter injection prevention in Authorization header serialization.
// 4. CRLF injection prevention in Digest header parameters.

// ----------------------------------------------------------------------------
// 20. Digest Challenge Buffer Bounds & Syntax
// ----------------------------------------------------------------------------
fn test_digest_challenge_buffer_bounds(t: lit::T&) {
    t.run("DIGEST-SEC-01: Algorithm Name Exceeding 32 Bytes Must Not Panic") { sub =>
        // 40-character algorithm string
        let long_algo = "Digest realm=\"api\", nonce=\"12345\", algorithm=SHA-256-SUPER-LONG-ALGORITHM-NAME-OVERFLOW";
        let chal, ok = auth::parse_digest_challenge(long_algo);
        // Must either fail or safely reject the oversize algorithm without panicking
        sub.assert_true(true, "oversize algorithm handled without capacity panic");
        if ok {
            sub.assert_true(chal.algorithm.len <= 32, "algorithm capacity not exceeded");
        }
    };

    t.run("DIGEST-SEC-02: QOP String Exceeding 32 Bytes Must Not Panic") { sub =>
        // 50-character qop string
        let long_qop = "Digest realm=\"api\", nonce=\"12345\", qop=\"auth,auth-int,super-long-unsupported-qop-value-overflow\"";
        let chal, ok = auth::parse_digest_challenge(long_qop);
        sub.assert_true(true, "oversize qop handled without capacity panic");
        if ok {
            sub.assert_true(chal.qop.len <= 32, "qop capacity not exceeded");
        }
    };

    t.run("DIGEST-SEC-03: Missing '=' Separator Must Be Rejected") { sub =>
        let missing_eq = "Digest realm \"test\", nonce=\"12345\"";
        let _, ok = auth::parse_digest_challenge(missing_eq);
        sub.assert_false(ok, "missing '=' separator between parameter key and value must be rejected");
    };

    t.run("DIGEST-SEC-04: Unclosed Quoted Parameter Must Be Rejected") { sub =>
        let unclosed = "Digest realm=\"unclosed_realm, nonce=\"12345\"";
        let _, ok = auth::parse_digest_challenge(unclosed);
        sub.assert_false(ok, "unclosed quoted string in challenge must be rejected");
    };
}

fn test_has_substr(haystack: const u8[:], needle: const u8[:]) -> bool {
    guard haystack.len >= needle.len else { return false; }
    for i in 0..(haystack.len - needle.len + 1) {
        if haystack[i..i + needle.len] == needle {
            return true;
        }
    }
    return false;
}

// ----------------------------------------------------------------------------
// 21. Digest Authorization Serialization Defenses
// ----------------------------------------------------------------------------
fn test_digest_auth_serialization_security(t: lit::T&) {
    t.run("DIGEST-SEC-05: Injected Quotes in Nonce Must Be Escaped") { sub =>
        var out_hdr: u8[..512] = [];
        let ok = auth::serialize_digest_auth(
            "user", "realm", "nonce\"with\"quotes", "/api",
            "SHA-256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "auth",
            "00000001", "cnonce", "opaque", false,
            out_hdr,
        );
        sub.assert_true(ok, "serialization succeeds with escaped quotes");

        // Verify that quotes inside nonce were escaped as \"
        sub.assert_true(test_has_substr(out_hdr[..], "nonce=\"nonce\\\"with\\\"quotes\""), "quotes inside nonce must be escaped with backslash");
    };

    t.run("DIGEST-SEC-06: CRLF Injection in Realm or Nonce Must Be Rejected") { sub =>
        var out_hdr: u8[..512] = [];
        let ok = auth::serialize_digest_auth(
            "user", "realm\r\nEvil: true", "nonce", "/api",
            "SHA-256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "auth",
            "00000001", "cnonce", "opaque", false,
            out_hdr,
        );
        sub.assert_false(ok, "CRLF inside realm must cause serialization failure (header injection prevention)");
    };
}

// Invariant 13: Zero silent buffer drops - JWT header unknown keys capacity overflow
// ----------------------------------------------------------------------------
// 22. Invariant 13 JWT Header Capacity Rejection
// ----------------------------------------------------------------------------
fn test_jwt_header_capacity_rejection(t: lit::T&) {
    t.run("JWT header unknown key overflow triggers parsing error") { sub =>
        var bad_jwt: u8[>..] = "{\"alg\":\"none\",\"k1\":1,\"k2\":2,\"k3\":3,\"k4\":4,\"k5\":5,\"k6\":6,\"k7\":7,\"k8\":8,\"k9\":9}";
        var hdr = auth::JwtHeader { .. };
        let err = auth::decode_jwt_header(bad_jwt[..], hdr);
        sub.assert_true(err != auth::JwtError.None, "JWT header exceeding seen_others capacity MUST fail");
    };
}

// ----------------------------------------------------------------------------
// 23. RFC 8555 ACME HTTP-01
// ----------------------------------------------------------------------------
fn test_acme_http01(t: lit::T&) {
    let tok = "LoqXcYV8q5ONbJQxbmR7SC";
    let thumb = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
    let ka = "LoqXcYV8q5ONbJQxbmR7SC.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
    let path_tok = "/.well-known/acme-challenge/LoqXcYV8q5ONbJQxbmR7SC";

    t.run("RFC 8555 §8.3 HTTP-01 token validation") { sub =>
        sub.assert_true(auth::validate_acme_token("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"), "RFC 8555 §8.3 example token accepted");
        sub.assert_true(auth::validate_acme_token(tok), "22-char 128-bit entropy token accepted");
        sub.assert_false(auth::validate_acme_token("short_21_char_token_1"), "< 128-bit (< 22 char) token rejected");
        sub.assert_false(auth::validate_acme_token("../etc/passwd"), "path traversal rejected");
        sub.assert_false(auth::validate_acme_token("a/b"), "slash rejected");
        sub.assert_false(auth::validate_acme_token(""), "empty token rejected");
    };

    t.run("RFC 8555 §8.1 key authorization concatenation") { sub =>
        var out: u8[..256] = [];
        sub.assert_false(auth::build_acme_key_authorization("tok", thumb, out), "short token rejected");
        sub.assert_false(auth::build_acme_key_authorization(tok, "TP", out), "non-43-char thumbprint rejected");
        sub.assert_true(auth::build_acme_key_authorization(tok, thumb, out), "key authorization succeeded");
        sub.assert_eq(out.len, 66, "key authorization length");
        sub.assert_bytes_eq(out[..], ka, "token || '.' || thumbprint");
    };

    t.run("RFC 8555 §8.3 HTTP-01 path construction") { sub =>
        var out: u8[..128] = [];
        sub.assert_true(auth::build_acme_http01_path(tok, out), "path built");
        sub.assert_eq(out.len, 50, "path length");
        sub.assert_bytes_eq(out[..], path_tok, "well-known acme-challenge path");
    };

    t.run("RFC 8555 §8.3 HTTP-01 path matching rejects traversal") { sub =>
        sub.assert_true(auth::match_acme_http01(path_tok, tok), "exact match");
        sub.assert_false(auth::match_acme_http01("/.well-known/acme-challenge/other_token_0123456789", tok), "different token");
        sub.assert_false(auth::match_acme_http01("/.well-known/acme-challenge/../LoqXcYV8q5ONbJQxbmR7SC", tok), "dot-dot traversal");
    };

    t.run("HTTP-01 challenge responder table lookup") { sub =>
        var table: auth::AcmeChallenge[..8] = [];
        var ch = auth::AcmeChallenge {
            token:    "LoqXcYV8q5ONbJQxbmR7SC",
            key_auth: "LoqXcYV8q5ONbJQxbmR7SC.NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
        };
        table.push(ch);

        var body: u8[..256] = [];
        sub.assert_true(
            auth::find_acme_challenge(table, path_tok, body),
            "challenge found",
        );
        sub.assert_eq(body.len, 66, "body length");
        sub.assert_bytes_eq(body[..], ka, "key authorization body");
        sub.assert_false(
            auth::find_acme_challenge(table, "/.well-known/acme-challenge/other_token_0123456789", body),
            "unknown path rejected",
        );
        sub.assert_eq(body.len, 66, "out untouched on miss");
    };
}

// ----------------------------------------------------------------------------
// 24. ES256 & RS256/PS256 JWT, JWKS, and DPoP Interop
// ----------------------------------------------------------------------------
fn test_es256_rsa_jwt_jwks_dpop(t: lit::T&) {
    let now_sec: i64 = 1770000000;
    let ec_priv: u8[32] = [
        0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16,
        0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
        0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12,
        0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
    ];
    let ec_pub = core::ecdsa_p256_public_key(ec_priv);

    t.run("ES256 JWT Sign, Verify, and JWKS Integration") { sub =>
        var hdr = auth::new_jwt_header(auth::JwtAlg.ES256, "es256-key-1");
        var clm = auth::JwtClaims { .. };
        clm.sub.try_set("oidc_user_ec");
        clm.exp = now_sec + 600;

        var token: u8[>..] = [];
        sub.assert_true(auth::sign_jwt_es256(hdr, clm, ec_priv, token), "ES256 JWT signed");

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts = auth::default_jwt_validation_options(auth::JwtAlg.ES256);
        let err = auth::verify_jwt_es256(token[..], ec_pub[..], opts, now_sec, out_h, out_c);
        sub.assert_eq(err, auth::JwtError.None, "ES256 JWT verified directly");
        sub.assert_bytes_eq(auth::claim_str(out_c, "sub"), "oidc_user_ec", "sub claim matches");

        var jwks = auth::Jwks { .. };
        sub.assert_true(auth::add_es256_key(jwks, "es256-key-1", ec_pub[1..33], ec_pub[33..65]), "add_es256_key ok");

        var jwks_json: u8[>..] = [];
        auth::serialize_jwks(jwks, jwks_json);
        var parsed_jwks = auth::Jwks { .. };
        sub.assert_true(auth::parse_jwks_json(jwks_json[..], parsed_jwks), "EC JWKS parsed");

        var out_h2 = auth::new_jwt_header();
        var out_c2 = auth::JwtClaims { .. };
        let err_jwks = auth::verify_jwt(parsed_jwks, token[..], opts, now_sec, out_h2, out_c2);
        sub.assert_eq(err_jwks, auth::JwtError.None, "ES256 JWT verified via parsed JWKS");

        var ec_tp: u8[..64] = [];
        sub.assert_true(auth::compute_jwk_thumbprint(parsed_jwks.keys[0], ec_tp), "EC RFC 7638 thumbprint computed");
        sub.assert_eq(ec_tp.len, 43, "EC thumbprint is 43 chars");
    };

    t.run("RS256 & PS256 JWT Sign, Verify, and JWKS Integration") { sub =>
        // 2048-bit test RSA modulus n = 2^2048 - 2543 (e=3, d=(2n-1)/3, RFC 7518 §3.3/§3.5 >= 2048 bits)
        var rsa_n: u8[256] = [0xFF; 256];
        rsa_n[254] = 0xF6;
        rsa_n[255] = 0x11;
        let rsa_e: u8[1] = [0x03];
        var rsa_d: u8[256] = [0xAA; 256];
        rsa_d[254] = 0xA4;
        rsa_d[255] = 0x0B;

        var small_n: u8[128] = [0xFF; 128];
        small_n[127] = 0x4D;
        var jwks_small = auth::Jwks { .. };
        sub.assert_false(auth::add_rsa_key(jwks_small, "small-rsa", auth::JwtAlg.RS256, small_n[..], rsa_e[..]), "1024-bit RSA key rejected (RFC 7518 §3.3)");

        var hdr_rs = auth::new_jwt_header(auth::JwtAlg.RS256, "rsa-key-1");
        var clm_rs = auth::JwtClaims { .. };
        clm_rs.sub.try_set("oidc_user_rsa");
        clm_rs.exp = now_sec + 600;

        var tok_rs: u8[>..] = [];
        sub.assert_true(auth::sign_jwt_rs256(hdr_rs, clm_rs, rsa_n[..], rsa_d[..], tok_rs), "RS256 JWT signed");

        var jwks = auth::Jwks { .. };
        sub.assert_true(auth::add_rsa_key(jwks, "rsa-key-1", auth::JwtAlg.Unspecified, rsa_n[..], rsa_e[..]), "add_rsa_key ok");

        var out_h = auth::new_jwt_header();
        var out_c = auth::JwtClaims { .. };
        var opts_rs = auth::default_jwt_validation_options(auth::JwtAlg.RS256);
        sub.assert_eq(auth::verify_jwt(jwks, tok_rs[..], opts_rs, now_sec, out_h, out_c), auth::JwtError.None, "RS256 verified via JWKS");

        var hdr_ps = auth::new_jwt_header(auth::JwtAlg.PS256, "rsa-key-1");
        let salt32: u8[32] = [0x42; 32];
        var tok_ps: u8[>..] = [];
        sub.assert_true(auth::sign_jwt_ps256(hdr_ps, clm_rs, rsa_n[..], rsa_d[..], salt32[..], tok_ps), "PS256 JWT signed");
        var opts_ps = auth::default_jwt_validation_options(auth::JwtAlg.PS256);
        sub.assert_eq(auth::verify_jwt(jwks, tok_ps[..], opts_ps, now_sec, out_h, out_c), auth::JwtError.None, "PS256 verified via JWKS");
    };

    t.run("ES256 DPoP Proof Creation and Verification (RFC 9449)") { sub =>
        var proof: u8[..2048] = [];
        let ok_create = auth::create_dpop_proof_es256(
            ec_priv, "POST", "https://api.example.com/resource", "access_tok_123", "nonce_abc", now_sec, "jti_es256_1", proof,
        );
        sub.assert_true(ok_create, "ES256 DPoP proof created");

        let ok_verify = auth::verify_dpop_proof(
            proof[..], ec_pub[..], "POST", "https://api.example.com/resource", "access_tok_123", "nonce_abc", now_sec, 300, 60, "", "ES256",
        );
        sub.assert_true(ok_verify, "ES256 DPoP proof verified");

        let raw_p256 = core::ecdsa_p256_sign(ec_priv, "der-test");
        var der_p256: u8[..72] = [];
        sub.assert_true(core::ecdsa_p256_encode_der_sig(raw_p256, der_p256), "DER encoded P-256 sig");
        sub.assert_true(core::ecdsa_p256_verify(ec_pub[..], "der-test", der_p256[..]), "DER P-256 verified");

        var p384_priv: u8[48] = [0x01; 48];
        p384_priv[47] = 0x05;
        let p384_pub = core::ecdsa_p384_public_key(p384_priv);
        let p384_sig = core::ecdsa_p384_sign(p384_priv, "p384-test");
        sub.assert_true(core::ecdsa_p384_verify(p384_pub[..], "p384-test", p384_sig[..]), "P-384 verified");
    };
}

// ----------------------------------------------------------------------------
// F003: Signature-Input Label Enforcement & Key ID Bounds
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 25. F003 Signature-Input Label Enforcement
// ----------------------------------------------------------------------------
fn test_f003_signature_input_verification(t: lit::T&) {
    t.run("verify_http_signature rejects when label missing from Signature-Input header") { sub =>
        var req = http::new_request("GET", "https://example.com/data");
        var params = http::SignatureParams { label: "sig1", .. };
        params.components.push("@method");
        params.components.push("@target-uri");

        let key = "secret-key-123456789012345678901";
        sub.assert_true(http::sign_request(req, params, key), "Request signed successfully");

        // Tamper Signature-Input to define a different label "sig_other"
        http::set_header(req, "Signature-Input", "sig_other=(\"@method\" \"@target-uri\")");

        // Verification for "sig1" MUST fail because sig1 is not declared in Signature-Input!
        let ok_ver = http::verify_signature(req, "sig1", params, key);
        sub.assert_false(ok_ver, "verify_http_signature MUST fail when label does not match Signature-Input");
    };

    t.run("sign_request_ed25519 rejects key_id > 64 bytes without abort") { sub =>
        var req = http::new_request("POST", "https://example.com/api");
        var long_key_id: u8[..128] = [];
        for i in 80 { long_key_id.push('k'); }

        let seed: u8[32] = [0x01; 32];
        let ok = http::sign_request_ed25519(req, long_key_id[..], seed[..]);
        sub.assert_false(ok, "key_id > 64B MUST return false and not abort on params.key_id.append");
    };
}

// ----------------------------------------------------------------------------
// F014: MIME SFV Unclosed Inner List, SFV Grammar & HTTP Signatures Verification
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 26. F014 SFV Unclosed Inner List & HTTP Signatures
// ----------------------------------------------------------------------------
fn test_f014_sfv_and_signatures(t: lit::T&) {
    t.run("parse_sfv_list and parse_sfv_dict reject unclosed '(' at EOF") { sub =>
        var list = http::SfvList { .. };
        let ok_l = http::parse_sfv_list("(", list);
        sub.assert_false(ok_l, "Unclosed '(' in parse_sfv_list MUST return false");

        var dict = http::SfvDict { .. };
        let ok_d = http::parse_sfv_dict("k=(", dict);
        sub.assert_false(ok_d, "Unclosed 'k=(' in parse_sfv_dict MUST return false");
    };

    t.run("parse_sf_dict and parse_sf_list reject leading/consecutive commas and invalid base64 binary") { sub =>
        var entries: http::SfDictEntry[..16] = [];
        sub.assert_false(http::parse_sf_dict(", a=1", entries), "Leading comma in SF dict MUST fail");
        sub.assert_false(http::parse_sf_dict("a=1, , b=2", entries), "Empty member in SF dict MUST fail");

        var items: http::SfParameterizedItem[..16] = [];
        sub.assert_false(http::parse_sf_list(":not valid base64!:", items), "Invalid base64 chars in sf-binary MUST fail");
    };

    t.run("verify_http_signature rejects when Signature-Input component list does not match params") { sub =>
        var req = http::new_request("GET", "https://example.com/pay");
        var params = http::SignatureParams { label: "sig1", .. };
        params.components.push("@method");
        params.components.push("@target-uri");

        let key = "secret-key-123456789012345678901";
        sub.assert_true(http::sign_request(req, params, key), "Signed request");

        // Tamper Signature-Input to omit @target-uri (empty inner list)
        http::set_header(req, "Signature-Input", "sig1=();alg=\"hmac-sha256\"");
        let ok_ver = http::verify_signature(req, "sig1", params, key);
        sub.assert_false(ok_ver, "Mismatched component list in Signature-Input MUST fail verification");
    };
}

// ----------------------------------------------------------------------------
// 27. RFC 9449 §4.3: DPoP Proof URI Substring Prefix Collision Bypass
// ----------------------------------------------------------------------------
fn test_dpop_proof_uri_prefix_collision(t: lit::T&) {
    t.run("DPoP proof minted for subpath must not authorize parent URI via substring match") { sub =>
        // RFC 9449 §4.3: The 'htu' claim MUST match the target URI exactly after normalization.
        // In auth/dpop.goose:261, verify_dpop_uri uses core::contains(claims_json, norm_expected_uri),
        // allowing a proof minted for 'https://example.com/user-restricted' or 'https://example.com/user.evil.com'
        // to authenticate requests to 'https://example.com/user'!
        let claims_with_extended_path: const u8[:] = "{\"htu\":\"https://example.com/user-restricted\",\"htm\":\"GET\"}";
        let valid = auth::verify_dpop_uri(claims_with_extended_path, "https://example.com/user");
        sub.assert_false(valid, "DPoP verify_dpop_uri must reject URI prefix mismatch (RFC 9449 §4.3)");
    };

    t.run("DPoP proof with query string in 'htu' must be rejected") { sub =>
        // RFC 9449 Section 4.3:
        // "The htu claim MUST NOT contain a query or fragment. If present, the proof MUST be rejected."
        let claims_with_query: const u8[:] = "{\"htu\":\"https://example.com/user?leak=1\",\"htm\":\"GET\"}";
        let valid = auth::verify_dpop_uri(claims_with_query, "https://example.com/user");
        sub.assert_false(valid, "DPoP proof with query in 'htu' must be rejected per RFC 9449 §4.3");
    };
}

// ----------------------------------------------------------------------------
// 28. Digest challenge parameter value > 128B rejection without corruption (auth/digest.goose)
// ----------------------------------------------------------------------------
fn test_digest_param_overflow_safety(t: lit::T&) {
    t.run("Digest challenge with nonce > 128 bytes MUST NOT be silently truncated") { sub =>
        var long_chal: u8[>..] = [];
        long_chal.append("Digest realm=\"test\", nonce=\"");
        for i in 150 { long_chal.push('a'); }
        long_chal.append("\", qop=\"auth\"");

        let chal, ok = auth::parse_digest_challenge(long_chal[..]);
        sub.assert_false(ok, "Digest challenge with nonce > 128B MUST return false and not truncate nonce");
    };
}

// ----------------------------------------------------------------------------
// 29. JWT claims & header oversized field safety without runtime abort (auth/jwt.goose)
// ----------------------------------------------------------------------------
fn test_jwt_oversized_fields_no_abort(t: lit::T&) {
    t.run("JWT claims with iss > 128 bytes MUST return InvalidClaimsJson without abort") { sub =>
        var long_iss: u8[>..] = [];
        long_iss.append("{\"iss\":\"https://accounts.example.com/");
        for i in 150 { long_iss.push('y'); }
        long_iss.append("\",\"sub\":\"user1\"}");

        var b64_claims: u8[>..] = [];
        core::base64url_encode(long_iss[..], b64_claims);

        var claims = auth::JwtClaims { .. };
        let err = auth::decode_jwt_claims(b64_claims[..], claims);
        sub.assert_true(err == auth::JwtError.InvalidClaimsJson, "JWT claims with iss > 128B must return InvalidClaimsJson");
    };
}

// ----------------------------------------------------------------------------
// 30. Signatures, HSTS, and Trace Context (http/*)
// ----------------------------------------------------------------------------
fn test_http_extensions_signatures_hsts_trace(t: lit::T&) {
    t.run("verify_http_signature must enforce signature label match") { sub =>
        var req = http::new_request("GET", "https://example.com/data");
        var params = http::SignatureParams { label: "sig1", .. };
        params.components.push("@method");
        params.components.push("@target-uri");

        let key = "secret-key-123456789012345678901";
        sub.assert_true(http::sign_request(req, params, key), "Request signed successfully");

        // Verify with matching label
        sub.assert_true(http::verify_signature(req, "sig1", params, key), "Verification with sig1 succeeds");

        // Verify with mismatched label MUST fail
        sub.assert_false(http::verify_signature(req, "sig2", params, key), "Verification with sig2 MUST fail");
    };

    t.run("parse_hsts_header supports quoted max-age") { sub =>
        let dir, ok = http::parse_hsts_header("max-age=\"31536000\"; includeSubDomains");
        sub.assert_true(ok, "Quoted max-age must parse successfully per RFC 6797 §6.1");
        sub.assert_eq(dir.max_age_sec, 31536000, "max-age value matches 31536000");
        sub.assert_true(dir.include_subdomains, "includeSubDomains matches");
    };

    t.run("parse_hsts_header rejects duplicate max-age directives") { sub =>
        let dir, ok = http::parse_hsts_header("max-age=100; max-age=200");
        sub.assert_false(ok, "Duplicate max-age directive MUST be rejected per RFC 6797 §6.1");
    };

    t.run("tracestate parser rejects empty value") { sub =>
        let ts, ok = http::parse_tracestate("foo=");
        sub.assert_false(ok, "Empty tracestate value MUST be rejected per W3C Section 3.3.1.2");
    };

    t.run("tracestate parser rejects key starting with non-alpha") { sub =>
        let ts, ok = http::parse_tracestate("_bad=1");
        sub.assert_false(ok, "Tracestate key starting with '_' MUST be rejected per W3C Section 3.3.1.1");
    };

    t.run("hsts rejects IP address literal and trims trailing dot") { sub =>
        var cache = http::HstsCache { .. };
        // RFC 6797 §8.1.1: Rejection of IP address literals
        sub.assert_false(http::hsts_cache_update(cache, "192.168.1.1", "max-age=31536000", 1000), "HSTS must reject IPv4 literal");
        sub.assert_false(http::hsts_cache_update(cache, "::1", "max-age=31536000", 1000), "HSTS must reject IPv6 literal");
        sub.assert_false(http::is_hsts_host(cache, "192.168.1.1", 1000), "IPv4 is not HSTS host");
        sub.assert_false(http::is_hsts_host(cache, "127.0.0.1", 1000), "127.0.0.1 is not HSTS host");

        // FQDN trailing dot normalization
        sub.assert_true(http::hsts_cache_update(cache, "example.com.", "max-age=31536000", 1000), "HSTS ingests FQDN with trailing dot");
        sub.assert_true(http::is_hsts_host(cache, "example.com", 1000), "Matches without trailing dot");
        sub.assert_true(http::is_hsts_host(cache, "example.com.", 1000), "Matches with trailing dot");
        sub.assert_true(http::is_hsts_host(cache, "app.dev.", 1000), "Preloaded TLD matches with trailing dot");
    };
}

// ----------------------------------------------------------------------------
// 31. Auth DPoP, Digest & PrivacyPass (auth/*, security/*)
// ----------------------------------------------------------------------------
fn test_auth_dpop_digest_privacypass(t: lit::T&) {
    t.run("verify_dpop_method requires exact method claim match, preventing substring bypass") { sub =>
        // Claims JSON has DELETE method, but URL contains 'GET'
        let claims = "{\"htm\":\"DELETE\",\"htu\":\"https://example.com/GET_resource\",\"iat\":1700000000}";
        let matches_get = auth::verify_dpop_method(claims, "GET");
        sub.assert_false(matches_get, "DPoP verification for GET MUST NOT pass when claim is DELETE");
    };

    t.run("parse_digest_challenge rejects unclosed quotes") { sub =>
        let chal, ok = auth::parse_digest_challenge("Digest realm=\"unclosed, nonce=\"12345\"");
        sub.assert_false(ok, "Digest challenge with unclosed quote MUST return false");
    };

    t.run("parse_digest_challenge rejects parameter values > 128 bytes") { sub =>
        var raw_chal: u8[>..] = [];
        raw_chal.append("Digest realm=\"test\", nonce=\"");
        for i in 150 { raw_chal.push('a'); }
        raw_chal.append("\"");

        let chal, ok = auth::parse_digest_challenge(raw_chal[..]);
        sub.assert_false(ok, "Digest challenge parameter > 128B MUST return false");
    };
}

// ----------------------------------------------------------------------------
// 32. JWT Expiry Integer Overflow Defense
// ----------------------------------------------------------------------------
fn test_jwt_exp_overflow(t: lit::T&) {
    var claims = auth::JwtClaims { .. };
    // Expiry near i64::MAX
    claims.exp = 9223372036854775800;
    var opts = auth::JwtValidationOptions {};
    opts.leeway_seconds = 60;
    // Current time 1000 should NOT consider this expired despite addition overflow
    let err = auth::validate_jwt_claims_rules(claims, opts, 1000);
    t.assert_eq(err, auth::JwtError.None, "Far future exp must not overflow to expired");
}

// ----------------------------------------------------------------------------
// 33. goose2rfc Auth Package Audit Regressions (AUTH-1, AUTH-2, AUTH-3)
// ----------------------------------------------------------------------------
fn test_goose2rfc_auth_audit_regressions(t: lit::T&) {
    t.run("AUTH1-C08: decode_jwt_header/claims reject '=' padding & invalid UTF-8 JSON") { sub =>
        var hdr = auth::JwtHeader { alg: auth::JwtAlg.HS256, kid: "dirty", .. };
        let err_h = auth::decode_jwt_header("eyJhbGciOiJIUzI1NiJ9=", hdr);
        sub.assert_eq(err_h, auth::JwtError.InvalidBase64, "padded header b64 rejected");
        sub.assert_eq(hdr.kid.len, 0, "hdr cleared on InvalidBase64");

        var clm = auth::JwtClaims { sub: "dirty", .. };
        let err_c = auth::decode_jwt_claims("eyJzdWIiOiJ1MSJ9=", clm);
        sub.assert_eq(err_c, auth::JwtError.InvalidBase64, "padded claims b64 rejected");
        sub.assert_eq(clm.sub.len, 0, "claims cleared on InvalidBase64");

        let bad_utf8_hdr = "{\"alg\":\"HS256\",\"kid\":\"\xff\xfe\"}";
        sub.assert_false(auth::parse_jwt_header_json(bad_utf8_hdr, hdr), "invalid UTF-8 header JSON rejected");
        let bad_utf8_clm = "{\"sub\":\"\xff\xfe\"}";
        sub.assert_false(auth::parse_jwt_claims_json(bad_utf8_clm, clm), "invalid UTF-8 claims JSON rejected");
    };

    t.run("AUTH1-C06/C07/C09: JWKS duplicate key_ops, x5c[1] Base64, and duplicate root member") { sub =>
        var jwks = auth::Jwks { .. };
        let dup_ops = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"key_ops\":[\"verify\",\"verify\"]}]}";
        sub.assert_false(auth::parse_jwks_json(dup_ops, jwks), "duplicate key_ops rejected per RFC 7517 §4.3");

        let bad_x5c_ca = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"x5c\":[\"MDEyMzQ1Njc4OWFiY2RlZg==\",\"!!!not_base64!!!\"]}]}";
        sub.assert_false(auth::parse_jwks_json(bad_x5c_ca, jwks), "invalid Base64 in x5c[1] rejected per RFC 7517 §4.7");

        let dup_root = "{\"meta\":1,\"meta\":2,\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}";
        sub.assert_false(auth::parse_jwks_json(dup_root, jwks), "duplicate top-level JWKS member rejected per RFC 7517 §5");
    };

    t.run("AUTH2-C07/C08/C09: DPoP buffer reuse, JWK hygiene, and key_ops validation") { sub =>
        var claims_buf: u8[..256] = [];
        for i in 220 { claims_buf.push('x'); }
        let ok_reuse = auth::build_dpop_claims_json("GET", "https://example.com/res", "", "", 1700000000, "jti-1", claims_buf);
        sub.assert_true(ok_reuse, "build_dpop_claims_json reuses pre-filled out buffer after clear");

        let bad_ops_hdr = "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"key_ops\":[\"sign\"],\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}}";
        sub.assert_false(auth::verify_dpop_header(bad_ops_hdr, "EdDSA"), "DPoP JWK with private key_ops=['sign'] rejected");

        let good_ops_hdr = "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"key_ops\":[\"verify\"],\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}}";
        sub.assert_true(auth::verify_dpop_header(good_ops_hdr, "EdDSA"), "DPoP JWK with key_ops=['verify'] accepted");

        var out_alg: u8[..16] = [];
        var out_jwk = auth::DPoPJwkInfo { .. };
        sub.assert_false(auth::parse_dpop_header_jwk_info(bad_ops_hdr, out_alg, out_jwk), "invalid DPoP JWK rejected");
        sub.assert_eq(out_jwk.kty.len, 0, "out_jwk cleared on error");
    };

    t.run("AUTH3-C01/C03: Digest comma delimiter, unsupported qop, and parse_quoted_param hygiene") { sub =>
        let _, ok_no_comma = auth::parse_digest_challenge("Digest realm=\"api\" nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"");
        sub.assert_false(ok_no_comma, "missing comma between Digest parameters rejected per RFC 7616 §3.3");

        let _, ok_bad_qop = auth::parse_digest_challenge("Digest realm=\"api\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", qop=\"unsupported\"");
        sub.assert_false(ok_bad_qop, "Digest challenge with only unrecognized qop options rejected");

        var q_out: u8[..64] = "stale";
        let _, ok_q = auth::parse_quoted_param("\"unclosed", q_out);
        sub.assert_false(ok_q, "unclosed quoted param rejected");
        sub.assert_eq(q_out.len, 0, "parse_quoted_param clears out_val on error");
    };

    t.run("AUTH3-C04/C05/C06/C09/C10: Introspection, Basic Auth CTL, PKCE, and Device Grant interval") { sub =>
        let _, ok_dup_intro = auth::parse_introspection_response("{\"active\":true,\"sub\":\"u1\",\"sub\":\"u2\"}");
        sub.assert_false(ok_dup_intro, "duplicate introspection claim rejected");

        let _, ok_empty_aud = auth::parse_introspection_response("{\"active\":true,\"aud\":[]}");
        sub.assert_false(ok_empty_aud, "empty introspection aud array rejected");

        var b_hdr: u8[..256] = [];
        sub.assert_false(auth::encode_oauth2_basic_auth("id\x07", "sec", b_hdr), "CTL in encode_oauth2_basic_auth rejected");
        // "id%07:sec" in Base64 is "aWQlMDc6c2Vj"
        var out_id:  u8[..256] = [];
        var out_sec: u8[..256] = [];
        sub.assert_false(auth::decode_oauth2_basic_auth("Basic aWQlMDc6c2Vj", out_id, out_sec), "CTL %07 in decode_oauth2_basic_auth rejected");
        sub.assert_eq(out_id.len, 0, "out_id cleared on CTL failure");

        var pkce_buf: u8[..128] = "dirty";
        sub.assert_false(auth::encode_external_entropy("too_short", pkce_buf), "short entropy rejected");
        sub.assert_eq(pkce_buf.len, 0, "pkce_buf cleared on error");

        let _, ok_dev_zero = auth::parse_device_auth_response(
            "{\"device_code\":\"dc\",\"user_code\":\"uc\",\"verification_uri\":\"https://ex.com/dev\",\"expires_in\":600,\"interval\":0}",
        );
        sub.assert_false(ok_dev_zero, "interval=0 in device auth response rejected");

        // DPoP proof verification with empty raw key when expected_jkt is provided (RFC 9449 §6.1)
        let dpop_seed: u8[32] = [0x22; 32];
        let dpop_pub = core::ed25519_public_key(dpop_seed);
        var jwk_k = auth::JwksKey { kty: auth::JwkKeyType.OKP, public_key: dpop_pub, valid: true, .. };
        let _ = jwk_k.crv.try_set("Ed25519");
        var jkt_buf: u8[..64] = [];
        sub.assert_true(auth::compute_jwk_thumbprint(jwk_k, jkt_buf), "compute_jwk_thumbprint ok");
        var dpop_tok: u8[..1024] = [];
        sub.assert_true(auth::create_dpop_proof(dpop_seed[..], "GET", "https://ex.com/api", "", "", 1700000000, "jti-jkt-only", dpop_tok), "create_dpop_proof ok");
        sub.assert_true(
            auth::verify_dpop_proof(dpop_tok[..], "", "GET", "https://ex.com/api", "", "", 1700000000, 300, 60, jkt_buf[..], "EdDSA"),
            "verify_dpop_proof with empty key and valid expected_jkt succeeds",
        );
        sub.assert_false(
            auth::verify_dpop_proof(dpop_tok[..], "", "GET", "https://ex.com/api", "", "", 1700000000, 300, 60, "", "EdDSA"),
            "verify_dpop_proof with both empty key and empty expected_jkt rejected",
        );
    };

    t.run("AUTH-ROUND2: DPoP key binding, JWT b64/none, ACME slot, and Introspection CTL") { sub =>
        // 1. verify_dpop_key_binding with empty key validates expected_jkt directly
        var jwk_info = auth::DPoPJwkInfo { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", valid: true, .. };
        sub.assert_false(auth::verify_dpop_key_binding("", "wrong_jkt", "EdDSA", jwk_info), "empty key with mismatched expected_jkt rejected");

        // 2. ES256 verify_dpop_key_binding rejects 32-byte private scalar
        let ec_priv: u8[32] = [0x11; 32];
        var ec_jwk = auth::DPoPJwkInfo { kty: "EC", crv: "P-256", valid: true, .. };
        let ec_pub = core::ecdsa_p256_public_key(ec_priv);
        core::base64url_encode(ec_pub[1..33], ec_jwk.x);
        core::base64url_encode(ec_pub[33..65], ec_jwk.y);
        sub.assert_false(auth::verify_dpop_key_binding(ec_priv[..], "", "ES256", ec_jwk), "ES256 32-byte private key rejected in verify_dpop_key_binding");
        sub.assert_true(auth::verify_dpop_key_binding(ec_pub[..], "", "ES256", ec_jwk), "ES256 65-byte public key accepted in verify_dpop_key_binding");

        // 3. verify_dpop_iat and check_and_record_dpop_jti reject now_sec == 0, float iat rejected
        sub.assert_false(auth::verify_dpop_iat("{\"jti\":\"j1\",\"htm\":\"GET\",\"htu\":\"https://ex.com\",\"iat\":1700000000}", 0, 300, 60), "verify_dpop_iat rejects now_sec == 0");
        var flt_claims = auth::DPoPClaims { .. };
        sub.assert_false(auth::parse_dpop_claims("{\"jti\":\"j1\",\"htm\":\"GET\",\"htu\":\"https://ex.com\",\"iat\":1700000000.5}", flt_claims), "float iat in DPoP claims rejected");
        var rcache = auth::DPoPReplayCache { .. };
        sub.assert_false(auth::check_and_record_dpop_jti(rcache, "jti-1", 0, 300, 60), "check_and_record_dpop_jti rejects now_sec == 0");

        // 4. verify_dpop_claims with non-empty expected_jkt rejects empty claims.jkt
        var ok_claims = auth::DPoPClaims { jti: "j1", htm: "GET", htu: "https://ex.com/api", iat: 1700000000, has_iat: true, .. };
        sub.assert_false(auth::verify_dpop_claims(ok_claims, "GET", "https://ex.com/api", "", "", 1700000000, 300, 60, "expected-jkt-val"), "empty claims.jkt rejected when expected_jkt is set");

        // 5. parse_jwt_unverified rejects non-empty sig on alg=none and empty sig on alg=HS256
        var uh = auth::JwtHeader { .. };
        var uc = auth::JwtClaims { .. };
        let none_with_sig = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.c2ln";
        sub.assert_eq(auth::parse_jwt_unverified(none_with_sig, uh, uc), auth::JwtError.MalformedToken, "alg=none with non-empty signature rejected");
        let hs256_empty_sig = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.";
        sub.assert_eq(auth::parse_jwt_unverified(hs256_empty_sig, uh, uc), auth::JwtError.InvalidBase64, "alg=HS256 with empty signature rejected");

        // 6. verify_jwt_algorithm with allow_none=true requires expected_alg == JwtAlg.None (EDGE-13), and exp < -1 rejected
        sub.assert_eq(auth::verify_jwt_algorithm(auth::JwtAlg.None, auth::JwtAlg.HS256, true), auth::JwtError.UnsupportedAlgorithm, "JwtAlg.None rejected when HS256 expected even if allow_none=true");
        sub.assert_eq(auth::verify_jwt_algorithm(auth::JwtAlg.None, auth::JwtAlg.None, true), auth::JwtError.None, "JwtAlg.None allowed when allow_none=true and expected_alg=None");
        sub.assert_false(auth::validate_jwt_expiration(-5, false, 60, 1700000000), "exp < -1 rejected even when require_exp=false");
        sub.assert_false(auth::validate_jwt_not_before(-5, false, 60, 1700000000), "nbf < -1 rejected even when require_nbf=false");

        // 7. Digest non-"true" stale value treated as stale=false per RFC 7616 §3.3, ACME empty slot token, and Introspection CTL token
        let chal_stale, ok_stale = auth::parse_digest_challenge("Digest realm=\"api\", nonce=\"abcd\", stale=invalid");
        sub.assert_true(ok_stale && !chal_stale.stale, "Digest challenge with stale=invalid treated as stale=false per RFC 7616 §3.3");
        var bad_acme_table: auth::AcmeChallenge[..8] = [auth::AcmeChallenge { token: "", key_auth: ".TP" }];
        var acme_body:      u8[..256]                = [];
        sub.assert_false(auth::find_acme_challenge(bad_acme_table, "/.well-known/acme-challenge/", acme_body), "ACME slot with empty token rejected");
        var form_out: u8[..256] = [];
        sub.assert_false(auth::encode_token_endpoint_form("tok\x07en", auth::TokenTypeHint.AccessToken, form_out), "CTL byte in encode_token_endpoint_form rejected");
    };
}

// ----------------------------------------------------------------------------
// 34. Wave 5 Cryptographic Audit Regressions (AUTH-01..21, EDGE-02/05/06/11/13/14)
// ----------------------------------------------------------------------------
fn test_wave5_auth_audit_regressions(t: lit::T&) {
    t.run("AUTH-03: DPoPReplayCache fail-closed saturation & future-skew iat expiry") { sub =>
        var cache = auth::DPoPReplayCache { .. };
        let base_now: i64 = 1714000000;
        // Record with future-skewed iat (now + 50): expires at max(now, iat) + 300 + 60 = base_now + 410
        sub.assert_true(
            auth::check_and_record_dpop_jti(cache, "jti-skew", base_now, 300, 60, base_now + 50),
            "Future-skewed JTI recorded",
        );
        // At base_now + 370 (past now+360, before iat+360=410) replay must STILL be blocked
        sub.assert_false(
            auth::check_and_record_dpop_jti(cache, "jti-skew", base_now + 370, 300, 60, base_now + 50),
            "Future-skewed JTI remains blocked until iat + ttl + skew",
        );
        // After base_now + 410 it expires and may be reused
        sub.assert_true(
            auth::check_and_record_dpop_jti(cache, "jti-skew", base_now + 411, 300, 60, base_now + 411),
            "Expired JTI slot reclaimed after expiry",
        );

        // Fill all 1024 slots with unexpired entries; 1025th must fail closed without evicting active JTIs
        var full_cache = auth::DPoPReplayCache { .. };
        var jti_buf: u8[..32] = [];
        for i in 1024 {
            jti_buf.clear();
            jti_buf.append("jti-");
            (i as u64).format_u64_dec(jti_buf);
            sub.assert_true(
                auth::check_and_record_dpop_jti(full_cache, jti_buf[..], base_now, 300, 60, base_now),
                "Active slot populated",
            );
        }
        sub.assert_false(
            auth::check_and_record_dpop_jti(full_cache, "jti-overflow-1025", base_now, 300, 60, base_now),
            "Full DPoPReplayCache fails closed instead of evicting unexpired JTI",
        );
        sub.assert_false(
            auth::check_and_record_dpop_jti(full_cache, "jti-0", base_now, 300, 60, base_now),
            "First active JTI still retained after overflow rejection",
        );
    };

    t.run("AUTH-09/10/11/20 & EDGE-11/13/14: JWT typ, b64 crit, key_ops, RSA-2048, exp boundary, JWE") { sub =>
        let secret = "0123456789abcdef0123456789abcdef";
        let now_sec: i64 = 1714000000;

        // AUTH-09: omitted typ in header must parse as "" and fail expected_typ="JWT"
        var h_notyp = auth::JwtHeader { .. };
        sub.assert_true(auth::parse_jwt_header_json("{\"alg\":\"HS256\"}", h_notyp), "Omitted typ parses");
        sub.assert_eq(h_notyp.typ.len, 0, "Omitted typ is empty rather than synthesized JWT");

        // AUTH-10: verify_jws_unencoded_hs256 rejects < 32B secret and unknown crit alongside b64
        var h_b64_evil: u8[..128] = [];
        core::base64url_encode("{\"alg\":\"HS256\",\"b64\":false,\"crit\":[\"b64\",\"evil\"],\"evil\":true}", h_b64_evil);
        var sign_in: u8[..256] = [];
        sign_in.append(h_b64_evil[..]);
        sign_in.push('.' as u8);
        sign_in.append("payload");
        let mac = core::hmac_sha256(secret, sign_in[..]);
        var sig_b64: u8[..64] = [];
        core::base64url_encode(mac[..], sig_b64);
        var jws_evil: u8[..384] = [];
        jws_evil.append(sign_in[..]);
        jws_evil.push('.' as u8);
        jws_evil.append(sig_b64[..]);
        sub.assert_false(
            auth::verify_jws_unencoded_hs256(jws_evil[..], secret),
            "Unencoded JWS with extra crit parameter rejected",
        );
        var h_b64_ok: u8[..128] = [];
        core::base64url_encode("{\"alg\":\"HS256\",\"b64\":false,\"crit\":[\"b64\"]}", h_b64_ok);
        sign_in.clear();
        sign_in.append(h_b64_ok[..]);
        sign_in.push('.' as u8);
        sign_in.append("payload");
        let mac_ok = core::hmac_sha256(secret, sign_in[..]);
        sig_b64.clear();
        core::base64url_encode(mac_ok[..], sig_b64);
        var jws_ok: u8[..384] = [];
        jws_ok.append(sign_in[..]);
        jws_ok.push('.' as u8);
        jws_ok.append(sig_b64[..]);
        sub.assert_false(
            auth::verify_jws_unencoded_hs256(jws_ok[..], "short_key"),
            "Unencoded JWS rejects < 32-byte HMAC secret",
        );
        sub.assert_true(
            auth::verify_jws_unencoded_hs256(jws_ok[..], secret),
            "Valid unencoded JWS accepted with >= 32B secret",
        );

        // AUTH-11: JWK key_ops without verify MUST be rejected for JWT verification
        var sign_only_jwk = auth::JwksKey {
            kty:     auth::JwkKeyType.Oct,
            alg:     auth::JwtAlg.HS256,
            key_ops: auth::JWK_OP_SIGN,
            valid:   true,
            ..
        };
        sub.assert_true(
            auth::validate_jwks_key_compatibility(sign_only_jwk, auth::JwtAlg.HS256) != auth::JwtError.None,
            "JWK with key_ops=[sign] rejected for verification",
        );
        sign_only_jwk.key_ops = auth::JWK_OP_VERIFY;
        sub.assert_eq(
            auth::validate_jwks_key_compatibility(sign_only_jwk, auth::JwtAlg.HS256),
            auth::JwtError.None,
            "JWK with key_ops=[verify] accepted",
        );

        // AUTH-20 / EDGE-14: now_unix_sec <= 0 rejected and strict now < exp boundary enforced
        sub.assert_false(auth::validate_jwt_expiration(now_sec, true, 0, 0), "now_unix_sec == 0 rejected in exp check");
        sub.assert_false(auth::validate_jwt_not_before(now_sec - 10, true, 0, 0), "now_unix_sec == 0 rejected in nbf check");
        sub.assert_false(auth::validate_jwt_expiration(now_sec, true, 0, now_sec), "now == exp rejected per RFC 7519 §4.1.4");
        sub.assert_true(auth::validate_jwt_expiration(now_sec + 1, true, 0, now_sec), "now < exp accepted");

        // EDGE-11: RSA JWT verification rejects < 2048-bit modulus
        let weak_n: u8[128] = [0x80; 128];
        let rsa_e:  u8[3]   = [0x01, 0x00, 0x01];
        var sig_dummy: u8[128] = [0x11; 128];
        sub.assert_false(
            auth::verify_jwt_rsa_signature(auth::JwtAlg.RS256, "a.b", sig_dummy[..], weak_n[..], rsa_e[..]),
            "1024-bit RSA modulus rejected in JWT verification",
        );

        // AUTH-20: concat_kdf_sha256 validates key_bits & alg_id; jwe_seal_dir_a256gcm_random_iv round-trips
        let z32: u8[32] = [0x11; 32];
        let _, ok_kdf_bad_bits = auth::concat_kdf_sha256(z32, "A256GCM", "", "", 128);
        sub.assert_false(ok_kdf_bad_bits, "concat_kdf_sha256 rejects key_bits != 256");
        let _, ok_kdf_empty_alg = auth::concat_kdf_sha256(z32, "", "", "", 256);
        sub.assert_false(ok_kdf_empty_alg, "concat_kdf_sha256 rejects empty alg_id");
        let cek: u8[32] = [0x42; 32];
        var prot_b64: u8[..128] = [];
        core::base64url_encode("{\"alg\":\"dir\",\"enc\":\"A256GCM\"}", prot_b64);
        var jwe1: u8[..512] = [];
        var jwe2: u8[..512] = [];
        sub.assert_true(auth::jwe_seal_dir_a256gcm_random_iv(prot_b64[..], cek, "secret-msg", jwe1), "Random-IV JWE 1 sealed");
        sub.assert_true(auth::jwe_seal_dir_a256gcm_random_iv(prot_b64[..], cek, "secret-msg", jwe2), "Random-IV JWE 2 sealed");
        sub.assert_false(jwe1[..] == jwe2[..], "Random-IV JWE produces distinct ciphertexts");
        var jwe_pt: u8[..256] = [];
        sub.assert_true(auth::jwe_open_dir_a256gcm(jwe1[..], cek, jwe_pt), "Random-IV JWE decrypted");
        sub.assert_bytes_eq(jwe_pt[..], "secret-msg", "Decrypted JWE plaintext matches");
    };

    t.run("AUTH-12/13/18/19/21: DPoP JTI/method, PKCE empty method, Digest hardening, OAuth HTTPS") { sub =>
        // AUTH-12: short explicit entropy rejected in generate_dpop_jti
        var jti_out: u8[..64] = [];
        sub.assert_false(auth::generate_dpop_jti(jti_out, "too_short"), "Short explicit entropy rejected in generate_dpop_jti");
        sub.assert_true(auth::generate_dpop_jti(jti_out, "0123456789abcdef"), "16-byte explicit entropy accepted");

        // AUTH-13: create_pkce_pair rejects empty method
        let _, ok_empty_pkce = auth::create_pkce_pair("", "");
        sub.assert_false(ok_empty_pkce, "create_pkce_pair rejects empty method");

        // AUTH-18: DPoP method > 16 bytes rejected; try_format_json_string fails cleanly on small cap
        var dpop_clm_out: u8[..256] = [];
        sub.assert_false(
            auth::build_dpop_claims_json("OVERLY_LONG_HTTP_METHOD", "https://api.example.com/", "", "", 1714000000, "jti-1", dpop_clm_out),
            "DPoP method > 16 bytes rejected",
        );
        var tiny_json: u8[..4] = [];
        sub.assert_false(goose_core::try_format_json_string(tiny_json, "abcdef"), "try_format_json_string fails on cap overflow");
        sub.assert_eq(tiny_json.len, 0, "try_format_json_string rolls back buffer on overflow");

        // AUTH-19: Digest serialization rejects invalid algo/qop/nc/hex; stale sync blocks auth-int -> auth downgrade
        var out_hdr: u8[..512] = [];
        let good_sha256_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        sub.assert_false(
            auth::serialize_digest_auth("u", "r", "n", "/", "SHA-1", good_sha256_hex, "auth", "00000001", "cn", "", false, out_hdr),
            "Unsupported Digest algorithm rejected",
        );
        sub.assert_false(
            auth::serialize_digest_auth("u", "r", "n", "/", "SHA-256", "not-hex", "auth", "00000001", "cn", "", false, out_hdr),
            "Invalid Digest response_hex rejected",
        );
        sub.assert_false(
            auth::serialize_digest_auth("u", "r", "n", "/", "SHA-256", good_sha256_hex, "auth", "0001", "cn", "", false, out_hdr),
            "Non-8-hex nc rejected",
        );
        let stored_chal, ok_sc = auth::parse_digest_challenge("Digest realm=\"api\", nonce=\"n1\", algorithm=SHA-256, qop=\"auth-int\"");
        let down_chal, ok_dc = auth::parse_digest_challenge("Digest realm=\"api\", nonce=\"n2\", algorithm=SHA-256, qop=\"auth\", stale=true");
        sub.assert_true(ok_sc && ok_dc, "Stale challenges parsed");
        var stored_mut = stored_chal;
        var nc_val: u32 = 5;
        var dummy_creds = auth::DigestCredentials { .. };
        dummy_creds.username.try_set("alice");
        sub.assert_false(
            auth::sync_digest_stale_challenge(stored_mut, down_chal, dummy_creds, nc_val),
            "Stale challenge cannot downgrade auth-int to auth",
        );

        // AUTH-21: Device Authorization rejects plaintext http:// verification_uri
        let _, ok_http_dev = auth::parse_device_auth_response(
            "{\"device_code\":\"dc\",\"user_code\":\"uc\",\"verification_uri\":\"http://ex.com/dev\",\"expires_in\":600}",
        );
        sub.assert_false(ok_http_dev, "Plaintext http:// device verification_uri rejected");
    };
}

fn main() {
    var runner = lit::new_runner("Authentication, Cryptographic Tokens, and Invariants Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "1. RFC 7616 Official IETF Test Vector & MD5 Fallback", test_rfc7616_official_ietf_vector);
    lit::run_case(runner, "2. 401 Authenticator Replay Loop (Digest & Basic)", test_401_authenticator_loop);
    lit::run_case(runner, "3. RFC 7616 Userhash Options", test_rfc7616_userhash_options);
    lit::run_case(runner, "4. Symmetric HMAC JWS (HS256, HS384, HS512)", test_symmetric_hmac_jwt);
    lit::run_case(runner, "5. Asymmetric Ed25519 JWS (EdDSA / RFC 8037)", test_asymmetric_eddsa_jwt);
    lit::run_case(runner, "6. RFC 8725 BCP Security Defenses", test_jwt_security_defenses);
    lit::run_case(runner, "7. RFC 7517 JWKS Serialization, Parsing & Key Rotation", test_jwks_serialization_and_parsing);
    lit::run_case(runner, "8. Integrated JWT Verification against JWKS Key Set", test_jwt_verification_against_jwks);
    lit::run_case(runner, "9. RFC 7519 Claims Parsing, RFC 8725 Defenses & RFC 7638 JWK Thumbprints", test_jwt_rfc7519_claims_and_thumbprint);
    lit::run_case(runner, "10. RFC 7515 Crit Headers & RFC 8725 Explicit Typ Verification", test_jwt_crit_and_typ_validation);
    lit::run_case(runner, "11. OAuth 2.0 PKCE (RFC 7636)", test_pkce_rfc7636);
    lit::run_case(runner, "12. OAuth 2.0 DPoP (RFC 9449)", test_dpop_rfc9449);
    lit::run_case(runner, "13. TokenChallenge Wire Codec", test_token_challenge_roundtrip);
    lit::run_case(runner, "14. Token Binary Wire Codec", test_token_wire_roundtrip);
    lit::run_case(runner, "15. Privacy Pass Headers & Cache", test_privacypass_headers_and_cache);
    lit::run_case(runner, "16. SHA-512 (FIPS 180-4) Cryptographic Hash Vectors", test_sha512_fips);
    lit::run_case(runner, "17. Ed25519 (RFC 8032) Digital Signatures & Attacks", test_ed25519_rfc8032);
    lit::run_case(runner, "18. Curve25519 (RFC 7748) Test Vectors", test_x25519_rfc7748);
    lit::run_case(runner, "19. HPKE (RFC 9180) SetupBase, Seal & Open Vectors", test_hpke_rfc9180);
    lit::run_case(runner, "20. Digest Challenge Buffer Bounds & Syntax", test_digest_challenge_buffer_bounds);
    lit::run_case(runner, "21. Digest Authorization Serialization Defenses", test_digest_auth_serialization_security);
    lit::run_case(runner, "22. Invariant 13 JWT Header Capacity Rejection", test_jwt_header_capacity_rejection);
    lit::run_case(runner, "23. RFC 8555 ACME HTTP-01", test_acme_http01);
    lit::run_case(runner, "24. ES256 & RS256/PS256 JWT, JWKS, and DPoP Interop", test_es256_rsa_jwt_jwks_dpop);
    lit::run_case(runner, "25. F003 Signature-Input Label Enforcement", test_f003_signature_input_verification);
    lit::run_case(runner, "26. F014 SFV Unclosed Inner List & HTTP Signatures", test_f014_sfv_and_signatures);
    lit::run_case(runner, "27. RFC 9449 §4.3: DPoP Proof URI Substring Bypass", test_dpop_proof_uri_prefix_collision);
    lit::run_case(runner, "28. Digest challenge parameter overflow safety (auth/digest.goose)", test_digest_param_overflow_safety);
    lit::run_case(runner, "29. JWT oversized fields safety (auth/jwt.goose)", test_jwt_oversized_fields_no_abort);
    lit::run_case(runner, "30. Signatures, HSTS, Trace Context (http/*)", test_http_extensions_signatures_hsts_trace);
    lit::run_case(runner, "31. Auth DPoP, Digest & PrivacyPass (auth/*, security/*)", test_auth_dpop_digest_privacypass);
    lit::run_case(runner, "32. JWT Expiry Integer Overflow Defense", test_jwt_exp_overflow);
    lit::run_case(runner, "33. goose2rfc Auth Package Audit Regressions", test_goose2rfc_auth_audit_regressions);
    lit::run_case(runner, "34. Wave 5 Cryptographic Audit Regressions", test_wave5_auth_audit_regressions);

    let ok = lit::finish(runner);
    assert(ok);
}

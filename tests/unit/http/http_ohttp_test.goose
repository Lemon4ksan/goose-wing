// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Binary HTTP (RFC 9292) and Oblivious HTTP (RFC 9458) verification suite.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// --- Component: bhttp --------------------------------------------------------

// ----------------------------------------------------------------------------
// 1. RFC 9292 Section 3.1/3.3 Known-Length Request Round-Trip
// ----------------------------------------------------------------------------
fn test_bhttp_request_roundtrip(t: lit::T&) {
    t.run("RFC 9292 Section 3.1/3.4 Known-Length Request Encode and Decode") { sub =>
        var req = http::BhttpRequest { .. };
        req.method.clear();
        req.method.append("GET");
        let _ = req.authority.try_set("example.com");
        req.target.clear();
        req.target.append("/index.html");
        let ok_h = req.headers.append_header("accept", "*/*");
        sub.assert_true(ok_h, "header appended");
        req.body.clear();
        req.body.append("hi");
        req.body_len = 2;

        var out: u8[..8192] = [];
        let n = http::bhttp_encode_request(req, out);
        sub.assert_true(n > 0, "encode succeeds");
        sub.assert_eq(out[0], rfc::BHTTP_FRAME_KNOWN_LEN_REQUEST, "framing indicator is 0 (RFC 9292 Section 3.3)");

        var decoded = http::BhttpRequest { .. };
        let ok = http::bhttp_decode_request(out[..n], decoded);
        sub.assert_true(ok, "decode succeeds");
        sub.assert_bytes_eq(decoded.method[..], "GET", "method round-trips");
        sub.assert_bytes_eq(decoded.scheme[..], "https", "scheme round-trips");
        sub.assert_bytes_eq(decoded.target[..], "/index.html", "target round-trips");
        sub.assert_bytes_eq(decoded.headers.get_header("accept"), "*/*", "header round-trips");
        sub.assert_eq(decoded.body_len, 2, "body length round-trips");
        sub.assert_bytes_eq(decoded.body[..decoded.body_len], "hi", "body bytes round-trip");

        // Re-encode the decoded message: byte-identical to the first encoding.
        var out2: u8[..8192] = [];
        let n2 = http::bhttp_encode_request(decoded, out2);
        sub.assert_eq(n2, n, "re-encode length matches");
        sub.assert_bytes_eq(out2[..n2], out[..n], "re-encode is byte-identical");

        // Full URL target decomposes into RFC 9292 §3.4 (Scheme, Authority, Path) and round-trips.
        var url_req = http::BhttpRequest { .. };
        let _ = url_req.target.try_set("https://api.example.com:8443/v1/items?k=v");
        var url_out: u8[..8192] = [];
        let n_url = http::bhttp_encode_request(url_req, url_out);
        sub.assert_true(n_url > 0, "full URL request encodes");
        var url_dec = http::BhttpRequest { .. };
        sub.assert_true(http::bhttp_decode_request(url_out[..n_url], url_dec), "full URL request decodes");
        sub.assert_bytes_eq(url_dec.scheme[..], "https", "decomposed scheme matches");
        sub.assert_bytes_eq(url_dec.authority[..], "api.example.com:8443", "decomposed authority matches");
        sub.assert_bytes_eq(url_dec.target[..], "/v1/items?k=v", "decomposed path+query matches");
    };
}

// ----------------------------------------------------------------------------
// 2. RFC 9292 Known-Length Response Round-Trip
// ----------------------------------------------------------------------------
fn test_bhttp_response_roundtrip(t: lit::T&) {
    t.run("RFC 9292 Section 3.1/3.5 Known-Length Response Encode and Decode") { sub =>
        var res = http::BhttpResponse { .. };
        let ok_h = res.headers.append_header("content-type", "text/plain");
        sub.assert_true(ok_h, "header appended");
        res.body.clear();
        res.body.append("ok");
        res.body_len = 2;

        var out: u8[..8192] = [];
        let n = http::bhttp_encode_response(res, out);
        sub.assert_true(n > 0, "encode succeeds");
        sub.assert_eq(out[0], rfc::BHTTP_FRAME_KNOWN_LEN_RESPONSE, "framing indicator is 1 (RFC 9292 Section 3.3)");

        var decoded = http::BhttpResponse { .. };
        let ok = http::bhttp_decode_response(out[..n], decoded);
        sub.assert_true(ok, "decode succeeds");
        sub.assert_eq(decoded.status, 200, "status round-trips");
        sub.assert_bytes_eq(decoded.headers.get_header("content-type"), "text/plain", "header round-trips");
        sub.assert_eq(decoded.body_len, 2, "body length round-trips");
        sub.assert_bytes_eq(decoded.body[..decoded.body_len], "ok", "body bytes round-trip");
    };
}

// ----------------------------------------------------------------------------
// 3. RFC 9292 Section 3.3/4 Invalid Framing Indicator Rejection
// ----------------------------------------------------------------------------
fn test_bhttp_invalid_framing(t: lit::T&) {
    t.run("RFC 9292 Section 3.3/4 Invalid Framing Indicator Rejection") { sub =>
        // 0x04 is outside the four permitted values (0..3) -> invalid per Section 4.
        let bad04: u8[2] = [0x04, 0x03];
        var req_out = http::BhttpRequest { .. };
        sub.assert_false(http::bhttp_decode_request(bad04[..], req_out), "framing 0x04 rejected for requests");
        var res_out = http::BhttpResponse { .. };
        sub.assert_false(http::bhttp_decode_response(bad04[..], res_out), "framing 0x04 rejected for responses");

        // Indeterminate-length framing (2/3) is out of scope: decoder accepts only 0/1.
        let bad02: u8[1] = [0x02];
        sub.assert_false(
            http::bhttp_decode_request(bad02[..], req_out),
            "framing 0x02 rejected (indeterminate out of scope)",
        );
        let bad03: u8[1] = [0x03];
        sub.assert_false(
            http::bhttp_decode_response(bad03[..], res_out),
            "framing 0x03 rejected (indeterminate out of scope)",
        );
    };
}

// --- Component: ohttp key configs --------------------------------------------

fn ohttp_test_key_config_bytes() -> u8[45] {
    return [
        0x01, 0x00, 0x20,
        0x31, 0xe1, 0xf0, 0x5a, 0x74, 0x01, 0x02, 0x11, 0x52, 0x20, 0xe9, 0xaf, 0x91,
        0x8f, 0x73, 0x86, 0x74, 0xae, 0xc9, 0x5f, 0x54, 0xdb, 0x6e, 0x04, 0xeb, 0x70,
        0x5a, 0xae, 0x8e, 0x79, 0x81, 0x55,
        0x00, 0x08,
        0x00, 0x01, 0x00, 0x01,
        0x00, 0x01, 0x00, 0x03,
    ];
}

// ----------------------------------------------------------------------------
// 4. RFC 9458 Section 3.1/3.2 Key Config Parsing and Collection Discard
// ----------------------------------------------------------------------------
fn test_ohttp_key_config(t: lit::T&) {
    t.run("RFC 9458 Section 3.1 Single Key Configuration Layout") { sub =>
        let cfg_bytes = ohttp_test_key_config_bytes();
        var cfg = http::OhttpKeyConfig { .. };
        let ok = http::parse_ohttp_key_config(cfg_bytes[..], cfg);
        sub.assert_true(ok, "Appendix A key configuration parses");
        sub.assert_eq(cfg.key_id, 0x01, "key identifier is 1");
        sub.assert_eq(cfg.kem_id, rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256, "KEM ID is X25519 (0x0020)");
        sub.assert_eq(cfg.kdf_id, rfc::HPKE_KDF_HKDF_SHA256, "first pair KDF ID is HKDF-SHA256 (0x0001)");
        sub.assert_eq(cfg.aead_id, rfc::HPKE_AEAD_AES_128_GCM, "first pair AEAD ID is AES-128-GCM (0x0001)");
        sub.assert_eq(cfg.public_key_len, 32, "public key is Npk = 32 bytes");
        let pk_expect: u8[32] = [
            0x31, 0xe1, 0xf0, 0x5a, 0x74, 0x01, 0x02, 0x11, 0x52, 0x20, 0xe9, 0xaf, 0x91,
            0x8f, 0x73, 0x86, 0x74, 0xae, 0xc9, 0x5f, 0x54, 0xdb, 0x6e, 0x04, 0xeb, 0x70,
            0x5a, 0xae, 0x8e, 0x79, 0x81, 0x55,
        ];
        for i in 32 {
            sub.assert_eq(cfg.public_key[i], pk_expect[i], "public key bytes match");
        }

        // RFC 9458 §3.1 / §4.3: Unsupported first AEAD (AES-256-GCM = 0x0002) is skipped
        // in favor of the second supported pair (ChaCha20-Poly1305 = 0x0003).
        var fallback_bytes = cfg_bytes;
        fallback_bytes[39] = 0x00;
        fallback_bytes[40] = 0x02;
        var fallback_cfg = http::OhttpKeyConfig { .. };
        sub.assert_true(
            http::parse_ohttp_key_config(fallback_bytes[..], fallback_cfg),
            "second supported AEAD pair selected when first pair is unsupported",
        );
        sub.assert_eq(
            fallback_cfg.aead_id,
            rfc::HPKE_AEAD_CHACHA20_POLY1305,
            "fallback AEAD is ChaCha20-Poly1305 (0x0003)",
        );

        // Config where ALL symmetric pairs are unsupported MUST be rejected.
        var bad = fallback_bytes;
        bad[43] = 0x00;
        bad[44] = 0x02;
        var bad_cfg = http::OhttpKeyConfig { .. };
        sub.assert_false(http::parse_ohttp_key_config(bad[..], bad_cfg), "all-unsupported AEAD config rejected");
    };

    t.run("RFC 9458 Section 3.2 Collection Parse and All-or-Nothing Discard") { sub =>
        let cfg_bytes = ohttp_test_key_config_bytes();

        // Valid two-config collection: u16be length prefix per element, concatenated.
        var good: u8[..128] = [];
        good.push(0x00);
        good.push(45);
        good.append(cfg_bytes[..]);
        var cfg2 = cfg_bytes;
        cfg2[0] = 0x07;
        good.push(0x00);
        good.push(45);
        good.append(cfg2[..]);

        var out:       http::OhttpKeyConfig[..4] = [http::OhttpKeyConfig { .. }; 4];
        var out_count: i32                       = 0;
        let ok = http::parse_ohttp_key_configs(good[..], out, out_count);
        sub.assert_true(ok, "valid two-config collection parses");
        sub.assert_eq(out_count, 2, "two configurations recovered");
        sub.assert_eq(out[0].key_id, 0x01, "first key id is 1");
        sub.assert_eq(out[1].key_id, 0x07, "second key id is 7");

        // Second element's length prefix lies (claims 100 bytes, only 45 present):
        // Clients MUST discard incorrectly encoded collections (RFC 9458 Section 3.2).
        var lying: u8[..128] = [];
        lying.push(0x00);
        lying.push(45);
        lying.append(cfg_bytes[..]);
        lying.push(0x00);
        lying.push(100);
        lying.append(cfg_bytes[..]);
        var out2:       http::OhttpKeyConfig[..4] = [http::OhttpKeyConfig { .. }; 4];
        var out_count2: i32                       = 99;
        let ok2 = http::parse_ohttp_key_configs(lying[..], out2, out_count2);
        sub.assert_false(ok2, "lying length prefix discards whole collection");
        sub.assert_eq(out_count2, 0, "out_count is 0 after discard");

        // Malformed element content (element shorter than a valid config) also discards the collection.
        var truncated: u8[..128] = [];
        truncated.push(0x00);
        truncated.push(10);
        truncated.push(0x01);
        truncated.push(0x00);
        truncated.push(0x20);
        truncated.append(cfg_bytes[3..10]);
        var out3:       http::OhttpKeyConfig[..4] = [http::OhttpKeyConfig { .. }; 4];
        var out_count3: i32                       = 99;
        let ok3 = http::parse_ohttp_key_configs(truncated[..], out3, out_count3);
        sub.assert_false(ok3, "truncated element discards whole collection");
        sub.assert_eq(out_count3, 0, "out_count is 0 after truncated discard");
    };
}

// --- Component: ohttp request/response ---------------------------------------

fn ohttp_test_keypair() -> u8[32] {
    return [
        0x3c, 0x16, 0x89, 0x75, 0x67, 0x4b, 0x2f, 0xa8, 0xe4, 0x65, 0x97, 0x0b, 0x79,
        0xc8, 0xdc, 0xf0, 0x9f, 0x1c, 0x74, 0x16, 0x26, 0x48, 0x0b, 0xd4, 0xc6, 0x16,
        0x2f, 0xc5, 0xb6, 0xa9, 0x8e, 0x1a,
    ];
}

fn ohttp_test_ephemeral_sk() -> u8[32] {
    return [
        0xbc, 0x51, 0xd5, 0xe9, 0x30, 0xbd, 0xa2, 0x65, 0x89, 0x89, 0x0a, 0xc7, 0x03,
        0x2f, 0x70, 0xad, 0x12, 0xe4, 0xec, 0xb3, 0x7a, 0xbb, 0x1b, 0x65, 0xb1, 0x25,
        0x6c, 0x9c, 0x48, 0x99, 0x9c, 0x73,
    ];
}

// ----------------------------------------------------------------------------
// 5. RFC 9458 Section 4.1/4.3 Request Seal/Open Round-Trip and Tamper
// ----------------------------------------------------------------------------
fn test_ohttp_request_roundtrip(t: lit::T&) {
    t.run("RFC 9458 Section 4.1/4.3 Request Seal and Open Round-Trip") { sub =>
        let skR = ohttp_test_keypair();
        let pkR = core::x25519_base_scalarmult(skR);

        var cfg = http::OhttpKeyConfig { .. };
        cfg.key_id = 1;
        cfg.public_key.append(pkR[..]);
        cfg.public_key_len = 32;

        var inner = http::BhttpRequest { .. };
        let _ = inner.authority.try_set("example.com");
        inner.target.clear();
        inner.target.append("/ohttp");
        var inner_buf: u8[..8192] = [];
        let inner_len = http::bhttp_encode_request(inner, inner_buf);
        sub.assert_true(inner_len > 0, "inner bhttp request encodes");

        let eph = ohttp_test_ephemeral_sk();
        var session = http::OhttpSession { .. };
        var sealed:     u8[..8192] = [];
        var sealed_len: i32        = 0;
        let ok_seal = http::ohttp_seal_request(cfg, eph, inner_buf[..inner_len], sealed, sealed_len, session);
        sub.assert_true(ok_seal, "ohttp_seal_request succeeds");
        sub.assert_true(sealed_len > 39, "sealed output has hdr + enc + ct");

        // 7-byte hdr: key_id, kem_id, kdf_id, aead_id in network order (RFC 9458 Section 4.1).
        sub.assert_eq(sealed[0], 0x01, "hdr key_id is 1");
        sub.assert_eq(sealed[1], 0x00, "hdr kem_id high byte");
        sub.assert_eq(sealed[2], 0x20, "hdr kem_id low byte (0x0020)");
        sub.assert_eq(sealed[3], 0x00, "hdr kdf_id high byte");
        sub.assert_eq(sealed[4], 0x01, "hdr kdf_id low byte (0x0001)");
        sub.assert_eq(sealed[5], 0x00, "hdr aead_id high byte");
        sub.assert_eq(sealed[6], 0x01, "hdr aead_id low byte (0x0001)");
        sub.assert_eq(session.enc_len, 32, "session retains 32-byte enc");

        var gw_session = http::OhttpSession { .. };
        var opened:     u8[..8192] = [];
        var opened_len: i32        = 0;
        let ok_open = http::ohttp_open_request(skR, sealed[..sealed_len], opened, opened_len, gw_session);
        sub.assert_true(ok_open, "ohttp_open_request succeeds");
        sub.assert_eq(opened_len, inner_len, "opened plaintext length matches");
        sub.assert_bytes_eq(opened[..opened_len], inner_buf[..inner_len], "opened plaintext equals original bhttp");
        sub.assert_eq(gw_session.enc_len, 32, "gateway session retains enc for response salt");

        // Tamper one ciphertext byte (first ct byte is at offset 7 + 32 = 39).
        var tampered: u8[..8192] = [];
        tampered.append(sealed[..sealed_len]);
        tampered[39] = tampered[39] ^ 0x01;
        var opened2:     u8[..8192] = [];
        var opened_len2: i32        = 0;
        var gw_session2 = http::OhttpSession { .. };
        let ok_tamper = http::ohttp_open_request(skR, tampered[..sealed_len], opened2, opened_len2, gw_session2);
        sub.assert_false(ok_tamper, "tampered ciphertext fails to open");
    };
}

// ----------------------------------------------------------------------------
// 6. RFC 9458 Section 4.4 Response Seal/Open Round-Trip and Tamper
// ----------------------------------------------------------------------------
fn test_ohttp_response_roundtrip(t: lit::T&) {
    t.run("RFC 9458 Section 4.4 Response Seal and Open Round-Trip") { sub =>
        let skR = ohttp_test_keypair();
        let pkR = core::x25519_base_scalarmult(skR);

        var cfg = http::OhttpKeyConfig { .. };
        cfg.key_id = 1;
        cfg.public_key.append(pkR[..]);
        cfg.public_key_len = 32;

        var inner = http::BhttpRequest { .. };
        let _ = inner.authority.try_set("example.com");
        inner.target.append("/");
        var inner_buf: u8[..8192] = [];
        let inner_len = http::bhttp_encode_request(inner, inner_buf);

        let eph = ohttp_test_ephemeral_sk();
        var client_session = http::OhttpSession { .. };
        var sealed:     u8[..8192] = [];
        var sealed_len: i32        = 0;
        sub.assert_true(
            http::ohttp_seal_request(cfg, eph, inner_buf[..inner_len], sealed, sealed_len, client_session),
            "request sealed",
        );

        var gw_session = http::OhttpSession { .. };
        var opened:     u8[..8192] = [];
        var opened_len: i32        = 0;
        sub.assert_true(
            http::ohttp_open_request(skR, sealed[..sealed_len], opened, opened_len, gw_session),
            "request opened by gateway",
        );

        // Gateway seals a response with a caller-supplied 16-byte response_nonce.
        var resp = http::BhttpResponse { .. };
        resp.body.clear();
        resp.body.append("ok");
        resp.body_len = 2;
        var resp_buf: u8[..8192] = [];
        let resp_len = http::bhttp_encode_response(resp, resp_buf);
        sub.assert_true(resp_len > 0, "response bhttp encodes");

        let response_nonce: u8[16] = [
            0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
            0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        ];
        var enc_res:     u8[..8192] = [];
        var enc_res_len: i32        = 0;
        let ok_seal_res = http::ohttp_seal_response(
            gw_session, response_nonce[..], resp_buf[..resp_len], enc_res, enc_res_len,
        );
        sub.assert_true(ok_seal_res, "ohttp_seal_response succeeds");
        sub.assert_eq(enc_res_len, 16 + resp_len + 16, "enc_response = nonce || ct (with 16B tag)");
        sub.assert_bytes_eq(enc_res[..16], response_nonce[..], "enc_response starts with response_nonce");

        var client_out:     u8[..8192] = [];
        var client_out_len: i32        = 0;
        let ok_open_res = http::ohttp_open_response(client_session, enc_res[..enc_res_len], client_out, client_out_len);
        sub.assert_true(ok_open_res, "ohttp_open_response succeeds");
        sub.assert_eq(client_out_len, resp_len, "response length matches");
        sub.assert_bytes_eq(client_out[..client_out_len], resp_buf[..resp_len], "response bhttp round-trips");

        // Tamper one byte of the AEAD-protected response (past the 16-byte nonce).
        var tampered: u8[..8192] = [];
        tampered.append(enc_res[..enc_res_len]);
        tampered[16] = tampered[16] ^ 0x01;
        var client_out2:     u8[..8192] = [];
        var client_out_len2: i32        = 0;
        sub.assert_false(
            http::ohttp_open_response(client_session, tampered[..enc_res_len], client_out2, client_out_len2),
            "tampered enc_response fails to open",
        );
    };
}

// ----------------------------------------------------------------------------
// 7. RFC 9180 Section 5.3 Secret Export Determinism
// ----------------------------------------------------------------------------
fn test_hpke_export(t: lit::T&) {
    t.run("RFC 9180 Section 5.3 Secret Export Determinism") { sub =>
        let skR = ohttp_test_keypair();
        let pkR = core::x25519_base_scalarmult(skR);
        let eph = ohttp_test_ephemeral_sk();
        let info: const u8[:] = "message/bhttp request";

        var enc: u8[32] = [0; 32];
        var ctx = core::HpkeContext { .. };
        let ok = core::hpke_setup_base_s(
            pkR,
            info,
            rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256,
            rfc::HPKE_KDF_HKDF_SHA256,
            rfc::HPKE_AEAD_AES_128_GCM,
            eph,
            enc,
            ctx,
        );
        sub.assert_true(ok, "hpke_setup_base_s succeeds");

        var out1: u8[16] = [0; 16];
        var out2: u8[16] = [0; 16];
        var out3: u8[16] = [0; 16];
        sub.assert_true(core::hpke_export(ctx, "message/bhttp response", out1[..]), "export with response context");
        sub.assert_true(core::hpke_export(ctx, "message/bhttp response", out2[..]), "export repeated");
        sub.assert_true(core::hpke_export(ctx, "message/bhttp request", out3[..]), "export with different context");
        for i in 16 {
            sub.assert_eq(out1[i], out2[i], "export is deterministic for fixed inputs");
        }
        var differs = false;
        for i in 16 {
            if out1[i] != out3[i] {
                differs = true;
            }
        }
        sub.assert_true(differs, "export differs when exporter_context differs");
    };
}

// --- Component: RFC 9458 Appendix A ------------------------------------------

// ----------------------------------------------------------------------------
// 8. RFC 9458 Appendix A Complete Request/Response Example
// ----------------------------------------------------------------------------
fn test_ohttp_rfc9458_appendix_a(t: lit::T&) {
    t.run("RFC 9458 Appendix A Complete Request and Response Example (byte-for-byte)") { sub =>
        // Appendix A vectors; the corpus contains a complete example, so the
        // seal outputs are verified byte-for-byte per AGENTS.md vector policy.
        let skR = ohttp_test_keypair();
        let pkR = core::x25519_base_scalarmult(skR);
        let pk_expect: u8[32] = [
            0x31, 0xe1, 0xf0, 0x5a, 0x74, 0x01, 0x02, 0x11, 0x52, 0x20, 0xe9, 0xaf, 0x91,
            0x8f, 0x73, 0x86, 0x74, 0xae, 0xc9, 0x5f, 0x54, 0xdb, 0x6e, 0x04, 0xeb, 0x70,
            0x5a, 0xae, 0x8e, 0x79, 0x81, 0x55,
        ];
        for i in 32 {
            sub.assert_eq(pkR[i], pk_expect[i], "derived public key matches Appendix A");
        }

        var cfg = http::OhttpKeyConfig { .. };
        let cfg_bytes = ohttp_test_key_config_bytes();
        sub.assert_true(http::parse_ohttp_key_config(cfg_bytes[..], cfg), "Appendix A config parses");

        // Binary HTTP request from Appendix A: GET https://example.com/ (truncated after control data).
        let bhttp_req: u8[25] = [
            0x00, 0x03, 0x47, 0x45, 0x54, 0x05, 0x68, 0x74, 0x74, 0x70, 0x73, 0x0b,
            0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x01, 0x2f,
        ];
        var decoded_req = http::BhttpRequest { .. };
        sub.assert_true(http::bhttp_decode_request(bhttp_req[..], decoded_req), "Appendix A bhttp request decodes");
        sub.assert_bytes_eq(decoded_req.method[..], "GET", "method is GET");
        sub.assert_bytes_eq(decoded_req.scheme[..], "https", "scheme is https");
        sub.assert_bytes_eq(decoded_req.authority[..], "example.com", "authority is example.com");
        sub.assert_bytes_eq(decoded_req.target[..], "/", "path is /");

        // Encapsulated Request (80 bytes): hdr || enc || ct.
        let eph = ohttp_test_ephemeral_sk();
        let enc_request: u8[80] = [
            0x01, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01,
            0x4b, 0x28, 0xf8, 0x81, 0x33, 0x3e, 0x7c, 0x16, 0x4f, 0xfc, 0x49, 0x9a, 0xd9,
            0x79, 0x6f, 0x87, 0x7f, 0x4e, 0x10, 0x51, 0xee, 0x6d, 0x31, 0xba, 0xd1, 0x9d,
            0xec, 0x96, 0xc2, 0x08, 0xb4, 0x72,
            0x63, 0x74, 0xe4, 0x69, 0x13, 0x59, 0x06, 0x99, 0x2e, 0x12, 0x68, 0xc5, 0x94,
            0xd2, 0xa1, 0x0c, 0x69, 0x5d, 0x85, 0x8c, 0x40, 0xa0, 0x26, 0xe7, 0x96, 0x5e,
            0x7d, 0x86, 0xb8, 0x3d, 0xd4, 0x40, 0xb2, 0xc0, 0x18, 0x52, 0x04, 0xb4, 0xd6,
            0x35, 0x25,
        ];
        var sealed:     u8[..8192] = [];
        var sealed_len: i32        = 0;
        var client_session = http::OhttpSession { .. };
        let ok_seal = http::ohttp_seal_request(cfg, eph, bhttp_req[..], sealed, sealed_len, client_session);
        sub.assert_true(ok_seal, "Appendix A request seals");
        sub.assert_eq(sealed_len, 80, "enc_request is 80 bytes");
        for i in 80 {
            sub.assert_eq(sealed[i], enc_request[i], "enc_request matches Appendix A byte-for-byte");
        }

        var opened:     u8[..8192] = [];
        var opened_len: i32        = 0;
        var gw_session = http::OhttpSession { .. };
        sub.assert_true(
            http::ohttp_open_request(skR, enc_request[..], opened, opened_len, gw_session),
            "Appendix A request opens at gateway",
        );
        sub.assert_bytes_eq(opened[..opened_len], bhttp_req[..], "opened request equals Appendix A bhttp");

        // Exported secret from the gateway's receiver context (RFC 9458 Section 4.4 step 1).
        var secret: u8[16] = [0; 16];
        sub.assert_true(core::hpke_export(gw_session.ctx, "message/bhttp response", secret[..]), "export succeeds");
        let secret_expect: u8[16] = [
            0x62, 0xd8, 0x7a, 0x6b, 0xa5, 0x69, 0xee, 0x81, 0x01, 0x4c, 0x26, 0x41,
            0xf5, 0x2b, 0xea, 0x36,
        ];
        for i in 16 {
            sub.assert_eq(secret[i], secret_expect[i], "exported secret matches Appendix A");
        }

        // Plaintext response: known-length 200, truncated after control data.
        let resp_plain: u8[3] = [0x01, 0x40, 0xc8];
        let response_nonce: u8[16] = [
            0xc7, 0x89, 0xe7, 0x15, 0x1f, 0xcb, 0xa4, 0x61, 0x58, 0xca, 0x84, 0xb0,
            0x44, 0x64, 0x91, 0x0d,
        ];
        let enc_response: u8[35] = [
            0xc7, 0x89, 0xe7, 0x15, 0x1f, 0xcb, 0xa4, 0x61, 0x58, 0xca, 0x84, 0xb0,
            0x44, 0x64, 0x91, 0x0d,
            0x86, 0xf9, 0x01, 0x3e, 0x40, 0x4f, 0xee, 0xa0, 0x14, 0xe7, 0xbe, 0x4a,
            0x44, 0x1f, 0x23, 0x4f, 0x85, 0x7f, 0xbd,
        ];
        var sealed_res:     u8[..8192] = [];
        var sealed_res_len: i32        = 0;
        let ok_seal_res = http::ohttp_seal_response(
            gw_session, response_nonce[..], resp_plain[..], sealed_res, sealed_res_len,
        );
        sub.assert_true(ok_seal_res, "Appendix A response seals");
        sub.assert_eq(sealed_res_len, 35, "enc_response is 35 bytes");
        for i in 35 {
            sub.assert_eq(sealed_res[i], enc_response[i], "enc_response matches Appendix A byte-for-byte");
        }

        var client_out:     u8[..8192] = [];
        var client_out_len: i32        = 0;
        sub.assert_true(
            http::ohttp_open_response(client_session, enc_response[..], client_out, client_out_len),
            "client opens Appendix A enc_response",
        );
        sub.assert_bytes_eq(client_out[..client_out_len], resp_plain[..], "client recovers Appendix A response");
    };
}

// ----------------------------------------------------------------------------
// 9. F004 OHTTP Key Configs Safety & Discard
// ----------------------------------------------------------------------------
fn test_f004_ohttp_key_configs_discard_and_out(t: lit::T&) {
    t.run("parse_ohttp_key_configs populates empty bounded vector without panic") { sub =>
        var cfg_bytes = ohttp_test_key_config_bytes();

        var wire: u8[..128] = [];
        wire.push(0x00);
        wire.push(45);
        wire.append(cfg_bytes[..]);

        var out:       http::OhttpKeyConfig[..4] = [];
        var out_count: i32                       = 0;
        let ok = http::parse_ohttp_key_configs(wire[..], out, out_count);
        sub.assert_true(ok, "parse_ohttp_key_configs succeeds with empty vector out");
        sub.assert_eq(out_count, 1, "out_count is 1");
        sub.assert_eq(out.len, 1, "out bounded array length updated to 1");
    };

    t.run("parse_ohttp_key_configs clears out on partial failure") { sub =>
        var cfg_bytes = ohttp_test_key_config_bytes();

        // 1st config valid, 2nd config truncated
        var wire: u8[..128] = [];
        wire.push(0x00);
        wire.push(45);
        wire.append(cfg_bytes[..]);
        wire.push(0x00);
        wire.push(10);
        wire.append(cfg_bytes[..10]);

        var out:       http::OhttpKeyConfig[..4] = [];
        var out_count: i32                       = 0;
        let ok = http::parse_ohttp_key_configs(wire[..], out, out_count);
        sub.assert_false(ok, "parse_ohttp_key_configs fails on corrupt 2nd config");
        sub.assert_eq(out_count, 0, "out_count reset to 0");
        sub.assert_eq(out.len, 0, "out array cleared to 0 elements (all-or-nothing discard)");
    };
}

// ----------------------------------------------------------------------------
// F012: Binary HTTP (RFC 9292) Varint Bounds, Trailer Validation & Cursor Hygiene
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 10. F012 Binary HTTP (RFC 9292) Varint & Trailer Safety
// ----------------------------------------------------------------------------
fn test_f012_bhttp_bounds_and_validation(t: lit::T&) {
    t.run("bhttp_decode_request rejects 8-byte max varint section length without signed overflow") { sub =>
        // Framing 0x00, GET, "https", empty authority, "/", then 8-byte varint 0xFFFFFFFFFFFFFFFF (len = 0x3FFFFFFFFFFFFFFF)
        let raw: u8[22] = [
            0x00,
            0x03, 'G', 'E', 'T',
            0x05, 'h', 't', 't', 'p', 's',
            0x00,
            0x01, '/',
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        var req = http::BhttpRequest { .. };
        let ok = http::bhttp_decode_request(raw[..], req);
        sub.assert_false(ok, "Max 62-bit varint section length MUST return false without signed i64 overflow");
        sub.assert_eq(req.method.len, 0, "out request MUST be reset on failure");

        // Non-CONNECT request with empty scheme MUST be rejected per RFC 9292 §3.4 / RFC 9113 §8.3.1.
        let empty_scheme: u8[9] = [0x00, 0x03, 'G', 'E', 'T', 0x00, 0x00, 0x01, '/'];
        sub.assert_false(http::bhttp_decode_request(empty_scheme[..], req), "Empty scheme on GET rejected");
    };

    t.run("bhttp_decode_trailer_line rejects control characters in trailer value") { sub =>
        let sec: u8[9] = [0x04, 'x', '-', 'o', 'k', 0x03, 'a', 0x00, 'b'];
        var idx: i64 = 0;
        let ok = http::bhttp_decode_trailer_line(sec[..], idx);
        sub.assert_false(ok, "Trailer value containing NUL byte MUST be rejected");
        sub.assert_eq(idx, 0, "idx MUST remain unchanged on failure");
    };

    t.run("bhttp_read_len_bytes leaves idx unchanged when length exceeds remaining bytes") { sub =>
        let raw: u8[3] = [0x0A, 'a', 'b'];
        var idx: i64 = 0;
        let slice, ok = http::bhttp_read_len_bytes(raw[..], idx);
        sub.assert_false(ok, "Length 10 on 3-byte buffer fails");
        sub.assert_eq(idx, 0, "idx MUST remain 0 on failure");
    };
}

// ----------------------------------------------------------------------------
// F024-F028: HSTS, Alt-Svc, Early Hints, Incremental, BHTTP, Dict & Digest
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 11. F024-F028 HSTS, Alt-Svc, Early Hints, BHTTP, Dict & Digest
// ----------------------------------------------------------------------------
fn test_f024_f028_hsts_altsvc_bhttp_dict_digest(t: lit::T&) {
    t.run("F024: HSTS quoted semicolon extension, uppercase HTTP:// upgrade, and CRLF cache line") { sub =>
        let dir, ok = http::parse_hsts_header("ext=\"x; includeSubDomains\"; max-age=31536000");
        sub.assert_true(ok, "Quoted semicolon in HSTS extension directive must parse");
        sub.assert_false(dir.include_subdomains, "Quoted '; includeSubDomains' inside ext MUST NOT set include_subdomains");

        var cache = http::HstsCache { .. };
        sub.assert_true(http::load_hsts_cache(cache, "example.com\t9999999999\t1\t1\r\n", 1000) == 1, "Load CRLF HSTS line");
        sub.assert_true(cache.entries[0].is_preload, "CRLF line must preserve is_preload == true");

        var up_url: u8[..128] = [];
        let upgraded = http::hsts_upgrade_url(cache, "HTTP://example.com/login", 1000, up_url);
        sub.assert_true(upgraded, "Uppercase HTTP:// scheme MUST be upgraded by HSTS per RFC 6797 §8.3");
        sub.assert_bytes_eq(up_url[..], "https://example.com/login", "Upgraded URL normalized to https://");
    };

    t.run("F025: Alt-Svc quoted ';', Link first-rel & escaped quote comma, Incremental trailing/multi-line") { sub =>
        var cache = http::AltSvcCache { .. };
        http::update(cache, "example.com:443", "h3=\":443\"; ext=\"a;ma=0\"; ma=3600", 1000);
        var ep = http::AltSvcEndpoint { .. };
        sub.assert_true(http::lookup_h3(cache, "example.com:443", 1500, ep), "Quoted ';ma=0' inside ext must not zero ma=3600");

        var links: http::EarlyHintLink[..8] = [];
        sub.assert_true(http::parse_link_header("</a.js>; rel=preload; rel=nofollow", links), "Parse Link with duplicate rel");
        sub.assert_bytes_eq(links[0].rel[..], "preload", "First rel parameter MUST win per RFC 8288 §3.3");

        let inc_val, inc_ok = http::parse_incremental_header("?1 ?0");
        sub.assert_false(inc_ok, "Incremental header with trailing '?0' MUST be rejected");
    };

    t.run("F026: BHTTP lowercase field names, Known-Length 1xx informational response, and method reset") { sub =>
        let raw_1xx: u8[9] = [
            0x01,       // Known-Length Response
            0x40, 0x67, // 103 Early Hints (2-byte varint = 103)
            0x00,       // empty 1xx field section
            0x40, 0xC8, // 200 OK
            0x00,       // empty final field section
            0x00,       // empty body
            0x00,       // empty trailer section
        ];
        var resp = http::BhttpResponse { .. };
        sub.assert_true(http::bhttp_decode_response(raw_1xx[..], resp), "Known-length BHTTP response with 103 before 200 MUST succeed per RFC 9292 §3.5.1");
        sub.assert_eq(resp.status, 200, "Final status code is 200");

        let bad_req: u8[7] = [0x00, 0x03, 'G', 'E', 'T', 0x05, 'h'];
        var req = http::BhttpRequest { .. };
        sub.assert_false(http::bhttp_decode_request(bad_req[..], req), "Truncated scheme fails");
        sub.assert_eq(req.method.len, 0, "req.method MUST be cleared on partial failure");
    };

    t.run("F027-F028: Compression dict empty-id collision & longest match, Digest multi-line verification") { sub =>
        var dcache = http::DictionaryCache { .. };
        sub.assert_true(http::dictionary_cache_insert(dcache, "https://ex.com", "/a/*", "", "dict-short", 3600, 100), "Insert short dict");
        sub.assert_true(http::dictionary_cache_insert(dcache, "https://ex.com", "/a/b/*", "", "dict-long", 3600, 101), "Insert long dict without id");
        sub.assert_eq(dcache.entries.len, 2, "Second nameless dictionary with distinct match_pattern MUST NOT overwrite first");

        let matched_hash, ok_dict = http::dictionary_lookup_for_request(dcache, "https://ex.com", "/a/b/app.js", 110);
        sub.assert_true(ok_dict, "Lookup dict");
        sub.assert_bytes_eq(matched_hash[..], dcache.entries[1].sha256_base64[..], "Longest match_pattern MUST take precedence per RFC 9842 §2.2.3");

        let p_bad, ok_bad = http::parse_use_as_dictionary_header("match=\"/a/*\", type=unknown");
        sub.assert_false(ok_bad, "Unknown dictionary type MUST be rejected per RFC 9842 §2.1.4");

        var req = http::new_request("POST", "https://ex.com/upload");
        req.body.append("hello");
        var valid_dig: u8[..128] = [];
        sub.assert_true(http::format_digest_field_value("sha-256", "hello", valid_dig), "Format valid digest");
        http::append_header(req.headers, "Content-Digest", valid_dig[..]);
        http::append_header(req.headers, "Content-Digest", "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:");
        sub.assert_false(http::verify_request_content_digest(req), "Bad sha-256 on second Content-Digest header line MUST fail verification");
    };
}

// ----------------------------------------------------------------------------
// F032-F037: OHTTP, NVS, MIME, Problem, Multipart, SFV, Signatures & Status
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 12. F032-F037 OHTTP, NVS, MIME, Problem, SFV, Signatures & Status
// ----------------------------------------------------------------------------
fn test_f032_f037_ohttp_nvs_mime_problem_sfv_signatures(t: lit::T&) {
    t.run("F032-F034: NVS oversized ignored param & params=?1, MIME interior quote & duplicate param") { sub =>
        let nvs1, ok_nvs1 = http::parse_no_vary_search("params=?1");
        sub.assert_true(ok_nvs1 && nvs1.ignore_all_params, "No-Vary-Search params=?1 MUST be accepted as boolean true");

        let _, ok_nvs_bad = http::parse_no_vary_search("except=(\"id\")");
        sub.assert_false(ok_nvs_bad, "No-Vary-Search except without params MUST be rejected");

        var big_q: u8[..400] = [];
        big_q.append("utm_source=");
        for i in 300 { big_q.push('x'); }
        big_q.append("&id=42");
        var norm_q: u8[..128] = [];
        http::normalize_query_for_cache(big_q[..], nvs1, norm_q);
        sub.assert_bytes_eq(norm_q[..], "", "All params ignored");

        let nvs_exc, ok_exc = http::parse_no_vary_search("params, except=(\"id\")");
        sub.assert_true(ok_exc, "Parse params, except=(\"id\")");
        http::normalize_query_for_cache(big_q[..], nvs_exc, norm_q);
        sub.assert_bytes_eq(norm_q[..], "id=42", "Oversized ignored param MUST NOT abort normalization of retained id=42");

        var unq_out: u8[..32] = [];
        sub.assert_false(http::strict_unquote("\"a\"b\"", unq_out), "Unescaped interior quote MUST fail strict_unquote per RFC 9110 §5.6.4");

        let _, ok_mt = http::parse_media_type("text/plain; charset=utf-8; charset=iso-8859-1");
        sub.assert_false(ok_mt, "Duplicate media type parameter charset MUST be rejected per RFC 9110 §5.6.6");
    };

    t.run("F035-F037: Problem oversized field & control escape, SFV inner list SP, Signatures & Cache-Status") { sub =>
        var big_json: u8[..400] = [];
        big_json.append("{\"title\":\"");
        for i in 200 { big_json.push('A'); }
        big_json.append("\",\"status\":400}");
        var prob = http::ProblemDetails { .. };
        sub.assert_false(http::parse_problem_details(big_json[..], prob), "Oversized ProblemDetails title (>128B) MUST fail closed instead of corrupting JSON reader");

        var entries: http::SfDictEntry[..16] = [];
        sub.assert_false(http::parse_sf_dict("sig1=(\"a\"\"b\")", entries), "Adjacent inner-list items without SP MUST be rejected per RFC 8941 §4.2.1.2");
        sub.assert_true(http::parse_sf_dict("sig1=(\"@authority\";req)", entries), "Inner-list item with ;req parameter MUST be accepted per RFC 9421 §2.2.8");

        var c_entries: http::CacheStatusEntry[..8] = [];
        let n_cs = http::parse_cache_status_header("OriginCache; hit=?0", c_entries);
        sub.assert_eq(n_cs, 1, "Parsed Cache-Status with hit=?0");
        sub.assert_false(c_entries[0].hit, "hit=?0 MUST set hit=false per RFC 9211 §2.1");

        sub.assert_false(http::is_valid_tracestate_val("abc "), "Trailing space in tracestate value MUST be rejected per W3C §3.3.1.2");
    };

    t.run("RFC 9458 + RFC 9292 Integrated BHTTP over OHTTP Pipeline") { sub =>
        let skR = ohttp_test_keypair();
        let pkR = core::x25519_base_scalarmult(skR);
        var cfg = http::OhttpKeyConfig { key_id: 1, public_key_len: 32, .. };
        cfg.public_key.append(pkR[..]);

        var b_req = http::BhttpRequest { .. };
        let _ = b_req.method.try_set("POST");
        let _ = b_req.authority.try_set("example.com");
        let _ = b_req.target.try_set("/oblivious-query");
        let _ = b_req.body.try_set("secret-payload");
        b_req.body_len = b_req.body.len as i32;

        let eph = ohttp_test_ephemeral_sk();
        var cli_sess = http::OhttpSession { .. };
        var sealed_req:     u8[..8192] = [];
        var sealed_req_len: i32        = 0;
        sub.assert_true(
            http::ohttp_seal_bhttp_request(cfg, eph, b_req, sealed_req, sealed_req_len, cli_sess),
            "ohttp_seal_bhttp_request succeeded",
        );

        var gw_sess = http::OhttpSession { .. };
        var decoded_req = http::BhttpRequest { .. };
        sub.assert_true(
            http::ohttp_open_bhttp_request(skR, sealed_req[..sealed_req_len], decoded_req, gw_sess),
            "ohttp_open_bhttp_request succeeded",
        );
        sub.assert_bytes_eq(decoded_req.target[..], "/oblivious-query", "Decoded BHTTP target matches");
        sub.assert_bytes_eq(decoded_req.body[..], "secret-payload", "Decoded BHTTP body matches");

        var b_resp = http::BhttpResponse { status: 200, .. };
        let _ = b_resp.body.try_set("oblivious-reply");
        b_resp.body_len = b_resp.body.len as i32;
        let resp_nonce: u8[16] = [0x11; 16];
        var sealed_resp:     u8[..8192] = [];
        var sealed_resp_len: i32        = 0;
        sub.assert_true(
            http::ohttp_seal_bhttp_response(gw_sess, resp_nonce, b_resp, sealed_resp, sealed_resp_len),
            "ohttp_seal_bhttp_response succeeded",
        );

        var decoded_resp = http::BhttpResponse { .. };
        sub.assert_true(
            http::ohttp_open_bhttp_response(cli_sess, sealed_resp[..sealed_resp_len], decoded_resp),
            "ohttp_open_bhttp_response succeeded",
        );
        sub.assert_eq(decoded_resp.status as i64, 200, "Decoded BHTTP status 200");
        sub.assert_bytes_eq(decoded_resp.body[..], "oblivious-reply", "Decoded BHTTP response body matches");
    };
}

// ----------------------------------------------------------------------------
// 13. goose2rfc RFC 9421, 9651, 9457, 9110, 6797 & 7838 Conformance Regressions
// ----------------------------------------------------------------------------
fn test_goose2rfc_http_audit_regressions(t: lit::T&) {
    t.run("RFC 9421 §2.1, §2.3 & §2.5: Lowercase component names, no duplicates, and no @signature-params") { sub =>
        var req = http::new_request("GET", "https://example.com/orders");
        http::set_header(req, "Content-Type", "application/json");
        var sig_base: u8[..1024] = [];

        var p_upper = http::SignatureParams { label: "sig1", .. };
        p_upper.components.push("@METHOD");
        sub.assert_false(http::build_signature_base(req, p_upper, sig_base), "Uppercase @METHOD MUST be rejected per RFC 9421 §2.1");

        var p_hdr_upper = http::SignatureParams { label: "sig1", .. };
        p_hdr_upper.components.push("Content-Type");
        sub.assert_false(http::build_signature_base(req, p_hdr_upper, sig_base), "Uppercase Content-Type component MUST be rejected");

        var p_dup = http::SignatureParams { label: "sig1", .. };
        p_dup.components.push("@method");
        p_dup.components.push("@method");
        sub.assert_false(http::build_signature_base(req, p_dup, sig_base), "Duplicate @method component MUST be rejected per RFC 9421 §2.5");

        var p_sp = http::SignatureParams { label: "sig1", .. };
        p_sp.components.push("@signature-params");
        sub.assert_false(http::build_signature_base(req, p_sp, sig_base), "@signature-params in components MUST be rejected per RFC 9421 §2.3");
    };

    t.run("RFC 9651 §4.2 & RFC 9457 §3.1: SFV rollback and ProblemDetails mismatched member types") { sub =>
        var sfv_l = http::SfvList { .. };
        sub.assert_false(http::parse_sfv_list("a, @invalid", sfv_l), "Invalid 2nd list item fails parse_sfv_list");
        sub.assert_eq(sfv_l.members.len, 0, "SfvList.members cleared on error");

        var sfv_d = http::SfvDict { .. };
        sub.assert_false(http::parse_sfv_dict("a=1, @invalid", sfv_d), "Invalid 2nd dict entry fails parse_sfv_dict");
        sub.assert_eq(sfv_d.entries.len, 0, "SfvDict.entries cleared on error");

        var prob = http::ProblemDetails { .. };
        let ok_prob = http::parse_problem_details(
            "{\"type\":\"https://example.com/p\",\"status\":\"400\",\"title\":123,\"detail\":\"Valid detail\"}",
            prob,
        );
        sub.assert_true(ok_prob, "Mismatched JSON types for status/title MUST be ignored per RFC 9457 §3.1");
        sub.assert_eq(prob.status as i64, 0, "String status ignored");
        sub.assert_eq(prob.title.len, 0, "Numeric title ignored");
        sub.assert_bytes_eq(prob.detail[..], "Valid detail", "Valid detail member preserved");

        sub.assert_false(http::parse_problem_details("{\"detail\":\"unclosed\"", prob), "Truncated JSON fails");
        sub.assert_eq(prob.detail.len, 0, "ProblemDetails cleared on syntax failure");
    };

    t.run("RFC 9110 §5.6.6, RFC 6797 §6.1, Dictionary, NVS & Alt-Svc hygiene") { sub =>
        let _, ok_ws = http::parse_media_type("text/plain; charset = utf-8");
        sub.assert_false(ok_ws, "Whitespace around '=' in media type parameter MUST be rejected per RFC 9110 §5.6.6");
        let _, ok_slash = http::parse_media_type("text/plain; param=foo/bar");
        sub.assert_false(ok_slash, "Slash in unquoted media type parameter value MUST be rejected");

        let _, ok_hsts = http::parse_hsts_header("max-age=31536000; custom-ext=1; CUSTOM-EXT=2");
        sub.assert_false(ok_hsts, "Duplicate extension directive in HSTS MUST be rejected per RFC 6797 §6.1");

        let dict_p, ok_dict = http::parse_use_as_dictionary_header("match=\"assets/*\"");
        sub.assert_false(ok_dict, "Relative match pattern without leading '/' rejected");
        sub.assert_eq(dict_p.match_pattern.len, 0, "DictionaryParams.match_pattern cleared on failure");

        let nvs, ok_nvs = http::parse_no_vary_search("params=(\"a\" 123)");
        sub.assert_false(ok_nvs, "Non-string item in NVS params inner-list rejected");
        sub.assert_eq(nvs.params.len, 0, "NoVarySearch.params cleared on failure");

        var ep = http::AltSvcEndpoint { .. };
        sub.assert_false(http::parse_altsvc_authority("alt.example.com:99999", ep), "Port > 65535 rejected");
        sub.assert_eq(ep.host.len, 0, "AltSvcEndpoint.host not dirtied on invalid port");
    };
}

struct Wave4JsonDto {
    name: u8[..32] = [],
}

fn wing_http::json_decode(dst: Wave4JsonDto&, r: json::Reader&) {
    http::decode_json_struct(dst, r);
}

fn wing_http::json_decode_lenient(dst: Wave4JsonDto&, r: json::Reader&) {
    http::decode_json_struct_lenient(dst, r);
}

// ----------------------------------------------------------------------------
// 14. Wave 4 Security Alerts (#349, #350, #351, #354, #355) & Repr-Digest
// ----------------------------------------------------------------------------
fn test_wave4_dict_and_bhttp_alerts(t: lit::T&) {
    t.run("Alert #349: apply_negotiated_dictionary_response clears Content-Length and presence bit") { sub =>
        let dict_body = "shared-dictionary-payload-for-alert-349-test-0001";
        let raw_body = "shared-dictionary-payload-for-alert-349-test-0001-extra";
        let dict_hash = core::sha256(dict_body);
        var avail_hdr: u8[..64] = [];
        sub.assert_true(http::format_available_dictionary_header(avail_hdr, dict_hash), "format Available-Dictionary");

        var req = http::new_request("GET", "https://cdn349.example/app.js");
        http::set_header(req.headers, "Available-Dictionary", avail_hdr[..], true);
        http::set_header(req.headers, "Dictionary-ID", "\"v1\"", true);
        http::set_header(req.headers, "Accept-Encoding", "dcb, br", true);

        var res = http::Response { status_code: 200, .. };
        http::set_header(res, "Content-Length", "99999");
        sub.assert_true(res.has_header("content-length"), "stale Content-Length present initially");
        sub.assert_true((res.presence_mask & http::RES_PRESENCE_CONTENT_LENGTH) != 0, "presence bit set initially");

        let ok = http::apply_negotiated_dictionary_response(req, res, dict_hash, raw_body, "v1", dict_body);
        sub.assert_true(ok, "apply_negotiated_dictionary_response succeeds");
        sub.assert_false(res.has_header("content-length"), "stale Content-Length removed");
        sub.assert_eq(res.presence_mask & http::RES_PRESENCE_CONTENT_LENGTH, 0, "RES_PRESENCE_CONTENT_LENGTH cleared");
        sub.assert_bytes_eq(http::header(res, "Content-Encoding"), "dcb", "Content-Encoding updated");
    };

    t.run("Alert #351: bhttp_encode rejects HEADER_SRC_ARENA spill entries and OOB offsets") { sub =>
        var req = http::BhttpRequest { .. };
        let _ = req.target.try_set("/spill");
        req.headers.entries.push(http::HeaderEntry {
            name_begin:   9000,
            name_end:     9004,
            values_begin: 9004,
            values_end:   9008,
            reserved:     http::HEADER_SRC_ARENA,
            ..
        });
        var out: u8[..8192] = [];
        sub.assert_eq(http::bhttp_encode_request(req, out), -1, "HEADER_SRC_ARENA request rejected");

        var res = http::BhttpResponse { status: 200, .. };
        res.headers.entries.push(http::HeaderEntry {
            name_begin:   0,
            name_end:     9000,
            values_begin: 0,
            values_end:   4,
            reserved:     http::HEADER_SRC_STACK,
            ..
        });
        sub.assert_eq(http::bhttp_encode_response(res, out), -1, "OOB stack offsets response rejected");
    };

    t.run("Alert #355: ttl=0 compression dictionaries are invalidated and never match") { sub =>
        let p0, ok_p0 = http::parse_use_as_dictionary_header("match=\"/zero/*\", ttl=0");
        sub.assert_true(ok_p0, "ttl=0 header parses");
        sub.assert_eq(p0.ttl_sec, 0, "ttl=0 stored as 0");

        var dcache = http::DictionaryCache { .. };
        sub.assert_true(
            http::dictionary_cache_insert(dcache, "https://ex.com", "/zero/*", "z1", "dict-body", 3600, 100),
            "initial non-zero ttl insert succeeds",
        );
        sub.assert_false(
            http::dictionary_cache_insert(dcache, "https://ex.com", "/zero/*", "z1", "dict-body", 0, 101),
            "ttl=0 insert returns false",
        );
        let _, found_after = http::dictionary_lookup_for_request(dcache, "https://ex.com", "/zero/a", 101);
        sub.assert_false(found_after, "ttl=0 invalidates prior matching dictionary");

        let h = core::sha256("dict-body");
        var manual = http::DictionaryEntry {
            origin:          "https://ex.com",
            match_pattern:   "/zero/*",
            sha256_hash:     h,
            inserted_at_sec: 100,
            ttl_sec:         0,
            valid:           true,
            ..
        };
        dcache.entries.clear();
        dcache.entries.push(manual);
        let _, found_req = http::dictionary_lookup_for_request(dcache, "https://ex.com", "/zero/a", 100);
        sub.assert_false(found_req, "manual ttl=0 entry rejected on request lookup");
        var out_e = http::DictionaryEntry { .. };
        sub.assert_false(http::dictionary_lookup_by_hash(dcache, h, out_e), "manual ttl=0 entry rejected by hash");
    };
}

fn test_wave4_json_and_repr_digest(t: lit::T&) {
    t.run("Alert #350: lenient JSON unknown keys use keyed SipHash and reject conflicts") { sub =>
        var dto = Wave4JsonDto { .. };
        sub.assert_true(
            http::from_json_lenient("{\"name\":\"ok\",\"u1\":1,\"u2\":2,\"u1\":1}", dto),
            "identical duplicate unknown keys accepted",
        );
        sub.assert_bytes_eq(dto.name[..], "ok", "known field decoded");

        var dto_bad = Wave4JsonDto { .. };
        sub.assert_false(
            http::from_json_lenient("{\"name\":\"ok\",\"u1\":1,\"u1\":2}", dto_bad),
            "conflicting duplicate unknown keys rejected",
        );

        var big: u8[>..] = [];
        big.append("{\"name\":\"many\"");
        for i in 64 {
            big.append(",\"k");
            var nbuf: u8[..16] = [];
            i.format_i64_dec(nbuf);
            big.append(nbuf[..]);
            big.append("\":1");
        }
        big.append("}");
        var dto_many = Wave4JsonDto { .. };
        sub.assert_true(http::from_json_lenient(big[..], dto_many), "64 unknown keys hashed cleanly");
        sub.assert_bytes_eq(dto_many.name[..], "many", "known field preserved with many unknown keys");
    };

    t.run("Alert #354: backslash-free JSON strings reject raw < 0x20 control bytes") { sub =>
        var dto = Wave4JsonDto { .. };
        let bad_lf:  u8[15] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', '\n', 'b', '"', '}', ' '];
        let bad_nul: u8[15] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', 0x00, 'b', '"', '}', ' '];
        let bad_cr:  u8[15] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', '\r', 'b', '"', '}', ' '];
        let bad_ctl: u8[15] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', 0x1F, 'b', '"', '}', ' '];
        sub.assert_false(http::from_json(bad_lf[..], dto), "strict rejects unescaped LF");
        sub.assert_false(http::from_json(bad_nul[..], dto), "strict rejects unescaped NUL");
        sub.assert_false(http::from_json(bad_cr[..], dto), "strict rejects unescaped CR");
        sub.assert_false(http::from_json(bad_ctl[..], dto), "strict rejects unescaped 0x1F");
        sub.assert_false(http::from_json_lenient(bad_lf[..], dto), "lenient rejects unescaped LF");

        let raw_skip: u8[5] = ['"', 'a', '\n', 'b', '"'];
        var r = json::reader(raw_skip[..]);
        http::skip_json_value_strict(r);
        sub.assert_true(r.error.len > 0, "skip_json_value_strict rejects unescaped LF");

        sub.assert_true(http::from_json("{\"name\":\"a\\nb\"}", dto), "escaped \\n remains valid");
        let ok_del: u8[14] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', 0x7F, 'b', '"', '}'];
        sub.assert_true(http::from_json(ok_del[..], dto), "RFC 8259 §7 allows unescaped 0x7F");
    };

    t.run("RFC 9530: verify_response_repr_digest validates and rejects tampered bodies") { sub =>
        var res = http::Response { status_code: 200, .. };
        res.body.append("hello repr digest");
        var hdr: u8[..256] = [];
        sub.assert_true(
            http::format_digest_field_value(rfc::DIGEST_ALG_SHA256, res.body[..], hdr),
            "format sha-256 repr digest",
        );
        http::set_header(res, rfc::HEADER_REPR_DIGEST, hdr[..]);
        sub.assert_true(http::verify_response_repr_digest(res), "valid Repr-Digest verifies");

        res.body[0] = 'X';
        sub.assert_false(http::verify_response_repr_digest(res), "tampered body fails Repr-Digest");
    };
}

fn main() {
    var runner = lit::new_runner("Binary HTTP (RFC 9292) and Oblivious HTTP (RFC 9458) Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "1. RFC 9292 Section 3.1/3.3 Known-Length Request Round-Trip", test_bhttp_request_roundtrip);
    lit::run_case(runner, "2. RFC 9292 Known-Length Response Round-Trip", test_bhttp_response_roundtrip);
    lit::run_case(runner, "3. RFC 9292 Section 3.3/4 Invalid Framing Indicator Rejection", test_bhttp_invalid_framing);
    lit::run_case(runner, "4. RFC 9458 Section 3.1/3.2 Key Config Parsing and Collection Discard", test_ohttp_key_config);
    lit::run_case(runner, "5. RFC 9458 Section 4.1/4.3 Request Seal/Open Round-Trip and Tamper", test_ohttp_request_roundtrip);
    lit::run_case(runner, "6. RFC 9458 Section 4.4 Response Seal/Open Round-Trip and Tamper", test_ohttp_response_roundtrip);
    lit::run_case(runner, "7. RFC 9180 Section 5.3 Secret Export Determinism", test_hpke_export);
    lit::run_case(runner, "8. RFC 9458 Appendix A Complete Request/Response Example", test_ohttp_rfc9458_appendix_a);
    lit::run_case(runner, "9. F004 OHTTP Key Configs Safety & Discard", test_f004_ohttp_key_configs_discard_and_out);
    lit::run_case(runner, "10. F012 Binary HTTP (RFC 9292) Varint & Trailer Safety", test_f012_bhttp_bounds_and_validation);
    lit::run_case(runner, "11. F024-F028 HSTS, Alt-Svc, Early Hints, BHTTP, Dict & Digest", test_f024_f028_hsts_altsvc_bhttp_dict_digest);
    lit::run_case(runner, "12. F032-F037 OHTTP, NVS, MIME, Problem, SFV, Signatures & Status", test_f032_f037_ohttp_nvs_mime_problem_sfv_signatures);
    lit::run_case(runner, "13. goose2rfc RFC 9421, 9651, 9457, 9110, 6797 & 7838 Conformance Regressions", test_goose2rfc_http_audit_regressions);
    lit::run_case(runner, "14. Wave 4 Dict & BHTTP Security Alerts (#349, #351, #355)", test_wave4_dict_and_bhttp_alerts);
    lit::run_case(runner, "15. Wave 4 JSON & Repr-Digest Security Alerts (#350, #354, RFC 9530)", test_wave4_json_and_repr_digest);

    let ok = lit::finish(runner);
    assert(ok);
}

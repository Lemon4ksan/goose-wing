// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP/2, HTTP/3 (QPACK & Edge Session), JWT, DPoP, and RFC 9421 Cycle Profiling Suite.
// Covers `http2/{frames,framing,server_session}`, `http3/{qpack,server_session}`, `auth/{jwt,dpop}`, `http/signatures`.
//
// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

const AUTH_NOW_SEC: i64 = 1714000000;

fn make_h2_wire_frame<B>(
    out:        B&,
    frame_type: u8,
    flags:      u8,
    stream_id:  u32,
    payload:    const u8[:],
) {
    let hdr = http2::FrameHeader {
        length:     payload.len as u32,
        frame_type: frame_type,
        flags:      flags,
        stream_id:  stream_id,
    };
    http2::encode_frame_header_to(hdr, out);
    assert(out.try_append(payload));
}

fn fill_h2_req_fixture<B>(out: B&, path: const u8[:]) {
    out.clear();
    var dt = http2::new_dynamic_table(4096);
    var hdrs = http::HeaderMap { .. };
    assert(http::append_header(hdrs, "accept", "application/json"));
    assert(http::append_header(hdrs, "x-bench", "wave0c"));
    let pseudo = http2::PseudoHeaders {
        method:        "GET",
        scheme:        "https",
        authority:     "api.example.com",
        path:          path,
        has_method:    true,
        has_scheme:    true,
        has_authority: true,
        has_path:      true,
        ..
    };
    var hpack_buf: u8[..4096] = [];
    assert(wire::encode_hpack_from_map(dt, pseudo, hdrs, hpack_buf, true));
    let flags: u8 = rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM;
    make_h2_wire_frame(out, rfc::H2_FRAME_HEADERS, flags, 1, hpack_buf[..]);
}

fn fill_h3_req_fixture<B>(out: B&, path: const u8[:]) {
    out.clear();
    var sec: u8[..1024] = [0x00, 0x00];
    assert(http3::encode_qpack_field(sec, ":method", "GET"));
    assert(http3::encode_qpack_field(sec, ":scheme", "https"));
    assert(http3::encode_qpack_field(sec, ":authority", "api.example.com"));
    assert(http3::encode_qpack_field(sec, ":path", path));
    assert(http3::encode_qpack_field(sec, "accept", "application/json"));
    assert(http3::encode_headers_frame(out, sec[..]));
}

fn make_sample_resp_headers() -> http::HeaderMap {
    var map = http::HeaderMap { .. };
    assert(http::append_header(map, "content-type", "application/json"));
    assert(http::append_header(map, "cache-control", "no-store"));
    return map;
}

fn step_h2_session_turn(
    preface_wire: const u8[:],
    req_wire:     const u8[:],
    resp_hdrs:    const http::HeaderMap&,
    srv_wire:     u8[>..]&,
) -> u64 {
    var sess = http2::h2_edge_open(128, 65535);
    defer http2::h2_edge_close(sess);

    let f0, ok0 = http2::h2_edge_feed(sess, preface_wire);
    assert(ok0 && f0 == preface_wire.len);
    srv_wire.clear();
    let d0 = http2::h2_edge_drain_wire(sess, srv_wire);
    assert(d0 > 0);

    let f1, ok1 = http2::h2_edge_feed(sess, req_wire);
    assert(ok1 && f1 == req_wire.len);
    var ev = http2::H2EdgeEvent { .. };
    var saw_head = false;
    while http2::h2_edge_poll_event(sess, ev) {
        if ev.kind == http2::H2EdgeEventKind.RequestHead {
            saw_head = true;
            assert(http2::h2_edge_send_headers(sess, ev.stream_id, 200, resp_hdrs, false));
            let s_n, ok_d = http2::h2_edge_send_data(sess, ev.stream_id, "{\"ok\":true}", true);
            assert(ok_d && s_n > 0);
        }
    }
    assert(saw_head);
    srv_wire.clear();
    let d1 = http2::h2_edge_drain_wire(sess, srv_wire);
    assert(d1 > 0);
    return (f0 + f1 + d0 + d1) as u64;
}

fn step_h3_session_turn(
    ctrl_init: const u8[:],
    req_wire:  const u8[:],
    resp_hdrs: const http::HeaderMap&,
    resp_wire: u8[>..]&,
) -> u64 {
    var sess = http3::h3_edge_open();
    defer http3::h3_edge_close(sess);

    assert(http3::h3_edge_feed_uni_stream(sess, 2, ctrl_init, false));
    assert(http3::h3_edge_feed_bidi_stream(sess, 0, req_wire, true));

    var ev = http3::H3EdgeEvent { .. };
    var saw_head = false;
    while http3::h3_edge_poll_event(sess, ev) {
        if ev.kind == http3::H3EdgeEventKind.RequestHead {
            saw_head = true;
            resp_wire.clear();
            assert(http3::h3_edge_encode_response_headers(sess, 200, resp_hdrs, resp_wire));
            assert(http3::h3_edge_encode_data_frame("{\"ok\":true}", resp_wire));
        }
    }
    assert(saw_head && resp_wire.len > 0);
    return resp_wire.len as u64;
}

fn bench_http2_frames_codec(suite: lit::BenchSuite&) {
    lit::bench(suite, "HTTP2_Frames_Codec") { b =>
        var hdr_raw:    u8[9]  = [0; 9];
        var padded_pay: u8[20] = [0; 20];
        padded_pay[0] = 3;
        for i in 16 { padded_pay[1 + i] = ('a' as u8) + (i as u8); }

        var origins:     const u8[:][..16] = [];
        var out_origins: const u8[:][..16] = [];
        assert(origins.try_push("https://api.example.com") && origins.try_push("https://cdn.example.com"));

        var origin_wire: u8[..128] = [];
        var altsvc_wire: u8[..128] = [];
        var checksum:    u64       = 0;

        lit::bench_set_bytes(b, 128);
        lit::bench_reset_timer(b);
        for k in b.n {
            padded_pay[1] = (k & 0xFF) as u8;
            let hdr = http2::FrameHeader {
                length:     20,
                frame_type: rfc::H2_FRAME_DATA,
                flags:      rfc::H2_FLAG_PADDED,
                stream_id:  (((k & 0x3FFF) * 2 + 1) as u32),
            };
            http2::encode_frame_header(hdr, hdr_raw);
            let dec_h, err_p = http2::parse_frame_header(hdr_raw[..], 16384);
            let err_v = http2::validate_frame_header_rules(dec_h, 16384);
            let unpad, err_u = http2::extract_padded_frame_payload(dec_h, padded_pay[..]);
            assert(err_p == rfc::H2_ERR_NO_ERROR && err_v == rfc::H2_ERR_NO_ERROR);
            assert(err_u == rfc::H2_ERR_NO_ERROR && unpad.len == 16);

            origin_wire.clear();
            out_origins.clear();
            assert(http2::encode_origin_frame(origin_wire, origins));
            let cnt_o, err_o = http2::parse_origin_frame(origin_wire[9..], 0, out_origins, 0);
            assert(err_o == rfc::H2_ERR_NO_ERROR && cnt_o == 2);

            altsvc_wire.clear();
            assert(http2::encode_altsvc_frame(altsvc_wire, "https://api.example.com", "h3=\":443\"; ma=3600", 0));
            let as_f, err_as = http2::parse_altsvc_frame(altsvc_wire[9..], 0);
            assert(err_as == rfc::H2_ERR_NO_ERROR && as_f.origin == "https://api.example.com");
            checksum += (unpad.len + origin_wire.len + altsvc_wire.len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_http2_server_session_turn(suite: lit::BenchSuite&) {
    lit::bench(suite, "HTTP2_Server_Session_Turn") { b =>
        var preface_wire: u8[..128] = [];
        assert(preface_wire.try_append(rfc::H2_CLIENT_PREFACE[..]));
        let cli_settings: wire::WireSetting[2] = [
            wire::WireSetting { id: rfc::H2_SETTING_MAX_CONCURRENT_STREAMS, val: 128 },
            wire::WireSetting { id: rfc::H2_SETTING_INITIAL_WINDOW_SIZE, val: 65535 },
        ];
        assert(wire::encode_settings_frame(cli_settings[..], preface_wire));

        var req0: u8[..1024] = [];
        var req1: u8[..1024] = [];
        fill_h2_req_fixture(req0, "/items/0");
        fill_h2_req_fixture(req1, "/items/1");

        let resp_hdrs = make_sample_resp_headers();
        var srv_wire: u8[>..] = [];
        var checksum: u64     = 0;

        lit::bench_set_bytes(b, preface_wire.len + req0.len);
        lit::bench_reset_timer(b);
        for k in b.n {
            let pick = (k ^ (checksum as i64)) & 1;
            let req_wire = if pick == 0 { req0[..] } else { req1[..] };
            checksum += step_h2_session_turn(preface_wire[..], req_wire, resp_hdrs, srv_wire);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn feed_qpack_encoder_stream(dec_tbl: http3::QpackTable&, enc_wire: const u8[:]) {
    let enc_len = enc_wire.len;
    var enc_off: i64 = 0;
    while enc_off < enc_len {
        let next_off, q_err =
            http3::qpack_process_encoder_instruction(dec_tbl, enc_wire, enc_off as u64);
        assert(q_err == http3::QpackError.None);
        enc_off = next_off as i64;
    }
}

fn bench_http3_qpack_encode_decode(suite: lit::BenchSuite&) {
    lit::bench(suite, "HTTP3_QPACK_Encode_Decode") { b =>
        var sec:        u8[..1024] = [];
        var enc_wire:   u8[..256]  = [];
        var req_id_buf: u8[..32]   = [];
        var out_pseudo = http3::PseudoHeaders { .. };
        var out_hdrs = http::HeaderMap { .. };
        var checksum: u64 = 0;

        lit::bench_set_bytes(b, 96);
        lit::bench_reset_timer(b);
        for k in b.n {
            req_id_buf.clear();
            assert(req_id_buf.try_append("req-"));
            ((k & 255) as u64).format_u64_dec(req_id_buf);

            var enc_tbl = http3::new_qpack_table(4096, 4);
            var dec_tbl = http3::new_qpack_table(4096, 4);
            assert(http3::qpack_set_capacity(enc_tbl, 4096));
            enc_wire.clear();
            assert(http3::encode_qpack_set_capacity(enc_tbl, 4096, enc_wire));
            let _, ok_ins = http3::encode_qpack_dynamic_insert(
                enc_tbl,
                "x-req-id",
                req_id_buf[..],
                enc_wire,
                true,
            );
            assert(ok_ins);

            feed_qpack_encoder_stream(dec_tbl, enc_wire[..]);

            sec.clear();
            assert(sec.try_push(0x00) && sec.try_push(0x00));
            assert(http3::encode_qpack_field(sec, ":method", "GET"));
            assert(http3::encode_qpack_field(sec, ":scheme", "https"));
            assert(http3::encode_qpack_field(sec, ":authority", "api.example.com"));
            assert(http3::encode_qpack_field(sec, ":path", "/api/v1/items"));
            assert(http3::encode_qpack_field(sec, "x-req-id", req_id_buf[..]));

            http::clear(out_hdrs);
            let dec_err = http3::decode_qpack_to_map(dec_tbl, sec[..], out_pseudo, out_hdrs, 16384);
            assert(dec_err == http3::QpackError.None && out_pseudo.method == "GET");
            checksum += (sec.len + enc_wire.len + out_hdrs.entries.len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_http3_server_session_turn(suite: lit::BenchSuite&) {
    lit::bench(suite, "HTTP3_Server_Session_Turn") { b =>
        var ctrl_init: u8[..64] = [];
        let settings = rfc::H3Settings { .. };
        assert(rfc::encode_varint(rfc::H3_STREAM_CONTROL, ctrl_init));
        assert(http3::encode_settings_frame(ctrl_init, settings));

        var req0: u8[..1024] = [];
        var req1: u8[..1024] = [];
        fill_h3_req_fixture(req0, "/items/0");
        fill_h3_req_fixture(req1, "/items/1");

        let resp_hdrs = make_sample_resp_headers();
        var resp_wire: u8[>..] = [];
        var checksum:  u64     = 0;

        lit::bench_set_bytes(b, ctrl_init.len + req0.len);
        lit::bench_reset_timer(b);
        for k in b.n {
            let pick = (k ^ (checksum as i64)) & 1;
            let req_wire = if pick == 0 { req0[..] } else { req1[..] };
            checksum += step_h3_session_turn(ctrl_init[..], req_wire, resp_hdrs, resp_wire);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_auth_jwt_sign_verify_hs256(suite: lit::BenchSuite&) {
    lit::bench(suite, "Auth_JWT_Sign_Verify_HS256") { b =>
        let secret = "my_super_secret_signing_key_32b!";
        var hdr = auth::JwtHeader { alg: auth::JwtAlg.HS256, .. };
        var claims = auth::JwtClaims { .. };
        assert(claims.sub.try_set("user_bench_42"));
        claims.exp = AUTH_NOW_SEC + 3600;
        let opts = auth::JwtValidationOptions { .. };

        var tok_buf: u8[..1024] = [];
        var out_h = auth::JwtHeader { .. };
        var out_c = auth::JwtClaims { .. };
        var checksum: u64 = 0;

        lit::bench_set_bytes(b, 128);
        lit::bench_reset_timer(b);
        for k in b.n {
            claims.exp = AUTH_NOW_SEC + 3600 + k;
            tok_buf.clear();
            assert(auth::sign_jwt_hmac(hdr, claims, secret, tok_buf));
            let err = auth::verify_jwt_hmac(tok_buf[..], secret, opts, AUTH_NOW_SEC, out_h, out_c);
            assert(err == auth::JwtError.None && out_c.exp == claims.exp);
            checksum += (tok_buf.len as u64) + (out_c.sub.len as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_auth_dpop_create_verify(suite: lit::BenchSuite&) {
    lit::bench(suite, "Auth_DPoP_Create_Verify") { b =>
        let key = "super_secret_dpop_key_32_bytes!!";
        var seed: u8[32] = [0; 32];
        for i in 32 { seed[i] = key[i]; }
        let pub_key = core::ed25519_public_key(seed);

        var key_obj = auth::JwksKey { kty: auth::JwkKeyType.OKP, public_key: pub_key, valid: true, .. };
        assert(key_obj.crv.try_set("Ed25519"));
        var expected_jkt: u8[..64] = [];
        assert(auth::compute_jwk_thumbprint(key_obj, expected_jkt));

        var proof:    u8[..1024] = [];
        var jti_buf:  u8[..32]   = [];
        var checksum: u64        = 0;

        lit::bench_set_bytes(b, 256);
        lit::bench_reset_timer(b);
        for k in b.n {
            jti_buf.clear();
            assert(jti_buf.try_append("jti-"));
            ((k & 255) as u64).format_u64_dec(jti_buf);
            proof.clear();
            assert(auth::create_dpop_proof(
                key,
                "POST",
                "https://api.example.com/token",
                "",
                "",
                AUTH_NOW_SEC,
                jti_buf[..],
                proof,
            ));
            assert(auth::verify_dpop_proof(
                proof[..],
                pub_key[..],
                "POST",
                "https://api.example.com/token",
                "",
                "",
                AUTH_NOW_SEC,
                300,
                60,
                expected_jkt[..],
            ));
            checksum += proof.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_http_sig_ed25519_sign_verify(suite: lit::BenchSuite&) {
    lit::bench(suite, "HTTP_Sig_Ed25519_Sign_Verify") { b =>
        let seed: u8[32] = [
            0x9d, 0x61, 0xb1, 0x9c, 0x4f, 0x61, 0x97, 0xf8,
            0x9a, 0x21, 0xe1, 0xf3, 0xc2, 0x55, 0xa0, 0x45,
            0x82, 0xe2, 0x15, 0x68, 0x77, 0x11, 0x0f, 0x2e,
            0xa0, 0x21, 0x86, 0xc4, 0x2d, 0x39, 0x53, 0x4f,
        ];
        let pubkey = core::ed25519_public_key(seed);
        var seq_buf:  u8[..32] = [];
        var checksum: u64      = 0;

        lit::bench_set_bytes(b, 256);
        lit::bench_reset_timer(b);
        for k in b.n {
            seq_buf.clear();
            assert(seq_buf.try_append("seq-"));
            ((k & 255) as u64).format_u64_dec(seq_buf);
            var req = http::Request {
                method: "POST",
                url:    "https://api.example.com/v1/orders?item=book",
                ..
            };
            http::set_header(req, "content-type", "application/json");
            http::set_header(req, "x-bench-seq", seq_buf[..]);
            assert(http::sign_request_ed25519(req, "ed-key-1", seed[..]));
            assert(http::verify_request_ed25519(req, "ed-key-1", pubkey[..]));
            checksum += req.headers.entries.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn main() {
    var suite = lit::new_bench_suite("WingH2H3Auth", 150);
    bench_http2_frames_codec(suite);
    bench_http2_server_session_turn(suite);
    bench_http3_qpack_encode_decode(suite);
    bench_http3_server_session_turn(suite);
    bench_auth_jwt_sign_verify_hs256(suite);
    bench_auth_dpop_create_verify(suite);
    bench_http_sig_ed25519_sign_verify(suite);
    lit::finish_bench_suite(suite);
}

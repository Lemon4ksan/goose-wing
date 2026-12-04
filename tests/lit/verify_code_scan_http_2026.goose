// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s
// Regression suite for GitHub Code Scanning alerts #103..#137 and #172 (http, http3, proxy).

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "../..";

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace http3 = wing_http3;
namespace proxy = wing_proxy;
namespace proxy_internal = wing_proxy_internal;
namespace rfc = wing_rfc;

struct BindTestDto {
    name: u8[..32] = [],
    flag: bool     = false,
}

fn test_headers_chunked_request_response() {
    // #103 & #104: mixed stack/arena HeaderMap keeps source bounds separate
    var hm = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    var big_val: u8[..2400] = [];
    for _ in 2300 { big_val.push('A'); }
    assert(http::append_header_spill(hm, arena, "X-Big", big_val[..]));
    assert(http::append_header_spill(hm, arena, "X-Small", "ok"));
    var vals: u8[..256][>..] = [];
    http::get_all_values(hm, "X-Big", vals);
    assert(vals.len == 0);
    var small_vals: u8[..256][>..] = [];
    http::get_all_values(hm, "X-Small", small_vals);
    assert(small_vals.len == 1 && small_vals[0][..] == "ok");
    var ser: u8[>..] = [];
    http::serialize_headers(hm, ser);
    assert(core::contains(ser[..], "X-Small: ok\r\n"));

    // #105: set_or_replace_spill keeps existing header when arena cannot fit >2048B replacement
    var hm2 = http::HeaderMap { .. };
    var arena2 = http::OverflowArena { .. };
    assert(http::append_header_spill(hm2, arena2, "X-Keep", "orig"));
    for _ in 28 {
        assert(http::append_header_spill(hm2, arena2, "X-Pad", big_val[..]));
    }
    assert(!http::set_or_replace_spill(hm2, arena2, "X-Keep", big_val[..]));
    assert(http::get_header(hm2, "X-Keep") == "orig");

    // #106: parse_chunk_ext_quoted_val requires leading '"' and rejects CRLF/NUL
    var cpos: i64 = 0;
    assert(!http::parse_chunk_ext_quoted_val("noquote\"", cpos));
    cpos = 0;
    assert(!http::parse_chunk_ext_quoted_val("\"bad\r\nval\"", cpos));
    cpos = 0;
    assert(http::parse_chunk_ext_quoted_val("\"good\\\"val\"", cpos));

    // #107, #108, #109, #110: Request trailers, presence mask, reset_request, Tracestate
    var req = http::new_request("POST", "https://example.com/upload");
    http::add_trailer(req, "Host\r\n", "evil.test");
    http::add_trailer(req, "Transfer-Encoding\n", "chunked");
    assert(!http::has_header(req.trailers, "Host"));
    assert(!http::has_header(req.trailers, "Transfer-Encoding"));

    http::set_header(req, "Authorization\r", "Bearer tok");
    assert((req.presence_mask & http::HDR_PRESENCE_AUTHORIZATION) != 0);

    req.body_prechunked = true;
    req.disallow_early_data = true;
    http::reset_request(req);
    assert(!req.body_prechunked && !req.disallow_early_data);

    let bad_ts, ok_ts = http::parse_tracestate("invalid=a\r\n");
    assert(!ok_ts && !bad_ts.valid);
    var tiny_ts: u8[..8] = [];
    let good_ts, ok_gts = http::parse_tracestate("vendor1=00f067aa0ba902b7");
    assert(ok_gts && good_ts.valid);
    http::format_tracestate(good_ts, tiny_ts);
    assert(tiny_ts.len == 0);

    // #111 & #112: make_error clamping and combined Content-Encoding
    var long_msg: u8[..320] = [];
    for _ in 300 { long_msg.push('E'); }
    let err = http::make_error(500, long_msg[..], long_msg[..]);
    assert(err.stage.len == 64 && err.message.len == 256);

    var res = http::Response { status_code: 200, .. };
    assert(http::append_header(res.headers, "Content-Encoding", "identity"));
    assert(http::append_header(res.headers, "Content-Encoding", "gzip"));
    var gz_body: u8[>..] = [];
    assert(core::gzip_compress("hello-multi-ce", gz_body));
    res.body.append(gz_body[..]);
    assert(http::decode_body(res));
    assert(res.body[..] == "hello-multi-ce");

    // #113, #114, #115, #116, #126
    var cr_out: u8[..96] = [];
    http::format_content_range(1000000000000000000, 1000000000000000001, 2000000000000000000, cr_out);
    assert(cr_out.len == 65);

    var dlen: i64 = 0;
    let hend = http_internal::find_header_end("H: 1\r\n\nbody\r\n\r\n", 0, 64, dlen);
    assert(hend == 4 && dlen == 3);

    var req_bhttp = http::BhttpRequest { .. };
    var b_wire: u8[>..] = [];
    b_wire.push(0);
    b_wire.push(3);
    b_wire.append("GET");
    b_wire.push(5);
    b_wire.append("https");
    b_wire.push(11);
    b_wire.append("example.com");
    b_wire.push(1);
    b_wire.push('/');
    // Field section with conflicting Host
    var fsec: u8[..64] = [];
    fsec.push(4);
    fsec.append("host");
    fsec.push(9);
    fsec.append("other.com");
    b_wire.push(fsec.len as u8);
    b_wire.append(fsec[..]);
    b_wire.push(0);
    b_wire.push(0);
    assert(!http::bhttp_decode_request(b_wire[..], req_bhttp));

    var sec = core::Secret<u8[..8]> { .. };
    var jr = json::Reader { text: "\"super_secret_overflow_value\"", pos: 0 };
    core::json_decode(sec, jr);
    assert(jr.error.len > 0 && sec.val.len == 0);
    print("HTTP_CORE_OK\n");
}

fn test_http_cache_ohttp_sfv_and_ext() {
    // #117, #118, #119, #120, #121, #122, #123
    var cc = http::CacheControl { .. };
    http::parse_cache_control_str("no-store=?0, private=?0, max-age=60", cc);
    assert((cc.flags & http::CC_NO_STORE) != 0 && (cc.flags & http::CC_PRIVATE) != 0);

    var canon_buf: u8[..2048] = [];
    assert(http_internal::canonicalize_cache_url("/cb?next=https://ex.com#frag", canon_buf));
    assert(canon_buf[..] == "/cb?next=https://ex.com");

    var sc = http::ScalableCache { .. };
    var creq = http::new_request("GET", "https://cache.example.com/item");
    http::set_header(creq, "Authorization", "Bearer user-a");
    var cresp = http::Response { status_code: 200, .. };
    http::set_header(cresp, "Cache-Control", "no-cache=\"Vary\", max-age=300");
    http::set_header(cresp, "Vary", "Authorization");
    cresp.body.append("secret-a");
    let _ = sc.store_response(creq, cresp, 1000);
    var creq_b = http::new_request("GET", "https://cache.example.com/item");
    http::set_header(creq_b, "Authorization", "Bearer user-b");
    let dec_b = sc.lookup(creq_b, 1005);
    assert(dec_b.kind != http::LookupResultKind.Hit);

    // #119: unmatched 304 must not be cached as a 304 entry
    var r304 = http::Response { status_code: 304, .. };
    http::set_header(r304, "Cache-Control", "public, max-age=600");
    var r304_req = http::new_request("GET", "https://cache.example.com/never304");
    var ts = http::CacheTimestamps { request_sec: 1000, response_sec: 1001 };
    let _ = sc.on_response(r304_req, r304, ts, -1);
    let d304 = sc.lookup(r304_req, 1002);
    assert(d304.kind == http::LookupResultKind.Miss);

    // #124: ohttp_seal_response marks session.response_sealed = true
    var o_sess = http::OhttpSession {
        ctx: core::HpkeContext {
            exporter_secret: [0x22; 32],
            kem_id:          rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256,
            kdf_id:          rfc::HPKE_KDF_HKDF_SHA256,
            aead_id:         rfc::HPKE_AEAD_AES_128_GCM,
            key_len:         16,
            nonce_len:       12,
            role:            core::HpkeRole.Recipient,
            ..
        },
        enc_len:         32,
        response_sealed: false,
        ..
    };
    for _ in 32 { o_sess.enc.push(0x11); }
    let nonce16: u8[16] = [1; 16];
    var sealed1: u8[..8192] = [];
    var slen1:   i32        = 0;
    assert(http::ohttp_seal_response(o_sess, nonce16[..], "ok", sealed1, slen1));
    assert(o_sess.response_sealed);
    var slen2: i32 = 0;
    assert(!http::ohttp_seal_response(o_sess, nonce16[..], "ok2", sealed1, slen2));

    // #125: SFV serialization rolls back cleanly on bounded buffer overflow
    var sf_tiny: u8[..4] = [];
    let sf_int = http::SfItem { kind: http::SfType.Integer, int_val: 123456789, .. };
    assert(!http::sf_serialize_item(sf_int, sf_tiny));
    assert(sf_tiny.len == 0);

    // #127: 32+1+32 = 65-byte Content-Type no longer panics
    let mt, ok_mt = http::parse_media_type(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    assert(ok_mt && mt.mime_type.len == 65);

    // #128 & #129: Early Hints CRLF rejection & bounded buffer rollback
    var bad_link = http::EarlyHintLink { .. };
    assert(!http_internal::parse_single_link("</ok\r\nX-Inj: 1>; rel=preload", bad_link));
    var good_link = http::EarlyHintLink { .. };
    assert(http_internal::parse_single_link("</app.css>; rel=preload; as=style; crossorigin", good_link));
    var tiny_eh: u8[..30] = [];
    assert(!http_internal::format_single_early_hint_link(good_link, tiny_eh));
    assert(tiny_eh.len == 0);

    // #130 & #136: bind_json rejects duplicate keys & unescapes \uXXXX keys
    var dto = BindTestDto { .. };
    var vp1 = http::ValidationProblem { .. };
    assert(!http::bind_json("{\"name\":\"a\",\"name\":\"b\"}", dto, vp1));
    var dto2 = BindTestDto { .. };
    var vp2 = http::ValidationProblem { .. };
    assert(http::bind_json("{\"\\u006eame\":\"alice\",\"flag\":true}", dto2, vp2));
    assert(dto2.name[..] == "alice" && dto2.flag);

    // #131 & #132: RFC 9842 empty pattern rejected & RFC 9651 escaping
    assert(!http::url_path_matches_pattern("/any", ""));
    var d_out: u8[..64] = [];
    assert(http::format_dictionary_id_header(d_out, "a\"b\\c"));
    assert(d_out[..] == "\"a\\\"b\\\\c\"");
    var d_ctrl: u8[..64] = [];
    assert(!http::format_dictionary_id_header(d_ctrl, "bad\r\nid"));

    // #133, #134, #135: Status diagnostics, security.txt, HSTS arbitrary-length max-age
    var cstat = http::CacheStatusEntry { .. };
    assert(cstat.cache_name.try_set("cdn"));
    assert(cstat.detail.try_set("hit\"bad"));
    var cs_out: u8[..64] = [];
    assert(http::format_cache_status(cstat, cs_out));
    assert(core::contains(cs_out[..], "\"hit\\\"bad\""));

    let sec_txt = http::parse_security_txt(
        "Contact: javascript:alert(1)\nExpires: 2027-01-01T00:00:00Z\n",
    );
    assert(!sec_txt.is_valid);

    let ma_big, ok_ma1 = http_internal::parse_hsts_max_age("99999999999999999999999999999999999");
    assert(ok_ma1 && ma_big == 9223372036854775807);
    let ma_pad, ok_ma2 = http_internal::parse_hsts_max_age("\"00000000000000000000000000000000000031536000\"");
    assert(ok_ma2 && ma_pad == 31536000);
    print("HTTP_EXT_OK\n");
}

fn test_http3_and_proxy() {
    // #172: proxy rejects duplicate and empty Host headers (RFC 9112 §3.2)
    var ph = http::HeaderMap { .. };
    assert(http::append_header(ph, "Host", "a.example.com"));
    assert(http::append_header(ph, "Host", "b.example.com"));
    assert(!proxy_internal::has_consistent_framing_headers(ph));

    var ph_empty = http::HeaderMap { .. };
    assert(http::append_header(ph_empty, "Host", "   "));
    assert(!proxy_internal::has_consistent_framing_headers(ph_empty));

    var ph_ok = http::HeaderMap { .. };
    assert(http::append_header(ph_ok, "Host", "ok.example.com"));
    assert(proxy_internal::has_consistent_framing_headers(ph_ok));

    // #137: HTTP/3 reap_oldest_finished_stream bounds-checks slot_idx and empty sessions
    var h3_sess = http3::h3_edge_open();
    assert(h3_sess.slot_idx >= 0);
    defer http3::h3_edge_close(h3_sess);
    assert(!http3::reap_oldest_finished_stream(-1));
    assert(!http3::reap_oldest_finished_stream(h3_sess.slot_idx));
    print("H3_PROXY_OK\n");
}

fn main() {
    test_headers_chunked_request_response();
    test_http_cache_ohttp_sfv_and_ext();
    test_http3_and_proxy();
}

// CHECK: HTTP_CORE_OK
// CHECK: HTTP_EXT_OK
// CHECK: H3_PROXY_OK

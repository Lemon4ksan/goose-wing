// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// End-to-end uncut-corner regression suite covering wing packages (Tasks 1, 3, 4, 5, 6):
//   Task 1: fingerprint/ (presets, wire-shaping exports, akamai wire & anomaly, p0f & mss=-1)
//   Task 3: http/cache/ (64KiB/16-entry caps, now_ms, conditional 304/412, unsafe invalidation, ScalableCache)
//   Task 4: http2/ (>64 HPACK slots, large HPACK, CONNECT setting, trailers, PING/SETTINGS, 2-phase GOAWAY, RFC9218)
//   Task 5: wire/ (>4KiB H1, >16KiB H2 CONTINUATION, stream transport CL/TE/103/reads, Retry/Breaker)
//   Task 6: http/ (rewind, try_set_header, bhttp, signatures, ohttp, compression_dict, mime, multipart, sfv, bind/secret/json, misc)
//

// Folded Wave-1A flight module from tests/regress_http_h2_fp_uncut_test.goose.
namespace flight_http_h2_fp;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import json;
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace dto = wing_dto;
namespace fp = wing_fingerprint;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

// ---- Task 1: fingerprint/ -------------------------------------------------

fn test_task1_fingerprint_presets_wire_and_p0f(t: lit::T&) {
    t.run("Chrome Firefox Safari presets and wire-shaping configs") { sub =>
        let chrome = fp::new_client_profile(fp::Profile.Chrome);
        let firefox = fp::new_client_profile(fp::Profile.Firefox);
        let safari = fp::new_client_profile(fp::Profile.Safari);

        sub.assert_true(chrome.tls.ciphers.len > 0, "Chrome TLS suites populated");
        sub.assert_true(firefox.tls.ciphers.len > 0, "Firefox TLS suites populated");
        sub.assert_true(safari.tls.ciphers.len > 0, "Safari TLS suites populated");
        sub.assert_true(fp::name(fp::Profile.Chrome) == "chrome", "Chrome profile name");
        sub.assert_true(fp::name(fp::Profile.Firefox) == "firefox", "Firefox profile name");
        sub.assert_true(fp::name(fp::Profile.Safari) == "safari", "Safari profile name");

        let cfg = fp::to_wire_shaping_config(chrome, 1460, 0x12345678);
        sub.assert_true(cfg.tls.cipher_suites.len > 0, "TLS wire config exported");
        sub.assert_true(cfg.h2.settings.len > 0, "H2 wire config exported");
        sub.assert_true(cfg.tcp.mss > 0, "TCP wire config exported");

        let cs = fp::u16_to_cipher_suite(0x1301);
        sub.assert_true(fp::cipher_suite_to_u16(cs) == 0x1301, "CipherSuite roundtrip 0x1301");
    };

    t.run("Akamai ordering anomaly and wire multi-SETTINGS defense") { sub =>
        var expected = fp::akamai_chrome_preset();
        var reordered = fp::akamai_chrome_preset();
        if reordered.settings.len >= 2 {
            let tmp = reordered.settings[0];
            reordered.settings[0] = reordered.settings[1];
            reordered.settings[1] = tmp;
        }
        let anom, _ = fp::detect_akamai_anomaly(reordered, expected);
        sub.assert_true(anom == fp::AkamaiAnomaly.SettingsMismatch, "Reordered SETTINGS caught");

        var wire_buf: u8[..512] = [];
        sub.assert_true(wire_buf.try_append(rfc::H2_CLIENT_PREFACE[..]), "Append H2 preface");
        sub.assert_true(fp::encode_akamai_handshake_frames(expected, wire_buf), "Encode handshake frames");
        // Append a second SETTINGS frame (empty ACK=0) after initial SETTINGS.
        let extra_hdr = http2::FrameHeader {
            length:     6,
            frame_type: rfc::H2_FRAME_SETTINGS,
            flags:      0,
            stream_id:  0,
        };
        http2::encode_frame_header_to(extra_hdr, wire_buf);
        wire_buf.append_u16_be(0x0003);
        wire_buf.append_u32_be(50);
        sub.assert_true(wire_buf.len > 0, "Append second SETTINGS frame");
        let extracted, ok = fp::extract_akamai_from_wire(wire_buf[..], "m,a,s,p");
        sub.assert_true(ok, "Extract akamai with valid follow-up SETTINGS");
        sub.assert_eq(extracted.settings.len, expected.settings.len, "Initial SETTINGS not polluted by follow-up");
    };

    t.run("profile overflow guards, p0f option parsing, and mss=-1") { sub =>
        var prof = fp::chrome_profile();
        var huge: u8[..600] = [];
        for _ in 600 { huge.push('a'); }
        let ua_before = prof.user_agent.len;
        sub.assert_false(fp::try_set_user_agent(prof, huge[..]), "Oversize UA returns false");
        sub.assert_eq(prof.user_agent.len, ua_before, "Failed try_set_user_agent leaves state intact");

        let p0f_ok, parsed_ok = fp::parse_p0f("4:64+0:0:1460:65535,7:eol+4,nop,mss,ws,sok,ts,?12:df,id+:0");
        sub.assert_true(parsed_ok, "Valid extended p0f options accepted");
        let _, bad_opt = fp::parse_p0f("4:64+0:0:1460:65535,7:bogusopt:df:0");
        sub.assert_false(bad_opt, "Unknown p0f option rejected");
        let wildcard_mss, wm_ok = fp::parse_p0f("4:64+0:0:*:mss*20,7:mss,sok,ts:df:0");
        sub.assert_true(wm_ok && wildcard_mss.mss == -1, "Wildcard mss parsed as -1");
        let opts = fp::to_socket_opts(wildcard_mss, 1460);
        sub.assert_eq(opts.receive_buffer_size, 1460 * 20, "mss == -1 safely uses base_mss in to_socket_opts");
        let tcp_cfg = fp::to_tcp_wire_config(wildcard_mss, 1460);
        sub.assert_eq(tcp_cfg.mss, 1460, "mss == -1 safely resolves base_mss in to_tcp_wire_config");
    };
}

// ---- Task 3: http/cache/ --------------------------------------------------

fn test_task3_http_cache_and_scalable_parity(t: lit::T&) {
    t.run("Cache >4 entries, >4KiB body, 304/412 conditionals, unsafe invalidation, ScalableCache parity") { sub =>
        var cache = http::Cache { .. };
        var ts = http::CacheTimestamps { request_sec: 100, response_sec: 100, now_sec: 100, .. };
        for i in 8 {
            var u: u8[..64] = [];
            let _ = u.try_append("https://cache.test/item/");
            (i as i64).format_i64_dec(u);
            var req = http::new_request("GET", u[..]);
            var res = http::Response { status_code: 200, .. };
            http::set_header(res, "Cache-Control", "public, max-age=3600");
            http::set_header(res, "ETag", "\"v1\"");
            for _ in 5000 { res.body.push('C'); }
            let dec = http::on_response(cache, req, res, ts, -1);
            sub.assert_true(dec.kind == http::ResponseDecisionKind.StoreAndReturn, "Stored >4KiB item");
        }
        sub.assert_eq(cache.entries.len, 8, "Cache stores >4 entries cleanly");

        var hit_req = http::new_request("GET", "https://cache.test/item/0");
        http::set_header(hit_req, "If-None-Match", "\"v1\"");
        let dec_304 = http::lookup(cache, hit_req, 101, 101000000000);
        sub.assert_true(dec_304.kind == http::LookupResultKind.Hit, "If-None-Match hits");
        sub.assert_eq(dec_304.cached_response.status_code, 304, "Conditional If-None-Match returns 304");

        var pre_req = http::new_request("GET", "https://cache.test/item/0");
        http::set_header(pre_req, "If-Match", "\"other\"");
        let dec_412 = http::lookup(cache, pre_req, 101, 102000000000);
        sub.assert_eq(dec_412.cached_response.status_code, 412, "Mismatched If-Match returns 412");

        var patch_req = http::new_request("PATCH", "https://cache.test/item/0");
        let ok_res = http::Response { status_code: 200, .. };
        let _ = http::on_response(cache, patch_req, ok_res, ts, -1);
        let get_after = http::new_request("GET", "https://cache.test/item/0");
        let after_patch = http::lookup(cache, get_after, 102, 0);
        sub.assert_true(after_patch.kind == http::LookupResultKind.Miss, "PATCH invalidated cached GET entry");

        var sc = http::ScalableCache { .. };
        http::init_scalable_cache(sc, 16, 65536);
        var sreq = http::new_request("GET", "https://sc.test/data");
        var sres = http::Response { status_code: 200, .. };
        http::set_header(sres, "Cache-Control", "max-age=10, stale-if-error=60");
        let _ = sres.body.try_set("cached-ok");
        let _ = http::on_response(sc, sreq, sres, ts, -1);
        let err_res = http::Response { status_code: 503, .. };
        let ts_stale = http::CacheTimestamps { request_sec: 120, response_sec: 120, now_sec: 120, .. };
        let rev = http::lookup(sc, sreq, 120, 0);
        let stale_dec = http::on_response(sc, sreq, err_res, ts_stale, rev.entry_idx);
        sub.assert_eq(stale_dec.response.status_code, 200, "ScalableCache stale-if-error serves stale 200");
    };
}

// ---- Task 4 & 5: http2/ & wire/ -------------------------------------------

fn test_task4_5_http2_and_wire(t: lit::T&) {
    t.run("HPACK >64 slots without aliasing + large table + large literal name") { sub =>
        var slots: i32[..72] = [];
        for _ in 70 {
            let sidx, ok = http2::alloc_hpack_slot();
            sub.assert_true(ok && sidx >= 0, "Allocated >64 HPACK slots");
            slots.push(sidx);
        }
        sub.assert_true(slots[65] != slots[0], "Slot >=64 does not alias slot 0");
        for &sid in slots { http2::free_hpack_slot(sid); }
        sub.assert_true(http2::hpack_pool_trim(), "hpack_pool_trim reclaims warm HPACK slot to 0");
        sub.assert_false(http2::hpack_pool_trim(), "hpack_pool_trim is idempotent when empty");
        let re_idx, re_ok = http2::alloc_hpack_slot();
        sub.assert_true(re_ok && re_idx >= 0, "alloc_hpack_slot succeeds after trim");
        http2::free_hpack_slot(re_idx);
        sub.assert_true(http2::hpack_pool_trim(), "hpack_pool_trim reclaims after re-use");
    };

    t.run("H2EdgeSession CONNECT setting, trailers, PING/SETTINGS, 2-phase GOAWAY, stream IDs") { sub =>
        var sess = http2::h2_edge_open(128, 65535, true);
        var out_wire: u8[>..] = [];
        let _ = http2::h2_edge_drain_wire(sess, out_wire);
        sub.assert_true(out_wire.len > 0, "Initial SETTINGS emitted");

        var client_preface: u8[>..] = [];
        let _ = client_preface.try_append(rfc::H2_CLIENT_PREFACE[..]);
        let empty_set = http2::FrameHeader {
            length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: 0, stream_id: 0,
        };
        http2::encode_frame_header_to(empty_set, client_preface);
        var enc_dt = http2::new_dynamic_table(4096);
        var hdrs = http::HeaderMap { .. };
        let pseudo = http2::PseudoHeaders {
            method:        "POST", scheme: "https", authority: "ex.test", path: "/up", has_method: true, has_scheme: true,
            has_authority: true, has_path: true, ..
        };
        let _ = wire::encode_h2_headers_frame_from_map(enc_dt, 1, pseudo, hdrs, false, client_preface);
        let _, ok_feed = http2::h2_edge_feed(sess, client_preface[..]);
        sub.assert_true(ok_feed, "Fed client preface, SETTINGS, and stream 1 HEADERS");

        var resp_h = http::HeaderMap { .. };
        sub.assert_true(http2::h2_edge_send_headers(sess, 1, 200, resp_h, false), "Send response HEADERS");
        var q_written, q_ok = http2::h2_edge_queue_data(sess, 1, "body-1", false);
        sub.assert_true(q_ok && q_written == 6, "Queued DATA via RFC 9218 write scheduler");
        let flushed = http2::h2_edge_flush_writes(sess);
        sub.assert_true(flushed > 0, "Flushed scheduled writes");
        var tr = http::HeaderMap { .. };
        http::set_header(tr, "x-tr", "ok");
        sub.assert_true(http2::h2_edge_send_trailers(sess, 1, tr), "Send response trailers");

        var c_pre3: u8[>..] = [];
        let _ = wire::encode_h2_headers_frame_from_map(enc_dt, 3, pseudo, hdrs, false, c_pre3);
        let _, ok_feed3 = http2::h2_edge_feed(sess, c_pre3[..]);
        sub.assert_true(ok_feed3, "Fed stream 3 HEADERS");
        sub.assert_true(http2::h2_edge_send_headers(sess, 3, 200, resp_h, false), "Send stream 3 response HEADERS");
        var tr_arena = http::OverflowArena { .. };
        sub.assert_true(
            http2::h2_edge_send_trailers_spill(sess, 3, tr, tr_arena),
            "Send response trailers via OverflowArena",
        );

        var cli_conn = http2::Connection { is_server: false, enable_push: true, .. };
        sub.assert_eq(
            http2::reserve_push_stream(cli_conn, 2),
            rfc::H2_ERR_NO_ERROR,
            "Client reserves even push stream 2",
        );
        sub.assert_eq(
            http2::reserve_push_stream(cli_conn, 3),
            rfc::H2_ERR_PROTOCOL_ERROR,
            "Odd push stream 3 rejected",
        );
        sub.assert_eq(
            http2::record_stream_status(cli_conn, 2, 103),
            rfc::H2_ERR_NO_ERROR,
            "Record 103 interim status",
        );
        sub.assert_eq(
            http2::record_stream_status(cli_conn, 2, 200),
            rfc::H2_ERR_NO_ERROR,
            "Record 200 final status",
        );
        sub.assert_eq(
            http2::record_stream_status(cli_conn, 2, 101),
            rfc::H2_ERR_PROTOCOL_ERROR,
            "Reject 101 status in H2",
        );
        sub.assert_true(http2::h2_edge_send_ping(sess, 0x0102030405060708, false), "Send PING");
        let custom_s: http2::H2Setting[1] = [http2::H2Setting { id: rfc::H2_SETTING_MAX_CONCURRENT_STREAMS, value: 64 }];
        sub.assert_true(http2::h2_edge_send_settings(sess, custom_s[..]), "Send SETTINGS");
        sub.assert_true(http2::h2_edge_begin_graceful_shutdown(sess, 0), "Phase 1 graceful GOAWAY");
        sub.assert_true(http2::h2_edge_finish_graceful_shutdown(sess, 0), "Phase 2 final GOAWAY");
        http2::h2_edge_close(sess);
        sub.assert_true(http2::h2_edge_trim_pools(), "h2_edge_trim_pools reclaims warm edge pools to 0");
        sub.assert_false(http2::h2_edge_trim_pools(), "h2_edge_trim_pools is idempotent when empty");
    };

    t.run("wire >4KiB H1, >16KiB H2 CONTINUATION, reject 101 pseudo, RetryService reset/backoff") { sub =>
        var big_req = http::new_post("https://ex.test/big");
        var big_val: u8[..4600] = [];
        for _ in 4600 { big_val.push('H'); }
        sub.assert_true(http::try_set_header(big_req, "X-Big", big_val[..]), "Set >4KiB header");
        var h1_out: u8[>..] = [];
        sub.assert_true(
            wire::encode_h1_request(
                "POST", "/big", "ex.test", big_req.headers, "", wire::H1HeaderFilterMode.PreserveAll, h1_out,
            ),
            "encode_h1_request >4KiB succeeds",
        );

        var st = wire::WireHpackState { .. };
        var big_hdrs = http::HeaderMap { .. };
        for i in 6 {
            var hname: u8[..16] = [];
            let _ = hname.try_append("x-pad-");
            (i as i64).format_i64_dec(hname);
            var hv: u8[..3200] = [];
            for _ in 3200 { hv.push('A' + (i as u8)); }
            http::set_header(big_hdrs, hname[..], hv[..]);
        }
        let p200, ok_p200 = wire::make_h2_response_pseudo(200);
        sub.assert_true(ok_p200, "make_h2_response_pseudo(200) ok");
        let _, ok_p101 = wire::make_h2_response_pseudo(101);
        sub.assert_false(ok_p101, "make_h2_response_pseudo(101) rejected");
        var h2_out: u8[>..] = [];
        sub.assert_true(
            wire::encode_h2_headers_frame_from_map(st, 1, p200, big_hdrs, true, h2_out, 16384),
            "encode_h2_headers_frame_from_map >16KiB CONTINUATION succeeds",
        );
        sub.assert_true(h2_out.len > 16384, "CONTINUATION frames emitted");

        var retry = wire::RetryService<wire::NoOpStage> {
            config:                 wire::RetryConfig { max_attempts: 2, base_backoff_ms: 1, max_backoff_ms: 2, .. },
            retries_executed:       5,
            budget_exhausted_count: 2,
            ..
        };
        wire::reset_retry_service(retry);
        sub.assert_eq(retry.retries_executed, 0, "reset_retry_service clears counters");
        sub.assert_eq(retry.config.budget_tokens, retry.config.budget_max, "reset_retry_service restores budget");
    };
}

// ---- Task 6: http/ core & extensions --------------------------------------

struct InnerSecDto {
    token: core::Secret<u8[..64]> = core::Secret<u8[..64]> { .. },
}

struct OuterSecDto {
    opt_tag: core::Opt<u8[..32]>                   = core::Opt<u8[..32]> { .. },
    non_emp: dto::NonEmpty<core::Secret<u8[..32]>> = dto::NonEmpty<core::Secret<u8[..32]>> { .. },
    nested:  InnerSecDto                           = InnerSecDto { .. },
}

fn wing_http::zeroize_if_secret(v: flight_http_h2_fp::InnerSecDto&) {
    http::zeroize_struct_secrets(v);
}

fn wing_http::encode_json_field_unredacted(
    v:   const flight_http_h2_fp::InnerSecDto&,
    out: u8[>..]&,
) {
    http::encode_json_struct_unredacted(v, out);
}

struct OptHeaderDto {
    x_opt: core::Opt<i32> = core::Opt<i32> { .. },
}

struct OptCookieDto {
    c_opt: core::Opt<u8[..16]> = core::Opt<u8[..16]> { .. },
}

struct StrictBindDto {
    name:  u8[..16] = [],
    count: i32      = 0,
}

fn test_task6_http_core_bhttp_sig_ohttp_dict(t: lit::T&) {
    t.run("Request rewind >4KiB, try_set_header, try_get_set_cookie >1KiB, try_merge_with_headers_304") { sub =>
        var req = http::new_post("https://ex.test/rw");
        var big_body: u8[>..] = [];
        for _ in 6000 { big_body.push('B'); }
        http::set_request_body(req, big_body[..]);
        sub.assert_false(req.rewindable || http::rewind_body(req), "rewind_body >4KiB marks unrewindable");

        var hdr_big: u8[..4200] = [];
        for _ in 4200 { hdr_big.push('X'); }
        sub.assert_false(http::try_set_header(req, "Set-Cookie", hdr_big[..]), "try_set_header rejects >4096B value");
        sub.assert_true(req.headers.append_header("Set-Cookie", hdr_big[..]), "4200B Set-Cookie seeded directly");
        var cookies: u8[..4096][>..] = [];
        sub.assert_false(req.headers.try_get_set_cookie(cookies), "Oversize >4096B Set-Cookie returns false");

        var ok_sc: u8[..2048] = [];
        for _ in 2048 { ok_sc.push('Y'); }
        http::set_header(req, "Set-Cookie", ok_sc[..]);
        sub.assert_true(req.headers.try_get_set_cookie(cookies) && cookies.len == 1, "2048B Set-Cookie extracted");

        var cached_h = http::HeaderMap { .. };
        http::set_header(cached_h, "etag", "\"v1\"");
        var resp_304 = http::HeaderMap { .. };
        http::set_header(resp_304, "etag", "\"v2\"");
        sub.assert_true(http::try_merge_with_headers_304(cached_h, resp_304), "try_merge_with_headers_304 ok");
        sub.assert_bytes_eq(http::get_header(cached_h, "etag"), "\"v2\"", "Merged 304 ETag updated");
    };

    t.run("BHTTP indeterminate-length 2/3, 1xx informational, trailers, and >4KiB body") { sub =>
        var b_req = http::BhttpRequest { method: "POST", scheme: "https", authority: "ex.test", target: "/b", .. };
        for _ in 5000 { let _ = b_req.body.try_push('D'); }
        b_req.body_len = 5000;
        http::set_header(b_req.headers, "content-type", "text/plain");
        http::set_header(b_req.trailers, "x-digest", "ok");
        var wire_req: u8[>..] = [];
        let n_req = http::bhttp_encode_request_indeterminate(b_req, wire_req);
        sub.assert_true(n_req > 5000 && wire_req[0] == http::BHTTP_FRAME_INDET_LEN_REQUEST, "Indet BHTTP request");
        var d_req = http::BhttpRequest { .. };
        sub.assert_true(http::bhttp_decode_request(wire_req[..], d_req), "Decode indet BHTTP request");
        sub.assert_eq(d_req.body_len, 5000, "Decoded >4KiB BHTTP body");
        sub.assert_bytes_eq(http::get_header(d_req.trailers, "x-digest"), "ok", "Preserved BHTTP request trailers");

        var info = http::BhttpInfoResponse { status: 103, .. };
        http::set_header(info.headers, "link", "</style.css>; rel=preload");
        var b_res = http::BhttpResponse { status: 200, .. };
        let _ = b_res.informational.try_push(info);
        http::set_header(b_res.headers, "content-type", "text/plain");
        http::set_header(b_res.trailers, "x-end", "yes");
        let _ = b_res.body.try_set("final");
        b_res.body_len = 5;
        var wire_res: u8[>..] = [];
        let n_res = http::bhttp_encode_response_indeterminate(b_res, wire_res);
        sub.assert_true(n_res > 0 && wire_res[0] == http::BHTTP_FRAME_INDET_LEN_RESPONSE, "Indet BHTTP response");
        var d_res = http::BhttpResponse { .. };
        sub.assert_true(http::bhttp_decode_response(wire_res[..], d_res), "Decode indet BHTTP response");
        sub.assert_eq(d_res.informational.len, 1, "Preserved 1xx informational response");
        sub.assert_bytes_eq(http::get_header(d_res.trailers, "x-end"), "yes", "Preserved BHTTP response trailers");
    };

    t.run("RFC 9421 signatures (@query-param, params, origin-form Host, P-384, multi-sig)") { sub =>
        var req = http::new_post("/items?a=1&b=hello%20world");
        http::set_header(req, "Host", "api.example.com");
        http::set_header(req, "Example-Dict", "  a=1,   b=(2 3) ");
        http::set_header(req.trailers, "X-Tr", "trailer-val");

        var p384_priv: u8[48] = [0; 48];
        p384_priv[47] = 1;
        var p384_pub = core::ecdsa_p384_public_key(p384_priv);
        var sp = http::SignatureParams {
            label:   "sig1", key_id: "k384", alg: http::SIG_ALG_ECDSA_P384_SHA384,
            created: 1700000000, ..
        };
        sp.components.push("@method");
        sp.components.push("@authority");
        sp.components.push("\"@query-param\";name=\"b\"");
        sp.components.push("\"example-dict\";sf");
        sp.components.push("\"example-dict\";key=\"a\"");
        sp.components.push("\"example-dict\";bs");
        sp.components.push("\"x-tr\";tr");

        sub.assert_true(http::sign_request(req, sp, p384_priv[..]), "Sign with P-384 + @query-param + params");
        sub.assert_true(
            http::verify_signature(req, "sig1", sp, p384_pub[..], 1700000010),
            "Verify P-384 + @query-param + params",
        );
    };

    t.run("OHTTP >8KiB, AES-256-GCM, and replay cache LRU eviction past 64/256") { sub =>
        let skR: const u8[32] = [0x42; 32];
        let pkR = core::x25519_base_scalarmult(skR);
        var cfg = http::OhttpKeyConfig {
            key_id: 7, aead_id: rfc::HPKE_AEAD_AES_256_GCM, public_key_len: 32, ..
        };
        let _ = cfg.public_key.try_append(pkR[..]);
        var breq = http::BhttpRequest { method: "POST", scheme: "https", authority: "ex.test", target: "/ohttp", .. };
        for _ in 10000 { let _ = breq.body.try_push('O'); }
        breq.body_len = 10000;
        var enc:     u8[>..] = [];
        var enc_len: i32     = 0;
        var ohttp_sess = http::OhttpSession { .. };
        var eph0: u8[32] = [0x24; 32];
        sub.assert_true(
            http::ohttp_seal_bhttp_request(cfg, eph0, breq, enc, enc_len, ohttp_sess),
            "OHTTP AES-256-GCM >8KiB seal",
        );
        var opened = http::BhttpRequest { .. };
        var srv_sess = http::OhttpSession { .. };
        sub.assert_true(
            http::ohttp_open_bhttp_request(skR[..], enc[..enc_len], opened, srv_sess),
            "OHTTP AES-256-GCM >8KiB open",
        );
        sub.assert_eq(opened.body_len, 10000, "OHTTP roundtrip 10KB body");

        var rc = http::OhttpReplayCache { ttl_sec: 10000, .. };
        var ok_cap = true;
        var last_enc:      u8[..256]     = [];
        var last_len:      i32           = 0;
        var open_out:      u8[..256]     = [];
        var open_len:      i32           = 0;
        var prev_encs:     u8[32][..256] = [];
        var distinct_encs: i64           = 0;
        for idx in 256 {
            var eph: u8[32] = [0x11; 32];
            eph[0] = ((idx << 3) & 0xF8) as u8;
            eph[1] = ((idx >> 5) & 0xFF) as u8;
            var s_cli = http::OhttpSession { .. };
            var s_srv = http::OhttpSession { .. };
            last_enc.clear();
            if !http::ohttp_seal_request(cfg, eph, "hi", last_enc, last_len, s_cli) {
                ok_cap = false;
                break;
            }
            if last_len >= rfc::OHTTP_HDR_LEN + 32 {
                let enc_pub = last_enc[rfc::OHTTP_HDR_LEN..rfc::OHTTP_HDR_LEN + 32];
                var seen = false;
                for &pe in prev_encs {
                    if pe[..] == enc_pub {
                        seen = true;
                        break;
                    }
                }
                if !seen {
                    var copy_pub: u8[32] = [0; 32];
                    copy_pub[..].copy_from(enc_pub);
                    if prev_encs.try_push(copy_pub) {
                        distinct_encs += 1;
                    }
                }
            }
            if !http::ohttp_open_request_checked(rc, skR[..], last_enc[..last_len], 100 + idx, open_out, open_len, s_srv) {
                ok_cap = false;
                break;
            }
        }
        sub.assert_eq(distinct_encs, 256, "Fixture generated 256 distinct encapsulated keys");
        sub.assert_true(ok_cap, "Replay cache accepts 256 active entries past legacy 64 cap");
        var eph_extra: u8[32]    = [0x55; 32];
        var enc_extra: u8[..256] = [];
        var len_extra: i32       = 0;
        var s_cli_x = http::OhttpSession { .. };
        var s_srv_x = http::OhttpSession { .. };
        sub.assert_true(http::ohttp_seal_request(cfg, eph_extra, "hi", enc_extra, len_extra, s_cli_x), "seal extra OHTTP");
        sub.assert_false(
            http::ohttp_open_request_checked(rc, skR[..], enc_extra[..len_extra], 500, open_out, open_len, s_srv_x),
            "Full active replay cache fails closed within TTL (Alert #440)",
        );
        sub.assert_true(
            http::ohttp_open_request_checked(rc, skR[..], enc_extra[..len_extra], 10200, open_out, open_len, s_srv_x),
            "Expired slot reused via LRU once oldest entries pass TTL",
        );
        var s_dup = http::OhttpSession { .. };
        sub.assert_false(
            http::ohttp_open_request_checked(rc, skR[..], last_enc[..last_len], 10201, open_out, open_len, s_dup),
            "Replay of recent non-expired OHTTP request still blocked",
        );
    };

    t.run("Compression dictionary >2KiB/>16KiB, match-dest, URLPattern :param") { sub =>
        var dcache = http::DictionaryCache { .. };
        var dbytes: u8[..4096] = [];
        for _ in 3000 { dbytes.push('K'); }
        let hdr = "match=\"/assets/:kind/*\", id=\"d1\", match-dest=(\"document\" \"script\")";
        let dparams, ok_dp = http::parse_use_as_dictionary_header(hdr);
        sub.assert_true(ok_dp, "parse_use_as_dictionary_header ok");
        sub.assert_true(
            http::dictionary_cache_insert_params(dcache, "https://cdn.test", dparams, dbytes[..], 100),
            "Insert >2KiB compression dict",
        );
        let _, miss_ok = http::dictionary_lookup_for_request(
            dcache, "https://cdn.test", "/assets/js/app.js", 101, "image",
        );
        sub.assert_false(miss_ok, "match-dest mismatch rejected");
        let _, hit_ok = http::dictionary_lookup_for_request(
            dcache, "https://cdn.test", "/assets/js/app.js", 101, "script",
        );
        sub.assert_true(hit_ok, "URLPattern :param + match-dest matched");
    };
}

fn test_task6_http_mime_multipart_sfv_bind_misc(t: lit::T&) {
    t.run("mime 128B subtype + RFC 5987, multipart CSPRNG & streaming, SFV Decimal/unescape/15-digit") { sub =>
        let long_ct = "application/vnd.openxmlformats-officedocument.wordprocessingml.document; filename*=UTF-8''hello%20world.docx";
        let mt, ok_mt = http::parse_media_type(long_ct);
        sub.assert_true(ok_mt && mt.subtype.len > 60, "Long 71B MIME subtype parsed");
        var fname: u8[..64] = [];
        sub.assert_true(http::filename(mt, fname) && fname[..] == "hello world.docx", "RFC 5987 filename* decoded");

        let b1, ob1 = http::generate_multipart_boundary();
        let b2, ob2 = http::generate_multipart_boundary();
        sub.assert_true(ob1 && ob2 && b1[..] != b2[..], "CSPRNG boundaries are unique");

        var sw, ok_sw = http::new_multipart_stream_writer("bnd-stream");
        sub.assert_true(ok_sw, "new_multipart_stream_writer ok");
        var mwire: u8[>..] = [];
        sub.assert_true(
            http::stream_part_begin(sw, "field1", "a.txt", "text/plain", mwire) &&
            http::stream_part_chunk(sw, "hello ", mwire) &&
            http::stream_part_chunk(sw, "stream", mwire) &&
            http::stream_part_end(sw, mwire) &&
            http::stream_multipart_finish(sw, mwire),
            "Streaming multipart writer serialized",
        );
        var sp, err_sp = http::init_multipart_stream_parser("bnd-stream");
        sub.assert_true(err_sp == http::MultipartError.None, "init_multipart_stream_parser ok");
        let err_feed = http::feed_multipart_stream(sp, mwire[..]);
        sub.assert_true(err_feed == http::MultipartError.None, "feed_multipart_stream ok");
        var ev_count:  i64      = 0;
        var seen_data: u8[..64] = [];
        var cur_part = http::MultipartPart { .. };
        var cur_chunk: u8[>..] = [];
        loop {
            cur_chunk.clear();
            let ev = http::next_multipart_stream_event(sp, cur_part, cur_chunk);
            if ev == http::MultipartStreamEvent.NeedMore ||
               ev == http::MultipartStreamEvent.Complete ||
               ev == http::MultipartStreamEvent.Error {
                break;
            }
            ev_count += 1;
            if ev == http::MultipartStreamEvent.PartData {
                let _ = seen_data.try_append(cur_chunk[..]);
            }
        }
        sub.assert_true(ev_count >= 3 && seen_data[..] == "hello stream", "Streaming multipart parser decoded part");

        var dec_item = http::SfItem { kind: http::SfType.Decimal, dec_val: 12.345, .. };
        var dec_out: u8[..64] = [];
        sub.assert_true(http::sf_serialize_item(dec_item, dec_out) && dec_out[..] == "12.345", "Decimal dec_val serialized");

        var big_int = http::SfItem { kind: http::SfType.Integer, int_val: 1000000000000000, .. };
        var big_out: u8[..64] = [];
        sub.assert_false(http::sf_serialize_item(big_int, big_out), "16-digit integer rejected per RFC 8941");

        var sfv_item = http::SfvItem { .. };
        sub.assert_true(http::parse_sfv_item("\"a\\\"b\";k=\"c\\\\d\"", sfv_item), "Parse escaped SFV item");
        var sout: u8[..64] = [];
        sub.assert_true(
            http::sfv_serialize_item(sfv_item, sout) && sout[..] == "\"a\\\"b\";k=\"c\\\\d\"",
            "No double-escape in SFV item + param roundtrip",
        );

        let pi, ok_pi = http::parse_sf_item("\"a\\\"b\";k=\"c\\\\d\"");
        var plist: http::SfParameterizedItem[..4] = [];
        let _ = plist.try_push(pi);
        var lout: u8[..64] = [];
        sub.assert_true(
            ok_pi && http::sf_serialize_list(plist[..], lout) && lout[..] == "\"a\\\"b\";k=\"c\\\\d\"",
            "sf_serialize_list preserves escaped quotes/backslashes cleanly",
        );

        var dentries: http::SfDictEntry[..2] = [];
        let _ = dentries.try_push(http::SfDictEntry {
            key: "a", item: http::SfItem { kind: http::SfType.Integer, int_val: 7, .. }, ..
        });
        let _ = dentries.try_push(http::SfDictEntry {
            key: "b", item: http::SfItem { kind: http::SfType.Boolean, bool_val: true, .. }, ..
        });
        var dout: u8[..64] = [];
        sub.assert_true(
            http::sf_serialize_dict(dentries[..], dout) && dout[..] == "a=7, b",
            "sf_serialize_dict serializes RFC 8941 dictionary",
        );
    };

    t.run("bind Opt<T> headers/cookies, secret nested recursion, JsonWriter depth>16, lenient u64") { sub =>
        var hreq = http::new_get("/bind");
        http::set_header(hreq, "x-opt", "42");
        http::set_header(hreq, "Cookie", "c-opt=val1");
        var ob_h = OptHeaderDto { .. };
        var ob_c = OptCookieDto { .. };
        var vp = http::ValidationProblem { .. };
        sub.assert_true(
            http::bind_headers(hreq.headers, ob_h, vp) && ob_h.x_opt.present && ob_h.x_opt.value == 42,
            "bind_headers Opt<T>",
        );
        sub.assert_true(
            http::bind_cookies(http::get_header(hreq.headers, "Cookie"), ob_c, vp) &&
            ob_c.c_opt.present && ob_c.c_opt.value[..] == "val1",
            "bind_cookies Opt<T>",
        );

        var outer = OuterSecDto { .. };
        let _ = outer.non_emp.val.val.try_set("top-secret");
        let _ = outer.nested.token.val.try_set("nested-sec");
        var unred: u8[>..] = [];
        http::encode_json_struct_unredacted(outer, unred);
        sub.assert_true(
            goose_core::contains(unred[..], "nested-sec") && goose_core::contains(unred[..], "top-secret"),
            "Nested struct + NonEmpty secrets unredacted",
        );
        http::zeroize_struct_secrets(outer);
        sub.assert_eq(outer.nested.token.val.len, 0, "Nested struct secret wiped");

        var jbuf: u8[>..] = [];
        var jw = http::json_writer(jbuf);
        http::begin_obj(jw);
        for _ in 29 {
            http::key_obj(jw, "n");
        }
        http::field_i64(jw, "a", 1);
        http::field_i64(jw, "b", 2);
        for _ in 30 {
            http::end_obj(jw);
        }
        sub.assert_true(
            jw.depth == 0 && goose_core::contains(jbuf[..], "\"a\":1,\"b\":2"),
            "JsonWriter supports depth 30 > 16 with comma tracking",
        );

        var u64_val: u64 = 123;
        var r_neg = json::reader("-5");
        http::json_decode_lenient(u64_val, r_neg);
        sub.assert_eq(u64_val, 0, "Lenient u64 clamps negative to 0");

        var sdto = StrictBindDto { .. };
        var svp = http::ValidationProblem { .. };
        sub.assert_false(
            http::bind_json_strict("{\"name\":\"ok\"}", sdto, svp),
            "bind_json_strict rejects missing required field",
        );
        var svp2 = http::ValidationProblem { .. };
        sub.assert_true(
            http::bind_json_strict("{\"name\":\"ok\",\"count\":3}", sdto, svp2) && sdto.count == 3,
            "bind_json_strict accepts complete object",
        );
    };

    t.run("digest_fields, resumable_upload, altsvc, layers, problem, status_diagnostics, negotiate") { sub =>
        var dreq = http::new_get("/d");
        http::set_header(dreq, "Want-Repr-Digest", "sha-256=5");
        var dres = http::Response { status_code: 200, .. };
        let _ = dres.body.try_set("payload");
        sub.assert_true(http::apply_response_digest_if_wanted(dreq, dres), "apply_response_digest_if_wanted");
        sub.assert_true(http::has_header(dres, "Repr-Digest"), "Repr-Digest emitted on Want-Repr-Digest");

        var up = http::init_resumable_upload(1024);
        var r_unknown_len = http::Response { status_code: 201, .. };
        var st_u = http::init_resumable_upload(0);
        http::set_header(r_unknown_len, "Location", "https://good.example/uploads/2");
        http::set_header(r_unknown_len, "Upload-Offset", "100");
        http::set_header(r_unknown_len, "Upload-Length", "1000");
        http::set_header(r_unknown_len, "Upload-Complete", "?1");
        sub.assert_false(
            http::handle_creation_response(r_unknown_len, st_u, "https://good.example/uploads"),
            "rejects Upload-Complete: ?1 when offset < Upload-Length header",
        );
        var creq = http::Request { .. };
        var long_ep: u8[..900] = [];
        let _ = long_ep.try_append("https://up.test/");
        for _ in 800 { let _ = long_ep.try_push('a'); }
        sub.assert_true(http::format_upload_creation_request(creq, long_ep[..], "", false, 1024), ">512B URL + Upload-Length");
        sub.assert_bytes_eq(http::get_header(creq.headers, "Upload-Length"), "1024", "Upload-Length emitted");
        var r104 = http::Response { status_code: 104, .. };
        http::set_header(r104.headers, "Location", long_ep[..]);
        http::set_header(r104.headers, "Upload-Offset", "128");
        sub.assert_true(http::handle_creation_response(r104, up) && up.interrupted_104 && up.offset == 128, "104 handled");
        var r409 = http::Response { status_code: 409, .. };
        http::set_header(r409.headers, "Upload-Offset", "256");
        sub.assert_false(http::handle_chunk_response(r409, up), "409 returns false");
        sub.assert_true(up.conflict && up.offset == 256, "409 syncs offset");
        var del_req = http::Request { .. };
        sub.assert_true(http::format_upload_cancel_request(del_req, up.upload_url[..]), "DELETE cancel request");
        var del_res = http::Response { status_code: 204, .. };
        sub.assert_true(http::handle_cancel_response(del_res, up) && up.upload_url.len == 0, "Cancel response handled");

        var ac = http::AltSvcCache { .. };
        var ep_out = http::AltSvcEndpoint { .. };
        http::update(ac, "ex.test:443", "h2=\"alt.ex.test:8443\"; ma=60", 100);
        sub.assert_true(http::lookup_proto(ac, "ex.test:443", "h2", 110, ep_out), "Generic lookup_proto h2");
        var abuf: u8[..128] = [];
        sub.assert_true(http::format_altsvc_header(abuf, "h3", 443, 60, true, "alt.ex.test"), "Alt-Svc host formatting");

        var hsts = http::HstsUpgradeLayer { .. };
        var hreq = http::new_get("https://hsts.test/");
        var hres = http::Response { status_code: 200, .. };
        http::set_header(hres, "Strict-Transport-Security", "max-age=3600");
        let _ = http::on_response(hsts, hreq, hres);
        var clreq = http::new_get("http://hsts.test/home");
        let _ = http::on_request(hsts, clreq, hres);
        sub.assert_true(goose_core::starts_with(clreq.url[..], "https://"), "HstsUpgradeLayer upgraded using live clock");

        var tiny_prob: u8[..12] = [];
        let prob = http::ProblemDetails { status: 400, title: "Too long for 12 bytes", .. };
        sub.assert_false(http::serialize_problem_details(prob, tiny_prob), "problem overflow fails");
        sub.assert_eq(tiny_prob.len, 0, "problem overflow rolls back out");

        var c_entries: http::CacheStatusEntry[..8] = [];
        let c_n = http::parse_cache_status_header("Edge; hit; ttl=0; detail=\"hit\\\"esc\"", c_entries);
        sub.assert_eq(c_n, 1, "Parsed Cache-Status with ttl=0 and escaped detail");
        sub.assert_bytes_eq(c_entries[0].detail[..], "hit\"esc", "Unescaped detail string");
        var cs_fmt: u8[..128] = [];
        sub.assert_true(http::format_cache_status(c_entries[0], cs_fmt) && goose_core::contains(cs_fmt[..], "ttl=0"), "ttl=0 emitted");

        let media_cands: (const u8[:])[2] = ["text/html;level=2", "text/html;level=1"];
        sub.assert_bytes_eq(
            http::negotiate_accept("text/html;level=1;q=0.9, text/html;q=0.5", media_cands[..]),
            "text/html;level=1",
            "Media parameter specificity matched",
        );
        let enc_cands: (const u8[:])[2] = ["br", "identity"];
        sub.assert_bytes_eq(http::negotiate_encoding("gzip", enc_cands[..]), "identity", "Implicit identity fallback");
        sub.assert_bytes_eq(http::negotiate_encoding("identity;q=0", enc_cands[..]), "", "Explicit identity;q=0 rejected");
    };
}

fn test_http_scan_residuals(t: lit::T&) {
    t.run("#776 freshen_304_entry_common strips <target>-cache-control on 304 Cache-Control") { sub =>
        var opts = http::CacheOptions { shared: true, .. };
        let _ = opts.target_name.try_set("fastly");
        var entry = http::CachedEntry {
            url_hash:    http_internal::hash_fnv1a("http://example.com/item"),
            status_code: 200,
            is_valid:    true,
            ..
        };
        let _ = entry.url.try_set("http://example.com/item");
        let _ = entry.method.try_set("GET");
        let _ = http::append_header(entry.headers, "Fastly-Cache-Control", "max-age=600");
        var resp304 = http::Response { status_code: 304, .. };
        let _ = http::append_header(resp304.headers, "Cache-Control", "no-store");
        let ts = http::CacheTimestamps { now_sec: 100, request_sec: 99, response_sec: 100, .. };
        var should_detach = false;
        var out_resp = http::Response { .. };
        let empty_hdrs = http::HeaderMap { .. };
        let ok = http_internal::freshen_304_entry_common(
            entry, opts, resp304, ts, empty_hdrs, "http://example.com/item", "GET",
            should_detach, out_resp,
        );
        sub.assert_true(ok, "304 freshen succeeded");
        sub.assert_true(should_detach && !entry.is_valid, "no-store 304 evicts entry despite stale Fastly-Cache-Control");
        sub.assert_false(http::has_header(entry.headers, "Fastly-Cache-Control"), "Fastly-Cache-Control stripped");

        var entry_b = http::CachedEntry {
            url_hash:    http_internal::hash_fnv1a("http://example.com/item"),
            status_code: 200,
            is_valid:    true,
            ..
        };
        let _ = entry_b.url.try_set("http://example.com/item");
        let _ = entry_b.method.try_set("GET");
        let _ = http::append_header(entry_b.headers, "fastly", "max-age=600");
        var resp304_b = http::Response { status_code: 304, .. };
        let _ = http::append_header(resp304_b.headers, "Cache-Control", "max-age=60");
        let _ = http::append_header(resp304_b.headers, "Fastly-Cache-Control", "max-age=10");
        let ok_b = http_internal::freshen_304_entry_common(
            entry_b, opts, resp304_b, ts, empty_hdrs, "http://example.com/item", "GET",
            should_detach, out_resp,
        );
        sub.assert_true(ok_b && !http::has_header(entry_b.headers, "fastly"), "stale bare target header removed");
        sub.assert_true(http::has_header(entry_b.headers, "Fastly-Cache-Control"), "new suffixed target header kept");

        let shared_opts = http::CacheOptions { shared: true, .. };
        var entry_c = http::CachedEntry {
            url_hash:    http_internal::hash_fnv1a("http://example.com/item"),
            status_code: 200,
            is_valid:    true,
            ..
        };
        let _ = entry_c.url.try_set("http://example.com/item");
        let _ = entry_c.method.try_set("GET");
        let _ = http::append_header(entry_c.headers, "Cache-Control", "max-age=600");
        let _ = http::append_header(entry_c.headers, "CDN-Cache-Control", "max-age=10");
        var resp304_c = http::Response { status_code: 304, .. };
        let _ = http::append_header(resp304_c.headers, "CDN", "edge");
        let ok_c = http_internal::freshen_304_entry_common(
            entry_c, shared_opts, resp304_c, ts, empty_hdrs, "http://example.com/item", "GET",
            should_detach, out_resp,
        );
        sub.assert_true(ok_c && !should_detach, "bare CDN 304 freshen succeeded");
        sub.assert_true(
            http::has_header(entry_c.headers, "CDN-Cache-Control"),
            "bare CDN header does not strip CDN-Cache-Control",
        );
        sub.assert_eq(entry_c.cc.max_age, 10, "CDN-Cache-Control max-age=10 retained");
    };

    t.run("#780 ensure_json_document_valid validates r.pos > 0 and preserves nested callers") { sub =>
        var bad_buf: u8[>..] = [];
        bad_buf.append("x ");
        for _ in 70 { bad_buf.push('['); }
        for _ in 70 { bad_buf.push(']'); }
        var r_bad = json::reader(bad_buf[..]);
        r_bad.pos = 2;
        sub.assert_false(http::ensure_json_document_valid(r_bad), "deep JSON at r.pos > 0 rejected");
        sub.assert_true(r_bad.error.len > 0, "reader error populated");

        var r_nested = json::reader("{\"a\":[1,2]}");
        r_nested.pos = 5;
        sub.assert_true(http::ensure_json_document_valid(r_nested), "nested array inside outer object accepted");
    };

    t.run("#793 consume_chunk_data distinguishes BodyTooLarge from ChunkSizeOverflow") { sub =>
        var body: u8[>..] = [];
        body.resize(http::MAX_CHUNKED_BODY_BYTES, 0);
        var cur: i64 = 0;
        let err = http_internal::consume_chunk_data("x\r\n", cur, 1, body);
        sub.assert_eq(err, http::ChunkedDecodeError.BodyTooLarge, "exceeding MAX_CHUNKED_BODY_BYTES returns BodyTooLarge");
    };
}

struct RegressInnerSecret {
    token: core::Secret<u8[..32]> = core::Secret<u8[..32]> { .. },
}

fn wing_http::zeroize_if_secret(s: flight_http_h2_fp::RegressInnerSecret&) {
    http::zeroize_struct_secrets(s);
}

struct RegressOuterSecret {
    nested: RegressInnerSecret          = RegressInnerSecret { .. },
    fixed:  core::Secret<u8[..16]>[..4] = [],
    kind:   http::H1ResponseParseMode   = http::H1ResponseParseMode.Strict,
    grow:   core::Secret<u8[..24]>[>..] = [],
}

struct RegressJsonSecretDto {
    secret: core::Secret<u8[..32]> = core::Secret<u8[..32]> { .. },
    count:  i32                    = 0,
}

struct RegressBearerDto {
    auth: dto::Bearer<u8[..4096]> = dto::Bearer<u8[..4096]> { .. },
}

fn test_http_scan_alerts_857_to_868(t: lit::T&) {
    t.run("#857 Strict status line rejects bare LF") { sub =>
        let bare = "HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n";
        var m = http::HeaderMap { .. };
        sub.assert_eq(
            http::parse_response_headers(bare, m),
            http::HeaderParseError.MalformedStatusLine,
            "Strict parse_response_headers rejects bare LF on status line",
        );
        var arena = http::OverflowArena { .. };
        sub.assert_eq(
            http::parse_response_headers_with_overflow(bare, m, arena),
            http::HeaderParseError.MalformedStatusLine,
            "parse_response_headers_with_overflow rejects bare LF on status line",
        );
        sub.assert_eq(
            http::parse_response_headers_with_mode(bare, m, http::H1ResponseParseMode.AllowBareLf),
            http::HeaderParseError.None,
            "AllowBareLf still accepts bare LF on status line",
        );
    };

    t.run("#858 #859 Vary arena guard/value validation and custom arena replace") { sub =>
        var m = http::HeaderMap { .. };
        var arena = http::OverflowArena { .. };
        var raw: u8[>..] = [];
        for _ in 82 {
            raw.append("X-Pad-");
            for _ in 90 { raw.push('p'); }
            raw.append(": v\r\n");
        }
        raw.append("X-Custom-Arena: old\r\nVary: Accept\r\n\r\n");
        sub.assert_eq(
            http::parse_headers_with_overflow(raw[..], m, arena),
            http::HeaderParseError.None,
            "overflow header block parsed",
        );
        sub.assert_false(
            http::update_single_vary_value(m, "Origin\r\nX-Inject: 1"),
            "update_single_vary_value rejects CRLF injection",
        );
        let v_idx = m.inline_slots[http::SLOT_VARY as i64] as i64;
        if v_idx >= 0 && v_idx < m.entries.len && m.entries[v_idx].reserved == http::HEADER_SRC_ARENA {
            sub.assert_false(
                http::update_single_vary_value(m, "Origin"),
                "update_single_vary_value rejects HEADER_SRC_ARENA entry",
            );
        }
        var m2 = http::HeaderMap { .. };
        var raw2: u8[>..] = [];
        for _ in 12 {
            raw2.append("X-Pad: ");
            for _ in 700 { raw2.push('a'); }
            raw2.append("\r\n");
        }
        raw2.append("X-Custom-Arena: old\r\n\r\n");
        var arena2 = http::OverflowArena { .. };
        if http::parse_headers_with_overflow(raw2[..], m2, arena2) == http::HeaderParseError.None {
            var is_arena_entry = false;
            for &e in m2.entries {
                if e.reserved == http::HEADER_SRC_ARENA &&
                   http::entry_name_spill(m2, arena2, e).eq_ascii_fold("X-Custom-Arena") {
                    is_arena_entry = true;
                    break;
                }
            }
            if is_arena_entry {
                sub.assert_false(
                    http::set_or_replace(m2, "X-Custom-Arena", "new"),
                    "set_or_replace fails closed on unverifiable HEADER_SRC_ARENA custom header",
                );
                sub.assert_bytes_eq(
                    http::get_header_spill(m2, arena2, "X-Custom-Arena"),
                    "old",
                    "HEADER_SRC_ARENA custom header left intact on non-spill replace",
                );
            }
            sub.assert_true(
                http::set_or_replace_spill(m2, arena2, "X-Custom-Arena", "new"),
                "set_or_replace_spill succeeds with arena",
            );
            sub.assert_bytes_eq(
                http::get_header_spill(m2, arena2, "X-Custom-Arena"),
                "new",
                "set_or_replace_spill replaces HEADER_SRC_ARENA custom header",
            );
        }
    };

    t.run("#860 #861 #862 Request reset, overflow checks, and duplicate Authorization") { sub =>
        var r = http::new_request("GET", "https://ex.test/a");
        r.is_https = true;
        http::reset_request(r);
        sub.assert_false(r.is_https, "reset_request clears is_https");

        let bad_req = http::new_request("VERYLONGMETHODNAME", "https://ex.test/x");
        sub.assert_eq(bad_req.method.len, 0, "oversized method clears instead of defaulting to GET");
        var full_req = http::new_request("POST", "https://ex.test/u");
        var pad_buf: u8[..740] = [];
        for _ in 740 { pad_buf.push('x'); }
        for _ in 11 {
            sub.assert_true(
                http::append_header(full_req.headers, "X-P", pad_buf[..]),
                "setup append_header fills header buffer",
            );
        }
        sub.assert_false(
            http::bytes(full_req, "body", "application/octet-stream"),
            "request::bytes fails when Content-Type cannot fit",
        );

        var auth_req = http::new_request("GET", "https://ex.test/sec");
        http::append_header(auth_req.headers, "Authorization", "Bearer tok1");
        http::append_header(auth_req.headers, "Authorization", "Bearer tok2");
        sub.assert_eq(http::bearer_token(auth_req).len, 0, "bearer_token rejects duplicate Authorization");
        var bdto = RegressBearerDto { .. };
        var bvp = http::ValidationProblem { .. };
        var bparams = http::ZeroAllocParams { .. };
        sub.assert_false(
            http::ingest_dto(auth_req, bparams, "/sec", "127.0.0.1", bdto, bvp),
            "ingest_dto rejects duplicate Authorization for dto::Bearer",
        );
        sub.assert_eq(bvp.problem.status, 401, "duplicate Authorization returns 401");
    };

    t.run("#863 #864 #865 #866 #867 #868 JSON 400, BHTTP host, resp zeroize, P-384, scheme, secret") { sub =>
        var jdto = RegressJsonSecretDto { .. };
        var jvp = http::ValidationProblem { .. };
        sub.assert_false(http::bind_json("[1,2]", jdto, jvp), "non-object JSON root fails");
        sub.assert_true(jvp.errors.len > 0, "non-object JSON root records error");
        sub.assert_eq(
            http::resolve_ingest_error_status(jvp, false),
            400,
            "non-object JSON root resolves to 400",
        );

        var breq = http::BhttpRequest { .. };
        let _ = breq.method.try_set("GET");
        let _ = breq.scheme.try_set("https");
        let _ = breq.authority.try_set("good.example.com");
        let _ = breq.target.try_set("/");
        http::append_header(breq.headers, "Host", "evil.example.com");
        var bwire: u8[..1024] = [];
        sub.assert_eq(http::bhttp_encode_request(breq, bwire), -1, "BHTTP rejects mismatched Host and :authority");

        var breq_def = http::BhttpRequest { .. };
        let _ = breq_def.method.try_set("GET");
        let _ = breq_def.scheme.try_set("https");
        let _ = breq_def.authority.try_set("good.example.com:443");
        let _ = breq_def.target.try_set("/");
        http::append_header(breq_def.headers, "Host", "good.example.com");
        sub.assert_true(
            http::bhttp_encode_request(breq_def, bwire) > 0,
            "BHTTP treats omitted and explicit default :443 equivalently",
        );

        var rjson = http::Response { status_code: 200, .. };
        let _ = rjson.body.try_set("{\"secret\":\"topsecret\",\"count\":");
        var rout = RegressJsonSecretDto { .. };
        sub.assert_true(http::json(rjson, rout).code != 0, "malformed response JSON fails");
        sub.assert_eq(rout.secret.val.len, 0, "rolled-back response secret zeroized");

        var sig_req = http::new_request("GET", "/orders?id=1");
        sig_req.is_https = true;
        http::set_header(sig_req, "Host", "api.example.com:443");
        http::set_header(sig_req, "X-Forwarded-Proto", "http");
        var sch:   u8[..16]   = [];
        var auth:  u8[..256]  = [];
        var path:  u8[..2048] = [];
        var query: u8[..2048] = [];
        sub.assert_true(
            http_internal::extract_req_url_parts(sig_req, sch, auth, path, query),
            "extract_req_url_parts succeeds for origin-form HTTPS request",
        );
        sub.assert_bytes_eq(sch[..], "https", "ignores X-Forwarded-Proto and uses req.is_https");
        sub.assert_bytes_eq(auth[..], "api.example.com", "strips default :443 for https");

        var sec = RegressOuterSecret { .. };
        let _ = sec.nested.token.val.try_set("nested-secret");
        var f_item = core::Secret<u8[..16]> { .. };
        let _ = f_item.val.try_set("fixed-sec");
        let _ = sec.fixed.try_push(f_item);
        var g_item = core::Secret<u8[..24]> { .. };
        let _ = g_item.val.try_set("grow-sec");
        sec.grow.push(g_item);
        http::zeroize_struct_secrets(sec);
        sub.assert_eq(sec.nested.token.val.len, 0, "nested struct secret wiped");
        sub.assert_eq(sec.fixed[0].val.len, 0, "fixed-cap secret array wiped");
        sub.assert_eq(sec.grow[0].val.len, 0, "non-enumerated growable secret array wiped");

        var dummy_key: u8[97] = [0; 97];
        dummy_key[0] = 0x04;
        var der_sig: u8[72] = [0x30; 72];
        sub.assert_false(
            http::verify_crypto_signature(http::SIG_ALG_ECDSA_P384_SHA384, dummy_key[..], "msg", der_sig[..]),
            "P-384 verify rejects non-96-byte DER signature",
        );
    };
}

fn test_http_scan_alerts_869_to_879(t: lit::T&) {
    t.run("#869 #871 Targeted cache bare header and >256B writer flight") { sub =>
        var hdrs = http::HeaderMap { .. };
        http::append_header(hdrs, "Fastly", "enabled");
        http::append_header(hdrs, "Fastly-Cache-Control", "no-store");
        let cc = http::parse_targeted_cache_control_headers(hdrs, "fastly");
        sub.assert_true(http::is_no_store(cc), "bare Fastly header does not shadow Fastly-Cache-Control");

        var hdrs2 = http::HeaderMap { .. };
        http::append_header(hdrs2, "Fastly", "enabled");
        http::append_header(hdrs2, "Cache-Control", "no-store, private");
        let cc2 = http::parse_targeted_cache_control_headers(hdrs2, "fastly");
        sub.assert_true(http::is_no_store(cc2), "bare Fastly header does not shadow Cache-Control: no-store");

        var writers = http::CacheWriters { .. };
        var long_key: u8[..400] = [];
        let _ = long_key.try_append("https://cache.test/");
        for _ in 350 { let _ = long_key.try_push('k'); }
        let idx1, lead1 = http::start_writer_or_join(writers, long_key[..]);
        let idx2, lead2 = http::start_writer_or_join(writers, long_key[..]);
        sub.assert_true(idx1 >= 0 && lead1 && idx2 == idx1 && !lead2, ">256B single-flight coalesces");
        http::finish_writer(writers, idx1);
    };

    t.run("#872 #873 Compression dictionary canonical origin, TTL, and match scoping") { sub =>
        var dcache = http::DictionaryCache { .. };
        sub.assert_false(
            http::dictionary_cache_insert(dcache, "http://public.example.com", "/js/*", "d0", "dict-body", 60, 1000),
            "rejects non-loopback http:// dictionary origin",
        );
        sub.assert_true(
            http::dictionary_cache_insert(dcache, "HTTPS://CDN.EXAMPLE.COM:443", "/js/*", "d1", "dict-body", 60, 1000),
            "canonicalizes HTTPS origin with default port",
        );
        let h = core::sha256("dict-body");
        var out_e = http::DictionaryEntry { .. };
        sub.assert_false(
            http::dictionary_lookup_by_hash(dcache, h, out_e, "https://cdn.example.com", -1),
            "lookup_by_hash rejects negative now_sec",
        );
        sub.assert_false(
            http::dictionary_lookup_by_hash(dcache, h, out_e, "https://cdn.example.com", 1010, "/other/a.js"),
            "lookup_by_hash enforces match pattern when url_path given",
        );
        sub.assert_true(
            http::dictionary_lookup_by_hash(dcache, h, out_e, "https://cdn.example.com", 1010, "/js/a.js"),
            "lookup_by_hash matches canonicalized origin and path",
        );
        var canon_p0: u8[..128] = [];
        sub.assert_true(
            http::canonicalize_dict_origin("https://example.com:0", canon_p0),
            "canonicalize_dict_origin accepts explicit :0",
        );
        sub.assert_bytes_eq(canon_p0[..], "https://example.com:0", "preserves explicit :0 port");
        let _, found_p443 = http::dictionary_lookup_for_request(dcache, "https://cdn.example.com:443", "/js/a.js", 1010);
        sub.assert_true(found_p443, "dictionary_lookup_for_request matches explicit :443");
        let d_params, d_ok = http::parse_use_as_dictionary_header("match=\"/js/*\", match-dest=(\"script\")");
        sub.assert_true(d_ok, "parse match-dest dictionary params");
        var dcache_dest = http::DictionaryCache { .. };
        sub.assert_true(
            http::dictionary_cache_insert_params(dcache_dest, "https://cdn.example.com", d_params, "script-dict", 1000),
            "insert script-scoped dictionary",
        );
        let h_dest = core::sha256("script-dict");
        sub.assert_eq(
            http::find_matching_dict_entry(dcache_dest, h_dest[..], "https://cdn.example.com/js/app.js", 1010, "style"),
            -1,
            "find_matching_dict_entry rejects mismatched dest",
        );
        sub.assert_eq(
            http::find_matching_dict_entry(dcache_dest, h_dest[..], "https://cdn.example.com/js/app.js", 1010, "script"),
            0,
            "find_matching_dict_entry accepts matching script dest",
        );
        var res_dest = http::Response { status_code: 200, .. };
        let _ = res_dest.effective_url.try_set("https://cdn.example.com/js/app.js");
        http::set_header(res_dest, "Content-Encoding", "dcz");
        let want_body = "hello script-dict payload";
        sub.assert_true(
            http::encode_dcz_response(res_dest.body, h_dest, want_body, "script-dict"),
            "encode valid DCZ response with script-dict",
        );
        var res_dest_style = copy(res_dest);
        sub.assert_true(
            http::decode_body_with_dictionary(res_dest, dcache_dest, 1010, 1024, "script"),
            "decode_body_with_dictionary succeeds with matching script dest",
        );
        sub.assert_bytes_eq(res_dest.body[..], want_body, "decoded DCZ body matches plaintext");
        sub.assert_false(
            http::decode_body_with_dictionary(res_dest_style, dcache_dest, 1010, 1024, "style"),
            "decode_body_with_dictionary rejects mismatched style dest",
        );
        var dcache_t0 = http::DictionaryCache { .. };
        sub.assert_true(
            http::dictionary_cache_insert(dcache_t0, "https://cdn.example.com", "/t0/*", "t0", "t0-dict", 60, 0),
            "insert dictionary at timestamp 0",
        );
        let h_t0 = core::sha256("t0-dict");
        var out_t0 = http::DictionaryEntry { .. };
        sub.assert_true(
            http::dictionary_lookup_by_hash(dcache_t0, h_t0, out_t0, "https://cdn.example.com", 0),
            "dictionary_lookup_by_hash accepts now_sec == 0 for non-expired entry",
        );
        sub.assert_eq(
            http::find_matching_dict_entry(dcache, h[..], "https://cdn.example.com/other/a.js", 1010),
            -1,
            "find_matching_dict_entry enforces match pattern",
        );
    };

    t.run("#874 #875 Resumable upload Location origin and completion guards") { sub =>
        var st = http::init_resumable_upload(1000);
        var r_xorig = http::Response { status_code: 201, .. };
        http::set_header(r_xorig, "Location", "https://evil.example/upload/1");
        http::set_header(r_xorig, "Upload-Offset", "0");
        sub.assert_false(
            http::handle_creation_response(r_xorig, st, "https://good.example/uploads"),
            "rejects cross-origin Location",
        );
        var r_rel = http::Response { status_code: 201, .. };
        http::set_header(r_rel, "Location", "/uploads/1");
        http::set_header(r_rel, "Upload-Offset", "100");
        sub.assert_true(
            http::handle_creation_response(r_rel, st, "https://good.example/uploads"),
            "resolves same-origin relative Location",
        );
        sub.assert_bytes_eq(st.upload_url[..], "https://good.example/uploads/1", "resolved upload_url stored");
        var r_early = http::Response { status_code: 204, .. };
        http::set_header(r_early, "Upload-Offset", "500");
        http::set_header(r_early, "Upload-Complete", "?1");
        sub.assert_false(
            http::handle_chunk_response(r_early, st),
            "rejects premature Upload-Complete: ?1 before total_size",
        );
        var r_done = http::Response { status_code: 204, .. };
        http::set_header(r_done, "Upload-Offset", "1000");
        http::set_header(r_done, "Upload-Complete", "?1");
        sub.assert_true(http::handle_chunk_response(r_done, st) && st.complete, "accepts completion at total_size");
        var r_unknown_len = http::Response { status_code: 201, .. };
        var st_u = http::init_resumable_upload(0);
        http::set_header(r_unknown_len, "Location", "https://good.example/uploads/2");
        http::set_header(r_unknown_len, "Upload-Offset", "100");
        http::set_header(r_unknown_len, "Upload-Length", "1000");
        http::set_header(r_unknown_len, "Upload-Complete", "?1");
        sub.assert_false(
            http::handle_creation_response(r_unknown_len, st_u, "https://good.example/uploads"),
            "rejects Upload-Complete: ?1 when offset < Upload-Length header",
        );
        var creq = http::Request { .. };
        sub.assert_false(
            http::format_upload_chunk_request(creq, st, "x", false),
            "rejects PATCH after completion",
        );
    };

    t.run("#876 #877 #878 #879 qvalue sign, CASPer pad, multipart split, trace/priority bounds") { sub =>
        let _, q1 = http::parse_qvalue_token("0.+5");
        let _, q2 = http::parse_qvalue_token("0.+");
        let _, q3 = http::parse_qvalue_token("0.-0");
        sub.assert_false(q1 || q2 || q3, "rejects signed fractional qvalues");

        var cset = http::CasperSet { remainder_bits: 6, .. };
        let _ = cset.keys.try_push(128);
        var cbuf: u8[..128] = [];
        sub.assert_true(http::encode_casper_cookie(cset, cbuf), "encode CASPer keys=[128]");
        var cdec = http::CasperSet { remainder_bits: 6, .. };
        sub.assert_true(http::decode_casper_cookie(cbuf[..], cdec), "decode CASPer keys=[128]");
        sub.assert_eq(cdec.keys.len, 1, "no phantom duplicate key from trailing pad bits");

        var mp, mp_err = http::init_multipart_stream_parser("bnd");
        sub.assert_eq(mp_err, http::MultipartError.None, "init multipart stream parser");
        mp.state = http::MultipartStreamState.PartBody;
        mp.eof = false;
        let _ = mp.buf.try_append("hello\r\n--bnd--");
        var out_d: u8[>..] = [];
        let ev = http::step_stream_body(mp, out_d);
        sub.assert_eq(ev, http::MultipartStreamEvent.PartData, "flushes body prefix before partial closing boundary");
        sub.assert_bytes_eq(out_d[..], "hello", "body prefix preserved");
        sub.assert_false(mp.pending_part_end, "pending_part_end stays false on incomplete closing boundary");
        sub.assert_bytes_eq(mp.buf[..], "\r\n--bnd--", "incomplete closing boundary stays buffered");
        let ev2 = http::step_stream_body(mp, out_d);
        sub.assert_eq(ev2, http::MultipartStreamEvent.NeedMore, "incomplete closing boundary returns NeedMore while !eof");
        sub.assert_false(mp.pending_part_end, "pending_part_end stays false after NeedMore");
        sub.assert_bytes_eq(mp.buf[..], "\r\n--bnd--", "incomplete closing boundary remains buffered");

        var tiny_tp: u8[..16] = [];
        let tid: u8[16] = [1; 16];
        let pid: u8[8]  = [2; 8];
        let tp = http::new_traceparent(tid, pid, true);
        sub.assert_false(http::format_traceparent(tp, tiny_tp), "format_traceparent fails closed on small buffer");
        sub.assert_eq(tiny_tp.len, 0, "format_traceparent leaves small buffer untouched");
        var tiny_pr: u8[..3] = [];
        let prio = http::PriorityParam { urgency: 1, incremental: true };
        sub.assert_false(http::serialize_priority(prio, tiny_pr), "serialize_priority fails closed on small buffer");
        sub.assert_eq(tiny_pr.len, 0, "serialize_priority leaves small buffer untouched");
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("http-h2-fp Uncut Corners Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Task 1: fingerprint/", test_task1_fingerprint_presets_wire_and_p0f);
    lit::run_case(runner, "2. Task 3: http/cache/", test_task3_http_cache_and_scalable_parity);
    lit::run_case(runner, "4. Task 4 & 5: http2/ and wire/", test_task4_5_http2_and_wire);
    lit::run_case(runner, "5. Task 6: http/ core, bhttp, sigs, ohttp, dict", test_task6_http_core_bhttp_sig_ohttp_dict);
    lit::run_case(runner, "6. Task 6: http/ mime, multipart, sfv, bind, misc", test_task6_http_mime_multipart_sfv_bind_misc);
    lit::run_case(runner, "7. Code-scan residual fixes (#776, #780, #793)", test_http_scan_residuals);
    lit::run_case(runner, "8. HTTP scan alerts (#857-#868)", test_http_scan_alerts_857_to_868);
    lit::run_case(runner, "9. HTTP scan alerts (#869-#879)", test_http_scan_alerts_869_to_879);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for HTTP security alerts #345-#355:
//   - Alert #345 (http/headers.goose): non-matching header removal keeps raw_buf/next_idx intact
//   - Alert #346 (http/cache/cache_control.goose): spill/arena Cache-Control parsing & OOB safety
//   - Alert #347 (http/response.goose): append_vary preserves multi-line Vary, *, and >256B lists
//   - Alert #348 (http/cache/internal.goose): entry_to_response resets stale masks/trailers
//   - Alert #349 (http/compression_dict.goose): negotiated dict strips Content-Length & mask bit
//   - Alert #350 (http/json_helpers.goose): lenient JSON keyed SipHash & bounded collision walk
//   - Alert #351 (http/codec_internal.goose): bhttp_encode rejects arena/OOB HeaderEntry offsets
//   - Alert #352 (http/request.goose): 4096B bearer, presence_mask sync, auth failure status
//   - Alert #353 (http/novarysearch.goose): normalize_query_for_cache propagates errors & clears out
//   - Alert #354 (http/json_codec.goose): backslash-free JSON strings reject raw < 0x20 bytes
//   - Alert #355 (http/message_internal.goose): ttl=0 dictionaries never match response origins
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import json;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace dto = wing_dto;
namespace http = wing_http;
namespace http_internal = wing_http_internal;

struct ScanInnerSecret {
    token: core::Secret<u8[..32]> = core::Secret<u8[..32]> { .. },
}

fn wing_http::zeroize_if_secret(v: ScanInnerSecret&) {
    http::zeroize_struct_secrets(v);
}

struct ScanNestedSecretDto {
    inner: ScanInnerSecret                       = ScanInnerSecret { .. },
    req_k: dto::NonEmpty<core::Secret<u8[..32]>> = dto::NonEmpty<core::Secret<u8[..32]>> { .. },
    keys:  core::Secret<u8[..32]>[>..]           = [],
}

struct ScanJsonDto {
    name:      u8[..32] = [],
    type_work: u8[..32] = [],
}

struct ScanBindSecretDto {
    token: core::Secret<u8[..32]> = core::Secret<u8[..32]> { .. },
    port:  u16                    = 0,
}

struct ScanQuerySecretDto {
    token: core::Opt<core::Secret<u8[..32]>> = core::Opt<core::Secret<u8[..32]>> { .. },
    port:  u16                               = 0,
}

fn wing_http::json_decode(dst: ScanBindSecretDto&, r: json::Reader&) {
    http::decode_json_struct(dst, r);
}

fn wing_http::json_decode(dst: ScanJsonDto&, r: json::Reader&) {
    http::decode_json_struct(dst, r);
}

fn wing_http::json_decode_lenient(dst: ScanJsonDto&, r: json::Reader&) {
    http::decode_json_struct_lenient(dst, r);
}

fn test_alert_345_header_removal_integrity(t: lit::T&) {
    t.run("Alert #345: non-matching remove_header / spill / sensitive keeps offsets intact") { sub =>
        let wire = "Host: api.example.com\r\nX-A: one\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n";
        var map = http::HeaderMap { .. };
        sub.assert_eq(http::parse_headers(wire, map), http::HeaderParseError.None, "parse headers");

        sub.assert_false(http::remove_header(map, "X-Missing"), "non-matching remove_header returns false");
        sub.assert_bytes_eq(http::get_header(map, "Host"), "api.example.com", "Host intact after miss");
        var cur: i64 = 0;
        let sc1, ok1 = http::next_header_value(map, "", "Set-Cookie", cur);
        let sc2, ok2 = http::next_header_value(map, "", "Set-Cookie", cur);
        sub.assert_true(ok1 && ok2 && sc1 == "a=1" && sc2 == "b=2", "Set-Cookie chain intact");

        var clean = http::HeaderMap { .. };
        let clean_wire = "Host: clean.example\r\nAccept: text/html\r\nAccept: */*\r\n\r\n";
        sub.assert_eq(http::parse_headers(clean_wire, clean), http::HeaderParseError.None, "parse clean");
        http::remove_sensitive_headers(clean);
        sub.assert_bytes_eq(http::get_header(clean, "Host"), "clean.example", "Host intact after no-op sens");
        var acur: i64 = 0;
        let a1, aok1 = http::next_header_value(clean, "", "Accept", acur);
        let a2, aok2 = http::next_header_value(clean, "", "Accept", acur);
        sub.assert_true(aok1 && aok2 && a1 == "text/html" && a2 == "*/*", "Accept chain intact");
    };

    t.run("Alert #345: matching remove_header, remove_header_spill, and remove_sensitive_headers") { sub =>
        var map = http::HeaderMap { .. };
        var arena = http::OverflowArena { .. };
        let wire = "Host: s.example\r\nAuthorization: Bearer sec\r\nX-Keep: yes\r\n\r\n";
        sub.assert_eq(http::parse_headers_with_overflow(wire, map, arena), http::HeaderParseError.None, "parse");
        sub.assert_false(http::remove_header_spill(map, arena, "X-None"), "spill miss returns false");
        sub.assert_true(http::remove_header_spill(map, arena, "X-Keep"), "spill match returns true");
        sub.assert_false(http::has_header_spill(map, arena, "X-Keep"), "X-Keep removed");
        sub.assert_bytes_eq(http::get_header_spill(map, arena, "Host"), "s.example", "Host retained");

        http::remove_sensitive_headers(map);
        sub.assert_false(http::has_header(map, "Authorization"), "sensitive Authorization removed");
        sub.assert_bytes_eq(http::get_header(map, "Host"), "s.example", "Host survives sensitive strip");
    };
}

fn test_alert_346_cache_control_spill(t: lit::T&) {
    t.run("Alert #346: parse_cache_control_headers_spill handles arena & >128 spill entries") { sub =>
        var big_wire: u8[>..] = [];
        big_wire.append("X-Pad: ");
        for _ in 8250 { big_wire.push('z'); }
        big_wire.append("\r\nCache-Control: no-store, max-age=42\r\n\r\n");

        var arena_map = http::HeaderMap { .. };
        var arena = http::OverflowArena { .. };
        sub.assert_eq(
            http::parse_headers_with_overflow(big_wire[..], arena_map, arena),
            http::HeaderParseError.None,
            "parse >8KB headers into arena",
        );
        let cc_safe = http::parse_cache_control_headers(arena_map);
        sub.assert_false(http::is_no_store(cc_safe), "non-spill parse skips arena entry without OOB");

        let cc_arena = http::parse_cache_control_headers_spill(arena_map, arena);
        sub.assert_true(http::is_no_store(cc_arena), "spill parser reads no-store from arena");
        sub.assert_true(http::has_max_age(cc_arena) && cc_arena.max_age == 42, "spill parser reads max-age");

        var many_wire: u8[>..] = [];
        for i in 130 {
            many_wire.append("X-H-");
            format(many_wire, i);
            many_wire.append(": 1\r\n");
        }
        many_wire.append("Cache-Control: private, no-cache, max-age=90\r\n\r\n");
        var spill_map = http::HeaderMap { .. };
        var spill_arena = http::OverflowArena { .. };
        sub.assert_eq(
            http::parse_headers_with_overflow(many_wire[..], spill_map, spill_arena),
            http::HeaderParseError.None,
            "parse >128 headers into spill_entries",
        );
        sub.assert_true(spill_arena.spill_entries.len > 0, "spill_entries populated");
        let cc_spill = http::parse_cache_control_headers_spill(spill_map, spill_arena);
        sub.assert_true(http::is_private(cc_spill), "spill parser reads private");
        sub.assert_true(http::is_no_cache(cc_spill), "spill parser reads no-cache");
        sub.assert_true(http::has_max_age(cc_spill) && cc_spill.max_age == 90, "spill parser reads max-age=90");
    };

    t.run("Alert #346: unreadable arena CC still allows stack Pragma no-cache fallback") { sub =>
        var map = http::HeaderMap { .. };
        sub.assert_true(http::append_header(map, "Pragma", "no-cache"), "append stack Pragma");
        map.entries.push(http::HeaderEntry {
            name_begin:    9000,
            name_end:      9013,
            values_begin:  9013,
            values_end:    9021,
            well_known_id: http::well_known_to_slot(http::WellKnownHeader.CacheControl) as u8,
            reserved:      http::HEADER_SRC_ARENA,
            ..
        });
        let cc_slot = http::well_known_to_slot(http::WellKnownHeader.CacheControl) & 63;
        map.inline_slots[cc_slot] = (map.entries.len - 1) as u8;
        let cc = http::parse_cache_control_headers(map);
        sub.assert_true(http::is_no_cache(cc), "stack Pragma fallback preserved when arena CC unreadable");
    };
}

fn test_alert_347_append_vary(t: lit::T&) {
    t.run("Alert #347: append_vary preserves multi-line Vary, *, >256B lists, and rejects bad tokens") { sub =>
        var res = http::Response { status_code: 200, .. };
        sub.assert_true(http::append_header(res.headers, "Vary", "Origin"), "add Vary Origin");
        sub.assert_true(http::append_header(res.headers, "Vary", "Cookie"), "add Vary Cookie");
        sub.assert_true(http::append_vary(res, "Accept-Encoding"), "append Accept-Encoding");
        var combined: u8[..512] = [];
        sub.assert_true(http::get_combined(res.headers, "Vary", combined, 512), "get combined Vary");
        sub.assert_true(goose_core::contains_fold(combined[..], "Origin"), "Origin preserved");
        sub.assert_true(goose_core::contains_fold(combined[..], "Cookie"), "Cookie preserved");
        sub.assert_true(goose_core::contains_fold(combined[..], "Accept-Encoding"), "Accept-Encoding appended");
        sub.assert_true(http::append_vary(res, "accept-encoding"), "duplicate case-fold is idempotent");

        var res_star = http::Response { status_code: 200, .. };
        sub.assert_true(http::append_header(res_star.headers, "Vary", "Origin"), "add Vary Origin");
        sub.assert_true(http::append_header(res_star.headers, "Vary", "*"), "add Vary *");
        sub.assert_true(http::append_vary(res_star, "Cookie"), "append_vary sees * in second line");
        var star_combined: u8[..128] = [];
        sub.assert_true(http::get_combined(res_star.headers, "Vary", star_combined, 128), "get star Vary");
        sub.assert_true(goose_core::contains(star_combined[..], "*"), "Vary * preserved");

        var res_long = http::Response { status_code: 200, .. };
        var long_hdr: u8[..512] = [];
        for i in 12 {
            if i > 0 { long_hdr.append(", "); }
            long_hdr.append("X-Custom-Vary-Header-Token-");
            format(long_hdr, i);
        }
        sub.assert_true(long_hdr.len > 256, "existing Vary > 256B");
        sub.assert_true(http::append_header(res_long.headers, "Vary", long_hdr[..]), "add >256B Vary");
        sub.assert_true(http::append_vary(res_long, "Accept-Encoding"), "append_vary >256B succeeds");
        sub.assert_true(goose_core::contains_fold(http::header(res_long, "Vary"), "Accept-Encoding"), "token added");

        sub.assert_false(http::append_vary(res, ""), "empty Vary token rejected");
        sub.assert_false(http::append_vary(res, "a, b"), "comma in Vary token rejected");
        sub.assert_false(http::append_vary(res, "Bad\r\nHdr"), "CRLF in Vary token rejected");
    };
}

fn test_alert_348_entry_to_response_reset(t: lit::T&) {
    t.run("Alert #348: entry_to_response resets stale 5xx mask/trailers and keeps Range bits") { sub =>
        var cache = http::Cache { options: http::CacheOptions { shared: true, .. }, .. };
        var req = http::new_request("GET", "https://cdn.example.com/asset.bin");
        var resp = http::Response { status_code: 200, .. };
        resp.set_header("Cache-Control", "public, max-age=10, stale-if-error=600");
        resp.set_header("Date", "Wed, 21 Oct 2015 07:28:00 GMT");
        resp.set_header("Server", "OriginSrv/1.0");
        resp.set_header("Content-Type", "application/octet-stream");
        resp.set_header("ETag", "\"v1\"");
        resp.body.append("0123456789ABCDEF");

        let ts0 = http::new_cache_timestamps(1000, 1000, 1000);
        let sdec = cache.on_response(req, resp, ts0);
        sub.assert_true(sdec.kind == http::ResponseDecisionKind.StoreAndReturn, "stored cacheable entry");

        var range_req = http::new_request("GET", "https://cdn.example.com/asset.bin");
        http::set_header(range_req, "Range", "bytes=0-3");
        let rdec = cache.lookup(range_req, 1005);
        sub.assert_true(rdec.kind == http::LookupResultKind.Hit && rdec.cached_response.status_code == 206, "206 hit");
        let rmask = rdec.cached_response.presence_mask;
        sub.assert_true((rmask & http::RES_PRESENCE_DATE) != 0, "Date bit kept");
        sub.assert_true((rmask & http::RES_PRESENCE_SERVER) != 0, "Server bit kept");
        sub.assert_true((rmask & http::RES_PRESENCE_CONTENT_TYPE) != 0, "Content-Type bit kept");
        sub.assert_true((rmask & http::RES_PRESENCE_CONTENT_LENGTH) != 0, "Content-Length bit set");

        let reval_dec = cache.lookup(req, 1020);
        sub.assert_true(reval_dec.kind == http::LookupResultKind.Revalidate, "stale needs revalidation");
        var err_503 = http::Response { status_code: 503, .. };
        err_503.set_header("Transfer-Encoding", "chunked");
        http::add_trailer(err_503, "X-Err-Trace", "bad-503");
        let ts1 = http::new_cache_timestamps(1020, 1020, 1020);
        let sie_dec = cache.on_response(req, err_503, ts1, reval_dec.entry_idx);
        sub.assert_true(sie_dec.kind == http::ResponseDecisionKind.FreshenAndReturn, "stale-if-error hit");
        sub.assert_eq(sie_dec.response.presence_mask & http::RES_PRESENCE_TRANSFER_ENCODING, 0, "TE mask cleared");
        sub.assert_false(http::has_trailer(sie_dec.response, "X-Err-Trace"), "stale 503 trailers cleared");
        sub.assert_true((sie_dec.response.presence_mask & http::RES_PRESENCE_DATE) != 0, "Date bit populated");

        var bad_entry = http::CachedEntry { .. };
        let _ = bad_entry.url.try_set("https://cdn.example.com/new");
        let _ = bad_entry.method.try_set("METHOD-LONGER-THAN-16-BYTES");
        var out_r = http::Response { status_code: 200, .. };
        let _ = out_r.effective_url.try_set("https://keep.example/orig");
        sub.assert_false(http_internal::entry_to_response(bad_entry, 1000, out_r), "oversized method fails");
        sub.assert_bytes_eq(out_r.effective_url[..], "https://keep.example/orig", "effective_url untouched");
    };
}

fn test_alert_349_dict_content_length(t: lit::T&) {
    t.run("Alert #349: apply_negotiated_dictionary_response clears Content-Length and mask bit") { sub =>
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
        sub.assert_true((res.presence_mask & http::RES_PRESENCE_CONTENT_LENGTH) != 0, "CL bit initially set");

        let ok = http::apply_negotiated_dictionary_response(req, res, dict_hash, raw_body, "v1", dict_body);
        sub.assert_true(ok, "apply_negotiated_dictionary_response succeeds");
        sub.assert_false(res.has_header("content-length"), "stale Content-Length removed");
        sub.assert_eq(res.presence_mask & http::RES_PRESENCE_CONTENT_LENGTH, 0, "CL mask bit cleared");
        sub.assert_bytes_eq(http::header(res, "Content-Encoding"), "dcb", "Content-Encoding updated");

        var no_neg_req = http::new_request("GET", "https://cdn349.example/app.js");
        var res_fail = http::Response { status_code: 200, .. };
        http::set_header(res_fail, "Content-Length", "123");
        res_fail.body.append("uncompressed");
        sub.assert_false(
            http::apply_negotiated_dictionary_response(no_neg_req, res_fail, dict_hash, raw_body, "v1", dict_body),
            "non-negotiated request returns false",
        );
        sub.assert_bytes_eq(http::header(res_fail, "Content-Length"), "123", "CL preserved on failure");
        sub.assert_bytes_eq(res_fail.body[..], "uncompressed", "body preserved on failure");
    };
}

fn test_alert_350_lenient_json_hashing(t: lit::T&) {
    t.run("Alert #350: lenient JSON uses keyed SipHash, rejects conflicts & caps probe steps") { sub =>
        var dto = ScanJsonDto { .. };
        sub.assert_true(
            http::from_json_lenient("{\"name\":\"ok\",\"u1\":1,\"u2\":2,\"u1\":1}", dto),
            "identical duplicate unknown keys accepted",
        );
        sub.assert_bytes_eq(dto.name[..], "ok", "known field decoded");

        var dto_bad = ScanJsonDto { .. };
        sub.assert_false(
            http::from_json_lenient("{\"name\":\"ok\",\"u1\":1,\"u1\":2}", dto_bad),
            "conflicting duplicate unknown keys rejected",
        );
        sub.assert_false(
            http::from_json_lenient("{\"TypeWork\":\"a\",\"type_work\":\"b\"}", dto_bad),
            "conflicting duplicate loose-matched known keys rejected",
        );

        var big: u8[>..] = [];
        big.append("{\"name\":\"many\"");
        for i in 128 {
            big.append(",\"k");
            format(big, i);
            big.append("\":1");
        }
        big.append("}");
        var dto_many = ScanJsonDto { .. };
        sub.assert_true(http::from_json_lenient(big[..], dto_many), "128 unknown keys hashed cleanly");
        sub.assert_bytes_eq(dto_many.name[..], "many", "known field preserved with 128 unknown keys");

        // Verify check_lenient_member_conflict enforces MAX_LENIENT_JSON_PROBE_STEPS.
        var tbl = http::JsonKeyTable { .. };
        for _ in 32 { tbl.buckets.push(-1); }
        let sample_txt = "1";
        let h_target = http::lenient_member_hash(tbl, -1, "probe");
        let b_target = (h_target & ((tbl.buckets.len - 1) as u64)) as i64;
        for _ in 256 {
            let slot_idx = tbl.slots.len;
            tbl.slots.push(http::JsonKeySlot {
                hash:      h_target ^ 1,
                key_off:   0,
                key_len:   0,
                field_idx: -1,
                val_start: 0,
                val_end:   1,
                next:      tbl.buckets[b_target],
            });
            tbl.buckets[b_target] = slot_idx;
        }
        sub.assert_false(
            http::check_lenient_member_conflict(sample_txt, tbl, -1, "probe", 0, 1),
            "probe chain >= 256 fails closed",
        );
    };
}

fn test_alert_351_bhttp_bounds_and_spill(t: lit::T&) {
    t.run("Alert #351: bhttp_encode encodes stack maps and rejects arena/OOB offsets") { sub =>
        var good_req = http::BhttpRequest { .. };
        let _ = good_req.method.try_set("GET");
        let _ = good_req.scheme.try_set("https");
        let _ = good_req.authority.try_set("example.com");
        let _ = good_req.target.try_set("/ok");
        sub.assert_true(http::append_header(good_req.headers, "accept", "application/json"), "add valid header");
        var good_out: u8[..8192] = [];
        let good_len = http::bhttp_encode_request(good_req, good_out);
        sub.assert_true(good_len > 0, "valid stack BHTTP request encodes");

        var arena_req = http::BhttpRequest { .. };
        let _ = arena_req.target.try_set("/spill");
        arena_req.headers.entries.push(http::HeaderEntry {
            name_begin:   9000,
            name_end:     9004,
            values_begin: 9004,
            values_end:   9008,
            reserved:     http::HEADER_SRC_ARENA,
            ..
        });
        var out: u8[..8192] = [];
        sub.assert_eq(http::bhttp_encode_request(arena_req, out), -1, "HEADER_SRC_ARENA request rejected");

        var oob_res = http::BhttpResponse { status: 200, .. };
        oob_res.headers.entries.push(http::HeaderEntry {
            name_begin:   0,
            name_end:     9000,
            values_begin: 0,
            values_end:   4,
            reserved:     http::HEADER_SRC_STACK,
            ..
        });
        sub.assert_eq(http::bhttp_encode_response(oob_res, out), -1, "OOB stack offset rejected");

        let sec_len, ok_sec = http_internal::bhttp_field_section_size(arena_req.headers);
        sub.assert_false(ok_sec, "bhttp_field_section_size fails closed on HEADER_SRC_ARENA");
        sub.assert_eq(sec_len, 0, "bhttp_field_section_size returns 0 on error");
    };
}

fn test_alert_352_request_auth_headers(t: lit::T&) {
    t.run("Alert #352: bearer 4096B, presence_mask sync, and full HeaderMap failure") { sub =>
        var tok_4096: u8[..4096] = [];
        for _ in 4096 { tok_4096.push('a'); }
        var req = http::new_get("https://api.example.com/v1");
        sub.assert_true(http::bearer(req, tok_4096[..]), "4096B bearer token accepted");
        sub.assert_eq(http::header(req, "Authorization").len, 4103, "Bearer + 4096B token preserved");
        sub.assert_true((req.presence_mask & http::HDR_PRESENCE_AUTHORIZATION) != 0, "Authorization bit set");

        sub.assert_false(http::bearer(req, "bad\r\ntok"), "CTL bearer rejected");
        sub.assert_false(http::has_header(req, "Authorization"), "Authorization removed on bad bearer");
        sub.assert_eq(req.presence_mask & http::HDR_PRESENCE_AUTHORIZATION, 0, "presence bit cleared");

        var full_req = http::new_get("https://api.example.com/full");
        sub.assert_true(http::sensitive_header(full_req, "Authorization", "Bearer old"), "initial auth");
        var pad_val: u8[..500] = [];
        for _ in 500 { pad_val.push('p'); }
        for i in 16 {
            var hname: u8[..16] = "X-Pad-";
            format(hname, i);
            let _ = http::append_header(full_req.headers, hname[..], pad_val[..]);
        }
        sub.assert_false(
            http::basic_auth(full_req, "alice-very-long-user", "secret-very-long-pass"),
            "basic_auth returns false when HeaderMap cannot fit updated Authorization",
        );
        sub.assert_bytes_eq(http::header(full_req, "Authorization"), "Bearer old", "stale auth not overwritten");
        sub.assert_false(http::basic_auth(full_req, "bad:user", "pass"), "colon in user rejected");
        sub.assert_false(http::sensitive_header(full_req, "X-Too-Big", tok_4096[..]), "full sensitive_header false");
    };
}

fn test_alert_353_novarysearch_normalize(t: lit::T&) {
    t.run("Alert #353: normalize_query_for_cache checks nvs.is_valid & propagates overflow") { sub =>
        var out: u8[..256] = "dirty";
        let invalid_nvs = http::NoVarySearch { .. };
        sub.assert_false(http::normalize_query_for_cache("a=1&b=2", invalid_nvs, out), "invalid NVS rejected");
        sub.assert_eq(out.len, 0, "out cleared on invalid NVS");

        let valid_nvs, ok_nvs = http::parse_no_vary_search("params=(\"utm\")");
        sub.assert_true(ok_nvs, "parse valid NVS");

        var big_key_q: u8[..128] = [];
        for _ in 70 { big_key_q.push('k'); }
        big_key_q.append("=1");
        sub.assert_false(http::normalize_query_for_cache(big_key_q[..], valid_nvs, out), "oversized key false");
        sub.assert_eq(out.len, 0, "out cleared on oversized key");

        var tiny_out: u8[..4] = "xx";
        sub.assert_false(http::normalize_query_for_cache("alpha=12345", valid_nvs, tiny_out), "small out fails");
        sub.assert_eq(tiny_out.len, 0, "tiny out cleared on overflow");

        sub.assert_true(http::normalize_query_for_cache("utm=1&b=2&a=1", valid_nvs, out), "valid query succeeds");
        sub.assert_bytes_eq(out[..], "a=1&b=2", "valid query normalized");
    };
}

fn test_alert_354_json_ctl_validation(t: lit::T&) {
    t.run("Alert #354: backslash-free JSON strings reject raw < 0x20 bytes across all entrypoints") { sub =>
        var dto = ScanJsonDto { .. };
        let bad_lf:  u8[14] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', '\n', 'b', '"', '}'];
        let bad_nul: u8[14] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', 0x00, 'b', '"', '}'];
        let bad_cr:  u8[14] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', '\r', 'b', '"', '}'];
        let bad_ctl: u8[14] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', 0x1F, 'b', '"', '}'];

        sub.assert_false(http::from_json(bad_lf[..], dto), "strict rejects unescaped LF");
        sub.assert_false(http::from_json(bad_nul[..], dto), "strict rejects unescaped NUL");
        sub.assert_false(http::from_json(bad_cr[..], dto), "strict rejects unescaped CR");
        sub.assert_false(http::from_json(bad_ctl[..], dto), "strict rejects unescaped 0x1F");
        sub.assert_false(http::from_json_lenient(bad_lf[..], dto), "lenient rejects unescaped LF");

        var b_dto = ScanJsonDto { .. };
        var vp = http::ValidationProblem { .. };
        sub.assert_false(http::bind_json(bad_lf[..], b_dto, vp), "bind_json rejects unescaped LF");

        // Direct reader decode at r.pos > 0 must also reject unescaped control bytes.
        let pref_bad: u8[15] = [' ', '{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', '\n', 'b', '"', '}'];
        var r_pos1 = json::reader(pref_bad[..]);
        r_pos1.pos = 1;
        var direct_dto = ScanJsonDto { .. };
        http::decode_json_struct(direct_dto, r_pos1);
        sub.assert_true(r_pos1.error.len > 0, "direct decode_json_struct at pos > 0 rejects unescaped LF");

        let raw_skip: u8[5] = ['"', 'a', '\n', 'b', '"'];
        var r_skip = json::reader(raw_skip[..]);
        http::skip_json_value_strict(r_skip);
        sub.assert_true(r_skip.error.len > 0, "skip_json_value_strict rejects unescaped LF");

        let obj_skip: u8[14] = ['{', '"', 'x', '"', ':', '"', 'a', '\n', 'b', '"', '}', ' ', ' ', ' '];
        var r_obj = json::reader(obj_skip[..]);
        http::skip_json_value_strict(r_obj);
        sub.assert_true(r_obj.error.len > 0, "skip_json_value_strict rejects LF inside container");

        sub.assert_true(http::from_json("{\"name\":\"a\\nb\"}", dto), "escaped \\n remains valid");
        let ok_del: u8[14] = ['{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 'a', 0x7F, 'b', '"', '}'];
        sub.assert_true(http::from_json(ok_del[..], dto), "RFC 8259 §7 allows unescaped 0x7F");
    };
}

fn test_alert_355_dict_ttl_zero(t: lit::T&) {
    t.run("Alert #355: ttl=0 dictionaries never match requests or response origins") { sub =>
        let p_zero, ok_p = http::parse_use_as_dictionary_header("match=\"/zero/*\", ttl=0");
        sub.assert_true(ok_p && p_zero.ttl_sec == 0, "parsed ttl=0 header");

        var dcache = http::DictionaryCache { .. };
        let dict_seed = "shared-dict-ttl-zero-seed";
        let dict_sha = core::sha256(dict_seed);
        sub.assert_false(
            http::dictionary_cache_insert(
                dcache, "https://cdn.example.com", "/zero/*", "v0", dict_seed, p_zero.ttl_sec, 1000,
            ),
            "dictionary_cache_insert rejects ttl=0",
        );

        var manual = http::DictionaryEntry {
            valid:           true,
            ttl_sec:         0,
            inserted_at_sec: 1000,
            sha256_hash:     dict_sha,
            ..
        };
        let _ = manual.origin.try_set("https://cdn.example.com");
        let _ = manual.match_pattern.try_set("/zero/*");
        dcache.entries.push(manual);

        sub.assert_eq(
            http::find_matching_dict_entry(dcache, dict_sha[..], "https://cdn.example.com/zero/a.js", 1000),
            -1,
            "ttl=0 entry rejected at insertion timestamp",
        );
        sub.assert_eq(
            http::find_matching_dict_entry(dcache, dict_sha[..], "https://cdn.example.com/zero/a.js", 1005),
            -1,
            "ttl=0 entry rejected after insertion",
        );
        dcache.entries[0].inserted_at_sec = 0;
        sub.assert_eq(
            http::find_matching_dict_entry(dcache, dict_sha[..], "https://cdn.example.com/zero/a.js", 0),
            -1,
            "ttl=0 entry rejected even when inserted_at_sec == 0",
        );

        let _, found_req = http::dictionary_lookup_for_request(dcache, "https://cdn.example.com", "/zero/a.js", 1000);
        sub.assert_false(found_req, "dictionary_lookup_for_request rejects ttl=0");
        var out_e = http::DictionaryEntry { .. };
        sub.assert_false(http::dictionary_lookup_by_hash(dcache, dict_sha, out_e), "lookup_by_hash rejects ttl=0");

        dcache.entries[0].ttl_sec = 60;
        dcache.entries[0].inserted_at_sec = 1000;
        sub.assert_eq(
            http::find_matching_dict_entry(dcache, dict_sha[..], "https://cdn.example.com/zero/a.js", 1059),
            0,
            "positive ttl=60 matches within window",
        );
        sub.assert_eq(
            http::find_matching_dict_entry(dcache, dict_sha[..], "https://cdn.example.com/zero/a.js", 1060),
            -1,
            "positive ttl=60 expires at boundary",
        );
    };
}

fn test_alert_437_arena_sensitive_header_removal(t: lit::T&) {
    t.run("Alert #437: arena sensitive headers stripped and kept Bloom preserved") { sub =>
        var raw: u8[>..] = [];
        raw.append("X-Keep: keep-val\r\n");
        for _ in 110 {
            raw.append("X-Pad: 01234567890123456789012345678901234567890123456789012345678901234567890123456789\r\n");
        }
        raw.append("DPoP: dpop-proof\r\nX-Api-Key: secret-key\r\nSignature: sig=:abc:\r\n\r\n");

        var map1 = http::HeaderMap { .. };
        var arena1 = http::OverflowArena { .. };
        sub.assert_eq(
            http::parse_headers_with_overflow(raw[..], map1, arena1),
            http::HeaderParseError.None,
            "parse overflow headers for spill strip",
        );
        http::remove_sensitive_headers_spill(map1, arena1);
        sub.assert_false(http::has_header_spill(map1, arena1, "DPoP"), "spill DPoP stripped");
        sub.assert_false(http::has_header_spill(map1, arena1, "X-Api-Key"), "spill X-Api-Key stripped");
        sub.assert_false(http::has_header_spill(map1, arena1, "Signature"), "spill Signature stripped");
        sub.assert_bytes_eq(http::get_header_spill(map1, arena1, "X-Keep"), "keep-val", "kept X-Keep intact");

        var map2 = http::HeaderMap { .. };
        var arena2 = http::OverflowArena { .. };
        sub.assert_eq(
            http::parse_headers_with_overflow(raw[..], map2, arena2),
            http::HeaderParseError.None,
            "parse overflow headers for non-spill strip",
        );
        sub.assert_false(
            http::remove_header_by_name(map2, "Signature"),
            "remove_header_by_name fails closed on unverifiable arena header",
        );
        sub.assert_true(http::has_header_spill(map2, arena2, "Signature"), "arena Signature kept before strip");
        http::remove_sensitive_headers(map2);
        sub.assert_false(http::has_header_spill(map2, arena2, "DPoP"), "arena DPoP stripped without arena arg");
        sub.assert_false(http::has_header_spill(map2, arena2, "X-Api-Key"), "arena X-Api-Key stripped");
        sub.assert_true(http::has_header_spill(map2, arena2, "X-Keep"), "kept arena X-Keep remains in Bloom");
        sub.assert_bytes_eq(http::get_header_spill(map2, arena2, "X-Keep"), "keep-val", "kept arena X-Keep readable");
    };
}

fn test_alert_438_bare_lf_empty_terminator_and_trailing(t: lit::T&) {
    t.run("Alert #438: bare LF empty line cannot terminate HTTP headers early") { sub =>
        let smuggle = "Host: example.com\r\n\nTransfer-Encoding: chunked\r\n\r\n";
        var map = http::HeaderMap { .. };
        let err = http::parse_headers(smuggle, map);
        sub.assert_true(err != http::HeaderParseError.None, "parse_headers rejects bare LF terminator");
        sub.assert_false(map.valid, "map remains invalid on bare LF terminator");

        var ov_map = http::HeaderMap { .. };
        var ov_arena = http::OverflowArena { .. };
        sub.assert_true(
            http::parse_headers_with_overflow(smuggle, ov_map, ov_arena) != http::HeaderParseError.None,
            "parse_headers_with_overflow (stack path) rejects bare LF terminator",
        );

        var big: u8[>..] = [];
        for _ in 110 {
            big.append("X-Pad: 01234567890123456789012345678901234567890123456789012345678901234567890123456789\r\n");
        }
        big.append("\nTransfer-Encoding: chunked\r\n\r\n");
        var big_map = http::HeaderMap { .. };
        var big_arena = http::OverflowArena { .. };
        sub.assert_true(
            http::parse_headers_with_overflow(big[..], big_map, big_arena) != http::HeaderParseError.None,
            "parse_headers_with_overflow (arena path) rejects bare LF terminator",
        );
    };
}

fn test_alert_439_backslash_authority_cache_confusion(t: lit::T&) {
    t.run("Alert #439: /\\host relative cache URL rejected across canonicalizer and origin parser") { sub =>
        var out: u8[..2048] = [];
        sub.assert_false(
            http_internal::canonicalize_cache_url("/\\evil.com/secret", out),
            "canonicalize_cache_url rejects backslash authority confusion",
        );
        let _, _, ok_orig = http_internal::parse_cache_url_for_origin("/\\evil.com/secret");
        sub.assert_false(ok_orig, "parse_cache_url_for_origin rejects backslash authority confusion");

        sub.assert_true(
            http_internal::canonicalize_cache_url("/secret", out),
            "normal relative path canonicalizes cleanly",
        );
        sub.assert_bytes_eq(out[..], "/secret", "canonicalized path is /secret");
        let parsed, is_rel, ok_rel = http_internal::parse_cache_url_for_origin("/secret");
        sub.assert_true(ok_rel && is_rel, "normal relative origin parses");
        sub.assert_bytes_eq(url::hostname(parsed), "cache.invalid", "relative origin stays synthetic cache.invalid");
    };
}

fn test_alert_443_shared_cache_host_scoping(t: lit::T&) {
    t.run("Alert #443: shared cache scopes origin-form URLs by normalized Host header") { sub =>
        var cache = http::Cache { options: http::CacheOptions { shared: true, .. }, .. };
        var req_a = http::new_request("GET", "/config");
        http::set_header(req_a, "Host", "Api.TenantA.Example");
        var resp_a = http::Response { status_code: 200, .. };
        resp_a.set_header("Cache-Control", "public, max-age=300");
        resp_a.body.append("tenant-a-cfg");
        let ts = http::new_cache_timestamps(1000, 1000, 1000);
        let stored = cache.on_response(req_a, resp_a, ts);
        sub.assert_true(stored.kind == http::ResponseDecisionKind.StoreAndReturn, "tenant A stored");

        var req_b = http::new_request("GET", "/config");
        http::set_header(req_b, "Host", "api.tenantb.example");
        let miss_b = cache.lookup(req_b, 1010);
        sub.assert_true(miss_b.kind == http::LookupResultKind.Miss, "tenant B misses without Vary: Host");

        var req_a2 = http::new_request("GET", "/config");
        http::set_header(req_a2, "Host", "api.tenanta.example");
        let hit_a = cache.lookup(req_a2, 1010);
        sub.assert_true(hit_a.kind == http::LookupResultKind.Hit, "same tenant lowercased Host hits");
        sub.assert_bytes_eq(hit_a.cached_response.body[..], "tenant-a-cfg", "tenant A payload intact");
    };
}

fn test_alert_444_304_revalidation_auth_and_head_body(t: lit::T&) {
    t.run("Alert #444: 304 re-checks shared Authorization policy and clears HEAD body") { sub =>
        var cache = http::Cache { options: http::CacheOptions { shared: true, .. }, .. };
        var req_auth = http::new_request("GET", "https://api.example/me");
        http::set_header(req_auth, "Authorization", "Bearer tok");
        var resp_init = http::Response { status_code: 200, .. };
        resp_init.set_header("Cache-Control", "public, max-age=1");
        resp_init.set_header("ETag", "\"v1\"");
        resp_init.body.append("secret-profile");
        let ts0 = http::new_cache_timestamps(1000, 1000, 1000);
        let st_dec = cache.on_response(req_auth, resp_init, ts0);
        sub.assert_true(st_dec.kind == http::ResponseDecisionKind.StoreAndReturn, "initial auth response stored");

        let stale = cache.lookup(req_auth, 1005);
        sub.assert_true(
            stale.kind == http::LookupResultKind.Revalidate && stale.entry_idx >= 0,
            "entry needs revalidation after max-age=1",
        );

        var resp_304 = http::Response { status_code: 304, .. };
        resp_304.set_header("Cache-Control", "max-age=3600");
        let ts1 = http::new_cache_timestamps(1005, 1005, 1005);
        let _ = cache.on_response(req_auth, resp_304, ts1, stale.entry_idx);
        sub.assert_false(
            cache.entries[stale.entry_idx].is_valid,
            "shared Authorization entry evicted when 304 drops public/must-revalidate/s-maxage",
        );
        let after = cache.lookup(req_auth, 1010);
        sub.assert_true(after.kind == http::LookupResultKind.Miss, "subsequent lookup misses");

        var cache2 = http::Cache { options: http::CacheOptions { shared: false, .. }, .. };
        var req_get = http::new_request("GET", "https://api.example/item");
        var resp_get = http::Response { status_code: 200, .. };
        resp_get.set_header("Cache-Control", "max-age=1");
        resp_get.set_header("ETag", "\"h1\"");
        resp_get.body.append("hello-body");
        let _ = cache2.on_response(req_get, resp_get, ts0);

        var req_head = http::new_request("HEAD", "https://api.example/item");
        let head_stale = cache2.lookup(req_head, 1005);
        sub.assert_true(
            head_stale.kind == http::LookupResultKind.Revalidate && head_stale.entry_idx >= 0,
            "HEAD finds GET entry for revalidation",
        );
        var head_304 = http::Response { status_code: 304, .. };
        head_304.set_header("Cache-Control", "max-age=60");
        let head_dec = cache2.on_response(req_head, head_304, ts1, head_stale.entry_idx);
        sub.assert_true(head_dec.kind == http::ResponseDecisionKind.FreshenAndReturn, "HEAD 304 freshens entry");
        sub.assert_eq(head_dec.response.body.len, 0, "HEAD 304 response has empty body");
    };
}

fn test_alert_440_ohttp_replay_cache_full_no_evict(t: lit::T&) {
    t.run("Alert #440: full OHTTP replay cache refuses eviction within TTL") { sub =>
        var cache = http::OhttpReplayCache { ttl_sec: 300, .. };
        var first_hash: u8[32] = [0; 32];
        for i in http::OHTTP_REPLAY_CACHE_CAP {
            var h: u8[32] = [0; 32];
            h[0] = (i & 0xFF) as u8;
            h[1] = 0xAA;
            if i == 0 {
                first_hash = h;
            }
            sub.assert_true(
                http_internal::ohttp_replay_cache_insert(cache, h, 1000),
                "insert initial replay slot",
            );
        }
        var overflow_hash: u8[32] = [0xEE; 32];
        sub.assert_false(
            http_internal::ohttp_replay_cache_insert(cache, overflow_hash, 1010),
            "full active cache refuses insert inside TTL",
        );
        sub.assert_true(
            http_internal::ohttp_replay_cache_has(cache, first_hash, 1010),
            "active slot 0 digest preserved against eviction",
        );
        sub.assert_true(
            http_internal::ohttp_replay_cache_insert(cache, overflow_hash, 1400),
            "expired slot reused after TTL expires",
        );
    };
}

fn test_alert_441_bhttp_control_and_connect_validation(t: lit::T&) {
    t.run("Alert #441: BHTTP CONNECT rejects scheme and requires non-empty authority") { sub =>
        var conn_req = http::BhttpRequest { .. };
        let _ = conn_req.method.try_set("CONNECT");
        let _ = conn_req.target.try_set("http://evil.example/tunnel");
        var out: u8[..8192] = [];
        sub.assert_eq(http::bhttp_encode_request(conn_req, out), -1, "CONNECT target with :// rejected");

        var no_auth = http::BhttpRequest { .. };
        let _ = no_auth.method.try_set("GET");
        let _ = no_auth.scheme.try_set("https");
        let _ = no_auth.target.try_set("/secret");
        sub.assert_eq(http::bhttp_encode_request(no_auth, out), -1, "non-CONNECT without authority/Host rejected");

        sub.assert_false(http_internal::is_valid_bhttp_uri_part("/ok#frag"), "fragment # rejected in :path");
        sub.assert_false(http_internal::is_valid_bhttp_uri_part("/ok\\back"), "backslash rejected in :path");
        sub.assert_false(http_internal::is_valid_bhttp_uri_part("relpath"), "non-slash path rejected");
        sub.assert_true(http_internal::is_valid_bhttp_uri_part("/ok?a=1"), "valid origin-form path accepted");
        sub.assert_false(
            http_internal::validate_bhttp_decoded_control("GET", "https", "", "/ok"),
            "decoded GET with empty authority rejected",
        );
    };
}

fn test_alert_442_bhttp_decode_empty_auth_and_204_body(t: lit::T&) {
    t.run("Alert #442: bhttp_decode_request rejects empty authority and 204/304 reject bodies") { sub =>
        var wire_req: u8[..256] = [];
        wire_req.push(0x00);
        // GET, https, empty authority, /a
        wire_req.push(3);
        wire_req.append("GET");
        wire_req.push(5);
        wire_req.append("https");
        wire_req.push(0);
        wire_req.push(2);
        wire_req.append("/a");
        // Host: evil.com field section
        wire_req.push(14);
        wire_req.push(4);
        wire_req.append("host");
        wire_req.push(8);
        wire_req.append("evil.com");
        wire_req.push(0);

        var dec_req = http::BhttpRequest { .. };
        sub.assert_false(
            http::bhttp_decode_request(wire_req[..], dec_req),
            "bhttp_decode_request rejects empty :authority with Host header",
        );

        var res204 = http::BhttpResponse { status: 204, .. };
        res204.body.append("smuggled");
        res204.body_len = 8;
        var wire204: u8[..8192] = [];
        sub.assert_true(http::bhttp_encode_response(res204, wire204) > 0, "encode test 204");
        var out204 = http::BhttpResponse { .. };
        sub.assert_false(
            http::bhttp_decode_response(wire204[..], out204),
            "bhttp_decode_response rejects non-empty 204 body",
        );

        var res304 = http::BhttpResponse { status: 304, .. };
        res304.body.append("smuggled");
        res304.body_len = 8;
        var wire304: u8[..8192] = [];
        sub.assert_true(http::bhttp_encode_response(res304, wire304) > 0, "encode test 304");
        var out304 = http::BhttpResponse { .. };
        sub.assert_false(
            http::bhttp_decode_response(wire304[..], out304),
            "bhttp_decode_response rejects non-empty 304 body",
        );
    };
}

fn test_alert_445_dict_lookup_origin_ttl_and_match_dest(t: lit::T&) {
    t.run("Alert #445: dict lookup scopes by origin and TTL, insert rejects empty origin") { sub =>
        var dcache = http::DictionaryCache { .. };
        sub.assert_false(
            http::dictionary_cache_insert(dcache, "", "/a/*", "id1", "shared-seed", 3600, 1000),
            "empty origin rejected by dictionary_cache_insert",
        );
        sub.assert_true(
            http::dictionary_cache_insert(dcache, "https://evil.com", "/a/*", "e", "shared-seed", 3600, 1000),
            "insert evil origin first",
        );
        sub.assert_true(
            http::dictionary_cache_insert(dcache, "https://victim.com", "/a/*", "v", "shared-seed", 60, 1000),
            "insert victim origin second with same bytes",
        );
        let hash = core::sha256("shared-seed");
        var found = http::DictionaryEntry { .. };
        sub.assert_false(
            http::dictionary_lookup_by_hash(dcache, hash, found, "", 1010),
            "empty origin fails closed in dictionary_lookup_by_hash",
        );
        sub.assert_true(
            http::dictionary_lookup_by_hash(dcache, hash, found, "https://victim.com", 1010),
            "victim lookup skips earlier evil entry and matches victim",
        );
        sub.assert_bytes_eq(found.origin[..], "https://victim.com", "matched entry belongs to victim");
        sub.assert_false(
            http::dictionary_lookup_by_hash(dcache, hash, found, "https://victim.com", 2000),
            "expired dictionary rejected against now_sec",
        );

        let params, ok_p = http::parse_use_as_dictionary_header(
            "match=\"/app/*\", match-dest=(\"document\" \"script\")",
        );
        sub.assert_true(ok_p, "parse match-dest Use-As-Dictionary");
        var dcache2 = http::DictionaryCache { .. };
        sub.assert_true(
            http::dictionary_cache_insert_params(dcache2, "https://app.example", params, "dict-seed", 1000),
            "insert with params preserves match-dest",
        );
        sub.assert_eq(dcache2.entries[0].match_dest.len, 2, "match-dest entries preserved");
    };
}

fn test_alert_446_multipart_range_content_type_crlf(t: lit::T&) {
    t.run("Alert #446: multipart range writer rejects CRLF in content_type") { sub =>
        let rs, err_rs = http::parse_range_header("bytes=0-1, 4-5", 16);
        sub.assert_eq(err_rs, http::RangeError.None, "parse two-range Range header");
        var out_status: i32 = 0;
        var out_headers = http::HeaderMap { .. };
        var out_body: u8[>..] = [];
        http::serve_range_set(rs, 16, "text/plain\r\nX-Injected: yes", out_status, out_headers, out_body) {
            _off, _len, out =>
            out.append("xx");
        };
        sub.assert_eq(out_status, 400, "CRLF content_type returns 400");
        sub.assert_eq(out_body.len, 0, "out_body cleared on invalid content_type");
    };
}

fn test_alert_447_nested_secret_zeroize_and_rollback(t: lit::T&) {
    t.run("Alert #447: nested structs/arrays zeroized recursively") { sub =>
        var obj = ScanNestedSecretDto { .. };
        let _ = obj.inner.token.val.try_set("nested-sec");
        obj.keys.push(core::Secret<u8[..32]> { val: "arr-sec-0" });
        obj.keys.push(core::Secret<u8[..32]> { val: "arr-sec-1" });
        let _ = obj.req_k.val.val.try_set("nonempty-sec");

        http::zeroize_struct_secrets(obj);
        sub.assert_eq(obj.inner.token.val.len, 0, "nested struct secret zeroized");
        sub.assert_eq(obj.keys[0].val.len, 0, "growable array secret 0 zeroized");
        sub.assert_eq(obj.keys[1].val.len, 0, "growable array secret 1 zeroized");
        sub.assert_eq(obj.req_k.val.val.len, 0, "dto::NonEmpty secret zeroized");

        var bounded_arr: core::Secret<u8[..32]>[..2] = [
            core::Secret<u8[..32]> { val: "b-sec-0" },
            core::Secret<u8[..32]> { val: "b-sec-1" },
        ];
        http::zeroize_array_secrets(bounded_arr);
        sub.assert_eq(bounded_arr[0].val.len, 0, "zeroize_array_secrets clears element 0");
        sub.assert_eq(bounded_arr[1].val.len, 0, "zeroize_array_secrets clears element 1");
    };
}

fn test_alert_448_signature_attach_overflow_fails_closed(t: lit::T&) {
    t.run("Alert #448: attach_request/response_signature_headers fail closed on overflow") { sub =>
        var params = http::SignatureParams { .. };
        let _ = params.key_id.try_set("k1");
        let _ = params.components.try_push("@method");

        var req = http::new_request("GET", "/sig");
        var filler: u8[..128] = [];
        for _ in 120 {
            filler.push('a');
        }
        for i in 62 {
            var hname: u8[..24] = [];
            hname.append("x-fill-");
            i.format_i64_dec(hname);
            sub.assert_true(req.headers.append_header(hname[..], filler[..]), "fill req headers");
        }
        sub.assert_false(
            http_internal::attach_request_signature_headers(req, params, "AAAA"),
            "request signature attachment fails closed near HeaderMap ceiling",
        );
        sub.assert_false(
            http::has_header(req, "Signature-Input"),
            "Signature-Input rolled back on request overflow",
        );

        var res = http::Response { status_code: 200, .. };
        for i in 62 {
            var hname: u8[..24] = [];
            hname.append("x-rfill-");
            i.format_i64_dec(hname);
            sub.assert_true(res.headers.append_header(hname[..], filler[..]), "fill res headers");
        }
        sub.assert_false(
            http_internal::attach_response_signature_headers(res, params, "AAAA"),
            "response signature attachment fails closed near HeaderMap ceiling",
        );
        sub.assert_false(
            http::has_header(res, "Signature-Input"),
            "Signature-Input rolled back on response overflow",
        );
    };
}

fn test_alert_449_nvs_percent_decoded_params(t: lit::T&) {
    t.run("Alert #449: No-Vary-Search percent-decodes except and params keys") { sub =>
        let nvs = http::parse_no_vary_search("params, except=(\"user%5Fid\")");
        sub.assert_true(nvs.is_valid, "NVS parses with percent-encoded except item");
        sub.assert_false(
            http::are_urls_nvs_equivalent("/p?user_id=1", "/p?user_id=2", nvs),
            "decoded key user_id matches except=user%5Fid and prevents cache collision",
        );
        sub.assert_true(
            http::are_urls_nvs_equivalent("/p?user_id=1&utm=a", "/p?user_id=1&utm=b", nvs),
            "other params remain ignored",
        );
    };
}

fn test_alert_450_sfv_roundtrip_and_unescape(t: lit::T&) {
    t.run("Alert #450: SFV serialize does not double-escape and sf_dict_get_string unescapes") { sub =>
        var dict: http::SfDictEntry[..16] = [];
        sub.assert_true(http::parse_sf_dict("k=\"a\\\"b\\\\c\"", dict), "parse escaped SFV dict string");
        var ser: u8[..64] = [];
        sub.assert_true(http::sf_serialize_item(dict[0].item, ser), "serialize parsed SFV string");
        sub.assert_bytes_eq(ser[..], "\"a\\\"b\\\\c\"", "serialized wire string is not double-escaped");

        sub.assert_bytes_eq(
            http::sf_dict_get_token("k=\"a\\\"b\\\\c\"", "k"),
            "",
            "sf_dict_get_token refuses raw backslash escapes",
        );
        sub.assert_bytes_eq(
            http::sf_dict_get_token("mode=\"fast\"", "mode"),
            "fast",
            "sf_dict_get_token keeps plain strings",
        );
        var unescaped: u8[..64] = [];
        sub.assert_true(
            http::sf_dict_get_string("k=\"a\\\"b\\\\c\"", "k", unescaped),
            "sf_dict_get_string unescapes escaped string",
        );
        sub.assert_bytes_eq(unescaped[..], "a\"b\\c", "unescaped SFV value matches");
    };
}

fn test_alert_451_forwarded_ipv4_leading_zero_and_ipv6(t: lit::T&) {
    t.run("Alert #451: Forwarded rejects leading-zero IPv4 octets and malformed IPv6") { sub =>
        var els: http::ForwardedElement[..8] = [];
        sub.assert_lt(http::parse_forwarded_header("for=0177.0.0.1", els), 0, "leading-zero IPv4 octet rejected");
        sub.assert_lt(http::parse_forwarded_header("for=\"[:::]\"", els), 0, "triple-colon IPv6 rejected");
        sub.assert_lt(
            http::parse_forwarded_header("for=\"[1:2:3:4:5:6:7:8:9]\"", els),
            0,
            "9-group IPv6 rejected",
        );
        sub.assert_gt(
            http::parse_forwarded_header("for=192.0.2.1;by=\"[2001:db8::1]\"", els),
            0,
            "valid IPv4 and bracketed IPv6 accepted",
        );
    };
}

fn test_alert_489_shared_cache_host_canonicalization(t: lit::T&) {
    t.run("Alert #489: shared cache rejects missing/dup/malformed Host and canonicalizes port 80") { sub =>
        let shared_opts = http::CacheOptions { shared: true, .. };
        var key_out: u8[..2048] = [];

        var req_no_host = http::new_request("GET", "/config");
        sub.assert_false(
            http_internal::canonicalize_cache_key_for_request(shared_opts, req_no_host, key_out),
            "missing Host in shared cache origin-form fails closed",
        );
        sub.assert_eq(key_out.len, 0, "key_out cleared on missing Host");

        var req_dup_host = http::new_request("GET", "/config");
        sub.assert_true(req_dup_host.headers.append_header("Host", "api.example"), "set first Host");
        sub.assert_true(req_dup_host.headers.append_header("Host", "evil.example"), "append dup Host");
        sub.assert_false(
            http_internal::canonicalize_cache_key_for_request(shared_opts, req_dup_host, key_out),
            "duplicate Host in shared cache rejected",
        );

        let bad_hosts: (const u8[:])[6] = [
            "attacker@victim.example",
            "api.example/admin",
            "api.example?q=1",
            "api.example#frag",
            "api.example\\evil",
            "   ",
        ];
        for bh in bad_hosts {
            var req_bad = http::new_request("GET", "/config");
            http::set_header(req_bad, "Host", bh);
            sub.assert_false(
                http_internal::canonicalize_cache_key_for_request(shared_opts, req_bad, key_out),
                "malformed Host rejected in shared cache",
            );
            sub.assert_eq(key_out.len, 0, "key_out cleared on malformed Host");
        }

        var req_port80 = http::new_request("GET", "/config");
        http::set_header(req_port80, "Host", "Api.Example:80");
        var key_p80: u8[..2048] = [];
        sub.assert_true(
            http_internal::canonicalize_cache_key_for_request(shared_opts, req_port80, key_p80),
            "valid Host:80 canonicalizes cleanly",
        );

        var req_plain = http::new_request("GET", "/config");
        http::set_header(req_plain, "Host", "api.example");
        var key_plain: u8[..2048] = [];
        sub.assert_true(
            http_internal::canonicalize_cache_key_for_request(shared_opts, req_plain, key_plain),
            "plain Host canonicalizes cleanly",
        );
        sub.assert_bytes_eq(key_p80[..], "http://api.example/config", "default port 80 stripped");
        sub.assert_bytes_eq(key_p80[..], key_plain[..], "Host:80 and Host share canonical cache key");

        var req_scheme_rel = http::new_request("GET", "//shared/profile");
        http::set_header(req_scheme_rel, "Host", "api.example");
        sub.assert_false(
            http_internal::canonicalize_cache_key_for_request(shared_opts, req_scheme_rel, key_out),
            "Alert #499: shared cache rejects scheme-relative // target even with Host",
        );
        sub.assert_eq(key_out.len, 0, "key_out cleared on // target");

        var req_noslash = http::new_request("GET", "relative/profile");
        http::set_header(req_noslash, "Host", "api.example");
        sub.assert_false(
            http_internal::canonicalize_cache_key_for_request(shared_opts, req_noslash, key_out),
            "Alert #499: shared cache rejects non-slash relative target",
        );
        sub.assert_eq(key_out.len, 0, "key_out cleared on non-slash relative target");

        var req_abs = http::new_request("GET", "http://api.example/profile");
        sub.assert_true(
            http_internal::canonicalize_cache_key_for_request(shared_opts, req_abs, key_out),
            "validated absolute-form URL accepted in shared cache",
        );
        sub.assert_bytes_eq(key_out[..], "http://api.example/profile", "absolute-form canonicalized");
    };
}

fn test_secret_rollback_on_bind_failure(t: lit::T&) {
    t.run("HTTP binders and decode_json_body zeroize Secret fields on error rollback") { sub =>
        var dto_q = ScanQuerySecretDto { port: 443, .. };
        var vp_q = http::ValidationProblem { .. };
        sub.assert_false(
            http::bind_query("token=sec-q-val&port=badport", dto_q, vp_q),
            "bind_query fails on invalid port after Secret field",
        );
        sub.assert_false(dto_q.token.present, "bind_query restores token.present=false");
        sub.assert_eq(dto_q.token.value.val.len, 0, "bind_query rolls back Secret field");
        sub.assert_eq(dto_q.port, 443 as u16, "bind_query restores prior port");

        var hdrs = http::HeaderMap { .. };
        http::set_header(hdrs, "Token", "sec-h-val");
        http::set_header(hdrs, "Port", "notnum");
        var dto_h = ScanBindSecretDto { port: 80, .. };
        var vp_h = http::ValidationProblem { .. };
        sub.assert_false(http::bind_headers(hdrs, dto_h, vp_h), "bind_headers fails on invalid port");
        sub.assert_eq(dto_h.token.val.len, 0, "bind_headers rolls back Secret field");
        sub.assert_eq(dto_h.port, 80 as u16, "bind_headers restores prior port");

        let p_path = "/sec-p-val/badport";
        var p_params = http::ZeroAllocParams { len: 2, .. };
        let _ = p_params.spans[0].name.try_set("token");
        p_params.spans[0].val_start = 1;
        p_params.spans[0].val_end = 10;
        let _ = p_params.spans[1].name.try_set("port");
        p_params.spans[1].val_start = 11;
        p_params.spans[1].val_end = 18;
        var dto_p = ScanBindSecretDto { port: 8080, .. };
        var vp_p = http::ValidationProblem { .. };
        sub.assert_false(http::bind_params(p_params, p_path, dto_p, vp_p), "bind_params fails on invalid port");
        sub.assert_eq(dto_p.token.val.len, 0, "bind_params rolls back Secret field");
        sub.assert_eq(dto_p.port, 8080 as u16, "bind_params restores prior port");

        var dto_c = ScanBindSecretDto { port: 8443, .. };
        var vp_c = http::ValidationProblem { .. };
        sub.assert_false(
            http::bind_cookies("token=sec-c-val; port=bad", dto_c, vp_c),
            "bind_cookies fails on invalid port",
        );
        sub.assert_eq(dto_c.token.val.len, 0, "bind_cookies rolls back Secret field");
        sub.assert_eq(dto_c.port, 8443 as u16, "bind_cookies restores prior port");

        var req_j = http::new_request("POST", "/json");
        req_j.body.append("{\"token\":\"sec-j-val\",\"port\":");
        var dto_j = ScanBindSecretDto { port: 9000, .. };
        let err_j = http::decode_json_body(req_j, dto_j);
        sub.assert_false(http::ok(err_j), "decode_json_body fails on truncated JSON");
        sub.assert_eq(dto_j.token.val.len, 0, "decode_json_body rolls back Secret field");
        sub.assert_eq(dto_j.port, 9000 as u16, "decode_json_body restores prior port");
    };
}

fn main() {
    var runner = lit::new_runner("HTTP Security Scan Alerts (#345-#355, #437+)", lit::Verbosity.Verbose);
    lit::run_case(runner, "Alert #345: Header removal integrity", test_alert_345_header_removal_integrity);
    lit::run_case(runner, "Alert #346: Cache-Control spill/arena parsing", test_alert_346_cache_control_spill);
    lit::run_case(runner, "Alert #347: append_vary multi-line & length", test_alert_347_append_vary);
    lit::run_case(runner, "Alert #348: entry_to_response mask/trailer reset", test_alert_348_entry_to_response_reset);
    lit::run_case(runner, "Alert #349: Negotiated dict Content-Length clear", test_alert_349_dict_content_length);
    lit::run_case(runner, "Alert #350: Lenient JSON keyed SipHash", test_alert_350_lenient_json_hashing);
    lit::run_case(runner, "Alert #351: BHTTP spill/OOB header bounds", test_alert_351_bhttp_bounds_and_spill);
    lit::run_case(runner, "Alert #352: Request auth header capacity & sync", test_alert_352_request_auth_headers);
    lit::run_case(runner, "Alert #353: NoVarySearch error propagation", test_alert_353_novarysearch_normalize);
    lit::run_case(runner, "Alert #354: JSON raw control byte rejection", test_alert_354_json_ctl_validation);
    lit::run_case(runner, "Alert #355: Dictionary ttl=0 expiration", test_alert_355_dict_ttl_zero);
    lit::run_case(runner, "Alert #437: Arena sensitive header removal", test_alert_437_arena_sensitive_header_removal);
    lit::run_case(runner, "Alert #438: Bare LF empty line termination", test_alert_438_bare_lf_empty_terminator_and_trailing);
    lit::run_case(runner, "Alert #439: Backslash authority cache confusion", test_alert_439_backslash_authority_cache_confusion);
    lit::run_case(runner, "Alert #443: Shared cache Host key scoping", test_alert_443_shared_cache_host_scoping);
    lit::run_case(runner, "Alert #444: 304 shared auth & HEAD body", test_alert_444_304_revalidation_auth_and_head_body);
    lit::run_case(runner, "Alert #440: OHTTP replay cache full no evict", test_alert_440_ohttp_replay_cache_full_no_evict);
    lit::run_case(runner, "Alert #441: BHTTP CONNECT & control validation", test_alert_441_bhttp_control_and_connect_validation);
    lit::run_case(runner, "Alert #442: BHTTP decode authority & 204/304 body", test_alert_442_bhttp_decode_empty_auth_and_204_body);
    lit::run_case(runner, "Alert #445: Dict lookup origin/TTL & match-dest", test_alert_445_dict_lookup_origin_ttl_and_match_dest);
    lit::run_case(runner, "Alert #446: Multipart range Content-Type CRLF", test_alert_446_multipart_range_content_type_crlf);
    lit::run_case(runner, "Alert #447: Nested secret zeroize & rollback", test_alert_447_nested_secret_zeroize_and_rollback);
    lit::run_case(runner, "Alert #448: Signature header overflow fail-closed", test_alert_448_signature_attach_overflow_fails_closed);
    lit::run_case(runner, "Alert #449: NVS percent-decoded params & except", test_alert_449_nvs_percent_decoded_params);
    lit::run_case(runner, "Alert #450: SFV double-escape & dict get_string", test_alert_450_sfv_roundtrip_and_unescape);
    lit::run_case(runner, "Alert #451: Forwarded leading-zero IPv4 & IPv6", test_alert_451_forwarded_ipv4_leading_zero_and_ipv6);
    lit::run_case(
        runner,
        "Alert #489/#499: Shared cache Host validation & // rejection",
        test_alert_489_shared_cache_host_canonicalization,
    );
    lit::run_case(
        runner,
        "PR #35 Security: HTTP binder & decode_json_body Secret rollback",
        test_secret_rollback_on_bind_failure,
    );
    let ok = lit::finish(runner);
    assert(ok);
}

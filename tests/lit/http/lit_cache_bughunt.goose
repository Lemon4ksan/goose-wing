// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression tests for core/ (#506-#509 verification) and http/cache/internal.goose bugs.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;

struct SmallPoolNode {
    next_idx: i8 = -1,
}

fn test_find_matching_entry_pre_1970_date() {
    var entries: http::CachedEntry[>..] = [];
    let url = "http://example.com/archive";
    let h = http_internal::hash_fnv1a(url);

    var old_entry = http::CachedEntry {
        url_hash:    h,
        status_code: 200,
        is_valid:    true,
        ..
    };
    assert(old_entry.url.try_set(url));
    assert(http::append_header(old_entry.headers, "Date", "Wed, 31 Dec 1969 23:59:58 GMT"));
    entries.push(old_entry);

    var empty_req_hdrs = http::HeaderMap { .. };
    let idx_single = http_internal::find_matching_entry(entries[..], url, h, empty_req_hdrs, true);
    assert(idx_single == 0);

    var newer_pre_1970 = http::CachedEntry {
        url_hash:    h,
        status_code: 200,
        is_valid:    true,
        ..
    };
    assert(newer_pre_1970.url.try_set(url));
    assert(http::append_header(newer_pre_1970.headers, "Date", "Wed, 31 Dec 1969 23:59:59 GMT"));
    entries.push(newer_pre_1970);

    let idx_newest = http_internal::find_matching_entry(entries[..], url, h, empty_req_hdrs, true);
    assert(idx_newest == 1);
    print("pre_1970_date: ok");
}

fn test_range_syntax_rfc9110() {
    let st_ok, f_ok, l_ok = http_internal::evaluate_single_byte_range("bytes=2-5", 10);
    assert(st_ok == 206 && f_ok == 2 && l_ok == 5);

    let st_suf, f_suf, l_suf = http_internal::evaluate_single_byte_range("bytes=-4", 10);
    assert(st_suf == 206 && f_suf == 6 && l_suf == 9);

    let st_ow, _, _ = http_internal::evaluate_single_byte_range("bytes=0-3\t ", 10);
    assert(st_ow == 206);

    let st_plus_first, _, _ = http_internal::evaluate_single_byte_range("bytes=+0-5", 10);
    assert(st_plus_first == 200);

    let st_plus_last, _, _ = http_internal::evaluate_single_byte_range("bytes=0-+5", 10);
    assert(st_plus_last == 200);

    let st_plus_suf, _, _ = http_internal::evaluate_single_byte_range("bytes=-+4", 10);
    assert(st_plus_suf == 200);

    let st_sp_eq, _, _ = http_internal::evaluate_single_byte_range("bytes= 0-5", 10);
    assert(st_sp_eq == 200);

    let st_sp_dash_l, _, _ = http_internal::evaluate_single_byte_range("bytes=0 -5", 10);
    assert(st_sp_dash_l == 200);

    let st_sp_dash_r, _, _ = http_internal::evaluate_single_byte_range("bytes=0- 5", 10);
    assert(st_sp_dash_r == 200);

    let st_sp_suf, _, _ = http_internal::evaluate_single_byte_range("bytes=- 4", 10);
    assert(st_sp_suf == 200);

    let st_zero_suf, _, _ = http_internal::evaluate_single_byte_range("bytes=-0", 10);
    assert(st_zero_suf == 416);

    let st_ovf, _, _ = http_internal::evaluate_single_byte_range("bytes=9223372036854775808-", 10);
    assert(st_ovf == 200);
    print("range_syntax: ok");
}

fn test_range_full_header_map_rollback() {
    var entry = http::CachedEntry { status_code: 200, is_valid: true, .. };
    assert(entry.body.try_set("0123456789"));

    var resp = http::Response { status_code: 200, .. };
    assert(resp.body.try_set("0123456789"));
    assert(http::append_header(resp.headers, "Content-Length", "10"));
    for i in 127 {
        var name: u8[..32] = "X-Pad-";
        i.format_i64_dec(name);
        assert(http::append_header(resp.headers, name[..], "1"));
    }
    assert(resp.headers.entries.len == 128);

    var req_206 = http::Request { .. };
    assert(req_206.method.try_set("GET"));
    assert(http::append_header(req_206.headers, "Range", "bytes=0-3"));
    http_internal::apply_cached_range_if_requested(entry, req_206, resp);
    assert(resp.status_code == 200);
    assert(resp.body[..] == "0123456789");
    assert(!resp.headers.has_header("Content-Range"));
    assert(resp.headers.get_header("Content-Length") == "10");

    var req_416 = http::Request { .. };
    assert(req_416.method.try_set("GET"));
    assert(http::append_header(req_416.headers, "Range", "bytes=50-60"));
    http_internal::apply_cached_range_if_requested(entry, req_416, resp);
    assert(resp.status_code == 200);
    assert(resp.body[..] == "0123456789");
    assert(!resp.headers.has_header("Content-Range"));

    // Existing Content-Range with 128 headers and no Content-Length must stay intact on failure.
    var resp_cr = http::Response { status_code: 200, .. };
    assert(resp_cr.body.try_set("0123456789"));
    assert(http::append_header(resp_cr.headers, "Content-Range", "bytes 0-9/10"));
    for i in 127 {
        var name: u8[..32] = "X-Pad-";
        i.format_i64_dec(name);
        assert(http::append_header(resp_cr.headers, name[..], "1"));
    }
    assert(resp_cr.headers.entries.len == 128);
    assert(!resp_cr.headers.has_header("Content-Length"));
    http_internal::apply_cached_range_if_requested(entry, req_206, resp_cr);
    assert(resp_cr.status_code == 200);
    assert(resp_cr.body[..] == "0123456789");
    assert(resp_cr.headers.get_header("Content-Range") == "bytes 0-9/10");
    assert(!resp_cr.headers.has_header("Content-Length"));
    assert((resp_cr.presence_mask & http::RES_PRESENCE_CONTENT_LENGTH) == 0);
    http_internal::apply_cached_range_if_requested(entry, req_416, resp_cr);
    assert(resp_cr.status_code == 200);
    assert(resp_cr.body[..] == "0123456789");
    assert(resp_cr.headers.get_header("Content-Range") == "bytes 0-9/10");
    assert(!resp_cr.headers.has_header("Content-Length"));
    print("range_full_hdr_rollback: ok");
}

fn test_core_alerts_506_to_509_verified() {
    // #507: narrow i8 intrusive_acquire returns -1 without debug abort
    var items:     SmallPoolNode[>..] = [];
    var free_head: i8                 = -1;
    for expected in 128 {
        let idx = core::intrusive_acquire(items, free_head);
        assert((idx as i64) == expected);
    }
    assert(core::intrusive_acquire(items, free_head) == (-1 as i8));

    // #508: branchless clamp_i64 extremes
    assert(goose_core::clamp_i64(goose_core::I64_MIN, -10, 10) == -10);
    assert(goose_core::clamp_i64(goose_core::I64_MAX, -10, 10) == 10);
    assert(goose_core::clamp_i64(5, -10, 10) == 5);

    // #509: flat_index SWAR capacity ceiling
    assert(core::swar_slices_valid(0x40000000, 0x40000000, 0x40000000, 0x40000000));
    assert(!core::swar_slices_valid(0x80000000, 0x80000000, 0x80000000, 0x80000000));
    print("core_507_509: ok");
}

fn test_round2_cache_and_http_fixes() {
    // #778: duplicate max-age must mark CC_INVALID_FRESHNESS instead of keeping laxer later value
    var cc_hdrs = http::HeaderMap { .. };
    assert(http::append_header(cc_hdrs, "Cache-Control", "max-age=0, max-age=86400"));
    let cc_dup = http::parse_cache_control_headers(cc_hdrs);
    assert((cc_dup.flags & http::CC_INVALID_FRESHNESS) != 0);

    // #775: shared cache keys for HTTP vs HTTPS origin-form requests with same Host must differ
    var req_http = http::Request { method: "GET", url: "/secret", is_https: false, .. };
    assert(http::append_header(req_http.headers, "Host", "example.com"));
    var req_https = http::Request { method: "GET", url: "/secret", is_https: true, .. };
    assert(http::append_header(req_https.headers, "Host", "example.com"));
    let opts_shared = http::CacheOptions { shared: true, .. };
    var k_http:  u8[..2048] = [];
    var k_https: u8[..2048] = [];
    assert(http_internal::canonicalize_cache_key_for_request(opts_shared, req_http, k_http));
    assert(http_internal::canonicalize_cache_key_for_request(opts_shared, req_https, k_https));
    assert(k_http[..] != k_https[..]);

    // #784: reset_for_keep_alive zeroizes raw_buf backing bytes
    var map_sens = http::HeaderMap { .. };
    assert(http::append_header(map_sens, "Authorization", "Bearer top-secret-token"));
    let used_len = map_sens.raw_buf.len;
    assert(used_len > 0);
    http::reset_for_keep_alive(map_sens);
    assert(map_sens.raw_buf.len == 0);

    // #783: respond_redirect fails closed when headers cannot fit Location without mutating status/body
    var full_res = http::Response { status_code: 200, body: "keep", .. };
    for _ in 128 {
        let _ = http::append_header(full_res.headers, "X-Fill", "1");
    }
    assert(!http::respond_redirect(full_res, "https://example.com/new", 302));
    assert(full_res.status_code == 200 && full_res.body[..] == "keep");

    // #780: direct array decode rejects >64 nesting depth
    var deep_json: u8[..256] = [];
    for _ in 70 { let _ = deep_json.try_push('['); }
    for _ in 70 { let _ = deep_json.try_push(']'); }
    var deep_out: i64[>..] = [];
    var jr = json::Reader { text: deep_json[..], .. };
    http::json_decode(deep_out, jr);
    assert(jr.error.len > 0);

    // F031: 304 ETag strong mismatch rejects update without mutating cached entry
    var cache = http::Cache { options: http::CacheOptions { .. }, .. };
    var get_req = http::new_request("GET", "http://example.com/item");
    var orig_resp = http::Response { status_code: 200, body: "body-v1", .. };
    assert(http::append_header(orig_resp.headers, "Cache-Control", "max-age=60"));
    assert(http::append_header(orig_resp.headers, "ETag", "\"v1\""));
    let ts_store = http::new_cache_timestamps(100, 100, 100);
    let dec_store = http::on_response(cache, get_req, orig_resp, ts_store);
    assert(dec_store.kind == http::ResponseDecisionKind.StoreAndReturn);
    let lk_reval = http::lookup(cache, get_req, 200);
    assert(lk_reval.kind == http::LookupResultKind.Revalidate);
    var bad_304 = http::Response { status_code: 304, .. };
    assert(http::append_header(bad_304.headers, "ETag", "\"v2\""));
    let ts_reval = http::new_cache_timestamps(200, 200, 200);
    let dec_304 = http::freshen_cached_entry_304(
        cache, lk_reval.entry_idx, bad_304, ts_reval, get_req.headers, get_req.url[..],
    );
    assert(dec_304.kind == http::ResponseDecisionKind.PassThrough);

    // #774: HEAD matching cached GET on 5xx stale-if-error returns empty body and final_method == "HEAD"
    var sie_cache = http::Cache { options: http::CacheOptions { .. }, .. };
    var sie_get = http::new_request("GET", "http://example.com/sie");
    var sie_resp = http::Response { status_code: 200, body: "cached-body", .. };
    assert(http::append_header(sie_resp.headers, "Cache-Control", "max-age=1, stale-if-error=600"));
    let ts_sie_s = http::with_monotonic(http::new_cache_timestamps(100, 100, 100), 1000, 1000, 1000);
    let _ = http::on_response(sie_cache, sie_get, sie_resp, ts_sie_s);
    var sie_head = http::new_request("HEAD", "http://example.com/sie");
    let lk_sie = http::lookup(sie_cache, sie_head, 110);
    var gw_503 = http::Response { status_code: 503, .. };
    let ts_sie_e = http::new_cache_timestamps(110, 110, 110);
    let dec_sie = http::on_response(sie_cache, sie_head, gw_503, ts_sie_e, lk_sie.entry_idx);
    assert(dec_sie.kind == http::ResponseDecisionKind.FreshenAndReturn &&
        dec_sie.response.body.len == 0 && dec_sie.response.final_method[..] == "HEAD");
    // #773: entry stored with monotonic=true evaluated with monotonic=false past stale-if-error window fails closed
    let ts_sie_exp = http::new_cache_timestamps(900, 900, 900);
    let dec_sie_exp = http::on_response(sie_cache, sie_head, gw_503, ts_sie_exp, lk_sie.entry_idx);
    assert(dec_sie_exp.kind == http::ResponseDecisionKind.PassThrough);
    print("round2_cache_http: ok");
}

fn main() {
    test_find_matching_entry_pre_1970_date();
    test_range_syntax_rfc9110();
    test_range_full_header_map_rollback();
    test_core_alerts_506_to_509_verified();
    test_round2_cache_and_http_fixes();
}

// CHECK: pre_1970_date: ok
// CHECK-NEXT: range_syntax: ok
// CHECK-NEXT: range_full_hdr_rollback: ok
// CHECK-NEXT: core_507_509: ok
// CHECK-NEXT: round2_cache_http: ok

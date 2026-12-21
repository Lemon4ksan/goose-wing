// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression tests for core/ (#506-#509 verification) and http/cache/internal.goose bugs.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "../..";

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
    assert(core::clamp_i64(core::I64_MIN, -10, 10) == -10);
    assert(core::clamp_i64(core::I64_MAX, -10, 10) == 10);
    assert(core::clamp_i64(5, -10, 10) == 5);

    // #509: flat_index SWAR capacity ceiling
    assert(core::swar_slices_valid(0x40000000, 0x40000000, 0x40000000, 0x40000000));
    assert(!core::swar_slices_valid(0x80000000, 0x80000000, 0x80000000, 0x80000000));
    print("core_507_509: ok");
}

fn main() {
    test_find_matching_entry_pre_1970_date();
    test_range_syntax_rfc9110();
    test_range_full_header_map_rollback();
    test_core_alerts_506_to_509_verified();
}

// CHECK: pre_1970_date: ok
// CHECK-NEXT: range_syntax: ok
// CHECK-NEXT: range_full_hdr_rollback: ok
// CHECK-NEXT: core_507_509: ok

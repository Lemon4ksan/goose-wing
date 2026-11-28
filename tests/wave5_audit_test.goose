// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Wave 5 Client, Server, C Shim, and Protocol State-Machine Regression Suite.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

fn test_wave5_server_hardening(sub: lit::T&) {
    // SRV-14: Built-in /shutdown route is opt-in and disabled by default.
    let srv = server::new_http_server("127.0.0.1", 0);
    sub.assert_false(srv.allow_shutdown_route, "SRV-14 allow_shutdown_route defaults false");

    // SRV-06: Route cache distinguishes identical paths with different query strings.
    var cache = server::new_http_route_cache(60000, 60000);
    let stored = server::cache_store(cache, 1000, "attacker-query", 1, "text/plain", "example.com\x00/items?q=attacker");
    sub.assert_true(stored, "SRV-06 cache_store succeeds");
    sub.assert_true(
        server::cache_lookup(cache, 1005, 1, "example.com\x00/items?q=attacker") == server::CacheLookup.HitFresh,
        "SRV-06 exact query key hits",
    );
    sub.assert_true(
        server::cache_lookup(cache, 1005, 1, "example.com\x00/items?q=victim") == server::CacheLookup.Miss,
        "SRV-06 distinct query key misses",
    );
    sub.assert_true(
        server::cache_lookup(cache, 1005, 1, "") == server::CacheLookup.Miss,
        "SRV-06 empty query key does not wildcard-match",
    );

    // SRV-01: H1 serialization handles normal output and tiny-buffer overflow without panic.
    var res = http::Response {
        status_code: 200,
        ..
    };
    res.body.append("hello-world-response-body");
    var tiny_wire: u8[..16] = [];
    server::serialize_http1_response(res, "wing/1.0", tiny_wire);
    sub.assert_true(tiny_wire.len == 0, "SRV-01 tiny wire rolls back cleanly without panic");
    var wire_out: u8[..4096] = [];
    server::serialize_http1_response(res, "wing/1.0", wire_out);
    sub.assert_true(wire_out.len > 0 && core::contains(wire_out[..], "hello-world-response-body"), "SRV-01 normal H1 serializes");
}

fn test_wave5_client_and_http_hardening(sub: lit::T&) {
    // H-1: Backslash delimiter and 2048-byte HSTS upgrade boundary.
    var hsts_cache = http::HstsCache { .. };
    sub.assert_true(http::hsts_cache_update(hsts_cache, "github.com", "max-age=31536000", 1000), "H-1 HSTS recorded");
    var out_u: u8[..2048] = [];
    let ok_bs = http::hsts_upgrade_url(hsts_cache, "http://github.com\\secret", 1001, out_u);
    sub.assert_true(ok_bs && core::starts_with(out_u[..], "https://github.com"), "H-1 backslash authority upgraded");

    var max_http: u8[..2048] = [];
    max_http.append("http://github.com/");
    while max_http.len < 2048 {
        max_http.push('x');
    }
    var out_overflow: u8[..2048] = [];
    let ok_ov = http::hsts_upgrade_url(hsts_cache, max_http[..], 1001, out_overflow);
    sub.assert_false(ok_ov, "H-1 2048B URL upgrade returns false cleanly");
    sub.assert_true(out_overflow.len == 0, "H-1 failed upgrade clears out_url");

    // H-3: No-Vary-Search handles >1024B query strings without panic.
    var q_a: u8[..1500] = [];
    var q_b: u8[..1500] = [];
    q_a.append("https://example.com/search?");
    q_b.append("https://example.com/search?");
    for i in 5 {
        if i > 0 {
            q_a.push('&');
            q_b.push('&');
        }
        q_a.append("k");
        core::format_u64_dec(i as u64, q_a);
        q_a.push('=');
        for j in 220 {
            q_a.push('v');
        }
        let rev = 4 - i;
        q_b.append("k");
        core::format_u64_dec(rev as u64, q_b);
        q_b.push('=');
        for j in 220 {
            q_b.push('v');
        }
    }
    let nvs = http::parse_no_vary_search("key-order");
    sub.assert_true(http::are_urls_nvs_equivalent(q_a[..], q_b[..], nvs), "H-3 NVS >1024B query order-equivalent");

    // H-4: HAR JSON serialization handles >1800B URL without panic.
    var har_entry = client::HarEntry {
        status: 200,
        ..
    };
    let _ = har_entry.method.try_set("GET");
    har_entry.url.append("https://example.com/");
    for i in 1850 {
        har_entry.url.push('q');
    }
    var har_out: u8[..2048] = [];
    client::serialize_har_entry_json(har_entry, har_out);
    sub.assert_true(har_out.len > 0 && har_out.len <= 2048, "H-4 HAR JSON fits in 2048B buffer");

    // M-1: Redirect sanitization strips conditional headers even when clear_body == false.
    var red_hdrs = http::HeaderMap { .. };
    http::set_header(red_hdrs, "If-None-Match", "\"etag-1\"");
    http::set_header(red_hdrs, "If-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT");
    http::set_header(red_hdrs, "Accept", "application/json");
    let red_info = client::RedirectInfo {
        is_cross_origin: true,
        clear_body:      false,
        ..
    };
    client::sanitize_headers_on_redirect(red_hdrs, red_info);
    sub.assert_true(http::get_header(red_hdrs, "If-None-Match").len == 0, "M-1 If-None-Match stripped");
    sub.assert_true(http::get_header(red_hdrs, "If-Modified-Since").len == 0, "M-1 If-Modified-Since stripped");
    sub.assert_true(http::get_header(red_hdrs, "Accept") == "application/json", "M-1 Accept preserved");

    // M-2: Vary header value matching is case-sensitive.
    var store_hdrs = http::HeaderMap { .. };
    http::set_header(store_hdrs, "X-Tenant", "OrgA");
    let vary_snap = http::record_vary_snapshot("X-Tenant", store_hdrs);
    var req_same = http::HeaderMap { .. };
    http::set_header(req_same, "X-Tenant", "OrgA");
    var req_lower = http::HeaderMap { .. };
    http::set_header(req_lower, "X-Tenant", "orga");
    sub.assert_true(http::matches_vary(vary_snap, req_same), "M-2 Vary exact case matches");
    sub.assert_false(http::matches_vary(vary_snap, req_lower), "M-2 Vary different case rejected");
}

fn test_wave5_protocol_hardening(sub: lit::T&) {
    // FIND-07: QUIC CubicState handles large elapsed timestamps without u64 overflow.
    var cubic = quic::CubicState {
        cwnd_segments:  50,
        w_max_segments: 1000,
        epoch_start_us: 1,
        ..
    };
    let cwnd_out = quic::on_ack(cubic, 100000000000000, 50000, 55000);
    sub.assert_true(cwnd_out >= 1200, "FIND-07 CubicState saturates cleanly");

    // FIND-02: H2 1-byte DATA chunks coalesce into a single event without 16 KiB amplification.
    var h2_sess = http2::h2_edge_open(128, 65535);
    defer http2::h2_edge_close(h2_sess);
    var preface: u8[>..] = [];
    preface.append("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    preface.append("\x00\x00\x00\x04\x00\x00\x00\x00\x00");
    var dt = http2::DynamicTable { .. };
    var hdr_blk: u8[..256] = [];
    let _ = http2::encode_hpack_field(dt, hdr_blk, ":method", "POST");
    let _ = http2::encode_hpack_field(dt, hdr_blk, ":path", "/upload");
    let _ = http2::encode_hpack_field(dt, hdr_blk, ":scheme", "https");
    let _ = http2::encode_hpack_field(dt, hdr_blk, ":authority", "example.com");
    let hl = hdr_blk.len as u32;
    preface.push(((hl >> 16) & 0xFF) as u8);
    preface.push(((hl >> 8) & 0xFF) as u8);
    preface.push((hl & 0xFF) as u8);
    preface.push(0x01);
    preface.push(0x04);
    preface.append("\x00\x00\x00\x01");
    preface.append(hdr_blk[..]);
    for i in 50 {
        preface.append("\x00\x00\x01\x00\x00\x00\x00\x00\x01a");
    }
    let _, ok_feed = http2::h2_edge_feed(h2_sess, preface[..]);
    sub.assert_true(ok_feed, "FIND-02 H2 edge feed succeeds");
    var data_events: i64 = 0;
    var total_bytes: i64 = 0;
    for i in 100 {
        var ev = http2::H2EdgeEvent { .. };
        if !http2::h2_edge_poll_event(h2_sess, ev) {
            break;
        }
        if ev.kind == http2::H2EdgeEventKind.RequestData {
            data_events += 1;
            total_bytes += ev.data.len;
        }
    }
    sub.assert_true(data_events == 1 && total_bytes == 50, "FIND-02 50x 1B DATA coalesced into 1 event");
}

fn main() {
    let _ = net::tcp_init();
    var runner = lit::new_runner("Wave 5 Client, Server, Shim & Protocol Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Server Hardening (SRV-01, SRV-06, SRV-14)", test_wave5_server_hardening);
    lit::run_case(runner, "2. Client & HTTP Hardening (H-1, H-3, H-4, M-1, M-2)", test_wave5_client_and_http_hardening);
    lit::run_case(runner, "3. Protocol Hardening (FIND-02, FIND-07)", test_wave5_protocol_hardening);
    let ok = lit::finish(runner);
    assert(ok);
}

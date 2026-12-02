// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Wave 5 Client, Server, C Shim, and Protocol State-Machine Regression Suite.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v0.9.6";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http_internal = wing_http_internal;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace wire = wing_wire;

fn test_wave5_server_hardening(sub: lit::T&) {
    // SRV-14: Built-in /shutdown route is opt-in and rejected requests never stop the server.
    var srv = server::new_http_server("127.0.0.1", 0);
    sub.assert_false(srv.allow_shutdown_route, "SRV-14 allow_shutdown_route defaults false");
    srv.allow_shutdown_route = true;
    srv.is_running = true;
    var sd_out: u8[..4096] = [];
    let _, _, _, _ = server::handle_connection_wire_pipelined_stream(
        srv, "127.0.0.1", "GET /shutdown HTTP/1.1\r\nHost: localhost\r\n\r\n", 1000, sd_out,
    );
    sub.assert_true(srv.is_running, "SRV-14 404 /shutdown must not stop server");

    // Async TLS SNI reassembly truncates coalesced trailing bytes after ClientHello.
    var ch_coalesced: u8[..64] = [];
    ch_coalesced.append("\x16\x03\x01\x00\x09\x01\x00\x00\x02\xAA\xBB\x14\x00\x00");
    var ch_out: u8[..16384] = [];
    let ch_rc = server_internal::reactor_reassemble_client_hello(ch_coalesced[..], ch_out);
    sub.assert_true(ch_rc == 1 && ch_out.len == 6, "SNI reassembly truncates trailing bytes to 4+msg_len");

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
    sub.assert_true(
        server::cache_store(cache, 1000, "default-key", 2, "text/plain"),
        "SRV-06 default empty url_key store succeeds",
    );
    sub.assert_true(
        server::cache_lookup(cache, 1005, 2) == server::CacheLookup.HitFresh,
        "SRV-06 default empty url_key matches empty lookup",
    );
    sub.assert_true(
        server::cache_lookup(cache, 1005, 2, "example.com\x00/other") == server::CacheLookup.Miss,
        "SRV-06 default empty url_key misses distinct key",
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

    // M7: HeaderMap slab overflow between 8 KiB and 16 KiB returns 431 HeadersTooLarge, not 400.
    var big_hdr_req: u8[>..] = [];
    big_hdr_req.append("GET / HTTP/1.1\r\nHost: example.com\r\n");
    for h_i in 10 {
        big_hdr_req.append("X-Pad-");
        core::format_u64_dec(h_i as u64, big_hdr_req);
        big_hdr_req.append(": ");
        for _ in 900 {
            big_hdr_req.push('a');
        }
        big_hdr_req.append("\r\n");
    }
    big_hdr_req.append("\r\n");
    var parsed_big = http::Request { .. };
    let big_st, _ = server::parse_http1_wire_request_with_limits(big_hdr_req[..], parsed_big, 16384, 1048576);
    sub.assert_true(big_st == server::H1WireParseStatus.HeadersTooLarge, "M7 >8KiB headers map to 431");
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

    // M12: try_serialize_har_entry_json preserves existing buffer contents on overflow.
    var har_shared: u8[..64] = [];
    har_shared.append("{\"entries\":[");
    let har_ok = client::try_serialize_har_entry_json(har_entry, har_shared);
    sub.assert_false(har_ok, "M12 HAR overflow returns false");
    sub.assert_true(har_shared[..] == "{\"entries\":[", "M12 HAR overflow preserves prior bytes");

    // H11: UDP peer IP canonicalization compares IPv6 forms and IPv4-mapped IPv6 equally.
    let ip6_a, ok_a = net::canonicalize_udp_peer_ip("[2001:DB8::1]");
    let ip6_b, ok_b = net::canonicalize_udp_peer_ip("2001:0db8:0:0:0:0:0:1");
    sub.assert_true(ok_a && ok_b && core::ip_addr_equals(ip6_a, ip6_b), "H11 IPv6 forms match");
    let ip4_a, ok_4a = net::canonicalize_udp_peer_ip("::ffff:127.0.0.1");
    let ip4_b, ok_4b = net::canonicalize_udp_peer_ip("127.0.0.1");
    sub.assert_true(ok_4a && ok_4b && core::ip_addr_equals(ip4_a, ip4_b), "H11 v4-mapped matches v4");

    // H14: sign_response_ed25519 rolls back Content-Digest on failure and verifies HEAD/304 responses.
    var bad_sig_res = http::Response { status_code: 200, .. };
    http::set_header(bad_sig_res, "content-type", "text/plain");
    var sig_req = http::Request { method: "GET", url: "https://example.com/item", .. };
    let bad_key: u8[4] = [1, 2, 3, 4];
    sub.assert_false(
        http::sign_response_ed25519(bad_sig_res, sig_req, "k1", bad_key[..], 1700000000),
        "H14 invalid key fails signing",
    );
    sub.assert_true(
        http::header(bad_sig_res, rfc::HEADER_CONTENT_DIGEST).len == 0,
        "H14 failed sign rolls back Content-Digest",
    );
    let ed_seed: u8[32] = [0x42; 32];
    let ed_pub = core::ed25519_public_key(ed_seed);
    var head_req = http::Request { method: "HEAD", url: "https://example.com/item", .. };
    var head_res = http::Response { status_code: 200, .. };
    http::set_header(head_res, "content-type", "text/plain");
    head_res.body.append("representation-payload");
    sub.assert_true(http::sign_response_ed25519(head_res, head_req, "k1", ed_seed[..], 1700000000), "H14 HEAD signed");
    head_res.body.clear();
    sub.assert_true(http::verify_response_ed25519(head_res, head_req, "k1", ed_pub[..], 1700000005), "H14 HEAD empty body verifies");

    // L3: WebSocket upgrade wire rejects empty key, userinfo '@', and non-ASCII host bytes.
    var ws_wire: u8[..2048] = [];
    sub.assert_false(client::build_ws_client_upgrade_wire("user@example.com", "/ws", "dGhlIHNhbXBsZSBub25jZQ==", "", "", ws_wire), "L3 rejects @ in host");
    sub.assert_false(client::build_ws_client_upgrade_wire("example.com", "/ws", "", "", "", ws_wire), "L3 rejects empty ws key");
    sub.assert_false(client::build_ws_client_upgrade_wire("ex\x80mple.com", "/ws", "dGhlIHNhbXBsZSBub25jZQ==", "", "", ws_wire), "L3 rejects non-ASCII host");
}

fn test_wave5_h2_and_h1_client_hardening(sub: lit::T&) {
    // M10: Client H2 rejects SETTINGS_ENABLE_PUSH != 0 from server (RFC 9113 §6.5.2).
    var dummy_conn = net::PooledConnection { .. };
    var enc_dt = http2::new_dynamic_table(4096);
    var dec_dt = http2::new_dynamic_table(4096);
    var resp = http::Response { .. };
    var arena = http::OverflowArena { .. };
    var state = client_internal::H2RecvState { .. };
    var ctrl_out: u8[..4096] = [];
    let push_hdr = http2::FrameHeader { length: 6, frame_type: rfc::H2_FRAME_SETTINGS, flags: 0, stream_id: 0 };
    let push_pay: u8[6] = [0x00, 0x02, 0x00, 0x00, 0x00, 0x01];
    let st_push = client_internal::process_h2_response_frame(
        push_hdr, push_pay[..], 1, false, dummy_conn, enc_dt, dec_dt, resp, arena, state, ctrl_out,
    );
    sub.assert_true(st_push == client_internal::H2RecvStatus.Error, "M10 server ENABLE_PUSH=1 rejected");

    // Server SETTINGS_INITIAL_WINDOW_SIZE=16384 updates conn peer window without retiring pooled H2 conn.
    let win_hdr = http2::FrameHeader { length: 6, frame_type: rfc::H2_FRAME_SETTINGS, flags: 0, stream_id: 0 };
    let win_pay: u8[6] = [0x00, 0x04, 0x00, 0x00, 0x40, 0x00];
    ctrl_out.clear();
    let st_win = client_internal::process_h2_response_frame(
        win_hdr, win_pay[..], 1, false, dummy_conn, enc_dt, dec_dt, resp, arena, state, ctrl_out,
    );
    sub.assert_true(
        st_win == client_internal::H2RecvStatus.Continue && !state.retire_conn && dummy_conn.h2_peer_initial_window_size == 16384,
        "H2 peer INITIAL_WINDOW_SIZE=16384 preserves pooled reuse",
    );

    // H12: 200x 1-byte H2 DATA frames coalesce WINDOW_UPDATE without overflowing ctrl_out.
    var rx_many: u8[..4096] = [];
    for idx in 200 {
        let is_end = idx == 199;
        sub.assert_true(wire::encode_data_frame(1, "x", is_end, rx_many), "H12 encode small DATA");
    }
    var state_many = client_internal::H2RecvState { got_hdrs: true, .. };
    var resp_many = http::Response { .. };
    var arena_many = http::OverflowArena { .. };
    ctrl_out.clear();
    let st_many = client_internal::drain_h2_response_frames(
        rx_many, 1, false, dummy_conn, enc_dt, dec_dt, resp_many, arena_many, state_many, ctrl_out,
    );
    sub.assert_true(st_many == client_internal::H2RecvStatus.Complete, "H12 200x 1B DATA succeeds");
    sub.assert_true(resp_many.body.len == 200, "H12 all 200 bytes collected");
    sub.assert_true(ctrl_out.len == 13 && core::read_be_u32(ctrl_out[..], 9) == 200, "H12 coalesced conn WU=200");

    // H13: H2 and H1 chunked body limits propagate BodyTooLarge / body_limit_exceeded.
    var rx_over: u8[..128] = [];
    sub.assert_true(wire::encode_data_frame(1, "0123456789", true, rx_over), "H13 encode H2 DATA");
    var state_over = client_internal::H2RecvState { got_hdrs: true, max_body_bytes: 5, .. };
    var resp_over = http::Response { .. };
    var arena_over = http::OverflowArena { .. };
    ctrl_out.clear();
    let st_over = client_internal::drain_h2_response_frames(
        rx_over, 1, false, dummy_conn, enc_dt, dec_dt, resp_over, arena_over, state_over, ctrl_out,
    );
    sub.assert_true(st_over == client_internal::H2RecvStatus.BodyTooLarge, "H13 H2 returns BodyTooLarge");

    var chunk_dec = http_internal::new_chunk_fsm_decoder();
    var chunk_resp = http::Response { .. };
    var tr_buf:  u8[..4096] = [];
    var cur_idx: i64        = 0;
    let c_done, c_ok = wing::feed_chunk_slice(chunk_dec, "a\r\n0123456789\r\n0\r\n\r\n", chunk_resp, tr_buf, cur_idx, 5);
    sub.assert_true(c_done && !c_ok && chunk_resp.body_limit_exceeded, "H13 H1 chunked flags body_limit_exceeded");
}

fn test_wave5_protocol_hardening(sub: lit::T&) {
    // FIND-07 / M15: QUIC CubicState handles wrap-to-zero boundary and huge timestamps without overflow.
    var cubic_wrap = quic::CubicState {
        cwnd_segments:  50,
        w_max_segments: 1000,
        epoch_start_us: 1,
        ..
    };
    let cwnd_wrap = quic::on_ack(cubic_wrap, 4194304000001, 50000, 55000);
    sub.assert_true(cwnd_wrap > 50 * 1200, "FIND-07 CubicState does not wrap cube to zero");
    var cubic_sat = quic::CubicState {
        cwnd_segments:  50,
        w_max_segments: 1000,
        epoch_start_us: 1,
        ..
    };
    let cwnd_sat = quic::on_ack(cubic_sat, 100000000000000, 50000, 55000);
    sub.assert_true(cwnd_sat >= 1000 * 1200, "FIND-07 CubicState saturates above W_max");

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
    lit::run_case(runner, "2. Client & HTTP Hardening (H-1, H-3, H-4, M-1, M-2, H11, H14, M12, L3)", test_wave5_client_and_http_hardening);
    lit::run_case(runner, "3. Client H2 & H1 Wire Hardening (M10, H12, H13)", test_wave5_h2_and_h1_client_hardening);
    lit::run_case(runner, "4. Protocol Hardening (FIND-02, FIND-07)", test_wave5_protocol_hardening);
    let ok = lit::finish(runner);
    assert(ok);
}

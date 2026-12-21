// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Goose LIT regression suite for client/ code-scanning alerts #705-#715.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "../..";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

// CHECK: cs_705_h2_spill_reclaim: ok
fn test_705_h2_spill_reclaim() {
    var sess = client::new_session();
    defer sess.close();
    client_internal::g_h2_stream_spill_entries.clear();
    client_internal::g_h2_stream_spill_bytes.clear();

    client_internal::stream_push_h2_spill(1, 1, "stale-spill-bytes");
    client_internal::stream_push_h2_spill(1, 3, "other-stream-bytes");
    assert(client_internal::g_h2_stream_spill_entries.len == 2);

    var s0 = client::ResponseStream {
        active:       true,
        proto:        client::ResponseStreamProto.Http2,
        conn_id:      1,
        h2_stream_id: 0,
        ..
    };
    client::close_response_stream(sess, s0);
    assert(client_internal::g_h2_stream_spill_entries.len == 2);

    var s1 = client::ResponseStream {
        active:       true,
        proto:        client::ResponseStreamProto.Http2,
        conn_id:      1,
        h2_stream_id: 1,
        ..
    };
    client::close_response_stream(sess, s1);
    var dst: u8[64] = [0; 64];
    var probe = client::ResponseStream {
        active:       true,
        proto:        client::ResponseStreamProto.Http2,
        conn_id:      1,
        h2_stream_id: 1,
        ..
    };
    assert(client_internal::stream_drain_h2_spill(probe, dst[..]) == 0);

    var s3 = client::ResponseStream {
        active:       true,
        proto:        client::ResponseStreamProto.Http2,
        conn_id:      1,
        h2_stream_id: 3,
        ..
    };
    client::close_response_stream(sess, s3);
    assert(client_internal::g_h2_stream_spill_entries.len == 0);
    assert(client_internal::g_h2_stream_spill_bytes.len == 0);
    print("cs_705_h2_spill_reclaim: ok\n");
}

// CHECK: cs_706_ws_recv_bounds: ok
fn test_706_ws_recv_bounds() {
    var sess = client::new_session();
    defer sess.close();
    client_internal::g_live_ws_slots.clear();

    var slot = client_internal::LiveWsSlot {
        active:     true,
        handle_id:  42,
        mode:       client_internal::LIVE_MODE_H1,
        timeout_ms: 500,
        ..
    };
    // 20 unmasked server Ping frames exceed WS_LIVE_MAX_CTRL_FRAMES (16).
    for _ in 20 {
        assert(slot.rx_buf.try_push(0x89) && slot.rx_buf.try_push(0x00));
    }
    client_internal::g_live_ws_slots.push(slot);

    var ws_sess = client_internal::g_live_ws_slots[0].ws;
    ws_sess.user_tag = 42;
    var op:  u8      = 0;
    var pay: u8[>..] = [];
    assert(!client_internal::ws_live_recv_op(sess, ws_sess, op, pay));
    client_internal::g_live_ws_slots.clear();

    // Fragmented TEXT message with 20 fragments (> 16 control cap) still succeeds.
    var fslot = client_internal::LiveWsSlot {
        active:     true,
        handle_id:  43,
        mode:       client_internal::LIVE_MODE_H1,
        timeout_ms: 500,
        ..
    };
    assert(fslot.rx_buf.try_push(0x01) && fslot.rx_buf.try_push(0x01) && fslot.rx_buf.try_push('a'));
    for _ in 18 {
        assert(fslot.rx_buf.try_push(0x00) && fslot.rx_buf.try_push(0x01) && fslot.rx_buf.try_push('b'));
    }
    assert(fslot.rx_buf.try_push(0x80) && fslot.rx_buf.try_push(0x01) && fslot.rx_buf.try_push('c'));
    client_internal::g_live_ws_slots.push(fslot);
    ws_sess = client_internal::g_live_ws_slots[0].ws;
    ws_sess.user_tag = 43;
    assert(client_internal::ws_live_recv_op(sess, ws_sess, op, pay));
    assert(op == rfc::WS_OPCODE_TEXT && pay.len == 20);
    client_internal::g_live_ws_slots.clear();

    // Expired deadline on LIVE_MODE_H3 returns false instead of looping forever.
    let expired_dl = core::sub_sat_i64(
        (core::as_nanos(core::monotonic_now()) & 0x7FFFFFFFFFFFFFFF) as i64, 1000000,
    );
    var h3_slot = client_internal::LiveWsSlot {
        active:      true,
        handle_id:   44,
        mode:        client_internal::LIVE_MODE_H3,
        h3_slot_idx: 0,
        h3_slot_gen: 999999,
        timeout_ms:  50,
        ..
    };
    assert(!client_internal::recv_more_on_live_ws(sess, h3_slot, expired_dl, 1));
    print("cs_706_ws_recv_bounds: ok\n");
}

// CHECK: cs_707_socks5_ssrf: ok
fn test_707_socks5_ssrf() {
    var sess = client::new_session();
    defer sess.close();

    // Direct call with unvalidated hostname under local-DNS socks5:// fails closed.
    let fd0, ok0 = client::dial_live_socks5_proxy(-1, false, "evil.example", 80, "", "", 50);
    assert(fd0 < 0 && !ok0);

    // Default Session blocks loopback literal and resolve_override loopback under socks5://.
    let fd1, ok1 = client::dial_live_via_proxy(sess, "socks5://127.0.0.1:1080", "127.0.0.1", 80, 50);
    assert(fd1 < 0 && !ok1);

    var ov = client::ResolveOverride { port: 80, .. };
    assert(ov.host.try_set("rebind.example") && ov.ip.try_set("127.0.0.1"));
    assert(sess.resolve_overrides.try_push(ov));
    let fd2, ok2 = client::dial_live_via_proxy(sess, "socks5://127.0.0.1:1080", "rebind.example", 80, 50);
    assert(fd2 < 0 && !ok2);
    print("cs_707_socks5_ssrf: ok\n");
}

// CHECK: cs_708_709_batch_tunnel_and_auth: ok
fn test_708_709_batch_tunnel_and_auth() {
    var sess = client::new_session();
    defer sess.close();
    sess.proxy_url.clear();
    assert(sess.proxy_url.try_set("http://proxy.example:8080"));

    var reqs: client::BatchRequest[>..] = [];
    var r1 = client::BatchRequest { .. };
    assert(r1.method.try_set("GET") && r1.url.try_set("https://origin.example/a"));
    http::set_header(r1.headers, "Authorization", "Bearer tok-alpha");
    http::set_header(r1.headers, "Proxy-Authorization", "Basic cHJveHk6c2Vj");
    http::set_header(r1.headers, "X-App", "keep-me");
    reqs.push(r1);

    var r2 = client::BatchRequest { .. };
    assert(r2.method.try_set("GET") && r2.url.try_set("https://origin.example/b"));
    http::set_header(r2.headers, "Authorization", "Bearer tok-beta");
    reqs.push(r2);

    var r3 = client::BatchRequest { .. };
    assert(r3.method.try_set("GET") && r3.url.try_set("https://origin.example/c"));
    http::set_header(r3.headers, "Authorization", "Bearer tok-alpha");
    http::set_header(r3.headers, "Proxy-Authorization", "Basic cHJveHk6c2Vj");
    reqs.push(r3);

    var parsed: client_internal::BatchParsedReq[>..] = [];
    var res = client::BatchResult { .. };
    client_internal::prepare_batch_requests(sess, reqs[..], 1000, parsed, res);
    assert(parsed.len == 3 && parsed[0].valid && parsed[1].valid && parsed[2].valid);
    assert(parsed[0].auth_binding != parsed[1].auth_binding);
    assert(parsed[0].auth_binding == parsed[2].auth_binding);

    // Confirm mux_open_pending_streams strips Proxy-Authorization inside a proxy tunnel.
    var conn = net::PooledConnection {
        max_concurrent_streams: 10,
        next_h2_stream_id:      1,
        h2_preface_sent:        true,
        ..
    };
    http2::reset_hpack_slot(0);
    let hpack_enc .= http2::hpack_enc_slot(0);
    var mux = client_internal::H2MuxBatchState { .. };
    mux.slots.push(client_internal::H2MuxStreamSlot { req_idx: 0, .. });
    let shaping = fingerprint::to_wire_shaping_config(sess.profile_spec);
    assert(client_internal::mux_open_pending_streams(
        sess, conn, 0, hpack_enc, shaping.h2, reqs[..], parsed[..], mux, res,
    ));
    assert(mux.tx_wire.len > 9);
    let hdr_block = mux.tx_wire[9..];
    var hpack_dec = http2::new_dynamic_table();
    var dec_map = http::HeaderMap { .. };
    var dec_pseudo = http2::PseudoHeaders { .. };
    assert(wire::decode_hpack_to_map(hpack_dec, hdr_block, dec_pseudo, dec_map, 65536) == rfc::H2_ERR_NO_ERROR);
    assert(http::get_header(dec_map, "proxy-authorization").len == 0);
    assert(http::get_header(dec_map, "x-app") == "keep-me");
    print("cs_708_709_batch_tunnel_and_auth: ok\n");
}

// CHECK: cs_710_h3_pool_isolation: ok
fn test_710_h3_pool_isolation() {
    var sess = client::new_session();
    defer sess.close();
    let idx = client_internal::h3_ep_alloc_slot();
    assert(idx >= 0);
    let addr, ok_a = net::canonicalize_udp_peer_ip("203.0.113.10");
    assert(ok_a);
    client_internal::g_h3_ep_pool[idx] = client_internal::H3PooledEndpointSlot {
        active:         true,
        established:    true,
        session_tag:    9901,
        policy_hash:    7,
        isolation_hash: 500,
        peer_port:      443,
        expected_addr:  addr,
        qep:            quic::QuicEndpoint { slot_idx: 0, .. },
        h3_conn:        http3::Connection { state: http3::ConnState.Active, .. },
        ..
    };
    assert(client_internal::g_h3_ep_pool[idx].origin_key.try_set("https://iso.example:443"));
    assert(client_internal::g_h3_ep_pool[idx].peer_ip.try_set("203.0.113.10"));

    assert(client_internal::h3_ep_find_pooled_slot(9901, "https://iso.example:443", 7, 443, 500, "203.0.113.10") == idx);
    assert(client_internal::h3_ep_find_pooled_slot(9901, "https://iso.example:443", 7, 443, 501, "203.0.113.10") < 0);
    assert(client_internal::h3_ep_find_pooled_slot(9901, "https://iso.example:443", 7, 443, 0, "203.0.113.10") < 0);
    assert(client_internal::h3_ep_find_pooled_slot(9901, "https://iso.example:443", 7, 443, 500, "203.0.113.20") < 0);
    client_internal::g_h3_ep_pool[idx] = client_internal::H3PooledEndpointSlot { .. };

    var ctx_a = client_internal::RequestExecutionContext { .. };
    var ctx_b = client_internal::RequestExecutionContext { had_cross_site_hop: true, .. };
    assert(ctx_a.top_frame_origin.host.try_set("site-a.example"));
    assert(ctx_b.top_frame_origin.host.try_set("site-a.example"));
    assert(client_internal::h3_hash_isolation(sess, ctx_a, "cdn.example") !=
        client_internal::h3_hash_isolation(sess, ctx_b, "cdn.example"));
    print("cs_710_h3_pool_isolation: ok\n");
}

// CHECK: cs_711_tls_ticket_scope: ok
fn test_711_tls_ticket_scope() {
    var s1 = client::new_session();
    defer s1.close();
    var s2 = client::new_session();
    defer s2.close();
    assert(s1.h3_session_tag > 0 && s2.h3_session_tag > 0 && s1.h3_session_tag != s2.h3_session_tag);

    var cfg1 = tls::ClientHandshakeConfig { .. };
    var cfg2 = tls::ClientHandshakeConfig { .. };
    var cfg3 = tls::ClientHandshakeConfig { .. };
    let e1 = client_internal::prepare_pure_tls_client_config(
        s1, "example.com", "", false, 1000, 0, cfg1, "h2", 443, 0,
    );
    let e2 = client_internal::prepare_pure_tls_client_config(
        s1, "example.com", "", false, 1000, 0, cfg2, "h2", 8443, 0,
    );
    let e3 = client_internal::prepare_pure_tls_client_config(
        s2, "example.com", "", false, 1000, 0, cfg3, "h2", 443, 0,
    );
    assert(http::ok(e1) && http::ok(e2) && http::ok(e3));
    assert(cfg1.port == 443 && cfg2.port == 8443);
    assert(cfg1.tenant_hash != 0 && cfg1.tenant_hash != cfg3.tenant_hash);
    print("cs_711_tls_ticket_scope: ok\n");
}

// CHECK: cs_712_acme_https_and_redirect: ok
fn test_712_acme_https_and_redirect() {
    var sess = client::new_session();
    defer sess.close();
    var dir = wing_auth::AcmeDirectory { .. };
    assert(!client::acme_fetch_directory(sess, "http://example.com/directory", dir));
    assert(!client::is_allowed_acme_session_url(sess, "http://example.com/acct"));

    var sess_nossrf = client::new_session();
    defer sess_nossrf.close();
    sess_nossrf.ssrf_guard.enabled = false;
    assert(!client::is_allowed_acme_session_url(
        sess_nossrf, "http://example.com/acct", "https://example.com/directory",
    ));

    client::set_redirect_mode(sess, client::RedirectMode.Follow);
    let _ = sess.mock_route("GET", "https://acme.example/redir-dir", 302, "");
    sess.add_mock_header("Location", "https://evil.example/dir");
    assert(!client::acme_fetch_directory(sess, "https://acme.example/redir-dir", dir));
    assert(sess.redirect_mode == client::RedirectMode.Follow && sess.follow_redirects);

    var nonce: u8[..128] = [];
    let _ = sess.mock_route("HEAD", "https://acme.example/redir-nonce", 302, "");
    sess.add_mock_header("Location", "https://evil.example/nonce");
    assert(!client::acme_fetch_nonce(sess, "https://acme.example/redir-nonce", nonce));
    assert(sess.redirect_mode == client::RedirectMode.Follow && sess.follow_redirects);
    print("cs_712_acme_https_and_redirect: ok\n");
}

// CHECK: cs_713_h2_custom_pseudo_validate: ok
fn test_713_h2_custom_pseudo_validate() {
    var dt = http2::new_dynamic_table();
    var hdrs = http::HeaderMap { .. };
    var out: u8[..4096] = [];

    var bad_proto = http2::PseudoHeaders {
        has_method:    true,
        has_scheme:    true,
        has_authority: true,
        has_path:      true,
        has_protocol:  true,
        method:        "GET",
        scheme:        "https",
        authority:     "example.com",
        path:          "/",
        protocol:      "websocket",
        ..
    };
    assert(!client_internal::encode_hpack_custom_pseudo_order(dt, bad_proto, hdrs, "masp", out));

    var bad_star = http2::PseudoHeaders {
        has_method:    true,
        has_scheme:    true,
        has_authority: true,
        has_path:      true,
        method:        "GET",
        scheme:        "https",
        authority:     "example.com",
        path:          "*",
        ..
    };
    out.clear();
    assert(!client_internal::encode_hpack_custom_pseudo_order(dt, bad_star, hdrs, "masp", out));

    var good_ext = http2::PseudoHeaders {
        has_method:    true,
        has_scheme:    true,
        has_authority: true,
        has_path:      true,
        has_protocol:  true,
        method:        "CONNECT",
        scheme:        "https",
        authority:     "example.com",
        path:          "/ws",
        protocol:      "websocket",
        ..
    };
    out.clear();
    assert(client_internal::encode_hpack_custom_pseudo_order(dt, good_ext, hdrs, "masp", out));
    print("cs_713_h2_custom_pseudo_validate: ok\n");
}

// CHECK: cs_714_zeroize_auth: ok
fn test_714_zeroize_auth() {
    var sess = client::new_session();
    defer sess.close();
    assert(sess.pipeline.app_headers.try_push(client::InterceptorHeader {
        name: "Authorization",
        val:  "Bearer secret-1",
    }));
    assert(sess.pipeline.net_headers.try_push(client::InterceptorHeader {
        name: "X-API-Key",
        val:  "secret-2",
    }));
    assert(sess.pipeline.net_headers.try_push(client::InterceptorHeader {
        name: "X-Keep",
        val:  "ok",
    }));
    sess.pipeline.active_mask |= client::INTERCEPTOR_APP_HEADER | client::INTERCEPTOR_NET_HEADER;

    var long_val: u8[..300] = [];
    for _ in 300 { assert(long_val.try_push('z')); }
    sess.default_headers.clear();
    for i in 18 {
        var hname: u8[..32] = [];
        format(hname, "X-H-", i);
        http::set_header(sess.default_headers, hname[..], "v");
    }
    http::set_header(sess.default_headers, "X-Long", long_val[..]);
    http::set_header(sess.default_headers, "Authorization", "Bearer topsecret");

    assert(client::set_credentials(sess, "alice", "pw1"));
    assert(sess.creds.cnonce.try_set("stale-cnonce"));
    sess.creds.last_digest.realm.clear();
    assert(sess.creds.last_digest.realm.try_set("old-realm"));
    assert(client::set_credentials(sess, "bob", "pw2"));
    assert(sess.creds.cnonce.len == 0 && sess.creds.last_digest.realm.len == 0);

    client::zeroize_auth(sess);
    assert(sess.pipeline.app_headers.len == 0);
    assert((sess.pipeline.active_mask & client::INTERCEPTOR_APP_HEADER) == 0);
    assert(sess.pipeline.net_headers.len == 1 && sess.pipeline.net_headers[0].name[..] == "X-Keep");
    assert(http::get_header(sess.default_headers, "Authorization").len == 0);
    assert(http::get_header(sess.default_headers, "X-H-17") == "v");
    assert(http::get_header(sess.default_headers, "X-Long").len == 300);
    assert(sess.creds.username.len == 0 && sess.creds.password.len == 0 && !sess.creds.has_credentials);
    print("cs_714_zeroize_auth: ok\n");
}

// CHECK: cs_715_mock_route_bounds: ok
fn test_715_mock_route_bounds() {
    var sess = client::new_session();
    defer sess.close();
    let _ = sess.mock_route("GET", "https://ex.test/0", 200, "orig");

    var big_m: u8[..24] = [];
    for _ in 20 { assert(big_m.try_push('M')); }
    var big_u: u8[..270] = [];
    for _ in 260 { assert(big_u.try_push('u')); }
    var big_b: u8[..1040] = [];
    for _ in 1030 { assert(big_b.try_push('b')); }

    let _ = sess.mock_route(big_m[..], "https://ex.test/1", 200, "x");
    let _ = sess.mock_route("GET", big_u[..], 200, "x");
    let _ = sess.mock_route("GET", "https://ex.test/2", 200, big_b[..]);
    assert(sess.mock_routes.len == 1 && sess.mock_routes[0].body[..] == "orig");

    for i in 1..8 {
        var u: u8[..64] = [];
        format(u, "https://ex.test/", i);
        let _ = sess.mock_route("GET", u[..], 200, "ok");
    }
    assert(sess.mock_routes.len == 8);
    let dropped .= sess.mock_route("GET", "https://ex.test/9", 201, "nine");
    client::add_mock_header(dropped, "X-Nine", "1");
    assert(sess.mock_routes.len == 8);
    assert(http::get_header(sess.mock_routes[0].headers, "X-Nine").len == 0);
    print("cs_715_mock_route_bounds: ok\n");
}

fn main() {
    test_705_h2_spill_reclaim();
    test_706_ws_recv_bounds();
    test_707_socks5_ssrf();
    test_708_709_batch_tunnel_and_auth();
    test_710_h3_pool_isolation();
    test_711_tls_ticket_scope();
    test_712_acme_https_and_redirect();
    test_713_h2_custom_pseudo_validate();
    test_714_zeroize_auth();
    test_715_mock_route_bounds();
}

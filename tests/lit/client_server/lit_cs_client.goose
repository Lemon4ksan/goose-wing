// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Goose LIT regression suite for client/ code-scanning alerts #705-#715.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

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
    var sess_a = client::new_session();
    defer sess_a.close();
    var sess_b = client::new_session();
    defer sess_b.close();
    assert(sess_a.h3_session_tag != sess_b.h3_session_tag);
    client_internal::g_h2_stream_spill_entries.clear();
    client_internal::g_h2_stream_spill_bytes.clear();

    client_internal::stream_push_h2_spill(sess_a.h3_session_tag, 1, 1, "a-spill-bytes");
    client_internal::stream_push_h2_spill(sess_b.h3_session_tag, 1, 1, "b-bytes");
    client_internal::stream_push_h2_spill(sess_b.h3_session_tag, 1, 3, "other-b-bytes");
    assert(client_internal::g_h2_stream_spill_entries.len == 3);

    var s0 = client::ResponseStream {
        active:       true,
        session_tag:  sess_b.h3_session_tag,
        conn_id:      1,
        proto:        client::ResponseStreamProto.Http2,
        h2_stream_id: 0,
        ..
    };
    client::close_response_stream(sess_b, s0);
    assert(client_internal::g_h2_stream_spill_entries.len == 3);

    // Closing session A's (conn_id=1, stream_id=1) must not drop session B's spill bytes.
    var sa = client::ResponseStream {
        active:       true,
        session_tag:  sess_a.h3_session_tag,
        conn_id:      1,
        proto:        client::ResponseStreamProto.Http2,
        h2_stream_id: 1,
        ..
    };
    client::close_response_stream(sess_a, sa);
    var dst: u8[64] = [0; 64];
    var probe_a = client::ResponseStream {
        active:       true,
        session_tag:  sess_a.h3_session_tag,
        conn_id:      1,
        proto:        client::ResponseStreamProto.Http2,
        h2_stream_id: 1,
        ..
    };
    assert(client_internal::stream_drain_h2_spill(probe_a, dst[..]) == 0);
    var probe_b = client::ResponseStream {
        active:       true,
        session_tag:  sess_b.h3_session_tag,
        conn_id:      1,
        proto:        client::ResponseStreamProto.Http2,
        h2_stream_id: 1,
        ..
    };
    let nb = client_internal::stream_drain_h2_spill(probe_b, dst[..]);
    assert(nb == 7 && dst[..nb] == "b-bytes");

    var sb3 = client::ResponseStream {
        active:       true,
        session_tag:  sess_b.h3_session_tag,
        conn_id:      1,
        proto:        client::ResponseStreamProto.Http2,
        h2_stream_id: 3,
        ..
    };
    client::close_response_stream(sess_b, sb3);
    assert(client_internal::g_h2_stream_spill_entries.len == 0);
    assert(client_internal::g_h2_stream_spill_bytes.len == 0);
    print("cs_705_h2_spill_reclaim: ok\n");
}

// CHECK: cs_706_ws_recv_bounds: ok
fn test_706_ws_recv_bounds() {
    var sess = client::new_session();
    defer sess.close();
    assert(client_internal::g_live_ws_slots.len == 0);

    var slot = client_internal::LiveWsSlot {
        mode:       client_internal::LIVE_MODE_H1,
        timeout_ms: 500,
        ..
    };
    // 20 unmasked server Ping frames exceed WS_LIVE_MAX_CTRL_FRAMES (16); trailing text frame
    // distinguishes hitting the cap (returns false) from draining all Pings (returns true/"x").
    for _ in 20 {
        assert(slot.rx_buf.try_push(0x89) && slot.rx_buf.try_push(0x00));
    }
    assert(slot.rx_buf.try_push(0x81) && slot.rx_buf.try_push(0x01) && slot.rx_buf.try_push('x'));
    let ws_h1, ok_ws1 = client_internal::alloc_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs,
    );
    assert(ok_ws1);
    let ws_tag1 = client_internal::pack_live_rt_handle(ws_h1);
    assert(ws_tag1 > 0);
    client_internal::g_live_ws_slots[ws_h1.slot_idx].value = slot;

    var ws_sess = client_internal::g_live_ws_slots[ws_h1.slot_idx].value.ws;
    ws_sess.user_tag = ws_tag1;
    var op:  u8      = 0;
    var pay: u8[>..] = [];
    assert(!client_internal::ws_live_recv_op(sess, ws_sess, op, pay));
    assert(pay.len == 0);
    client_internal::release_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs, ws_h1,
    );
    assert(client_internal::g_live_ws_slots.len == 0);

    // Fragmented TEXT message with 20 fragments (> 16 control cap) still succeeds.
    var fslot = client_internal::LiveWsSlot {
        mode:       client_internal::LIVE_MODE_H1,
        timeout_ms: 500,
        ..
    };
    assert(fslot.rx_buf.try_push(0x01) && fslot.rx_buf.try_push(0x01) && fslot.rx_buf.try_push('a'));
    for _ in 18 {
        assert(fslot.rx_buf.try_push(0x00) && fslot.rx_buf.try_push(0x01) && fslot.rx_buf.try_push('b'));
    }
    assert(fslot.rx_buf.try_push(0x80) && fslot.rx_buf.try_push(0x01) && fslot.rx_buf.try_push('c'));
    let ws_h2, ok_ws2 = client_internal::alloc_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs,
    );
    assert(ok_ws2);
    let ws_tag2 = client_internal::pack_live_rt_handle(ws_h2);
    assert(ws_tag2 > 0);
    client_internal::g_live_ws_slots[ws_h2.slot_idx].value = fslot;
    ws_sess = client_internal::g_live_ws_slots[ws_h2.slot_idx].value.ws;
    ws_sess.user_tag = ws_tag2;
    assert(client_internal::ws_live_recv_op(sess, ws_sess, op, pay));
    assert(op == rfc::WS_OPCODE_TEXT && pay.len == 20);
    client_internal::release_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs, ws_h2,
    );
    assert(client_internal::g_live_ws_slots.len == 0);
    assert(!client_internal::ws_live_recv_op(sess, ws_sess, op, pay));

    // Expired deadline on a live registered H3 endpoint slot returns false at deadline check.
    let udp_fd = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(udp_fd > 0);
    let ep_poll = net::epoll_create();
    assert(ep_poll >= 0 && net::epoll_add(ep_poll, udp_fd, net::EPOLL_READ, 1));
    let ep_cfg = quic::QuicEndpointConfig {
        accept_incoming: false,
        max_conns:       4,
        ..
    };
    let qep, ok_q = quic::quic_endpoint_open(ep_cfg);
    assert(ok_q);
    let h3_idx = client_internal::h3_ep_alloc_slot();
    assert(h3_idx >= 0);
    let h3_gen = client_internal::g_h3_ep_pool[h3_idx].molt.generation;
    client_internal::g_h3_ep_pool[h3_idx].value = client_internal::H3PooledEndpointSlot {
        established: true,
        fd:          udp_fd,
        ep_poll:     ep_poll,
        qep:         qep,
        ..
    };
    defer client_internal::h3_ep_close_slot(h3_idx);
    let expired_dl = goose_core::sub_sat_i64(
        (core::as_nanos(core::monotonic_now()) & 0x7FFFFFFFFFFFFFFF) as i64, 1000000,
    );
    var h3_slot = client_internal::LiveWsSlot {
        mode:        client_internal::LIVE_MODE_H3,
        h3_slot_idx: h3_idx,
        h3_slot_gen: h3_gen,
        timeout_ms:  50,
        ..
    };
    assert(client_internal::is_live_h3_ep_slot(h3_idx, h3_gen));
    assert(!client_internal::recv_more_on_live_ws(sess, h3_slot, expired_dl, 1));
    print("cs_706_ws_recv_bounds: ok\n");
}

fn recv_exact_local(fd: i64, dst: u8[:]) -> bool {
    var off: i64 = 0;
    let total = dst.len;
    while off < total {
        let got = net::tcp_recv_slice(fd, dst[off..], 2000);
        guard got > 0 && got <= total - off else { return false; }
        off += got as i64;
    }
    return true;
}

thread_fn mock_socks5_policy_server(listener_fd: i64) {
    // Conn 1: positive control handshake for IPv4 literal 127.0.0.1:80.
    let c1 = net::tcp_accept(listener_fd, 5000);
    assert(c1 > 0);
    var gbuf: u8[3] = [0; 3];
    assert(recv_exact_local(c1, gbuf[..]) && gbuf[0] == 0x05);
    assert(net::tcp_send(c1, "\x05\x00") == 2);
    var req_b: u8[10] = [0; 10];
    assert(recv_exact_local(c1, req_b[..]) && req_b[0] == 0x05 && req_b[3] == 0x01);
    assert(net::tcp_send(c1, "\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50") == 10);
    net::tcp_close(c1);

    // Conn 2: rejected hostname closes before sending any SOCKS5 bytes.
    let c2 = net::tcp_accept(listener_fd, 5000);
    assert(c2 > 0);
    var empty_b: u8[16] = [0; 16];
    assert(net::tcp_recv_slice(c2, empty_b[..], 2000) <= 0);
    net::tcp_close(c2);

    // Conn 3: sentinel proves blocked dial_live_via_proxy calls never connected.
    let c3 = net::tcp_accept(listener_fd, 5000);
    assert(c3 > 0);
    var sb: u8[1] = [0; 1];
    assert(recv_exact_local(c3, sb[..]) && sb[0] == 'S');
    net::tcp_close(c3);
}

// CHECK: cs_707_socks5_ssrf: ok
fn test_707_socks5_ssrf() {
    let lst = net::tcp_listen("127.0.0.1", 0, 8);
    assert(lst > 0);
    let port = net::tcp_getsockname_port(lst);
    assert(port > 0);
    let tid = thread_spawn(mock_socks5_policy_server, lst);

    // Positive control: real connected fd + IPv4 literal completes SOCKS5 handshake.
    let pfd_ok = net::tcp_connect("127.0.0.1", port, 2000);
    assert(pfd_ok > 0);
    let fd_ok, ok_ok = client::dial_live_socks5_proxy(pfd_ok, false, "127.0.0.1", 80, "", "", 2000);
    assert(fd_ok > 0 && ok_ok);
    net::tcp_close(fd_ok);

    // Negative control: real connected fd + unvalidated hostname closes with 0 bytes sent.
    let pfd_bad = net::tcp_connect("127.0.0.1", port, 2000);
    assert(pfd_bad > 0);
    let fd0, ok0 = client::dial_live_socks5_proxy(pfd_bad, false, "evil.example", 80, "", "", 2000);
    assert(fd0 < 0 && !ok0);

    var sess = client::new_session();
    defer sess.close();
    var proxy_url: u8[..64] = [];
    format(proxy_url, "socks5://127.0.0.1:", port);

    // Blocked targets fail before connecting to the live SOCKS5 listener.
    let fd1, ok1 = client::dial_live_via_proxy(sess, proxy_url[..], "127.0.0.1", 80, 2000);
    assert(fd1 < 0 && !ok1);

    var ov = client::ResolveOverride { port: 80, .. };
    assert(ov.host.try_set("rebind.example") && ov.ip.try_set("127.0.0.1"));
    assert(sess.resolve_overrides.try_push(ov));
    let fd2, ok2 = client::dial_live_via_proxy(sess, proxy_url[..], "rebind.example", 80, 2000);
    assert(fd2 < 0 && !ok2);

    // Sentinel connection verifies Conn 3 receives 'S' rather than a blocked target connection.
    let sfd = net::tcp_connect("127.0.0.1", port, 2000);
    assert(sfd > 0);
    assert(net::tcp_send(sfd, "S") == 1);
    net::tcp_close(sfd);
    assert(thread_wait(tid));
    net::tcp_close(lst);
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
    let old_gen = client_internal::g_h3_ep_pool[idx].molt.generation;
    client_internal::g_h3_ep_pool[idx].value = client_internal::H3PooledEndpointSlot {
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
    assert(client_internal::g_h3_ep_pool[idx].value.origin_key.try_set("https://iso.example:443"));
    assert(client_internal::g_h3_ep_pool[idx].value.peer_ip.try_set("203.0.113.10"));

    assert(client_internal::h3_ep_find_pooled_slot(9901, "https://iso.example:443", 7, 443, 500, "203.0.113.10") == idx);
    assert(client_internal::h3_ep_find_pooled_slot(9901, "https://iso.example:443", 7, 443, 501, "203.0.113.10") < 0);
    assert(client_internal::h3_ep_find_pooled_slot(9901, "https://iso.example:443", 7, 443, 0, "203.0.113.10") < 0);
    assert(client_internal::h3_ep_find_pooled_slot(9901, "https://iso.example:443", 7, 443, 500, "203.0.113.20") < 0);
    client_internal::g_h3_ep_pool[idx].value.qep.slot_idx = -1;
    client_internal::h3_ep_close_slot(idx);
    assert(!client_internal::is_live_h3_ep_slot(idx, old_gen));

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

    // Eager factory sessions and lazy zero-tag sessions share one monotonic allocator.
    var lazy = client::Client { .. };
    let lazy_tag = client_internal::ensure_h3_session_tag(lazy);
    var eager = client::new_session();
    defer eager.close();
    assert(lazy_tag > 0 && eager.h3_session_tag > 0 && lazy_tag != eager.h3_session_tag);
    assert(lazy_tag != s1.h3_session_tag && lazy_tag != s2.h3_session_tag);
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
    sess.add_mock_header("Location", "https://acme.example/real-dir");
    let _ = sess.mock_route(
        "GET",
        "https://acme.example/real-dir",
        200,
        "{\"newNonce\":\"https://acme.example/n\",\"newAccount\":\"https://acme.example/a\",\"newOrder\":\"https://acme.example/o\"}",
    );
    assert(!client::acme_fetch_directory(sess, "https://acme.example/redir-dir", dir));
    assert(sess.redirect_mode == client::RedirectMode.Follow && sess.follow_redirects);

    var nonce: u8[..128] = [];
    let _ = sess.mock_route("HEAD", "https://acme.example/redir-nonce", 302, "");
    sess.add_mock_header("Location", "https://acme.example/real-nonce");
    let _ = sess.mock_route("HEAD", "https://acme.example/real-nonce", 200, "");
    sess.add_mock_header("Replay-Nonce", "valid-redir-nonce-1");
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

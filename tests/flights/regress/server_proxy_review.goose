// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for verified cr-server-proxy CodeRabbit findings and #659/#660 security alerts.
//

// Folded Wave-1A flight module from tests/regress_cr_server_proxy_test.goose.
namespace flight_server_proxy_review;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace grpc = wing_grpc;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace proxy = wing_proxy;
namespace proxy_internal = wing_proxy_internal;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace wire = wing_wire;

fn test_proxy_cr_fixes(t: lit::T&) {
    t.run("CR-009 TLS pool policy hash distinguishes anchors past first entry") { sub =>
        let s1, ok_s1 = tls::trust_store_alloc();
        let s2, ok_s2 = tls::trust_store_alloc();
        sub.assert_true(ok_s1 && ok_s2, "alloc trust stores");
        defer tls::trust_store_release(s1);
        defer tls::trust_store_release(s2);
        var a1 = tls::TrustAnchor {
            subject_dn_sha256: [0x11; 32],
            spki_sha256:       [0x22; 32],
            is_ca:             true,
            is_valid:          true,
            ..
        };
        var a2_same_subj_diff_spki = tls::TrustAnchor {
            subject_dn_sha256: [0x11; 32],
            spki_sha256:       [0x33; 32],
            is_ca:             true,
            is_valid:          true,
            ..
        };
        sub.assert_true(tls::trust_store_add_anchor(s1, a1), "add s1[0]");
        sub.assert_true(tls::trust_store_add_anchor(s1, a1), "add s1[1]");
        sub.assert_true(tls::trust_store_add_anchor(s2, a1), "add s2[0]");
        sub.assert_true(tls::trust_store_add_anchor(s2, a2_same_subj_diff_spki), "add s2[1]");

        let up_tls = proxy::UpstreamTlsConfig { .. };
        let h1 = proxy_internal::compute_upstream_tls_policy_hash(up_tls, s1, "http/1.1");
        let h2 = proxy_internal::compute_upstream_tls_policy_hash(up_tls, s2, "http/1.1");
        sub.assert_true(h1 != h2, "CR-009 distinct second trust anchors produce distinct hashes");
    };

    t.run("CR-111 / #659 Http1Only mode rejects H2-only ALPN and H2c targets") { sub =>
        let cfg_h2_only = proxy::UpstreamTlsConfig {
            alpn: "h2",
            ..
        };
        let _, ok_only_h2 = proxy_internal::resolve_alpn_csv_for_mode(
            cfg_h2_only, true, proxy_internal::UpstreamProtoMode.Http1Only,
        );
        sub.assert_false(ok_only_h2, "#659 Http1Only rejects alpn=h2 without http/1.1");

        let cfg_both = proxy::UpstreamTlsConfig {
            alpn: "h2,http/1.1",
            ..
        };
        let alpn_h1, ok_both = proxy_internal::resolve_alpn_csv_for_mode(
            cfg_both, true, proxy_internal::UpstreamProtoMode.Http1Only,
        );
        sub.assert_true(ok_both && alpn_h1 == "http/1.1", "#659 Http1Only narrows h2,http/1.1 to http/1.1");

        let lfd = net::tcp_listen("127.0.0.1", 0, 4);
        sub.assert_gt(lfd, 0, "listen dummy h2c upstream");
        defer net::tcp_close(lfd);
        let lport = net::tcp_getsockname_port(lfd);

        var pool = net::new_stream_pool(4);
        var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
        defer proxy::close_reverse_proxy(rp, pool);
        sub.assert_true(proxy::add_upstream_target_tls(rp.cluster, "127.0.0.1", lport, 1, false, "", true), "add h2c");
        var req_hdrs = http::HeaderMap { .. };
        var cli_t = net::Transport.Disconnected;
        let _, ok_stream = proxy::execute_proxy_stream_with_key(
            rp, pool, cli_t, "GET", "/stream", req_hdrs, "127.0.0.1", "http", "k", "", 200, 1000000000,
        );
        sub.assert_false(ok_stream, "#659 cleartext use_h2 fails closed before H1 relay");
        sub.assert_lt(net::tcp_accept(lfd, 20), 0, "#659 did not dial cleartext H2 target");
    };

    t.run("CR-115 streaming ingress rate limit charges once per request") { sub =>
        var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
        var pool = net::new_stream_pool(4);
        defer proxy::close_reverse_proxy(rp, pool);
        sub.assert_true(proxy::add_upstream_target(rp.cluster, "127.0.0.1", 8080, 1), "add target");
        rp.config.enable_rate_limiting = true;
        rp.rate_limiter = security::new_gateway_rate_limiter(1, 1);
        var req = http::new_request("GET", "/once");
        var out_head:  u8[..2048] = [];
        var resp_wire: u8[>..]    = [];
        let ok_rl = proxy::check_proxy_ingress_rate_limit(rp, "10.0.0.5", 1000000000);
        sub.assert_true(ok_rl, "CR-115 first ingress rate limit check succeeds with burst=1");

        let wire_spec = proxy::ProxyWireReq {
            spill_entries: req.headers.entries[..0],
            method:        "GET",
            uri:           "/once",
            client_ip:     "10.0.0.5",
            proto:         "http",
            hash_key:      "localhost:80",
            now_ns:        1000000000,
            mode:          proxy::WirePrepareMode.HeadOnly,
            rate_policy:   proxy::RateLimitPolicy.AlreadyChecked,
            ..
        };
        let target_i, prep_st = proxy::prepare_proxy_wire_impl(rp, wire_spec, req.headers, out_head);
        sub.assert_true(target_i == 0 && prep_st == proxy::ProxyPrepareStatus.Ok, "CR-115 AlreadyChecked skips second rate-limit charge");
        sub.assert_false(
            proxy::check_proxy_ingress_rate_limit(rp, "10.0.0.5", 1000000000),
            "CR-115 bucket only had 1 token (AlreadyChecked left 0 tokens)",
        );
    };

    t.run("CR-118 / CR-119 / CR-120 probe identity, passive isolation, and IP literal check") { sub =>
        sub.assert_true(proxy_internal::is_ip_literal_or_localhost("127.0.0.1"), "IPv4 literal");
        sub.assert_true(proxy_internal::is_ip_literal_or_localhost("::1"), "IPv6 literal");
        sub.assert_true(proxy_internal::is_ip_literal_or_localhost("localhost"), "localhost");
        sub.assert_false(proxy_internal::is_ip_literal_or_localhost("slow-dns.example"), "hostname requires resolution");

        var cluster = proxy::new_upstream_cluster(proxy::LbPolicy.RoundRobin);
        sub.assert_true(proxy::add_upstream_target(cluster, "127.0.0.1", 8081, 1), "add target A");
        sub.assert_true(proxy::add_upstream_target(cluster, "127.0.0.1", 8082, 1), "add target B");

        var checker = proxy::new_cluster_health_checker(proxy::HealthCheckConfig { .. });
        proxy::sync_cluster_targets_with_health_checker(checker, cluster);
        sub.assert_eq(checker.slots.len, 2, "2 probe slots synced");
        checker.slots[0].active_in_flight = true;
        checker.slots[0].stage = proxy::AsyncProbeStage.Connecting;

        // Passive outcome on target 0 must NOT cancel its active probe in-flight state (CR-119).
        let _ = proxy::record_passive_health_outcome(checker, cluster, 0, true, 50);
        sub.assert_true(checker.slots[0].active_in_flight, "CR-119 passive update preserves active_in_flight");

        // Removing target 0 shifts target B to index 0; slot identity mismatch resets B cleanly (CR-120).
        sub.assert_true(proxy::remove_upstream_target(cluster, 0), "remove target A");
        proxy::sync_cluster_targets_with_health_checker(checker, cluster);
        sub.assert_eq(checker.slots.len, 1, "CR-120 synced to 1 remaining slot");
        sub.assert_false(checker.slots[0].active_in_flight, "CR-120 stale in-flight probe cleared on target shift");
        sub.assert_eq(checker.slots[0].target_port, 8082, "CR-120 slot bound to target B identity");
    };

    t.run("CR-136 X-Accel-Limit-Rate continues past 18.4 GB without u64 saturation") { sub =>
        let cap_200s = proxy::calc_rate_limited_cap_for_elapsed(
            20000000000, 100000000, 205000000000, 1024,
        );
        // 100 MB/s * 205 s = 20.5 GB > 18.44 GB u64::MAX/1e9 clamp!
        sub.assert_eq(cap_200s, 1024, "CR-136 cap allows sends past 20 GB without 18.44 GB saturation");
    };
}

fn test_server_and_sni_fixes(t: lit::T&) {
    t.run("#660 SNI registry mTLS override detection and empty-SNI TLS 421 rejection") { sub =>
        var reg = server::SniRegistry { .. };
        let empty_store = tls::TrustStoreHandle { .. };
        let dummy_cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let dummy_key = "-----BEGIN PRIVATE KEY-----\nMC4C\n-----END PRIVATE KEY-----\n";
        sub.assert_true(
            server::add_sni_registry_entry(reg, "plain.example", dummy_cert, dummy_key),
            "add plain SNI entry",
        );
        sub.assert_false(
            server::sni_registry_has_mtls_override(reg),
            "#660 plain SNI registry has no mTLS override",
        );
        sub.assert_true(
            server::add_sni_registry_entry_mtls(reg, "mtls.example", dummy_cert, dummy_key, true, empty_store, 42),
            "add mTLS SNI entry",
        );
        sub.assert_true(
            server::sni_registry_has_mtls_override(reg),
            "#660 mTLS override detected across SNI arena slots",
        );
        server::clear_sni_registry(reg);

        var srv = server::new_http_server("127.0.0.1", 8080);
        sub.assert_true(
            server::add_server_name(srv, "secret.example", dummy_cert, dummy_key),
            "register vhost",
        );
        var req = http::new_request("GET", "/");
        http::set_header(req, "Host", "secret.example");
        var out_421: u8[..1024] = [];
        let mismatch, ok_421 = server_internal::try_reject_sni_host_mismatch(
            srv, "", req, out_421, server_internal::H1TransportSecurity.Tls,
        );
        sub.assert_true(mismatch && ok_421, "#660 empty SNI on TLS rejects vhost Host with 421");
        sub.assert_true(goose_core::contains(out_421[..], "421 Misdirected Request"), "421 status emitted");
        server::clear_sni_registry(srv.sni_registry);
    };

    t.run("CR-174 / CR-175 / CR-176 / CR-177 / CR-179 / CR-181 static path, WS 101 overflow, & pipelined WS handoff") { sub =>
        sub.assert_true(server::is_safe_trusted_static_path("/etc/mime.types"), "CR-174 allows trusted absolute paths");
        sub.assert_true(server::is_safe_trusted_static_path("C:/data/file.txt"), "CR-174 allows Windows drive paths");
        sub.assert_false(server::is_safe_trusted_static_path("/etc/../shadow"), "CR-174 blocks .. traversal");

        var srv = server::new_http_server("127.0.0.1", 8080);
        let ws_behavior = realtime::WsBehavior {
            max_payload_length: 4096,
            subprotocol:        "chat.v1",
            ..
        };
        sub.assert_true(server::add_ws_route(srv, "/ws", ws_behavior), "add WS route");
        sub.assert_true(server::add_static_route(srv.pipeline.router, "GET", "/hello", "text/plain", "hi"), "add static route");
        srv.pipeline.enable_csrf_guard = false;

        // CR-175 & CR-177: 16-byte wire buffer cannot fit 101 -> fail without counting request or returning Upgraded
        var tiny_wire: u8[..16] = [];
        var ws_req = http::new_request("GET", "/ws");
        http::set_header(ws_req, "Host", "localhost");
        http::set_header(ws_req, "Upgrade", "websocket");
        http::set_header(ws_req, "Connection", "Upgrade");
        http::set_header(ws_req, "Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
        http::set_header(ws_req, "Sec-WebSocket-Version", "13");
        http::set_header(ws_req, "Sec-WebSocket-Protocol", "chat.v1");
        let routes = srv.ws_routes[..];
        let _, ok_tiny = server::complete_ws_upgrade(srv, ws_req, routes[0], tiny_wire);
        sub.assert_false(ok_tiny, "CR-175 tiny buffer fails complete_ws_upgrade");
        sub.assert_eq(srv.requests_processed, 0, "CR-175 failed 101 does not increment requests_processed");

        var ws_res = http::Response { .. };
        var stage = wire::NoOpStage {};
        let att_ovf, _ = server_internal::try_dispatch_h1_ws_upgrade(srv, ws_req, 100, ws_res, tiny_wire, stage);
        sub.assert_true(att_ovf == server_internal::WsUpgradeAttempt.Overflow, "CR-177 tiny buffer returns Overflow");

        // CR-179 & CR-181: pipelined HTTP 200 followed by WS 101 preserves route limits & explicit upgrade flag
        var pip_in: u8[..1024] = [];
        pip_in.append("GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
        pip_in.append("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
        pip_in.append("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n");
        pip_in.append("Sec-WebSocket-Protocol: chat.v1\r\n\r\n");
        var pip_out: u8[>..] = [];
        let handled, _, ok_pip, wants_close, ws_h = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", pip_in[..], 100, pip_out, stage,
        );
        sub.assert_true(ok_pip && wants_close && handled == 2, "CR-181 handled 200 + 101 batch");
        sub.assert_true(goose_core::starts_with(pip_out[..], "HTTP/1.1 200 "), "batch starts with 200 OK");
        sub.assert_true(ws_h.upgraded, "CR-181 explicit upgrade handoff true even after 200 OK");
        let mat_ws = server_internal::materialize_ws_session(ws_h);
        sub.assert_eq(mat_ws.max_payload_length, 4096, "CR-179 preserved 4096 route max_payload_length");
        sub.assert_eq(mat_ws.subprotocol[..], "chat.v1", "CR-179 preserved negotiated subprotocol");
    };

    t.run("CR-154 / CR-173 / CR-184 WS continuation, TX stall sweep, & cork flush preservation") { sub =>
        let full_frame: u8[2] = [0x81, 0x00];
        sub.assert_true(server_internal::has_complete_ws_frame(full_frame[..]), "CR-154 complete 2-byte WS frame");
        let part_frame: u8[3] = [0x81, 0x05, 0x41];
        sub.assert_false(server_internal::has_complete_ws_frame(part_frame[..]), "CR-154 incomplete WS frame returns false");

        var srv_sweep = server::new_http_server("127.0.0.1", 8080);
        var wk = server_internal::ReactorWorkerContext { .. };
        var slot_pool = server_internal::ReactorSlotPool { .. };
        var leftover_pool: slice_pool<u8> = slice_pool<u8> {};
        var table = server::SoAConnTable { max_slots: 4, .. };
        let slot = server::soa_table_alloc(table, 99, 0);
        sub.assert_ge(slot, 0, "alloc slot");
        table.tx_stall_deadlines_ms[slot] = 2000;
        var total_served: i64 = 0;
        server_internal::sweep_slot_deadlines(
            wk, srv_sweep, -1, table, leftover_pool, slot_pool, srv_sweep.pipeline, 3000, total_served, false,
        );
        sub.assert_eq(total_served, 1, "CR-173 tx stall sweeps even when Slowloris phase limits disabled");

        var out_keep: u8[>..] = [];
        out_keep.append("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        server_internal::flush_http1_cork_buf(-1, out_keep);
        sub.assert_true(out_keep.len > 0, "CR-184 failed send preserves unsent bytes");

        var cluster = proxy::UpstreamCluster { .. };
        sub.assert_true(proxy::add_upstream_target(cluster, "up.internal", 8080), "add target");
        sub.assert_true(
            proxy::set_upstream_target_resolved_ip(cluster, 0, "127.0.0.1"),
            "set_upstream_target_resolved_ip accepts numeric IP",
        );
        sub.assert_false(
            proxy::set_upstream_target_resolved_ip(cluster, 0, "not-an-ip"),
            "set_upstream_target_resolved_ip rejects non-IP literal",
        );
    };
}

struct FastViewTestStage {
    fast_hits:     i64  = 0,
    fallback_hits: i64  = 0,
    deny_path:     bool = false,
}

fn wing_server::allows_fast_server_req(_stage: const flight_server_proxy_review::FastViewTestStage&) -> bool {
    return true;
}

fn wing_server::on_server_fast_request(
    stage: flight_server_proxy_review::FastViewTestStage&,
    req:   const server::ServerReqView&,
    reply: server::ServerReply&,
) -> bool {
    if stage.deny_path && req.path == "/fallback" {
        return false;
    }
    if req.handler_id == 79 {
        stage.fast_hits += 1;
        reply.content_type = "text/plain\r\nX-Injected: 1";
        reply.body = "nope";
        return true;
    }
    if req.handler_id == 77 {
        stage.fast_hits += 1;
        let uid = http::param_val(req.params, 0, req.path);
        let custom = server_internal::find_raw_h1_header(req.raw_headers, "x-tag");
        reply.content_type = "text/plain";
        let _ = server::set_reply_header(reply, "X-Uid", uid);
        let _ = server::set_reply_header(reply, "X-Bad", "ok\r\nInjected: 1");
        reply.body = if custom.len > 0 { custom } else { "dyn-ok" };
        return true;
    }
    return false;
}

fn wing_server::on_server_stage(
    stage: flight_server_proxy_review::FastViewTestStage&,
    phase: wire::ServerHookPhase,
    _cfg:  server::ServerPipelineConfig&,
    _req:  const http::Request&,
    _ctx:  server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    if phase == wire::ServerHookPhase.RouteHandler {
        stage.fallback_hits += 1;
        res.status_code = rfc::STATUS_OK;
        res.body.clear();
        res.body.append("slow-fallback");
    }
    return wire::StageVerdict.Continue;
}

fn test_wing_opt_invariants(t: lit::T&) {
    t.run("Sparse reset_request and reset_response preserve secret zeroization") { sub =>
        var req = http::new_request("POST", "/secret");
        http::set_header(req, "X-Test", "abc");
        let _ = http::query(req, "k", "v");
        req.is_secret_body = true;
        req.body.append("top-secret");
        let _ = req.rewind_buf.try_set("top-secret");
        req.has_initiator = true;
        req.has_site_for_cookies = true;
        req.is_http10 = true;
        http::reset_request(req);
        sub.assert_eq(req.method[..], "GET", "method reset");
        sub.assert_eq(req.url.len, 0, "url cleared");
        sub.assert_eq(req.headers.entries.len, 0, "headers cleared");
        sub.assert_eq(req.query_params.len, 0, "query cleared");
        sub.assert_eq(req.body.len, 0, "body cleared");
        sub.assert_eq(req.rewind_buf.len, 0, "rewind cleared");
        sub.assert_false(req.is_secret_body, "secret flag cleared");
        sub.assert_false(req.has_initiator, "initiator cleared");
        sub.assert_false(req.has_site_for_cookies, "site_for_cookies cleared");
        sub.assert_false(req.is_http10, "http10 cleared");

        var res = http::Response { status_code: 404, .. };
        http::set_header(res, "X-R", "1");
        let _ = http::append_header(res.trailers, "X-T", "2");
        let _ = http::append_header(res.sent_headers, "X-S", "3");
        res.early_hints.is_valid = true;
        res.had_te_cl_conflict = true;
        res.body_limit_exceeded = true;
        res.body.append("err");
        http::reset_response(res);
        sub.assert_eq(res.status_code, 200, "status reset");
        sub.assert_eq(res.headers.entries.len, 0, "res headers cleared");
        sub.assert_eq(res.trailers.entries.len, 0, "res trailers cleared");
        sub.assert_eq(res.sent_headers.entries.len, 0, "sent_headers cleared");
        sub.assert_false(res.early_hints.is_valid, "early_hints cleared");
        sub.assert_false(res.had_te_cl_conflict, "te_cl flag cleared");
        sub.assert_false(res.body_limit_exceeded, "body_limit flag cleared");
        sub.assert_eq(res.body.len, 0, "res body cleared");
    };

    t.run("Zero-alloc scan_h1_framing_probe RFC 9112 smuggling and upgrade checks") { sub =>
        let r_get = "GET /ok HTTP/1.1\r\nHost: a\r\n\r\n";
        let p_get = server_internal::scan_h1_framing_probe(r_get, goose_core::fast_find_crlfcrlf(r_get), 4096);
        sub.assert_true(p_get.ok && !p_get.has_cl && !p_get.has_te && !p_get.has_upgrade, "plain GET probe");

        let r_post = "POST /u HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n";
        let p_post = server_internal::scan_h1_framing_probe(r_post, goose_core::fast_find_crlfcrlf(r_post), 4096);
        sub.assert_true(p_post.ok && p_post.has_cl && p_post.parsed_cl == 5 && p_post.expect_100, "POST expect-100");

        let r_bad_exp = "POST /u HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: bogus\r\n\r\n";
        let p_bad_exp = server_internal::scan_h1_framing_probe(r_bad_exp, goose_core::fast_find_crlfcrlf(r_bad_exp), 4096);
        sub.assert_true(p_bad_exp.ok && p_bad_exp.expect_invalid, "invalid Expect flagged");

        let r_upg = "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n";
        let p_upg = server_internal::scan_h1_framing_probe(r_upg, goose_core::fast_find_crlfcrlf(r_upg), 4096);
        sub.assert_true(p_upg.ok && p_upg.has_upgrade, "Upgrade detected");

        let r_smug = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        let p_smug = server_internal::scan_h1_framing_probe(r_smug, goose_core::fast_find_crlfcrlf(r_smug), 4096);
        sub.assert_false(p_smug.ok, "CL+TE rejected");

        let r_dup = "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n";
        let p_dup = server_internal::scan_h1_framing_probe(r_dup, goose_core::fast_find_crlfcrlf(r_dup), 4096);
        sub.assert_false(p_dup.ok, "mismatched dup CL rejected");

        let r_h10_te = "POST /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
        let p_h10_te = server_internal::scan_h1_framing_probe(r_h10_te, goose_core::fast_find_crlfcrlf(r_h10_te), 4096);
        sub.assert_false(p_h10_te.ok, "HTTP/1.0 TE rejected");

        let r_bad_tchar = "GET / HTTP/1.1\r\nHost: a\r\nBad@Name: 1\r\n\r\n";
        let p_bad_t = server_internal::scan_h1_framing_probe(r_bad_tchar, goose_core::fast_find_crlfcrlf(r_bad_tchar), 4096);
        sub.assert_false(p_bad_t.ok, "invalid tchar rejected");

        let r_no_sp = "GET /xXHTTP/1.1\r\nHost: a\r\nContent-Length: 500\r\n\r\n";
        let p_no_sp = server_internal::scan_h1_framing_probe(r_no_sp, goose_core::fast_find_crlfcrlf(r_no_sp), 4096);
        sub.assert_false(p_no_sp.ok, "missing SP before HTTP/1.1 rejected");

        let r_bad_host = "POST / HTTP/1.1\r\nHost: bad/host\r\nContent-Length: 5\r\n\r\n";
        let p_bad_host = server_internal::scan_h1_framing_probe(r_bad_host, goose_core::fast_find_crlfcrlf(r_bad_host), 4096);
        sub.assert_false(p_bad_host.ok, "invalid Host rejected by framing probe");

        let r_mix_exp = "POST /u HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\nExpect: bogus\r\n\r\n";
        let exp_rc = server_internal::inspect_h1_expect_100_prebody(r_mix_exp, goose_core::fast_find_crlfcrlf(r_mix_exp), 4096);
        sub.assert_eq(exp_rc, -1, "mixed valid+invalid Expect returns 417");
    };

    t.run("ServerReqView fast hook, CRLF guard, HEAD suppression, and middleware bypass") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.pipeline.enable_rate_limiter = false;
        srv.pipeline.enable_csrf_guard = false;
        srv.pipeline.enable_cors = false;
        server::add_get_route(srv, "/users/:id", 77);
        server::add_get_route(srv, "/fallback", 78);
        server::add_get_route(srv, "/bad-ct", 79);

        var st = FastViewTestStage { deny_path: true, .. };
        var wire_out: u8[>..] = [];
        let req_wire = "GET /users/42 HTTP/1.1\r\nHost: example.com\r\nX-Tag: fast-val\r\n\r\n";
        let handled, consumed, ok, close_flag, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", req_wire, 1700000000000000000, wire_out, st,
        );
        sub.assert_true(ok && handled == 1 && consumed == req_wire.len && !close_flag, "fast GET handled");
        sub.assert_eq(st.fast_hits, 1, "fast hook invoked");
        sub.assert_true(goose_core::contains(wire_out[..], "X-Uid: 42\r\n"), "param extracted zero-copy");
        sub.assert_false(goose_core::contains(wire_out[..], "Injected:"), "CRLF injection rejected in set_reply_header");
        sub.assert_true(goose_core::contains(wire_out[..], "fast-val"), "raw header lookup worked");

        var r_guard = server::ServerReply { .. };
        sub.assert_false(server::set_reply_header(r_guard, "Content-Length", "0"), "CL forbidden in set_reply_header");
        sub.assert_false(server::set_reply_header(r_guard, "transfer-encoding", "chunked"), "TE forbidden");
        sub.assert_false(server::set_reply_header(r_guard, "Connection", "keep-alive"), "Connection forbidden");
        sub.assert_false(server::set_reply_header(r_guard, "Host", "evil"), "Host forbidden");
        sub.assert_false(server::set_reply_header(r_guard, "Content-Type", "x"), "Content-Type forbidden");
        sub.assert_false(server::set_reply_header(r_guard, "Server", "x"), "Server forbidden");
        sub.assert_false(server::set_reply_header(r_guard, "Date", "x"), "Date forbidden");
        sub.assert_false(server::set_reply_header(r_guard, "Keep-Alive", "timeout=5"), "Keep-Alive forbidden");

        wire_out.clear();
        let prev_fast_ct = st.fast_hits;
        let prev_fb_ct = st.fallback_hits;
        let bad_ct_wire = "GET /bad-ct HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let h_ct, c_ct, ok_ct, cl_ct, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", bad_ct_wire, 1700000000000000000, wire_out, st,
        );
        sub.assert_true(ok_ct && h_ct == 1 && c_ct == bad_ct_wire.len && cl_ct, "bad CT closes cleanly");
        sub.assert_eq(st.fast_hits, prev_fast_ct + 1, "bad CT handler ran once");
        sub.assert_eq(st.fallback_hits, prev_fb_ct, "bad CT did not double-execute fallback");
        sub.assert_true(goose_core::starts_with(wire_out[..], "HTTP/1.1 500 "), "bad CT emitted single 500");
        sub.assert_false(goose_core::contains(wire_out[..], "HTTP/1.1 200"), "bad CT emitted no partial 200 prefix");
        sub.assert_false(goose_core::contains(wire_out[..], "X-Injected:"), "bad CT CRLF rejected");

        // Fixed 16-byte buffer cannot hold replacement 500 -> ReplyOverflow propagated.
        var tiny_out:      u8[..16] = [];
        var tiny_consumed: i64      = 0;
        var tiny_close = false;
        let tiny_st = server_internal::try_fast_server_req_turn(
            srv, bad_ct_wire, goose_core::fast_find_crlfcrlf(bad_ct_wire), 1700000000,
            tiny_out, st, tiny_consumed, tiny_close,
        );
        sub.assert_true(tiny_st == server_internal::FastTurnStatus.ReplyOverflow, "replacement 500 overflow propagated");

        // Route requiring JWT must fall back to the regular pipeline instead of running fast hook.
        server::add_route(srv.pipeline.router, "GET", "/jwt-fast", 77, 0, server::STAGE_INGRESS_AUTH_JWT);
        wire_out.clear();
        let prev_fast_jwt = st.fast_hits;
        let jwt_wire = "GET /jwt-fast HTTP/1.1\r\nHost: example.com\r\n\r\n";
        var jwt_consumed: i64 = 0;
        var jwt_close = false;
        let jwt_st = server_internal::try_fast_server_req_turn(
            srv, jwt_wire, goose_core::fast_find_crlfcrlf(jwt_wire), 1700000000,
            wire_out, st, jwt_consumed, jwt_close,
        );
        sub.assert_true(jwt_st == server_internal::FastTurnStatus.Fallback, "JWT route falls back");
        sub.assert_eq(st.fast_hits, prev_fast_jwt, "JWT route did not invoke fast hook");

        // Canonical matching preserves custom-method tree 8 key and param shifts.
        let _ = server::add_route(srv.pipeline.router, "PURGE", "/item/:name", 88);
        var cp_params = http::ZeroAllocParams { .. };
        let cp_res = server::match_route_canonical(srv.pipeline.router, "PURGE", "/item/foo", cp_params);
        var cp_id: i32 = -1;
        match cp_res {
            Found f => { cp_id = f.handler_id; },
            _ => {},
        };
        sub.assert_eq(cp_id, 88, "canonical match finds custom PURGE route");
        sub.assert_eq(http::param_val(cp_params, 0, "/item/foo"), "foo", "custom route param offset shifted");

        // Copied HttpRouteCache handles cannot double-free or alias backing slots.
        var c1 = server::new_http_route_cache(1000, 5000);
        sub.assert_true(server::cache_store(c1, 100, "resp-one", 1, "text/plain", "/a"), "c1 store ok");
        let c1_copy = c1;
        server::cache_invalidate(c1);
        var c2 = server::new_http_route_cache(1000, 5000);
        sub.assert_true(server::cache_store(c2, 200, "resp-two", 2, "text/plain", "/b"), "c2 store ok");
        var c1_dup = c1_copy;
        server::cache_invalidate(c1_dup);
        var c3 = server::new_http_route_cache(1000, 5000);
        sub.assert_true(server::cache_store(c3, 300, "resp-three", 3, "text/plain", "/c"), "c3 store ok");
        sub.assert_true(server::cache_lookup(c2, 210, 2, "/b") == server::CacheLookup.HitFresh, "c2 intact");
        sub.assert_eq(c2.wire[..], "resp-two", "c2 wire not aliased by stale copy invalidate");

        // init_http_server_inplace reuses owned TopicTree and SharedWsCompressor slots.
        var reinit_srv = server::new_http_server("127.0.0.1", 8080);
        sub.assert_true(server::subscribe(reinit_srv, 10, "news/#"), "subscribe allocates topic tree");
        let tree_slot_before = reinit_srv.topic_tree_slot;
        let _ = server::shared_ws_compressor(reinit_srv);
        let comp_slot_before = reinit_srv.ws_comp_slot;
        sub.assert_true(tree_slot_before >= 0 && comp_slot_before >= 0, "slots allocated");
        server::init_http_server_inplace(reinit_srv, "127.0.0.1", 8081);
        sub.assert_eq(reinit_srv.topic_tree_slot, tree_slot_before, "reinit reused topic_tree_slot");
        sub.assert_eq(reinit_srv.ws_comp_slot, comp_slot_before, "reinit reused ws_comp_slot");
        var sub_fds: i64[..512] = [];
        sub.assert_eq(server::find_subscribers(reinit_srv, "news/a", sub_fds), 0, "reinit cleared topic tree");

        wire_out.clear();
        let h10_tok_wire = "GET /users/42 HTTP/1.0\r\nConnection: not-keep-alive\r\n\r\n";
        let h_h10, _, ok_h10, cl_h10, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", h10_tok_wire, 1700000000000000000, wire_out, st,
        );
        sub.assert_true(ok_h10 && h_h10 == 1 && cl_h10, "HTTP/1.0 not-keep-alive closes");

        wire_out.clear();
        let h11_tok_wire = "GET /users/42 HTTP/1.1\r\nHost: example.com\r\nConnection: x-disclose\r\n\r\n";
        let h_h11, _, ok_h11, cl_h11, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", h11_tok_wire, 1700000000000000000, wire_out, st,
        );
        sub.assert_true(ok_h11 && h_h11 == 1 && !cl_h11, "HTTP/1.1 x-disclose stays keep-alive");

        wire_out.clear();
        let head_wire = "HEAD /users/42 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        let h_head, _, ok_head, cl_head, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", head_wire, 1700000000000000000, wire_out, st,
        );
        sub.assert_true(ok_head && h_head == 1 && cl_head, "HEAD close handled");
        sub.assert_true(goose_core::contains(wire_out[..], "Content-Length: 6\r\n"), "HEAD kept Content-Length");
        sub.assert_false(goose_core::contains(wire_out[..], "dyn-ok"), "HEAD suppressed body");

        wire_out.clear();
        let fb_wire = "GET /fallback HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let h_fb, _, ok_fb, _, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", fb_wire, 1700000000000000000, wire_out, st,
        );
        sub.assert_true(ok_fb && h_fb == 1 && st.fallback_hits == 1, "fallback reached on_server_stage");
        sub.assert_true(goose_core::contains(wire_out[..], "slow-fallback"), "fallback body emitted");

        var tiny_out: u8[..16] = [];
        let _, _, ok_ovf_i, cl_ovf_i, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", req_wire, 1700000000000000000, tiny_out, st,
        );
        sub.assert_true(!ok_ovf_i && cl_ovf_i && tiny_out.len == 0, "inner fast reply overflow fails closed");
        var ovf_req = http::new_request("GET", "");
        var ovf_res = http::Response { .. };
        let _, _, ok_ovf_r, cl_ovf_r, _ = server::handle_wire_pipelined_stream_reused(
            srv, "127.0.0.1", req_wire, 1700000000000000000, ovf_req, ovf_res, tiny_out, st,
        );
        sub.assert_true(!ok_ovf_r && cl_ovf_r && tiny_out.len == 0, "reused fast reply overflow fails closed");
        assert(!ok_ovf_i && cl_ovf_i && !ok_ovf_r && cl_ovf_r && tiny_out.len == 0);

        srv.pipeline.enable_rate_limiter = true;
        wire_out.clear();
        let prev_fast = st.fast_hits;
        let _, _, ok_mw, _, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", req_wire, 1700000000000000000, wire_out, st,
        );
        sub.assert_true(ok_mw && st.fast_hits == prev_fast, "enabled middleware bypasses fast hook");
    };

    t.run("Lazy TopicTree, SpillSlabPool, HttpRouteCache, and tier_limiters parity") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        var fds: i64[..512] = [];
        sub.assert_eq(server::find_subscribers(srv, "news/a", fds), 0, "empty lazy topic tree");
        sub.assert_true(server::subscribe(srv, 12, "news/+"), "lazy subscribe allocates tree");
        sub.assert_eq(server::find_subscribers(srv, "news/a", fds), 1, "subscribed fd matched");
        sub.assert_true(server::unsubscribe(srv, 12, "news/+"), "lazy unsubscribe");

        sub.assert_eq(server_internal::count_active_spill_slabs(srv.pipeline.slab_pool), 0, "slabs start empty");
        for _ in 16 {
            let idx = server_internal::acquire_spill_slab(srv.pipeline.slab_pool);
            sub.assert_ge(idx, 0, "acquire slab slot");
        }
        sub.assert_eq(server_internal::acquire_spill_slab(srv.pipeline.slab_pool), -1, "17th slab rejected");
        sub.assert_eq(server_internal::count_active_spill_slabs(srv.pipeline.slab_pool), 16, "16 slabs active");
        for i in 16 {
            server_internal::release_spill_slab(srv.pipeline.slab_pool, i as i32);
        }
        sub.assert_eq(server_internal::count_active_spill_slabs(srv.pipeline.slab_pool), 0, "slabs released");

        for i in 9 {
            var key: u8[..16] = [];
            key.append("/k");
            goose_core::format_u64_dec(i as u64, key);
            sub.assert_true(server::cache_store(srv.pipeline.route_cache, (1000 + i) as u64, "ok", i as i32, "text/plain", key[..]), "cache store");
        }
        sub.assert_eq(server::cache_lookup(srv.pipeline.route_cache, 1010, 0, "/k0"), server::CacheLookup.Miss, "LRU victim evicted");
        sub.assert_eq(server::cache_lookup(srv.pipeline.route_cache, 1010, 8, "/k8"), server::CacheLookup.HitFresh, "MRU entry retained");
        server::cache_invalidate(srv.pipeline.route_cache);
        sub.assert_eq(srv.pipeline.route_cache.entry_slots.len, 0, "invalidate clears entry_slots");
        sub.assert_eq(server::cache_lookup(srv.pipeline.route_cache, 1010, 8, "/k8"), server::CacheLookup.Miss, "invalidated entry misses");
        sub.assert_true(server::cache_store(srv.pipeline.route_cache, 1020, "after", 11, "text/plain", "/after"), "re-store after invalidate");
        sub.assert_eq(server::cache_lookup(srv.pipeline.route_cache, 1025, 11, "/after"), server::CacheLookup.HitFresh, "re-stored entry hits");
        srv.pipeline.route_cache.owner_tag = 0xDEAD;
        sub.assert_eq(server::cache_lookup(srv.pipeline.route_cache, 1025, 11, "/after"), server::CacheLookup.Miss, "cross-thread cache fails closed");

        srv.topic_tree_owner = 0xDEAD;
        sub.assert_eq(server::find_subscribers(srv, "news/a", fds), 0, "cross-thread topic tree fails closed");

        sub.assert_true(server::configure_tier_limiter(srv.pipeline, 0, security::new_gcra_quota(3, wing::secs(1), 3)), "tier limiter slot 0");
        sub.assert_true(server::configure_tier_limiter(srv.pipeline, 2, security::new_gcra_quota(5, wing::secs(1), 5)), "tier limiter slot 2");
        sub.assert_eq(srv.pipeline.tier_limiters.len, 3, "tier_limiters length preserved");
        srv.pipeline.tier_limiter_owner = 0xDEAD;
        let lim0 .= server_internal::select_stage_limiter(srv.pipeline, 0);
        sub.assert_eq(lim0.quota.limit, 3, "cross-thread tier 0 re-materialized");
        let lim2 .= server_internal::select_stage_limiter(srv.pipeline, 2);
        sub.assert_eq(lim2.quota.limit, 5, "cross-thread tier 2 re-materialized");
        let lim1 .= server_internal::select_stage_limiter(srv.pipeline, 1);
        sub.assert_eq(lim1.quota.limit, srv.pipeline.limiter.quota.limit, "unconfigured tier 1 falls back");
        let ws_comp .= server::shared_ws_compressor(srv);
        sub.assert_true(ws_comp.reset_window && ws_comp.compress_buf.len == 0, "lazy ws compressor initialized");
    };

    t.run("L0 static routes honor server.server_name") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.pipeline.enable_rate_limiter = false;
        srv.pipeline.enable_csrf_guard = false;
        srv.pipeline.enable_cors = false;
        server::add_static_get_route(srv, "/plaintext", "text/plain", "Hello, World!", 1001);
        var noop = wire::NoOpStage {};
        var wire_out: u8[>..] = [];
        let req_wire = "GET /plaintext HTTP/1.1\r\nHost: example.com\r\n\r\n";

        let _, _, ok_v1, _, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", req_wire, 1700000000000000000, wire_out, noop,
        );
        sub.assert_true(ok_v1, "default v1.0 L0 static handled");
        sub.assert_true(goose_core::contains(wire_out[..], "Server: goose-wing/1.0\r\n"), "emits goose-wing/1.0");

        let _ = srv.server_name.try_set("goose-wing");
        wire_out.clear();
        let _, _, ok_base, _, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", req_wire, 1700000000000000000, wire_out, noop,
        );
        sub.assert_true(ok_base, "base goose-wing L0 static handled");
        sub.assert_true(goose_core::contains(wire_out[..], "Server: goose-wing\r\n"), "emits goose-wing");

        let _ = srv.server_name.try_set("custom-edge/2.0");
        wire_out.clear();
        let _, _, ok_custom, _, _ = server::handle_wire_pipelined_stream_inner(
            srv, "127.0.0.1", req_wire, 1700000000000000000, wire_out, noop,
        );
        sub.assert_true(ok_custom, "custom server_name L0 static fallback handled");
        sub.assert_true(goose_core::contains(wire_out[..], "Server: custom-edge/2.0\r\n"), "emits custom server_name");
    };
}

fn test_code_scan_residuals(t: lit::T&) {
    t.run("#800 filter_readiness_udata_gen keeps packed gen bits and rejects reused slot") { sub =>
        var accel = net::ReactorAccelRuntime { .. };
        accel.slot_gen[3] = 5;
        let udata_v5: u64 = ((5 as u64) << 16) | 3;
        let kept, ok_v5 = net::filter_readiness_udata_gen(accel, udata_v5);
        sub.assert_true(ok_v5, "live packed udata accepted");
        sub.assert_eq(kept, udata_v5, "gen bits preserved across filter");
        sub.assert_eq(net::readiness_udata_slot(kept), 3, "decoded slot matches");
        accel.slot_gen[3] = 6;
        let _, ok_stale = net::filter_readiness_udata_gen(accel, kept);
        sub.assert_false(ok_stale, "reused slot rejects stale readiness udata");
    };

    t.run("#775 reset_request clears is_https") { sub =>
        var req = http::new_request("GET", "/secret");
        req.is_https = true;
        http::reset_request(req);
        sub.assert_false(req.is_https, "reset_request resets is_https");
    };

    t.run("#824 h3_build_small_request rejects duplicate/mismatched host and sets is_https") { sub =>
        var rec = server_internal::H3EdgeSmallReq { .. };
        let _ = rec.req_method.try_set("GET");
        let _ = rec.req_path.try_set("/");
        let _ = rec.req_authority.try_set("a.example");
        let _ = http::append_header(rec.req_headers, "host", "b.example");
        let _, ok_mismatch = server_internal::h3_build_small_request(rec);
        sub.assert_false(ok_mismatch, "mismatched :authority and host rejected");

        rec.req_authority.clear();
        let _ = http::append_header(rec.req_headers, "host", "a.example");
        let _, ok_dup = server_internal::h3_build_small_request(rec);
        sub.assert_false(ok_dup, "duplicate host rejected when :authority empty");

        rec.req_headers.clear();
        let _ = rec.req_authority.try_set("ok.example");
        let _ = http::append_header(rec.req_headers, ":scheme", "https");
        let _ = http::append_header(rec.req_headers, "host", "ok.example");
        let built, ok_good = server_internal::h3_build_small_request(rec);
        sub.assert_true(ok_good && built.is_https, "valid H3 https request marks is_https");
        sub.assert_eq(built.headers.entries.len, 1, "matching host not duplicated");

        rec.req_headers.clear();
        let _ = http::append_header(rec.req_headers, ":scheme", "http");
        let _ = http::append_header(rec.req_headers, "host", "ok.example");
        let built_http, ok_http = server_internal::h3_build_small_request(rec);
        sub.assert_true(ok_http && !built_http.is_https, "H3 small request preserves :scheme=http");
    };

    t.run("H3 legacy wire path preserves :scheme=http and :scheme=https for DPoP") { sub =>
        let h3_cfg = rfc::H3Settings { .. };
        var cli_h3 = http3::new_client_connection(h3_cfg);
        var srv_h3 = http3::new_server_connection(h3_cfg);
        defer http3::close_connection(cli_h3);
        defer http3::close_connection(srv_h3);
        let empty_hdrs = http::HeaderMap { .. };

        let sid0, ok_open0 = http3::open_request_stream(cli_h3);
        sub.assert_true(ok_open0, "open client stream 0");
        var wire_http: u8[>..] = [];
        sub.assert_true(
            http3::send_request_headers(
                cli_h3, sid0, "GET", "http", "ok.example", "/dpop", empty_hdrs, true, wire_http,
            ),
            "encode H3 :scheme=http request",
        );
        sub.assert_eq(
            http3::handle_stream_data(srv_h3, sid0, true, wire_http[..], true),
            rfc::H3_ERR_NO_ERROR,
            "decode H3 :scheme=http request",
        );
        let s0, ok_s0 = http3::find_stream_idx(srv_h3, sid0);
        sub.assert_true(ok_s0 && s0 >= 0 && s0 < srv_h3.streams.len, "locate stream 0");
        sub.assert_eq(srv_h3.streams[s0].req_scheme[..], "http", "legacy stream stores req_scheme=http");
        let req_http = server::h3_build_legacy_request(srv_h3, sid0, srv_h3.streams[s0]);
        sub.assert_false(req_http.is_https, "h3_build_legacy_request sets is_https=false for http");

        let sid4, ok_open4 = http3::open_request_stream(cli_h3);
        sub.assert_true(ok_open4, "open client stream 4");
        var wire_https: u8[>..] = [];
        sub.assert_true(
            http3::send_request_headers(
                cli_h3, sid4, "GET", "https", "ok.example", "/dpop", empty_hdrs, true, wire_https,
            ),
            "encode H3 :scheme=https request",
        );
        sub.assert_eq(
            http3::handle_stream_data(srv_h3, sid4, true, wire_https[..], true),
            rfc::H3_ERR_NO_ERROR,
            "decode H3 :scheme=https request",
        );
        let s4, ok_s4 = http3::find_stream_idx(srv_h3, sid4);
        sub.assert_true(ok_s4 && s4 >= 0 && s4 < srv_h3.streams.len, "locate stream 4");
        sub.assert_eq(srv_h3.streams[s4].req_scheme[..], "https", "legacy stream stores req_scheme=https");
        let req_https = server::h3_build_legacy_request(srv_h3, sid4, srv_h3.streams[s4]);
        sub.assert_true(req_https.is_https, "h3_build_legacy_request sets is_https=true for https");

        var seed: u8[32] = [0x42; 32];
        defer core::secure_zeroize_32(seed);
        let pub_key = core::ed25519_public_key(seed);
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.pipeline.tls_enabled = false;
        srv.pipeline.enable_rate_limiter = false;
        srv.pipeline.enable_csrf_guard = false;
        srv.pipeline.enable_cors = false;
        sub.assert_true(srv.pipeline.dpop_public_key.try_set(pub_key[..]), "install DPoP key");
        sub.assert_true(
            server::add_static_route(srv.pipeline.router, "GET", "/dpop", "text/plain", "ok"),
            "add /dpop route",
        );

        let now_sec: i64 = 1700000000;
        let now_ns:  u64 = 1700000000000000000;
        var dpop_http:  u8[..2048] = [];
        var dpop_https: u8[..2048] = [];
        var dpop_bad:   u8[..2048] = [];
        sub.assert_true(
            auth::create_dpop_proof(
                seed[..], "GET", "http://ok.example/dpop", "", "", now_sec, "jti-h3-http", dpop_http,
            ),
            "sign http DPoP proof",
        );
        sub.assert_true(
            auth::create_dpop_proof(
                seed[..], "GET", "https://ok.example/dpop", "", "", now_sec, "jti-h3-https", dpop_https,
            ),
            "sign https DPoP proof",
        );
        sub.assert_true(
            auth::create_dpop_proof(
                seed[..], "GET", "https://ok.example/dpop", "", "", now_sec, "jti-h3-mismatch", dpop_bad,
            ),
            "sign mismatch DPoP proof",
        );

        var cli_d = http3::new_client_connection(h3_cfg);
        var srv_d = http3::new_server_connection(h3_cfg);
        defer http3::close_connection(cli_d);
        defer http3::close_connection(srv_d);
        var rx_d: u8[>..] = [];
        var tx_d: u8[>..] = [];

        let d0, ok_d0 = http3::open_request_stream(cli_d);
        sub.assert_true(ok_d0, "open dpop stream 0");
        var hdr_http = http::HeaderMap { .. };
        sub.assert_true(http::append_header(hdr_http, "dpop", dpop_http[..]), "attach http dpop");
        sub.assert_true(
            http3::send_request_headers(cli_d, d0, "GET", "http", "ok.example", "/dpop", hdr_http, true, rx_d),
            "encode dpop http H3 wire",
        );
        sub.assert_true(
            server::handle_h3_server_datagram(srv, srv_d, d0, "127.0.0.1", rx_d[..], now_ns, tx_d),
            "dispatch H3 :scheme=http with http DPoP",
        );
        sub.assert_eq(
            http3::handle_stream_data(cli_d, d0, true, tx_d[..], true),
            rfc::H3_ERR_NO_ERROR,
            "decode resp 0",
        );
        let c0, ok_c0 = http3::find_stream_idx(cli_d, d0);
        sub.assert_true(
            ok_c0 && cli_d.streams[c0].status_code == rfc::STATUS_OK,
            "H3 :scheme=http matches http DPoP (200)",
        );

        rx_d.clear();
        tx_d.clear();
        let d4, ok_d4 = http3::open_request_stream(cli_d);
        sub.assert_true(ok_d4, "open dpop stream 4");
        var hdr_https = http::HeaderMap { .. };
        sub.assert_true(http::append_header(hdr_https, "dpop", dpop_https[..]), "attach https dpop");
        sub.assert_true(
            http3::send_request_headers(cli_d, d4, "GET", "https", "ok.example", "/dpop", hdr_https, true, rx_d),
            "encode dpop https H3 wire",
        );
        sub.assert_true(
            server::handle_h3_server_datagram(srv, srv_d, d4, "127.0.0.1", rx_d[..], now_ns, tx_d),
            "dispatch H3 :scheme=https with https DPoP",
        );
        sub.assert_eq(
            http3::handle_stream_data(cli_d, d4, true, tx_d[..], true),
            rfc::H3_ERR_NO_ERROR,
            "decode resp 4",
        );
        let c4, ok_c4 = http3::find_stream_idx(cli_d, d4);
        sub.assert_true(
            ok_c4 && cli_d.streams[c4].status_code == rfc::STATUS_OK,
            "H3 :scheme=https matches https DPoP (200)",
        );

        rx_d.clear();
        tx_d.clear();
        let d8, ok_d8 = http3::open_request_stream(cli_d);
        sub.assert_true(ok_d8, "open dpop stream 8");
        var hdr_bad = http::HeaderMap { .. };
        sub.assert_true(http::append_header(hdr_bad, "dpop", dpop_bad[..]), "attach mismatch dpop");
        sub.assert_true(
            http3::send_request_headers(cli_d, d8, "GET", "http", "ok.example", "/dpop", hdr_bad, true, rx_d),
            "encode dpop mismatch H3 wire",
        );
        sub.assert_true(
            server::handle_h3_server_datagram(srv, srv_d, d8, "127.0.0.1", rx_d[..], now_ns, tx_d),
            "dispatch H3 :scheme=http with https DPoP",
        );
        sub.assert_eq(
            http3::handle_stream_data(cli_d, d8, true, tx_d[..], true),
            rfc::H3_ERR_NO_ERROR,
            "decode resp 8",
        );
        let c8, ok_c8 = http3::find_stream_idx(cli_d, d8);
        sub.assert_true(
            ok_c8 && cli_d.streams[c8].status_code == rfc::STATUS_UNAUTHORIZED,
            "H3 :scheme=http rejects https DPoP (401)",
        );
    };
}

fn test_proxy_edge_opt_and_h3_rollback(t: lit::T&) {
    t.run("Proxy edge single-pass filter, direct wire equivalence, and RFC 9110/9112 invariants") { sub =>
        var in_h = http::HeaderMap { .. };
        sub.assert_true(http::append_header(in_h, "Host", "public.example.com"), "Host");
        sub.assert_true(http::append_header(in_h, "Authorization", "Bearer tok-secret"), "Auth");
        sub.assert_true(
            http::append_header(in_h, "Connection", "keep-alive, X-Hop-Debug, Authorization, X-Hop-Two"),
            "Connection",
        );
        sub.assert_true(http::append_header(in_h, "X-Hop-Debug", "strip-1"), "X-Hop-Debug");
        sub.assert_true(http::append_header(in_h, "X-Hop-Two", "strip-2"), "X-Hop-Two");
        sub.assert_true(http::append_header(in_h, "X-Request-Id", "req-42"), "X-Request-Id");
        sub.assert_true(http::append_header(in_h, "X-Forwarded-For", "203.0.113.10"), "XFF");
        sub.assert_true(
            http::append_header(
                in_h,
                "X_Forwarded_Custom_Very_Long_Header_Name_Exceeding_Sixty_Four_Bytes_Total",
                "spoof",
            ),
            "long underscore X_Forwarded_*",
        );
        sub.assert_true(http::append_header(in_h, "Via", "1.1 edge-01"), "Via");
        sub.assert_true(http::append_header(in_h, "TE", "trailers"), "TE trailers");

        var cfg = proxy::Config { .. };
        var out_h = http::HeaderMap { .. };
        sub.assert_true(
            proxy::filter_and_forward_headers(
                in_h, out_h, "198.51.100.7", "https", "backend.internal:8080", cfg, "GET",
            ),
            "filter_and_forward_headers succeeds",
        );
        var wire_a: u8[..2048] = [];
        sub.assert_true(
            proxy::serialize_upstream_request("GET", "/v1/items?p=1", out_h, "", wire_a),
            "serialize_upstream_request succeeds",
        );

        var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
        sub.assert_true(proxy::add_upstream_target(rp.cluster, "backend.internal", 8080, 1), "add target");
        var wire_b: u8[..2048] = [];
        let tidx, st_b = proxy::prepare_proxy_request_with_status_at(
            rp, "GET", "/v1/items?p=1", in_h, "198.51.100.7", "https", "", "", wire_b, 1000000000,
        );
        sub.assert_true(tidx == 0 && st_b == proxy::ProxyPrepareStatus.Ok, "direct wire prepare ok");
        proxy::release_upstream_connection(rp.cluster, tidx);
        sub.assert_eq(wire_a[..], wire_b[..], "filter+serialize matches direct wire byte-for-byte");
        sub.assert_true(goose_core::contains(wire_b[..], "Authorization: Bearer tok-secret\r\n"), "protected E2E kept");
        sub.assert_true(goose_core::contains(wire_b[..], "TE: trailers\r\n"), "TE trailers kept");
        sub.assert_true(goose_core::contains(wire_b[..], "Via: 1.1 edge-01, 1.1 wing\r\n"), "Via chained");
        sub.assert_true(goose_core::contains(wire_b[..], "X-Forwarded-For: 198.51.100.7\r\n"), "untrusted XFF replaced");
        sub.assert_false(goose_core::contains(wire_b[..], "X-Hop-Debug"), "nominated custom hop-by-hop stripped");
        sub.assert_false(goose_core::contains(wire_b[..], "X-Hop-Two"), "second nominated hop-by-hop stripped");
        sub.assert_false(goose_core::contains(wire_b[..], "X_Forwarded_Custom"), ">64B underscore X_Forwarded stripped");

        // Trusted proxy CIDR chains X-Forwarded-For directly in stack fast path.
        var trust_cfg = proxy::Config { trust_incoming_xff: true, .. };
        var cidr_buf: u8[..64] = [];
        sub.assert_true(cidr_buf.try_set("198.51.100.0/24") && trust_cfg.trusted_proxy_cidrs.try_push(cidr_buf), "cidr");
        sub.assert_true(
            proxy::filter_and_forward_headers(
                in_h, out_h, "198.51.100.7", "https", "backend.internal:8080", trust_cfg, "GET",
            ),
            "trusted XFF filter ok",
        );
        sub.assert_eq(http::get_header(out_h, "X-Forwarded-For"), "203.0.113.10, 198.51.100.7", "trusted XFF chained");

        // Forbidden Connection options rejected.
        var bad_conn = http::HeaderMap { .. };
        sub.assert_true(http::append_header(bad_conn, "Host", "a.test"), "Host");
        sub.assert_true(http::append_header(bad_conn, "Connection", "max-forwards"), "forbidden Connection");
        sub.assert_false(
            proxy::filter_and_forward_headers(bad_conn, out_h, "10.0.0.1", "http", "up:80", cfg, "GET"),
            "Connection: max-forwards rejected",
        );

        // Via loop returns 508 in direct wire; Max-Forwards: 0 returns local halt; Max-Forwards: 3 decrements to 2.
        var loop_h = http::HeaderMap { .. };
        sub.assert_true(http::append_header(loop_h, "Host", "a.test"), "Host");
        sub.assert_true(http::append_header(loop_h, "Via", "1.1 edge, 1.1 wing"), "loop Via");
        let _, st_loop = proxy::prepare_proxy_request_with_status_at(
            rp, "GET", "/", loop_h, "10.0.0.1", "http", "", "", wire_b, 1000000000,
        );
        sub.assert_true(st_loop == proxy::ProxyPrepareStatus.LoopDetected508, "Via loop -> 508");

        var mf0_h = http::HeaderMap { .. };
        sub.assert_true(http::append_header(mf0_h, "Host", "a.test"), "Host");
        sub.assert_true(http::append_header(mf0_h, "Max-Forwards", "0"), "MF 0");
        let _, st_mf0 = proxy::prepare_proxy_request_with_status_at(
            rp, "TRACE", "/", mf0_h, "10.0.0.1", "http", "", "", wire_b, 1000000000,
        );
        sub.assert_true(st_mf0 == proxy::ProxyPrepareStatus.MaxForwardsZeroLocal, "Max-Forwards: 0 local halt");

        var mf3_h = http::HeaderMap { .. };
        sub.assert_true(http::append_header(mf3_h, "Host", "a.test"), "Host");
        sub.assert_true(http::append_header(mf3_h, "Max-Forwards", "3"), "MF 3");
        let t_mf, st_mf3 = proxy::prepare_proxy_request_with_status_at(
            rp, "OPTIONS", "/", mf3_h, "10.0.0.1", "http", "", "", wire_b, 1000000000,
        );
        sub.assert_true(t_mf == 0 && st_mf3 == proxy::ProxyPrepareStatus.Ok, "Max-Forwards: 3 ok");
        proxy::release_upstream_connection(rp.cluster, t_mf);
        sub.assert_true(goose_core::contains(wire_b[..], "Max-Forwards: 2\r\n"), "Max-Forwards decremented to 2");

        // Valid WebSocket upgrade under AllowWebSocket forwards Upgrade + Sec-WebSocket-*.
        var ws_h = http::HeaderMap { .. };
        sub.assert_true(http::append_header(ws_h, "Host", "ws.test"), "Host");
        sub.assert_true(http::append_header(ws_h, "Connection", "Upgrade"), "Conn Upgrade");
        sub.assert_true(http::append_header(ws_h, "Upgrade", "websocket"), "Upgrade ws");
        sub.assert_true(http::append_header(ws_h, "Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="), "WS key");
        sub.assert_true(http::append_header(ws_h, "Sec-WebSocket-Version", "13"), "WS ver");
        var ws_cfg = proxy::Config { upgrade_policy: proxy::UpgradePolicy.AllowWebSocket, .. };
        sub.assert_true(
            proxy::filter_and_forward_headers(ws_h, out_h, "10.0.0.1", "https", "ws-up:8080", ws_cfg, "GET"),
            "valid WS upgrade allowed",
        );
        sub.assert_eq(http::get_header(out_h, "Upgrade"), "websocket", "Upgrade forwarded");
        sub.assert_eq(http::get_header(out_h, "Sec-WebSocket-Version"), "13", "WS version forwarded");

        // Full-mode POST with incoming Transfer-Encoding: chunked stripped by strip_hop_by_hop emits Content-Length.
        var te_h = http::HeaderMap { .. };
        sub.assert_true(http::append_header(te_h, "Host", "a.test"), "Host");
        sub.assert_true(http::append_header(te_h, "Transfer-Encoding", "chunked"), "TE chunked");
        let t_te, st_te = proxy::prepare_proxy_request_with_status_at(
            rp, "POST", "/upload", te_h, "10.0.0.1", "https", "", "hello", wire_b, 1000000000,
        );
        sub.assert_true(t_te == 0 && st_te == proxy::ProxyPrepareStatus.Ok, "stripped TE + buffered body succeeds");
        proxy::release_upstream_connection(rp.cluster, t_te);
        sub.assert_true(goose_core::contains(wire_b[..], "Content-Length: 5\r\n"), "emits Content-Length after TE strip");
        sub.assert_false(goose_core::contains(wire_b[..], "Transfer-Encoding"), "stripped TE not forwarded");

        // Empty via_pseudonym trims trailing OWS on existing Via header.
        var rp_nops = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
        rp_nops.config.via_pseudonym.clear();
        sub.assert_true(proxy::add_upstream_target(rp_nops.cluster, "backend.internal", 8080, 1), "add target");
        var via_ows_h = http::HeaderMap { .. };
        sub.assert_true(http::append_header(via_ows_h, "Host", "a.test"), "Host");
        sub.assert_true(http::append_header(via_ows_h, "Via", "  1.1 edge-ows  \t "), "Via with OWS");
        let t_v, st_v = proxy::prepare_proxy_request_with_status_at(
            rp_nops, "GET", "/", via_ows_h, "10.0.0.1", "https", "", "", wire_b, 1000000000,
        );
        sub.assert_true(t_v == 0 && st_v == proxy::ProxyPrepareStatus.Ok, "empty pseudonym Via ok");
        proxy::release_upstream_connection(rp_nops.cluster, t_v);
        sub.assert_true(goose_core::contains(wire_b[..], "Via: 1.1 edge-ows\r\n"), "Via OWS trimmed when pseudonym empty");
    };

    t.run("UpstreamPool O(1) hash lookup, WorkerLocal/SharedLocked modes, and RDHUP eviction") { sub =>
        var pool = net::UpstreamPool { .. };
        for i in 64 {
            var ep = net::OriginEndpoint { port: 8080, .. };
            sub.assert_true(ep.host.try_append("up-"), "prefix");
            (i as u64).format_u64_dec(ep.host);
            sub.assert_true(ep.host.try_append(".internal"), "suffix");
            sub.assert_true(net::register_upstream_conn(pool, 2000 + i, ep, 0xAA, 0xBB), "register 64 slots");
        }
        var extra_ep = net::OriginEndpoint { port: 8080, .. };
        sub.assert_true(extra_ep.host.try_set("up-64.internal"), "extra host");
        sub.assert_false(net::register_upstream_conn(pool, 2064, extra_ep, 0xAA, 0xBB), "full pool rejects 65th");

        var ep31 = net::OriginEndpoint { port: 8080, .. };
        sub.assert_true(ep31.host.try_set("UP-31.INTERNAL"), "uppercase host");
        sub.assert_false(net::register_upstream_conn(pool, 2031, ep31, 0xAA, 0xBB), "duplicate active fd rejected");

        let fd31, hit31 = net::acquire_upstream_conn(pool, ep31, 0xAA, 0xBB);
        sub.assert_true(hit31 && fd31 == 2031, "case-insensitive O(1) hash hit");
        let _, hit31_again = net::acquire_upstream_conn(pool, ep31, 0xAA, 0xBB);
        sub.assert_false(hit31_again, "in-use slot not double-acquired");

        // RDHUP while in_use defers eviction until release.
        sub.assert_true(net::notify_upstream_epoll_events(pool, 2031, net::EPOLLRDHUP), "notify in_use RDHUP");
        sub.assert_false(net::release_upstream_conn(pool, 2031, 0), "release evicts RDHUP-marked conn");
        sub.assert_true(net::register_upstream_conn(pool, 3000, extra_ep, 0xAA, 0xBB), "evicted slot reused");
        let fd_extra, hit_extra = net::acquire_upstream_conn(pool, extra_ep, 0xAA, 0xBB);
        sub.assert_true(hit_extra && fd_extra == 3000, "reused slot acquires via hash");
        sub.assert_true(net::release_upstream_conn(pool, 3000, 0), "clean release");

        // RDHUP while idle evicts immediately.
        sub.assert_true(net::notify_upstream_epoll_events(pool, 3000, net::EPOLLRDHUP), "notify idle RDHUP");
        let _, hit_after_rdhup = net::acquire_upstream_conn(pool, extra_ep, 0xAA, 0xBB);
        sub.assert_false(hit_after_rdhup, "idle RDHUP evicts immediately");

        // SharedLocked mode and drain recovery work identically.
        var shared_pool = net::UpstreamPool { lock_mode: net::UpstreamPoolLockMode.SharedLocked, .. };
        sub.assert_true(net::register_upstream_conn(shared_pool, 4001, extra_ep, 1, 2), "shared register");
        let sfd, shit = net::acquire_upstream_conn(shared_pool, extra_ep, 1, 2);
        sub.assert_true(shit && sfd == 4001, "shared acquire");
        sub.assert_true(net::release_upstream_conn(shared_pool, 4001, 0), "shared release");
        proxy_internal::drain_warm_upstream_pool(shared_pool);
        sub.assert_true(net::register_upstream_conn(shared_pool, 4002, extra_ep, 1, 2), "post-drain register");
        let sfd2, shit2 = net::acquire_upstream_conn(shared_pool, extra_ep, 1, 2);
        sub.assert_true(shit2 && sfd2 == 4002, "post-drain acquire");
    };

    t.run("H3 open_webtransport_bidi_stream transactional rollback on header/stream failure") { sub =>
        let cfg = rfc::H3Settings { enable_webtransport: 1, .. };
        var conn = http3::new_client_connection(cfg);
        defer http3::close_connection(conn);
        conn.peer_settings.enable_webtransport = 1;

        // 1. Header buffer overflow fails BEFORE mutating conn.streams or next_bidi_stream_id.
        var tiny_hdr: u8[..1] = [];
        let streams_before = conn.streams.len;
        let next_before = conn.next_bidi_stream_id;
        let sid_tiny, ok_tiny = http3::open_webtransport_bidi_stream(conn, 4, tiny_hdr);
        sub.assert_false(ok_tiny, "tiny out_hdr fails open_webtransport_bidi_stream");
        sub.assert_eq(sid_tiny, 0, "failed sid is 0");
        sub.assert_eq(conn.streams.len, streams_before, "conn.streams untouched on header overflow");
        sub.assert_eq(conn.next_bidi_stream_id, next_before, "next_bidi_stream_id untouched on header overflow");
        sub.assert_eq(tiny_hdr.len, 0, "tiny_hdr rolled back to empty");

        // 2. GOAWAY causes open_request_stream failure AFTER header encode -> out_hdr rolled back (Rule 18).
        conn.goaway_received = true;
        var pre_hdr: u8[..32] = [];
        sub.assert_true(pre_hdr.try_set("PRE"), "seed out_hdr");
        let _, ok_goaway = http3::open_webtransport_bidi_stream(conn, 4, pre_hdr);
        sub.assert_false(ok_goaway, "GOAWAY fails open_webtransport_bidi_stream");
        sub.assert_eq(pre_hdr[..], "PRE", "out_hdr rolled back to saved_out_len");
        sub.assert_eq(conn.streams.len, streams_before, "no stream leaked on GOAWAY");

        // 3. Valid open succeeds and tags stream as WebTransport.
        conn.goaway_received = false;
        var ok_hdr: u8[..32] = [];
        let sid_ok, ok_open = http3::open_webtransport_bidi_stream(conn, 4, ok_hdr);
        sub.assert_true(ok_open && ok_hdr.len >= 2, "valid WT bidi open succeeds");
        let s_idx, found = http3::find_stream_idx(conn, sid_ok);
        sub.assert_true(
            found && conn.streams[s_idx].is_webtransport && conn.streams[s_idx].wt_session_id == 4,
            "stream tagged as WebTransport for session 4",
        );
    };
}

fn test_v08_proto_proxy_regressions(t: lit::T&) {
    // v0.8 Item 3: grpc idle stream returns IdleTimeout when deadline==0 and keepalive PING.
    let lfd = net::tcp_listen("127.0.0.1", 0, 4);
    t.assert_gt(lfd, 0, "listen idle tcp");
    defer net::tcp_close(lfd);
    let port = net::tcp_getsockname_port(lfd);
    let cfd = net::tcp_connect("127.0.0.1", port, 1000);
    t.assert_gt(cfd, 0, "connect idle tcp");
    defer net::tcp_close(cfd);
    let sfd = net::tcp_accept(lfd, 1000);
    t.assert_gt(sfd, 0, "accept idle tcp");
    defer net::tcp_close(sfd);

    var st = grpc::new_client_stream(1);
    var pconn = net::PooledConnection {
        transport: net::Transport.Tcp { fd: cfd },
        protocol:  net::NegotiatedProtocol.Http2,
        ..
    };
    var enc_dt = http2::new_dynamic_table(4096);
    var dec_dt = http2::new_dynamic_table(4096);
    let step0 = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, st, 25);
    t.assert_true(
        step0 == grpc::ClientReadStepStatus.IdleTimeout && st.status == grpc::StatusCode.Ok,
        "deadline_mono_ns==0 returns IdleTimeout without setting Unavailable",
    );

    // Keepalive PING sent on idle and cleared on PING ACK; missing ACK trips Unavailable.
    var ka_st = grpc::new_client_stream(1, grpc::ClientStreamOptions {
        keepalive: grpc::ClientKeepaliveConfig { ping_interval_ms: 15, ping_timeout_ms: 400 },
        ..
    });
    sleep_ms(20);
    let step_ping = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, ka_st, 20);
    t.assert_true(step_ping == grpc::ClientReadStepStatus.IdleTimeout, "idle step after PING");
    t.assert_true(ka_st.ping_in_flight, "keepalive sent PING frame");

    var srv_rx: u8[32] = [0; 32];
    let n_rx = net::tcp_recv_slice(sfd, srv_rx[..], 500);
    t.assert_eq(n_rx, 17, "server received 17-byte PING frame");
    t.assert_eq(srv_rx[3], rfc::H2_FRAME_PING, "frame type is PING");
    var ack_wire:    u8[..32] = [];
    var ping_opaque: u8[8]    = [0; 8];
    for i in 8 { ping_opaque[i] = srv_rx[9 + i]; }
    t.assert_true(wire::encode_ping_frame(ping_opaque, true, ack_wire));
    t.assert_eq(net::tcp_send(sfd, ack_wire[..]), 17, "send PING ACK");

    let step_ack = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, ka_st, 200);
    t.assert_true(step_ack == grpc::ClientReadStepStatus.Ok, "PING ACK processed");
    t.assert_false(ka_st.ping_in_flight, "PING ACK cleared ping_in_flight");

    ka_st.keepalive.ping_timeout_ms = 25;
    ka_st.ping_in_flight = true;
    ka_st.ping_sent_mono_ns = goose_core::sub_sat_u64(core::as_nanos(core::monotonic_now()), 50000000);
    ka_st.ping_deadline_mono_ns = 0;
    let step_tmo = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, ka_st, 20);
    t.assert_true(
        step_tmo == grpc::ClientReadStepStatus.Error && ka_st.status == grpc::StatusCode.Unavailable,
        "expired keepalive PING timeout fails with Unavailable",
    );

    // Non-matching PING ACK after PING expiry still enforces expiry instead of looping forever.
    var bad_ack_st = grpc::new_client_stream(1, grpc::ClientStreamOptions {
        keepalive: grpc::ClientKeepaliveConfig { ping_interval_ms: 15, ping_timeout_ms: 25 },
        ..
    });
    bad_ack_st.ping_in_flight = true;
    bad_ack_st.ping_opaque = [1, 2, 3, 4, 5, 6, 7, 8];
    bad_ack_st.ping_deadline_mono_ns = goose_core::sub_sat_u64(core::as_nanos(core::monotonic_now()), 1000000);
    var wrong_ack: u8[..32] = [];
    let wrong_op: u8[8] = [9; 8];
    t.assert_true(wire::encode_ping_frame(wrong_op, true, wrong_ack));
    t.assert_eq(net::tcp_send(sfd, wrong_ack[..]), 17, "send non-matching PING ACK");
    let step_wrong = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, bad_ack_st, 200);
    t.assert_true(
        step_wrong == grpc::ClientReadStepStatus.Error && bad_ack_st.status == grpc::StatusCode.Unavailable,
        "non-matching PING ACK after expiry returns Unavailable",
    );

    // Shared connection PING uses sender's stored deadline, not a shorter reader timeout.
    var ka_sender = grpc::new_client_stream(3, grpc::ClientStreamOptions {
        keepalive: grpc::ClientKeepaliveConfig { ping_interval_ms: 10, ping_timeout_ms: 5000 },
        ..
    });
    ka_sender.hpack_idx = 0;
    grpc::reset_cli_mux_hpack_headers(0);
    sleep_ms(15);
    let step_s = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, ka_sender, 15);
    t.assert_true(step_s == grpc::ClientReadStepStatus.IdleTimeout && ka_sender.ping_in_flight);
    var ka_reader = grpc::new_client_stream(5, grpc::ClientStreamOptions {
        keepalive: grpc::ClientKeepaliveConfig { ping_interval_ms: 10, ping_timeout_ms: 5 },
        ..
    });
    ka_reader.hpack_idx = 0;
    sleep_ms(10);
    let step_r = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, ka_reader, 15);
    t.assert_true(
        step_r == grpc::ClientReadStepStatus.IdleTimeout && ka_reader.status == grpc::StatusCode.Ok,
        "reader with shorter timeout honors sender's shared PING deadline",
    );
    let _ = net::tcp_recv_slice(sfd, srv_rx[..], 500);
    grpc::reset_cli_mux_hpack_headers(0);

    // Initial HEADERS(200) -> idle -> coalesced DATA(lpm "ok") + trailing HEADERS(END_STREAM, grpc-status: 0).
    var tr_st = grpc::new_client_stream(1);
    var srv_enc = http2::new_dynamic_table(4096);
    var hdr_blk: u8[..256] = [];
    t.assert_true(http2::encode_hpack_field(srv_enc, hdr_blk, ":status", "200", http2::HpackIndexing.None, false));
    t.assert_true(
        http2::encode_hpack_field(srv_enc, hdr_blk, "content-type", "application/grpc", http2::HpackIndexing.None, false),
    );
    var f_init: u8[..512] = [];
    let h_init = wire::WireFrameHeader {
        length: hdr_blk.len as u32, frame_type: rfc::H2_FRAME_HEADERS,
        flags:  rfc::H2_FLAG_END_HEADERS, stream_id: 1,
    };
    t.assert_true(wire::encode_frame_header(h_init, f_init) && f_init.try_append(hdr_blk[..]));
    t.assert_eq(net::tcp_send(sfd, f_init[..]), f_init.len as i32, "send initial 200 HEADERS");
    for _ in 16 {
        if tr_st.got_headers { break; }
        let step_h = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, tr_st, 200);
        t.assert_true(step_h != grpc::ClientReadStepStatus.Error, "initial HEADERS read step succeeds");
    }
    t.assert_true(tr_st.got_headers && !tr_st.recv_closed);

    var f_dt: u8[..512] = [];
    let lpm_ok: u8[7] = [0, 0, 0, 0, 2, 'o', 'k'];
    t.assert_true(wire::encode_data_frame(1, lpm_ok[..], false, f_dt));
    var tr_blk: u8[..128] = [];
    t.assert_true(http2::encode_hpack_field(srv_enc, tr_blk, "grpc-status", "0", http2::HpackIndexing.None, false));
    let h_tr = wire::WireFrameHeader {
        length: tr_blk.len as u32, frame_type: rfc::H2_FRAME_HEADERS,
        flags:  rfc::H2_FLAG_END_STREAM | rfc::H2_FLAG_END_HEADERS, stream_id: 1,
    };
    t.assert_true(wire::encode_frame_header(h_tr, f_dt) && f_dt.try_append(tr_blk[..]));
    t.assert_eq(net::tcp_send(sfd, f_dt[..]), f_dt.len as i32, "send coalesced DATA + trailing HEADERS");

    for _ in 16 {
        if tr_st.recv_closed { break; }
        let step_dt = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, tr_st, 200);
        t.assert_true(step_dt != grpc::ClientReadStepStatus.Error, "DATA + trailing HEADERS read step succeeds");
    }
    t.assert_true(
        tr_st.recv_closed && tr_st.status == grpc::StatusCode.Ok,
        "trailing HEADERS without :status decoded cleanly with StatusCode.Ok",
    );
    var got_msg: u8[..64] = [];
    var got_comp = false;
    t.assert_true(
        grpc::read_stream_message(tr_st, got_msg, got_comp) && got_msg[..] == "ok",
        "buffered DATA message readable after trailing HEADERS END_STREAM",
    );

    // v0.8 Item 4: HPACK ENHANCE_YOUR_CALM mid-block returns COMPRESSION_ERROR and rolls back.
    var enc_dt4 = http2::new_dynamic_table(4096);
    var dec_st, ok_i = wire::init_hpack_state(4096, 128);
    t.assert_true(ok_i);

    var blk1: u8[>..] = [];
    t.assert_true(http2::encode_hpack_field(enc_dt4, blk1, ":status", "200", http2::HpackIndexing.Incremental, false));
    t.assert_true(http2::encode_hpack_field(enc_dt4, blk1, "x-before", "wrong-val", http2::HpackIndexing.Incremental, false));
    var huge: u8[150] = ['z'; 150];
    t.assert_true(http2::encode_hpack_field(enc_dt4, blk1, "x-huge", huge[..], http2::HpackIndexing.None, false));
    t.assert_true(http2::encode_hpack_field(enc_dt4, blk1, "x-after", "ok-val", http2::HpackIndexing.Incremental, false));

    var p1 = wire::WireH2PseudoHeaders { .. };
    var h1 = http::HeaderMap { .. };
    let err1 = wire::hpack_decode_block(dec_st, blk1[..], p1, h1, true);
    t.assert_eq(err1, rfc::H2_ERR_COMPRESSION_ERROR, "mid-block calm abort returns COMPRESSION_ERROR");
    t.assert_eq(dec_st.table.count, 0, "dynamic table rolled back on COMPRESSION_ERROR");

    // v0.8 Item 15: H2UpstreamSession emits initial WINDOW_UPDATE(0) when initial_window_size > 64 KiB.
    var sess = proxy::h2_upstream_open(proxy::H2UpstreamConfig {
        transport:           proxy::H2UpstreamTransport.H2c,
        initial_window_size: 1048576,
        ..
    });
    defer proxy::h2_upstream_close(sess);
    var tx: u8[>..] = [];
    let _ = proxy::h2_upstream_drain_wire(sess, tx);
    t.assert_true(tx.len >= 24 + 9 + 30 + 13, "preface includes SETTINGS + WINDOW_UPDATE(0)");

    var r = wire::new_wire_h2_frame_reader(tx[24..]);
    let sf_h, _, ok_sf = wire::next_frame(r);
    t.assert_true(ok_sf && sf_h.frame_type == rfc::H2_FRAME_SETTINGS && sf_h.stream_id == 0);
    let wu_h, wu_p, ok_wu = wire::next_frame(r);
    t.assert_true(ok_wu && wu_h.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && wu_h.stream_id == 0);
    t.assert_eq(wu_p.len, 4);
    let inc = goose_core::read_be_u32(wu_p, 0) & 0x7FFFFFFF;
    t.assert_eq(inc, 1048576 - rfc::H2_DEFAULT_WINDOW_SIZE, "initial conn WINDOW_UPDATE delta");

    // v0.8 Item 17: zero-copy parse_header_spans, parse_authority_host_port_slice, parse_socks5_userpass_slices.
    let raw = "Host: target.example.com:443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\nX-Empty:\r\nProxy-Connection: Keep-Alive\r\n\r\n";
    var spans: http::HeaderSpan[8] = [http::HeaderSpan { .. }; 8];
    var cnt:   i64                 = 0;
    let err = http::parse_header_spans(raw, spans[..], cnt);
    t.assert_eq(err, http::HeaderParseError.None, "parse_header_spans succeeds");
    t.assert_eq(cnt, 4, "parsed 4 spans");
    t.assert_eq(http::name_slice(spans[0], raw), "Host");
    t.assert_eq(http::val_slice(spans[0], raw), "target.example.com:443");
    t.assert_eq(http::name_slice(spans[1], raw), "Proxy-Authorization");
    t.assert_eq(http::val_slice(spans[1], raw), "Basic dXNlcjpwYXNz");
    t.assert_eq(http::name_slice(spans[2], raw), "X-Empty");
    t.assert_eq(http::val_slice(spans[2], raw), "");

    t.assert_eq(http::parse_header_spans("", spans[..], cnt), http::HeaderParseError.EmptyInput);
    t.assert_eq(cnt, 0);
    t.assert_eq(http::parse_header_spans(" Host: a\r\n", spans[..], cnt), http::HeaderParseError.LeadingWhitespaceOnFirstHeader);
    t.assert_eq(http::parse_header_spans("Host: a\r\n cont\r\n", spans[..], cnt), http::HeaderParseError.ObsFoldForbidden);
    t.assert_eq(cnt, 0, "error resets out_count");
    t.assert_eq(http::parse_header_spans("Host: a\x00b\r\n", spans[..], cnt), http::HeaderParseError.EmbeddedNull);
    t.assert_eq(http::parse_header_spans("Host: a\n", spans[..], cnt), http::HeaderParseError.InvalidHeaderValue);
    var tiny: http::HeaderSpan[1] = [http::HeaderSpan { .. }; 1];
    t.assert_eq(http::parse_header_spans("A: 1\r\nB: 2\r\n", tiny[..], cnt), http::HeaderParseError.CapacityExceeded);
    t.assert_eq(cnt, 0);

    let ah1, ap1, ok1 = net::parse_authority_host_port_slice("example.com:8443", 443, net::PortRequirement.Required);
    t.assert_true(ok1 && ah1 == "example.com" && ap1 == 8443);
    let ah2, ap2, ok2 = net::parse_authority_host_port_slice("[2001:db8::1]:9443", 443, net::PortRequirement.Required);
    t.assert_true(ok2 && ah2 == "2001:db8::1" && ap2 == 9443);
    let ah3, ap3, ok3 = net::parse_authority_host_port_slice("[2001:db8::1]", 443, net::PortRequirement.Optional);
    t.assert_true(ok3 && ah3 == "2001:db8::1" && ap3 == 443);
    let _, _, bad_req = net::parse_authority_host_port_slice("example.com", 443, net::PortRequirement.Required);
    t.assert_false(bad_req);

    let up_wire: u8[11] = [0x01, 0x04, 'u', 's', 'e', 'r', 0x04, 'p', 'a', 's', 's'];
    let u, pw, used, st_u = net::parse_socks5_userpass_slices(up_wire[..]);
    t.assert_true(st_u == net::SocksParseStatus.Ok && used == 11 && u == "user" && pw == "pass");
    let _, _, used_t, st_t = net::parse_socks5_userpass_slices(up_wire[..8]);
    t.assert_true(st_t == net::SocksParseStatus.NeedMore && used_t == 0);
    let bad_up: u8[4] = [0x05, 0x01, 'a', 0x01];
    let _, _, _, st_b = net::parse_socks5_userpass_slices(bad_up[..]);
    t.assert_eq(st_b, net::SocksParseStatus.Invalid);

    // v0.8 Item 22: streaming parse_proxy_v2_ip distinguishes Ok, NeedMore, Invalid.
    let full4: u8[28] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
        0x21, 0x11, 0x00, 0x0C,
        198, 51, 100, 7, 198, 51, 100, 1, 0x9C, 0x40, 0x01, 0xBB,
    ];
    var ip_out = net::ProxyHeaderIp { .. };
    var p_used: i64 = 0;
    t.assert_eq(net::parse_proxy_v2_ip(full4[..], ip_out, p_used), net::ProxyProtoStatus.Ok);
    t.assert_eq(p_used, 28);
    t.assert_true(!ip_out.is_local && ip_out.src_port == 40000 && ip_out.dst_port == 443);
    t.assert_true(ip_out.src_ip.family == url::IpFamily.V4 && ip_out.src_ip.bytes[0] == 198 && ip_out.src_ip.bytes[3] == 7);

    t.assert_eq(net::parse_proxy_v2_ip(full4[..0], ip_out, p_used), net::ProxyProtoStatus.NeedMore);
    t.assert_eq(p_used, 0);
    t.assert_eq(net::parse_proxy_v2_ip(full4[..8], ip_out, p_used), net::ProxyProtoStatus.NeedMore);
    t.assert_eq(p_used, 0);
    t.assert_eq(net::parse_proxy_v2_ip(full4[..20], ip_out, p_used), net::ProxyProtoStatus.NeedMore);
    t.assert_eq(p_used, 0);
    t.assert_eq(net::parse_proxy_v2_ip("GET / HTTP/1.1\r\nHost: x\r\n\r\n", ip_out, p_used), net::ProxyProtoStatus.Invalid);
    t.assert_eq(p_used, 0);

    // LOCAL command succeeds with is_local = true and zeroed endpoints, including LOCAL/Inet4
    // with empty payload and LOCAL/UNSPEC with opaque non-TLV payload.
    let local_hdr: u8[16] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
        0x20, 0x00, 0x00, 0x00,
    ];
    t.assert_eq(net::parse_proxy_v2_ip(local_hdr[..], ip_out, p_used), net::ProxyProtoStatus.Ok);
    t.assert_true(ip_out.is_local && p_used == 16);

    let local_v4_empty: u8[16] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
        0x20, 0x11, 0x00, 0x00,
    ];
    t.assert_eq(net::parse_proxy_v2_ip(local_v4_empty[..], ip_out, p_used), net::ProxyProtoStatus.Ok);
    t.assert_true(ip_out.is_local && p_used == 16);

    let local_opaque: u8[17] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
        0x20, 0x00, 0x00, 0x01, 0xFF,
    ];
    t.assert_eq(net::parse_proxy_v2_ip(local_opaque[..16], ip_out, p_used), net::ProxyProtoStatus.NeedMore);
    t.assert_eq(net::parse_proxy_v2_ip(local_opaque[..], ip_out, p_used), net::ProxyProtoStatus.Ok);
    t.assert_true(ip_out.is_local && p_used == 17);

    // IPv4 + valid CRC32c TLV passes; flipped CRC byte fails as Invalid.
    var crc_wire: u8[..64] = [];
    t.assert_true(crc_wire.try_append(full4[..]));
    t.assert_true(net::append_proxy_v2_crc32c(crc_wire));
    t.assert_eq(net::parse_proxy_v2_ip(crc_wire[..], ip_out, p_used), net::ProxyProtoStatus.Ok);
    t.assert_eq(p_used, crc_wire.len);
    crc_wire[crc_wire.len - 1] ^= 0xFF;
    t.assert_eq(net::parse_proxy_v2_ip(crc_wire[..], ip_out, p_used), net::ProxyProtoStatus.Invalid);

    // v0.8 Item 18: wire::parse_http1_request_line (without server.*) + transitional server:: parity.
    var r_wire = http::Request { .. };
    t.assert_true(wire::parse_http1_request_line("GET /v1/items?a=1 HTTP/1.1", r_wire), "origin-form HTTP/1.1");
    t.assert_true(r_wire.method[..] == "GET" && r_wire.url[..] == "/v1/items?a=1" && !r_wire.is_http10);
    t.assert_true(wire::parse_http1_request_line("CONNECT [2001:db8::1]:443 HTTP/1.1", r_wire), "CONNECT IPv6");
    t.assert_true(r_wire.method[..] == "CONNECT" && r_wire.url[..] == "[2001:db8::1]:443");
    t.assert_true(wire::parse_http1_request_line("OPTIONS * HTTP/1.0", r_wire), "OPTIONS * HTTP/1.0");
    t.assert_true(r_wire.is_http10 && r_wire.url[..] == "*");
    t.assert_false(wire::parse_http1_request_line("GET http://example.com/p HTTP/1.1", r_wire), "origin-only rejects absolute");
    t.assert_true(
        wire::parse_http1_request_line(
            "GET http://example.com/p HTTP/1.1", r_wire, wire::RequestTargetMode.AllowAbsoluteForm,
        ),
        "AllowAbsoluteForm accepts absolute-form URI",
    );
    var r_bad = http::Request { .. };
    t.assert_false(wire::parse_http1_request_line("POST /bad#frag HTTP/1.1", r_bad), "fragment rejected");
    t.assert_false(wire::parse_http1_request_line("POST /bad HTTP/9.9", r_bad), "bad version rejected");
    t.assert_true(
        r_bad.method[..] == "GET" && r_bad.url.len == 0,
        "failed parse leaves default request untouched",
    );
    var tiny_req = TinyMethodReq { .. };
    t.assert_false(
        wire::parse_http1_request_line("POST /ok HTTP/1.1", tiny_req),
        "short method buffer rejects recognized 4-byte verb without mutating url",
    );
    t.assert_true(tiny_req.method.len == 0 && tiny_req.url.len == 0, "tiny request untouched on failure");
    t.assert_true(
        server::parse_http1_request_line(
            "GET http://example.com/p HTTP/1.1", r_bad, server::RequestTargetMode.AllowAbsoluteForm,
        ),
        "transitional server::parse_http1_request_line delegates cleanly",
    );
}

struct TinyMethodReq {
    method:    u8[..3]  = [],
    url:       u8[..64] = [],
    is_http10: bool     = false,
}

fn test_simd_ws_and_hdr_val(t: lit::T&) {
    let lens: i64[21] = [
        0, 1, 3, 4, 7, 8, 15, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 511, 512, 513, 4096,
    ];
    let hdr_lens: i64[5] = [2, 6, 8, 10, 14];
    let mask:     u8[4]  = [0x37, 0xFA, 0x21, 0x3D];
    var work:    u8[>..] = [];
    var ref_buf: u8[>..] = [];
    for sz in lens {
        work.resize(sz, 0);
        ref_buf.resize(sz, 0);
        for i in sz {
            let v = ((i * 73 + 41) & 0xFF) as u8;
            work[i] = v;
            ref_buf[i] = v ^ mask[i & 3];
        }
        realtime::apply_mask_in_place(work[..], mask);
        t.assert_true(work[..] == ref_buf[..], "apply_mask_in_place matches scalar ref");
        for hl in hdr_lens {
            work.resize(hl + sz, 0);
            for i in hl { work[i] = (0xA0 + i) as u8; }
            for i in sz { work[hl + i] = ((i * 29 + 17) & 0xFF) as u8; }
            ref_buf.resize(sz, 0);
            for i in sz { ref_buf[i] = work[hl + i] ^ mask[i & 3]; }
            let out = realtime::unmask_websocket_shifted(work[..], hl, sz, mask);
            t.assert_true(out == ref_buf[..], "unmask_websocket_shifted matches scalar ref");
        }
    }

    let valid_lens: i64[7] = [0, 1, 127, 128, 129, 160, 512];
    var hbuf: u8[>..] = [];
    for sz in valid_lens {
        hbuf.resize(sz, 'a');
        t.assert_true(http::is_valid_header_value(hbuf[..]), "valid header value passes SIMD/SWAR");
    }
    let test_pos: i64[7] = [0, 31, 32, 127, 128, 159, 160];
    hbuf.resize(192, 'a');
    for pos in test_pos {
        for b_i in 256 {
            let b = b_i as u8;
            hbuf[pos] = b;
            let expected = b == 0x09 || (b >= 0x20 && b != 0x7F);
            t.assert_eq(
                http::is_valid_header_value(hbuf[..]),
                expected,
                "is_valid_header_value matches RFC 9110 for all 256 bytes",
            );
        }
        hbuf[pos] = 'a';
    }
}

fn test_underscore_request_headers_policy(t: lit::T&) {
    var in_hdrs = http::HeaderMap { .. };
    var in_arena = http::OverflowArena { .. };
    t.assert_true(http::append_header(in_hdrs, "Host", "example.com"), "Host");
    t.assert_true(http::append_header(in_hdrs, "Transfer_Encoding", "chunked"), "Transfer_Encoding");
    t.assert_true(http::append_header(in_hdrs, "Content_Length", "5"), "Content_Length");
    t.assert_true(http::append_header(in_hdrs, "X_Custom_Bad", "1"), "X_Custom_Bad");
    t.assert_true(http::append_header(in_hdrs, "X-Good", "ok"), "X-Good");

    let cfg_default = proxy::Config { .. };
    let cfg_allow = proxy::Config { underscores_in_headers: true, .. };

    var out_fast = http::HeaderMap { .. };
    t.assert_true(
        proxy::filter_and_forward_headers(in_hdrs, out_fast, "198.51.100.1", "https", "up.local", cfg_default),
        "fast filter default",
    );
    t.assert_true(!http::has_header(out_fast, "Transfer_Encoding"), "fast drops Transfer_Encoding");
    t.assert_true(!http::has_header(out_fast, "Content_Length"), "fast drops Content_Length");
    t.assert_true(!http::has_header(out_fast, "X_Custom_Bad"), "fast drops X_Custom_Bad");
    t.assert_true(http::get_header(out_fast, "X-Good") == "ok", "fast keeps X-Good");

    var out_fast_allow = http::HeaderMap { .. };
    t.assert_true(
        proxy::filter_and_forward_headers(in_hdrs, out_fast_allow, "198.51.100.1", "https", "up.local", cfg_allow),
        "fast filter allow",
    );
    t.assert_true(http::has_header(out_fast_allow, "Transfer_Encoding"), "fast allow keeps Transfer_Encoding");
    t.assert_true(http::has_header(out_fast_allow, "Content_Length"), "fast allow keeps Content_Length");
    t.assert_true(http::has_header(out_fast_allow, "X_Custom_Bad"), "fast allow keeps X_Custom_Bad");

    var out_spill = http::HeaderMap { .. };
    var out_arena = http::OverflowArena { .. };
    t.assert_true(
        proxy::filter_and_forward_headers_spill(
            in_hdrs, in_arena, out_spill, out_arena, "198.51.100.1", "https", "up.local", cfg_default,
        ),
        "spill filter default",
    );
    t.assert_true(!http::has_header_spill(out_spill, out_arena, "Transfer_Encoding"), "spill drops Transfer_Encoding");
    t.assert_true(!http::has_header_spill(out_spill, out_arena, "Content_Length"), "spill drops Content_Length");
    t.assert_true(!http::has_header_spill(out_spill, out_arena, "X_Custom_Bad"), "spill drops X_Custom_Bad");
    t.assert_true(http::get_header_spill(out_spill, out_arena, "X-Good") == "ok", "spill keeps X-Good");

    t.assert_true(
        proxy::should_skip_h2_req_header(
            in_hdrs, "transfer_encoding", "up.local", proxy::H2UpstreamHeaderFilter.DirectHeaders, cfg_default,
        ),
        "h2 drops transfer_encoding by default",
    );
    t.assert_true(
        !proxy::should_skip_h2_req_header(
            in_hdrs, "transfer_encoding", "up.local", proxy::H2UpstreamHeaderFilter.DirectHeaders, cfg_allow,
        ),
        "h2 keeps transfer_encoding when allowed",
    );
    t.assert_true(
        !proxy::should_skip_h2_req_header(
            in_hdrs, "x-good", "up.local", proxy::H2UpstreamHeaderFilter.DirectHeaders, cfg_default,
        ),
        "h2 keeps x-good",
    );
}

fn read_one_h2_response_headers(
    peer:       net::Transport&,
    dec_dt:     http2::DynamicTable&,
    out_pseudo: http2::PseudoHeaders&,
    out_hdrs:   http::HeaderMap&,
) -> bool, u32 {
    var wire_buf: u8[..4096] = [];
    var scratch:  u8[1024]   = [0; 1024];
    let n = peer.recv_slice(scratch[..], 50);
    guard n > 0 && n <= scratch.len && wire_buf.try_append(scratch[..n]) else { return false, 0; }
    let hdr, h_err = http2::parse_frame_header(wire_buf[..], 16384);
    guard h_err == rfc::H2_ERR_NO_ERROR && hdr.frame_type == rfc::H2_FRAME_HEADERS else { return false, 0; }
    let total = rfc::H2_FRAME_HEADER_LEN + hdr.length;
    guard wire_buf.len >= total else { return false, 0; }
    let frag, f_err = http2::extract_headers_frame_payload(hdr, wire_buf[rfc::H2_FRAME_HEADER_LEN..total]);
    guard f_err == rfc::H2_ERR_NO_ERROR else { return false, 0; }
    out_pseudo = http2::PseudoHeaders { .. };
    out_hdrs = http::HeaderMap { .. };
    let d_err = wire::decode_hpack_to_map(dec_dt, frag, out_pseudo, out_hdrs, 65535, true);
    return d_err == rfc::H2_ERR_NO_ERROR, hdr.stream_id;
}

fn test_grpc_security_853_to_856(t: lit::T&) {
    // #853: setup_mux_stream_route enforces Connect GET unary + NoSideEffects rules
    var d = grpc::new_server_dispatcher(4096);
    t.require_true(grpc::register_unary(d, "demo.Echo", "Speak", 1, grpc::Idempotency.NoSideEffects), "reg speak");
    t.require_true(grpc::register_unary(d, "demo.Echo", "Mutate", 2, grpc::Idempotency.Default), "reg mutate");
    t.require_true(grpc::register_server_streaming(d, "demo.Echo", "Stream", 3), "reg stream");
    t.require_true(grpc::register_unary(d, "grpc.health.custom.Status", "Ping", 4, grpc::Idempotency.NoSideEffects), "reg custom health");
    var mux = grpc_internal::GrpcH2MuxState { .. };
    grpc_internal::init_grpc_h2_mux(mux, "127.0.0.1", 1000);
    var srv_end, cli_end, ok_pipe = net::open_virtual_pipe_pair();
    t.require_true(ok_pipe, "open pipe pair");
    defer srv_end.close();
    defer cli_end.close();
    var dec_dt = http2::DynamicTable { .. };
    var p_out = http2::PseudoHeaders { .. };
    var h_out = http::HeaderMap { .. };

    // Health/Check via Connect GET rejected with HTTP 405 Allow: POST
    let s_hc = grpc_internal::alloc_mux_slot(mux, 1);
    let _ = mux.slots[s_hc].method.try_set("GET");
    let _ = mux.slots[s_hc].url.try_set("/grpc.health.v1.Health/Check?connect=v1&encoding=proto");
    t.assert_true(grpc_internal::setup_mux_stream_route(mux, d, srv_end, s_hc, 1000), "#853 Health/Check route handled");
    t.assert_false(mux.slots[s_hc].is_builtin_health_check, "#853 Health/Check GET rejected");
    let ok_r1, sid1 = read_one_h2_response_headers(cli_end, dec_dt, p_out, h_out);
    t.assert_true(ok_r1 && sid1 == 1 && p_out.status == 405 && h_out.get_header("allow") == "POST", "#853 Health/Check emitted 405 Allow: POST");

    // Health/List via Connect GET rejected with HTTP 405 Allow: POST
    let s_hl = grpc_internal::alloc_mux_slot(mux, 3);
    let _ = mux.slots[s_hl].method.try_set("GET");
    let _ = mux.slots[s_hl].url.try_set("/grpc.health.v1.Health/List?connect=v1&encoding=proto");
    t.assert_true(grpc_internal::setup_mux_stream_route(mux, d, srv_end, s_hl, 1000), "#853 Health/List route handled");
    t.assert_false(mux.slots[s_hl].is_builtin_health_list, "#853 Health/List GET rejected");
    let ok_r2, sid2 = read_one_h2_response_headers(cli_end, dec_dt, p_out, h_out);
    t.assert_true(ok_r2 && sid2 == 3 && p_out.status == 405 && h_out.get_header("allow") == "POST", "#853 Health/List emitted 405 Allow: POST");

    // Non-NoSideEffects Unary via Connect GET rejected with HTTP 405 Allow: POST
    let s_mut = grpc_internal::alloc_mux_slot(mux, 5);
    let _ = mux.slots[s_mut].method.try_set("GET");
    let _ = mux.slots[s_mut].url.try_set("/demo.Echo/Mutate?connect=v1&encoding=json&message=abc");
    t.assert_true(grpc_internal::setup_mux_stream_route(mux, d, srv_end, s_mut, 1000), "#853 Mutate route handled");
    t.assert_eq(mux.slots[s_mut].handler_id, 0, "#853 Mutate GET not routed");
    let ok_r3, sid3 = read_one_h2_response_headers(cli_end, dec_dt, p_out, h_out);
    t.assert_true(ok_r3 && sid3 == 5 && p_out.status == 405 && h_out.get_header("allow") == "POST", "#853 Mutate emitted 405 Allow: POST");

    // ServerStreaming via Connect GET rejected with Connect JSON error (HTTP 500, code "internal")
    let s_ss = grpc_internal::alloc_mux_slot(mux, 7);
    let _ = mux.slots[s_ss].method.try_set("GET");
    let _ = mux.slots[s_ss].url.try_set("/demo.Echo/Stream?connect=v1&encoding=json&message=abc");
    t.assert_true(grpc_internal::setup_mux_stream_route(mux, d, srv_end, s_ss, 1000), "#853 Stream route handled");
    t.assert_eq(mux.slots[s_ss].handler_id, 0, "#853 Stream GET not routed");
    let ok_r4, sid4 = read_one_h2_response_headers(cli_end, dec_dt, p_out, h_out);
    t.assert_true(
        ok_r4 && sid4 == 7 && p_out.status == 500 && h_out.get_header("content-type") == "application/json",
        "#853 Stream emitted Connect HTTP 500 JSON headers",
    );
    t.assert_true(
        goose_core::contains(mux.slots[s_ss].tx_body[..], "\"code\":\"internal\""),
        "#853 Stream queued Connect internal error JSON",
    );

    // NoSideEffects Unary via Connect GET accepted (including non-builtin /grpc.health.* namespace)
    let s_ok = grpc_internal::alloc_mux_slot(mux, 9);
    let _ = mux.slots[s_ok].method.try_set("GET");
    let _ = mux.slots[s_ok].url.try_set("/demo.Echo/Speak?connect=v1&encoding=json&message=abc");
    t.assert_true(grpc_internal::setup_mux_stream_route(mux, d, srv_end, s_ok, 1000), "#853 Speak GET accepted");
    t.assert_eq(mux.slots[s_ok].handler_id, 1, "#853 Speak GET routed to handler 1");

    let s_cust = grpc_internal::alloc_mux_slot(mux, 11);
    let _ = mux.slots[s_cust].method.try_set("GET");
    let _ = mux.slots[s_cust].url.try_set("/grpc.health.custom.Status/Ping?connect=v1&encoding=json&message=abc");
    t.assert_true(grpc_internal::setup_mux_stream_route(mux, d, srv_end, s_cust, 1000), "#853 custom health GET accepted");
    t.assert_eq(mux.slots[s_cust].handler_id, 4, "#853 custom health GET routed to handler 4");

    // #856: next_mux_lpm_message rejects illegal LPM flags and enforces gzip ratio limit
    var d_lpm = grpc::new_server_dispatcher(65536);
    var mux_lpm = grpc_internal::GrpcH2MuxState { .. };
    grpc_internal::init_grpc_h2_mux(mux_lpm, "127.0.0.1", 1000);

    let s_flag = grpc_internal::alloc_mux_slot(mux_lpm, 1);
    let bad_lpm: u8[7] = [0x02, 0x00, 0x00, 0x00, 0x02, 'h', 'i'];
    t.require_true(grpc_internal::append_to_mux_rx_slabs(mux_lpm, s_flag, bad_lpm[..]), "append bad flag lpm");
    var out_m: u8[>..] = [];
    let got_f, st_f = grpc_internal::next_mux_lpm_message(mux_lpm, d_lpm, s_flag, out_m);
    t.assert_true(got_f && st_f == grpc::StatusCode.InvalidArgument, "#856 reserved flag 0x02 rejected");

    // Success control: 16 KiB zeros under calc_grpc_gzip_limit's 65536-byte minimum floor
    var zeros_ok: u8[>..] = [];
    zeros_ok.resize(16384, 0);
    var gz_ok: u8[>..] = [];
    t.require_true(grpc::try_encode_lpm(zeros_ok[..], gz_ok, true, "gzip"), "encode 16 KiB zeros");
    let s_lpm_ok = grpc_internal::alloc_mux_slot(mux_lpm, 3);
    http::set_header(mux_lpm.slots[s_lpm_ok].headers, rfc::HEADER_GRPC_ENCODING, "gzip");
    t.require_true(grpc_internal::append_to_mux_rx_slabs(mux_lpm, s_lpm_ok, gz_ok[..]), "append 16 KiB gz lpm");
    let got_ok, st_ok = grpc_internal::next_mux_lpm_message(mux_lpm, d_lpm, s_lpm_ok, out_m);
    t.assert_true(got_ok && st_ok == grpc::StatusCode.Ok && out_m.len == 16384, "#856 16 KiB gzip succeeds under 64 KiB floor");

    // Rejection fixture: 128 KiB zeros with 256 KiB max_message_size exceeds 100:1 ratio & 64 KiB floor
    var d_big = grpc::new_server_dispatcher(262144);
    var zeros_big: u8[>..] = [];
    zeros_big.resize(131072, 0);
    var gz_big: u8[>..] = [];
    t.require_true(grpc::try_encode_lpm(zeros_big[..], gz_big, true, "gzip"), "encode 128 KiB zeros");
    t.require_true((gz_big.len - 5) * 100 < 131072, "128 KiB gzip compresses > 100:1");
    let s_gz = grpc_internal::alloc_mux_slot(mux_lpm, 5);
    http::set_header(mux_lpm.slots[s_gz].headers, rfc::HEADER_GRPC_ENCODING, "gzip");
    t.require_true(grpc_internal::append_to_mux_rx_slabs(mux_lpm, s_gz, gz_big[..]), "append 128 KiB gz lpm");
    let got_gz, st_gz = grpc_internal::next_mux_lpm_message(mux_lpm, d_big, s_gz, out_m);
    t.assert_true(got_gz && st_gz == grpc::StatusCode.ResourceExhausted, "#856 128 KiB gzip bomb rejected by ratio limit");

    // #854: saturated u64 deadline clamps cleanly to u32::MAX without overflow
    let rem_max, ok_max = grpc::calc_remaining_deadline_ms(0xFFFFFFFFFFFFFFFF);
    t.assert_true(ok_max && rem_max == 0xFFFFFFFF, "#854 saturated deadline clamped to u32::MAX");

    // #855a: apply_queued_client_stream_window consumes mux credits and enforces H2_MAX_WINDOW_SIZE
    var st_wu = grpc::new_client_stream(11);
    st_wu.hpack_idx = 3;
    st_wu.stream_send_window = 100;
    client_internal::mux_add_stream_window(3, 11, 250);
    t.assert_true(grpc::apply_queued_client_stream_window(st_wu), "#855a mux window applied");
    t.assert_eq(st_wu.stream_send_window, 350, "#855a window credit credited");
    client_internal::mux_add_stream_window(3, 11, rfc::H2_MAX_WINDOW_SIZE);
    t.assert_false(grpc::apply_queued_client_stream_window(st_wu), "#855a window overflow rejected");

    // #855b: drain_buffered_client_h2_frames pops older queued frames before raw tail
    http2::reset_hpack_slot(4);
    client_internal::mux_reset_slot(4);
    var d_srv, d_cli, ok_dp = net::open_virtual_pipe_pair();
    t.require_true(ok_dp, "drain pipe pair");
    defer d_srv.close();
    defer d_cli.close();
    var conn = net::PooledConnection {
        transport:                d_srv,
        hpack_slot:               4,
        active_allocations:       2,
        h2_peer_conn_send_window: 0,
        ..
    };
    let enc_dt .= http2::hpack_enc_slot(4);
    let dec_dt .= http2::hpack_dec_slot(4);
    var st_ord = grpc::new_client_stream(7);
    st_ord.hpack_idx = 4;
    st_ord.got_headers = true;
    let q_hdr7 = http2::FrameHeader { length: 2, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 7 };
    t.require_true(client_internal::mux_queue_other_stream_frame(4, q_hdr7, "hi"), "queue frame on st7");
    let raw_tail: u8[3] = [0x00, 0x00, 0x04];
    t.require_true(client_internal::mux_raw_rx_append(4, raw_tail[..]), "queue raw tail");
    let ok_ord, _ = grpc::drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, st_ord);
    t.assert_true(ok_ord && st_ord.rx_buf[..] == raw_tail[..], "#855b queued frame drained before raw tail");

    // #855c: wait_for_client_send_window drains already-buffered WINDOW_UPDATE before blocking on recv_slice
    var st_wait = grpc::new_client_stream(9);
    st_wait.hpack_idx = 4;
    let h_cwu = wire::WireFrameHeader { length: 4, frame_type: rfc::H2_FRAME_WINDOW_UPDATE, flags: 0, stream_id: 0 };
    t.require_true(wire::encode_frame_header(h_cwu, st_wait.rx_buf), "enc conn wu");
    st_wait.rx_buf.append_u32_be(128);
    t.assert_true(grpc::wait_for_client_send_window(conn, enc_dt, dec_dt, st_wait), "#855c buffered WINDOW_UPDATE unblocks wait");
    t.assert_eq(conn.h2_peer_conn_send_window, 128, "#855c conn send window credited from rx_buf");

    // #855d: drain_buffered_client_h2_frames keeps draining sibling frames after END_STREAM
    var st1 = grpc::new_client_stream(1);
    st1.hpack_idx = 4;
    st1.got_headers = true;
    let h_end = wire::WireFrameHeader { length: 0, frame_type: rfc::H2_FRAME_DATA, flags: rfc::H2_FLAG_END_STREAM, stream_id: 1 };
    t.require_true(wire::encode_frame_header(h_end, st1.rx_buf), "enc end stream 1");
    let h_wu3 = wire::WireFrameHeader { length: 4, frame_type: rfc::H2_FRAME_WINDOW_UPDATE, flags: 0, stream_id: 3 };
    t.require_true(wire::encode_frame_header(h_wu3, st1.rx_buf), "enc wu stream 3");
    st1.rx_buf.append_u32_be(512);
    let h_d3 = wire::WireFrameHeader { length: 2, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 3 };
    t.require_true(wire::encode_frame_header(h_d3, st1.rx_buf), "enc data stream 3");
    t.require_true(st1.rx_buf.try_append("ok"), "enc data payload");
    let ok_dr, closed_dr = grpc::drain_buffered_client_h2_frames(conn, enc_dt, dec_dt, st1);
    t.assert_true(ok_dr && closed_dr, "#855d stream 1 closed cleanly");
    t.assert_eq(client_internal::mux_take_stream_window(4, 3), 512, "#855d sibling WINDOW_UPDATE drained");
    var pop3: u8[..64] = [];
    t.assert_true(client_internal::mux_pop_frames_for_stream(4, 3, pop3) && pop3.len == 11, "#855d sibling DATA drained");

    // #855e: close-time handoff fails closed on malformed frame
    var st_bad = grpc::new_client_stream(13);
    st_bad.hpack_idx = 4;
    let bad_fh = wire::WireFrameHeader { length: 20000, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 3 };
    t.require_true(wire::encode_frame_header(bad_fh, st_bad.rx_buf), "enc oversized frame");
    t.assert_false(grpc::handoff_sibling_rx_on_close(conn, st_bad), "#855e malformed frame fails handoff");
    t.assert_true(st_bad.retire_conn && conn.no_new_exchanges, "#855e failed handoff marks conn retiring");

    // #855f: close_client_stream discards closing stream's queued DATA & emits conn WINDOW_UPDATE(142) even when rx_buf is empty
    client_internal::mux_reset_slot(4);
    var sess = client::new_session(client::Config { .. });
    defer sess.close();
    var pk = net::PoolKey { origin_endpoint: net::new_origin_endpoint("127.0.0.1", 9555), .. };
    var end_a, end_b, ok_pp = net::open_virtual_pipe_pair();
    t.require_true(ok_pp, "pipe pair");
    defer end_b.close();
    let cid = sess.pool.register_transport(pk, net::NegotiatedProtocol.Http2, end_a, "127.0.0.1", 100, 100);
    t.require_true(cid >= 0, "reg cid");
    let cidx = sess.pool.find_connection_index(cid);
    sess.pool.conns[cidx].active_allocations = 2;
    sess.pool.conns[cidx].hpack_slot = 4;
    var sib_pseudo = http2::PseudoHeaders { has_status: true, status: 200, .. };
    var sib_hdrs = http::HeaderMap { .. };
    t.require_true(grpc::push_cli_mux_decoded_hdr(4, 3, rfc::H2_FLAG_END_HEADERS, sib_pseudo, sib_hdrs), "push sib hdr");
    var q1_data: u8[..128] = [];
    q1_data.resize(100, 'x');
    let q1_hdr = http2::FrameHeader { length: 100, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 1 };
    let q3_hdr = http2::FrameHeader { length: 2, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 3 };
    t.require_true(client_internal::mux_queue_other_stream_frame(4, q1_hdr, q1_data[..]), "queue st1 data");
    t.require_true(client_internal::mux_queue_other_stream_frame(4, q3_hdr, "ok"), "queue st3 data");
    st1.conn_id = cid;
    st1.retire_conn = true;
    st1.send_closed = true;
    st1.pending_conn_wu = 42;
    st1.rx_buf.clear();
    grpc::close_client_stream(sess, st1);
    t.assert_true(sess.pool.find_connection_index(cid) >= 0, "#855f shared conn stays open with active sibling");
    t.assert_true(sess.pool.conns[cidx].no_new_exchanges, "#855f retiring conn marked no_new_exchanges");
    var wu_rx:  u8[..64] = [];
    var wu_scr: u8[64]   = [0; 64];
    let wn = end_b.recv_slice(wu_scr[..], 50);
    t.require_true(wn >= 13 && wu_rx.try_append(wu_scr[..wn]), "recv conn WINDOW_UPDATE");
    let wh, w_err = http2::parse_frame_header(wu_rx[..], 16384);
    let w_inc = goose_core::read_be_u32(wu_rx[..], 9) & 0x7FFFFFFF;
    t.assert_true(
        w_err == rfc::H2_ERR_NO_ERROR && wh.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && wh.stream_id == 0 && w_inc == 142,
        "#855f emitted stream-0 WINDOW_UPDATE(142)",
    );
    var left1: u8[..128] = [];
    t.assert_true(client_internal::mux_pop_frames_for_stream(4, 1, left1) && left1.len == 0, "#855f st1 queued DATA discarded");
    var left3: u8[..64] = [];
    t.assert_true(client_internal::mux_pop_frames_for_stream(4, 3, left3) && left3.len == 11, "#855f st3 queued DATA preserved");
    var qf: u8 = 0;
    var qp = http2::PseudoHeaders { .. };
    var qh = http::HeaderMap { .. };
    t.assert_true(grpc::pop_cli_mux_decoded_hdr(4, 3, qf, qp, qh), "#855f sibling decoded header preserved");
}

fn test_server_io_alert_regressions(t: lit::T&) {
    t.run("#792 send_http1_response_iov rejects TE and mismatched Content-Length") { sub =>
        var iov = core::new_iovec_array();
        iov.iovec_push("hello");
        var hdr: u8[..1024] = [];
        var res_te = http::Response { status_code: rfc::STATUS_OK, .. };
        http::set_header(res_te, rfc::HEADER_TRANSFER_ENCODING, "chunked");
        sub.assert_eq(server::send_http1_response_iov(-1, res_te, "wing", iov, hdr), -1, "rejects chunked TE");

        var res_bad_cl = http::Response { status_code: rfc::STATUS_OK, .. };
        http::set_header(res_bad_cl, rfc::HEADER_CONTENT_LENGTH, "99");
        sub.assert_eq(server::send_http1_response_iov(-1, res_bad_cl, "wing", iov, hdr), -1, "rejects stale CL");
    };

    t.run("#793 classify_partial_chunked_status sums chunks and rejects overflow") { sub =>
        sub.assert_true(
            server_internal::classify_partial_chunked_status("4\r\nabcd\r\n4\r\nef", 6) ==
            server::H1WireParseStatus.ContentTooLarge,
            "multi-chunk sum > eff_body returns ContentTooLarge",
        );
        sub.assert_true(
            server_internal::classify_partial_chunked_status("FFFFFFFFFFFFFFFF\r\n", 1024) ==
            server::H1WireParseStatus.BadRequest,
            "chunk size overflow returns BadRequest",
        );
        sub.assert_true(
            server_internal::classify_partial_chunked_status("4\r\nab", 16) ==
            server::H1WireParseStatus.Incomplete,
            "partial valid chunk returns Incomplete",
        );
    };

    t.run("#794 finish_pipe_ws_attempt preserves pipelined WS bytes on Upgraded") { sub =>
        let srv = server::new_http_server("wing");
        var pipe = core::new_pipe_buffer();
        let req_bytes = "GET /ws HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let ws_tail: u8[2] = [0x81, 0x00];
        let _, _ = pipe.write(req_bytes);
        let _, _ = pipe.write(ws_tail[..]);
        var handled: i64       = 0;
        var out:     u8[..256] = [];
        let _ = server_internal::finish_pipe_ws_attempt(
            srv, pipe, req_bytes.len, server_internal::WsUpgradeAttempt.Upgraded, handled, out,
        );
        sub.assert_eq(pipe.readable_len(), 2, "preserves trailing WS frame bytes");
        let _ = server_internal::finish_pipe_ws_attempt(
            srv, pipe, 0, server_internal::WsUpgradeAttempt.Rejected, handled, out,
        );
        sub.assert_eq(pipe.readable_len(), 0, "drains on non-upgrade");
    };

    t.run("#795 check_and_apply_connection_close closes on non-chunked TE") { sub =>
        let req = http::new_request("GET", "/");
        var res_gzip = http::Response { status_code: rfc::STATUS_OK, .. };
        http::set_header(res_gzip, rfc::HEADER_TRANSFER_ENCODING, "gzip");
        sub.assert_true(
            server_internal::check_and_apply_connection_close(req, res_gzip),
            "non-chunked TE forces close",
        );
        sub.assert_eq(http::get_header(res_gzip.headers, "Connection"), "close", "sets Connection: close");

        var res_chunked = http::Response { status_code: rfc::STATUS_OK, .. };
        http::set_header(res_chunked, rfc::HEADER_TRANSFER_ENCODING, "chunked");
        sub.assert_false(
            server_internal::check_and_apply_connection_close(req, res_chunked),
            "chunked TE keeps connection open",
        );
    };

    t.run("#806 handle_h2_pipe_ingress returns handled=0 on incomplete frame") { sub =>
        var srv = server::new_http_server("wing");
        var h2_sess = server_internal::new_h2_server_session("wing", 1000);
        defer server_internal::cleanup_h2_server_session(h2_sess, srv.pipeline);
        h2_sess.preface_handled = true;
        h2_sess.server_settings_sent = true;
        var pipe = core::new_pipe_buffer();
        let partial_hdr: u8[3] = [0x00, 0x00, 0x08];
        let _, _ = pipe.write(partial_hdr[..]);
        var out: u8[>..] = [];
        var stage = wire::NoOpStage {};
        let handled, ok = server_internal::handle_h2_pipe_ingress(
            srv, "127.0.0.1", pipe, h2_sess, 1000000000, pipe.readable_len(), out, stage,
        );
        sub.assert_true(ok && handled == 0 && out.len == 0, "returns handled=0 without emitting bytes");
    };

    t.run("#808 classify_ktls_recv_turn closes on EOF/alert even with buffered bytes") { sub =>
        let _, _, cls_eof = server_internal::classify_ktls_recv_turn(0, 0, "", 16);
        sub.assert_true(cls_eof, "EOF with buffered leftover signals close");
        let alert_rec: u8[2] = [0x01, 0x00];
        let _, _, cls_alert = server_internal::classify_ktls_recv_turn(2, rfc::TLS_CONTENT_ALERT, alert_rec[..], 16);
        sub.assert_true(cls_alert, "TLS alert with buffered leftover signals close");
    };

    t.run("#814 is_async_ws_oversize_frame rejects oversize header before rx_len > cap") { sub =>
        let hdr_100k: u8[10] = [0x82, 0x7F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x86, 0xA0];
        sub.assert_true(
            server_internal::is_async_ws_oversize_frame(hdr_100k[..], hdr_100k.len, 65600),
            "10-byte header claiming 100 KiB rejected immediately",
        );
        let hdr_exact_ok: u8[4] = [0x82, 0x7E, 0xFF, 0xDC];
        sub.assert_false(
            server_internal::is_async_ws_oversize_frame(hdr_exact_ok[..], hdr_exact_ok.len, 65600),
            "65500-byte frame header allowed",
        );
    };

    t.run("#815 sweep_async_reactor_timeouts evicts stalled TX without slowloris timer") { sub =>
        var dcfg = net_internal::TransportDriverConfig {
            active_kind: net_internal::TransportDriverKind.Standard,
            is_probed:   true,
            ..
        };
        var host = net::new_host(dcfg);
        defer net::close_host(host);
        var srv = server::new_http_server("wing");
        srv.pipeline.enable_slowloris_timer = false;
        var reactor = server::AsyncServerReactor { .. };
        let link = core::make_io_link(core::IO_OWNER_HTTP_SERVER, 1, 0);
        let cidx = server::async_reactor_register_client_link(reactor, link);
        sub.assert_ge(cidx, 0, "registered conn");
        reactor.conns[cidx].tx_len = 64;
        server_internal::sweep_async_reactor_timeouts(host, srv, reactor, 1000000000);
        sub.assert_true(reactor.conns[cidx].in_use, "arms deadline without closing immediately");
        sub.assert_gt(reactor.conns[cidx].tx_stall_deadline_ns, 1000000000, "deadline armed in future");
        sub.assert_eq(
            server_internal::calc_async_tx_stall_wait_ms(reactor, 1000000000, -1),
            30000,
            "bounds infinite poll timeout to remaining TX-stall deadline",
        );
        sub.assert_eq(
            server_internal::calc_async_tx_stall_wait_ms(reactor, 1000000000, 60000),
            30000,
            "bounds longer poll timeout to remaining TX-stall deadline",
        );
        sub.assert_eq(
            server_internal::calc_async_tx_stall_wait_ms(reactor, 1000000000, 50),
            50,
            "preserves shorter poll timeout",
        );
        sub.assert_eq(
            server_internal::calc_async_tx_stall_wait_ms(reactor, 32000000000, -1),
            0,
            "returns 0 when TX-stall deadline already expired",
        );
        server_internal::sweep_async_reactor_timeouts(host, srv, reactor, 32000000000);
        sub.assert_false(reactor.conns[cidx].in_use, "evicts stalled TX connection past 30s");
    };

    t.run("#825 format_l2_client_ip distinguishes IPv6 peers sharing a port") { sub =>
        var ep1 = net_internal::L2UdpEndpoint { is_ipv6: true, port: 44300, .. };
        var ep2 = net_internal::L2UdpEndpoint { is_ipv6: true, port: 44300, .. };
        ep1.ip[15] = 1;
        ep2.ip[15] = 2;
        let ip1 = server_internal::format_l2_client_ip(ep1);
        let ip2 = server_internal::format_l2_client_ip(ep2);
        sub.assert_true(ip1[..] != ip2[..], "distinct IPv6 strings");
        var state = server_internal::H3EdgeSmallState { .. };
        server_internal::record_l2_peer_route(state, ip1[..], ep1);
        server_internal::record_l2_peer_route(state, ip2[..], ep2);
        let r1, ok1 = server_internal::resolve_l2_peer_route(state, ip1[..], 44300, ep2);
        let r2, ok2 = server_internal::resolve_l2_peer_route(state, ip2[..], 44300, ep1);
        sub.assert_true(ok1 && r1.ip[15] == 1 && ok2 && r2.ip[15] == 2, "separate IPv6 L2 routes");
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("cr-server-proxy Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Proxy CodeRabbit & #659 fixes", test_proxy_cr_fixes);
    lit::run_case(runner, "2. Server, H3, WS & #660 fixes", test_server_and_sni_fixes);
    lit::run_case(runner, "3. wing_server optimization invariants", test_wing_opt_invariants);
    lit::run_case(runner, "4. Code-scan residual fixes (#800, #775, #824)", test_code_scan_residuals);
    lit::run_case(runner, "5. Proxy edge opt, UpstreamPool & H3 WT rollback", test_proxy_edge_opt_and_h3_rollback);
    lit::run_case(runner, "6. v0.8 Proto/Proxy Regressions (Items 3, 4, 15, 17, 22)", test_v08_proto_proxy_regressions);
    lit::run_case(runner, "7. SIMD WebSocket Mask & Header Value Validation", test_simd_ws_and_hdr_val);
    lit::run_case(runner, "8. Underscore request headers drop policy", test_underscore_request_headers_policy);
    lit::run_case(runner, "9. Security #853-#856 gRPC regressions", test_grpc_security_853_to_856);
    lit::run_case(runner, "10. Server IO alert regressions (#792-#825)", test_server_io_alert_regressions);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

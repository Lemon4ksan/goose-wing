// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic LIT Regression Harness for GitHub Code Scanning Alerts in `client/`, `cookie/`, `grpc/`
// (Antigravity Gemini Security #74..#82, #96..#99; core/ #53,#54,#83..#95 are verified in
// tests/lit/verify_code_scan_core_2026.goose and h1/ #100..#102 in verify_vulkan_h1_pipeline.goose).
//
// RUN: goose %s | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "../..";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace grpc = wing_grpc;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;

// CHECK: === CODE SCANNING ALERTS REGRESSION SUITE (13/13 WING) ===

fn probe_74_75_stream_ssrf_https_only_and_scheme() {
    var session = client::Client { .. };
    session.https_only = true;
    var stream = client::ResponseStream { .. };
    let sig = client::AbortSignal { .. };
    let req_http = http::new_request("GET", "http://example.com/");
    let err_https = client::open_response_stream(session, req_http, sig, stream);

    session.https_only = false;
    let req_meta = http::new_request("GET", "http://metadata.google.internal/");
    let err_meta = client::open_response_stream(session, req_meta, sig, stream);
    let req_port = http::new_request("GET", "http://example.com:25/");
    let err_port = client::open_response_stream(session, req_port, sig, stream);
    let fixed_74 = !http::ok(err_https) && !http::ok(err_meta) && !http::ok(err_port);

    session.ssrf_guard.enabled = false;
    let req_file = http::new_request("GET", "file:///etc/hosts");
    let _, err_exec_file = client::execute_request(session, req_file);
    let err_stream_file = client::open_response_stream(session, req_file, sig, stream);
    let fixed_75 = !http::ok(err_exec_file) && !http::ok(err_stream_file);
    print("ALERT_74_FIXED: ", fixed_74, "\n");
    print("ALERT_75_FIXED: ", fixed_75, "\n");
}
// CHECK: ALERT_74_FIXED: true
// CHECK: ALERT_75_FIXED: true

fn probe_76_cors_fail_closed_missing_origin() {
    var ctx = client_internal::RequestExecutionContext { .. };
    ctx.cors_mode = true;
    ctx.has_initiator = true;
    let init_url = core::parse_url("https://app.example");
    ctx.initiator = core::origin_from_url(init_url);
    let target = core::parse_url("https://api.example/data");
    var resp = http::Response { status_code: 200, .. };
    var arena = http::OverflowArena { .. };
    let err_missing_acao = client_internal::validate_cors_and_corp_response(ctx, target, resp, arena);
    http::append_header(resp.headers, "Access-Control-Allow-Origin", "https://app.example");
    let err_allowed = client_internal::validate_cors_and_corp_response(ctx, target, resp, arena);
    print("ALERT_76_FIXED: ", !http::ok(err_missing_acao) && http::ok(err_allowed), "\n");
}
// CHECK: ALERT_76_FIXED: true

fn dummy_grpc_handler(
    _id:  u16,
    _ctx: grpc::ServerContext&,
    _req: const u8[:],
    _out: u8[>..]&,
) -> grpc::Status {
    return grpc::Status { code: grpc::StatusCode.Ok, .. };
}

fn probe_77_dot_tls_config_propagation() {
    var session = client::Client { .. };
    assert(session.dot.sni.try_set("dns.example"));
    session.tls_use_system_roots = false;
    session.tls_require_ocsp_stapling = true;
    session.tls_min_version = tls::TlsMinVersion.Tls12;
    session.insecure_skip_verify = true;
    session.enable_hsts = true;
    assert(http::hsts_cache_update(session.hsts, "dns.example", "max-age=3600", 100));
    session.virtual_clock_us = 100000000;
    var cfg = tls::TlsBackendConfig { .. };
    let ok_cfg = client_internal::build_dot_tls_config(session, "dns.example", 853, cfg);
    let props_ok = ok_cfg && !cfg.use_system_roots && cfg.require_ocsp_stapling
        && cfg.min_version == tls::TlsMinVersion.Tls12 && !cfg.insecure_skip_verify;

    session.has_invalid_tls_config = true;
    let rej_invalid = !client_internal::build_dot_tls_config(session, "dns.example", 853, cfg);
    print("ALERT_77_FIXED: ", props_ok && rej_invalid, "\n");
}
// CHECK: ALERT_77_FIXED: true

fn probe_78_stream_pool_key_auth_and_tenant() {
    var session = client::Client { .. };
    let url_val = core::parse_url("https://api.example/v1");
    let chain = net::ProxyChain { .. };
    var req1 = http::new_request("GET", "https://api.example/v1");
    var req2 = http::new_request("GET", "https://api.example/v1");
    http::append_header(req1.headers, "Authorization", "Bearer token-alice");
    http::append_header(req2.headers, "Authorization", "Bearer token-bob");
    let ctx1 = client_internal::init_execution_context(session, req1, url_val);
    let ctx2 = client_internal::init_execution_context(session, req2, url_val);
    let k1 = client_internal::build_live_hop_pool_key(session, ctx1, "api.example", 443, true, chain);
    let k2 = client_internal::build_live_hop_pool_key(session, ctx2, "api.example", 443, true, chain);
    let fixed = k1.tls_and_dns_policy.socket_auth_binding != k2.tls_and_dns_policy.socket_auth_binding;
    print("ALERT_78_FIXED: ", fixed, "\n");
}
// CHECK: ALERT_78_FIXED: true

fn probe_79_h2_stream_content_length_verification() {
    var stream = client::ResponseStream { status_code: 200, content_length: 10, bytes_read: 5, .. };
    let mid_ok = client_internal::h2_stream_content_length_ok(stream, false);
    let short_end_rej = !client_internal::h2_stream_content_length_ok(stream, true);
    stream.bytes_read = 10;
    let exact_end_ok = client_internal::h2_stream_content_length_ok(stream, true);
    stream.bytes_read = 12;
    let over_rej = !client_internal::h2_stream_content_length_ok(stream, false);
    print("ALERT_79_FIXED: ", mid_ok && short_end_rej && exact_end_ok && over_rej, "\n");
}
// CHECK: ALERT_79_FIXED: true

fn probe_80_81_82_cookie_hardening() {
    let now_us: i64 = 1000000;
    var jar = cookie::CanonicalCookieJar { .. };
    let rej_bracket = !cookie::set_cookie_header(jar, "https://attacker.co.uk/", "sid=1; Domain=[co.uk]", now_us);
    let rej_match = !cookie::domain_match("victim.co.uk", "[co.uk]");
    let psl_bracket = cookie::is_public_suffix_domain("[co.uk]");
    let ok_ipv6 = cookie::domain_match("::1", "[::1]");
    print("ALERT_80_FIXED: ", rej_bracket && rej_match && psl_bracket && ok_ipv6, "\n");

    var long_bs: u8[>..] = [];
    long_bs.append("https://attacker.com\\.victim.com?");
    for _ in 2060 { long_bs.push('q'); }
    let rej_bs_set = !cookie::set_cookie_header(jar, long_bs[..], "sid=evil; Domain=victim.com", now_us);
    assert(cookie::set_cookie_header(jar, "https://victim.com/", "vtok=secret; Domain=victim.com", now_us));
    var hdr_bs: u8[..256] = [];
    cookie::build_cookie_header(jar, long_bs[..], now_us, hdr_bs);
    let rej_bs_send = hdr_bs.len == 0;
    print("ALERT_81_FIXED: ", rej_bs_set && rej_bs_send, "\n");

    var jar2 = cookie::CanonicalCookieJar { .. };
    assert(cookie::set_cookie_header(jar2, "https://example.com/public/a", "pub=1; Path=/public", now_us));
    assert(cookie::set_cookie_header(jar2, "https://example.com/admin/a", "adm=2; Path=/admin", now_us));
    var long_dot: u8[>..] = [];
    long_dot.append("https://example.com/public/../admin?");
    for _ in 2060 { long_dot.push('q'); }
    var hdr_dot: u8[..256] = [];
    cookie::build_cookie_header(jar2, long_dot[..], now_us, hdr_dot);
    let fixed_82 = hdr_dot[..] == "adm=2";
    print("ALERT_82_FIXED: ", fixed_82, "\n");
}
// CHECK: ALERT_80_FIXED: true
// CHECK: ALERT_81_FIXED: true
// CHECK: ALERT_82_FIXED: true

fn probe_96_97_98_99_grpc_hardening() {
    var big_res = http::Response { status_code: 200, .. };
    http::append_header(big_res.headers, "content-type", "application/grpc");
    for _ in 70000 { big_res.body.push('Z'); }
    var hpack_enc = http2::new_dynamic_table(4096);
    var dyn_wire: u8[>..] = [];
    let ok_dyn = grpc::emit_h2_response_frames(hpack_enc, 1, big_res, dyn_wire);
    var small_wire: u8[..1024] = [];
    let ok_small = grpc::emit_h2_response_frames(hpack_enc, 1, big_res, small_wire);
    let fixed_96 = ok_dyn && dyn_wire.len > 70000 && !ok_small && small_wire.len == 0;
    print("ALERT_96_FIXED: ", fixed_96, "\n");

    var h1_dyn: u8[>..] = [];
    let ok_97 = server_internal::try_serialize_http1_response(big_res, "wing", h1_dyn) && h1_dyn.len > 70000;
    print("ALERT_97_FIXED: ", ok_97, "\n");

    assert(net::tcp_init());
    let l6 = net::tcp_listen("::1", 0, 16);
    assert(l6 > 0);
    let p6 = net::tcp_getsockname_port(l6);
    let c6 = net::tcp_connect_ip("::1", p6, 2000, net::IpFamily.Ipv6Only);
    let a6 = net::tcp_accept(l6, 2000);
    assert(c6 > 0 && a6 > 0);
    var srv = server::new_http_server("::1", p6);
    srv.allow_shutdown_route = true;
    srv.is_running = true;
    srv.add_static_get_route("/shutdown", "text/plain", "bye", 1);
    srv.pipeline.enable_rate_limiter = true;
    srv.pipeline.limiter = security::new_sharded_limiter(security::GcraQuota { .. });
    var rl_key: u8[..64] = [];
    server_internal::normalize_rate_limit_ip_key("::1", rl_key);
    let _ = security::check_rate_limit(srv.pipeline.limiter, rl_key[..], 1, 0);
    let disp = grpc::ServerDispatcher { .. };
    let shut_req = "GET /shutdown HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let handled = grpc_internal::try_dispatch_connection_turn(srv, disp, a6, shut_req, dummy_grpc_handler);
    net::tcp_close(a6);
    net::tcp_close(c6);
    net::tcp_close(l6);
    print("ALERT_98_FIXED: ", handled && srv.is_running, "\n");

    var hdrs = http::HeaderMap { .. };
    let trailers = http::HeaderMap { .. };
    http::append_header(hdrs, ":status", "200");
    http::append_header(hdrs, "content-type", "application/grpc-web-text");
    http::append_header(hdrs, "grpc-status", "0");
    var resp_b64 = grpc::Response { status: grpc::StatusCode.Ok, .. };
    let ok_b64 = grpc_internal::parse_web_unary_body(hdrs, trailers, "!!!invalid-base64!!!", resp_b64);

    var hdrs_bin = http::HeaderMap { .. };
    http::append_header(hdrs_bin, ":status", "200");
    http::append_header(hdrs_bin, "content-type", "application/grpc-web");
    http::append_header(hdrs_bin, "grpc-status", "0");
    let dup_data: u8[12] = [0, 0, 0, 0, 1, 'a', 0, 0, 0, 0, 1, 'b'];
    var resp_dup = grpc::Response { status: grpc::StatusCode.Ok, .. };
    let ok_dup = grpc_internal::parse_web_unary_body(hdrs_bin, trailers, dup_data[..], resp_dup);
    let fixed_99 = !ok_b64 && resp_b64.status == grpc::StatusCode.Internal && !resp_b64.is_success()
        && !ok_dup && resp_dup.status == grpc::StatusCode.Internal && !resp_dup.is_success();
    print("ALERT_99_FIXED: ", fixed_99, "\n");
}
// CHECK: ALERT_96_FIXED: true
// CHECK: ALERT_97_FIXED: true
// CHECK: ALERT_98_FIXED: true
// CHECK: ALERT_99_FIXED: true

fn main() {
    print("=== CODE SCANNING ALERTS REGRESSION SUITE (13/13 WING) ===\n");
    probe_74_75_stream_ssrf_https_only_and_scheme();
    probe_76_cors_fail_closed_missing_origin();
    probe_77_dot_tls_config_propagation();
    probe_78_stream_pool_key_auth_and_tenant();
    probe_79_h2_stream_content_length_verification();
    probe_80_81_82_cookie_hardening();
    probe_96_97_98_99_grpc_hardening();
}

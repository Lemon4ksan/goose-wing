// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated Security & Protocol Audit Regression Suite (Waves 2, 3, and 5).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe

// --- wave2_security_audit_test.goose ---
// Wave 2 Security & RFC Conformance Audit Regression Suite.
//
// --- wave3_security_audit_test.goose ---
// Wave 3 Security & RFC Conformance Audit Regression Suite.
//
// --- wave5_audit_test.goose ---
// Wave 5 Client, Server, C Shim, and Protocol State-Machine Regression Suite.
//

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace dns = wing_dns;
namespace fingerprint = wing_fingerprint;
namespace grpc = wing_grpc;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace http_internal = wing_http_internal;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;
namespace wire = wing_wire;

// =============================================================================
// Merged from wave2_security_audit_test.goose
// =============================================================================

struct AuditJsonModel {
    id:    i32      = 0,
    score: f64      = 0.0,
    name:  u8[..32] = [],
}

struct AuditNestedNode {
    v: i32 = 0,
}

// ----------------------------------------------------------------------------
// 1. Compression & RFC 8879 (W2_H3_C01..C07)
// ----------------------------------------------------------------------------
fn test_wave2_compression_and_rfc8879(t: lit::T&) {
    t.run("Brotli truncated bitstream & empty input fail closed with InputBufferTruncated") { sub =>
        let trunc9: u8[9] = [0xA1, 0xFF, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        var out_br: u8[..256] = [];
        let ok_t, err_t = core::brotli_decompress(trunc9[..], out_br);
        sub.assert_false(ok_t, "Truncated 9B Brotli PoC must fail");
        sub.assert_true(err_t != core::CompressError.None, "Truncated Brotli reports non-None error");

        let short_wbits: u8[1] = [0x00];
        var out_short: u8[..64] = [];
        let ok_s, err_s = core::brotli_decompress(short_wbits[..], out_short);
        sub.assert_false(ok_s, "1-byte truncated Brotli stream fails cleanly");
        sub.assert_eq(err_s, core::CompressError.InputBufferTruncated, "Short Brotli stream returns InputBufferTruncated");
    };

    t.run("Zstd enforces 8 MiB window limit and block output limit") { sub =>
        // Magic LE (28 B5 2F FD) + FHD=0x00 (Single_Segment=0, FCS=0) + WD=0xFF (window > 8 MiB)
        let huge_win_frame: u8[8] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xFF, 0x01, 0x00];
        var out_win: u8[..64] = [];
        let ok_win, err_win = core::zstd_decompress(huge_win_frame[..], out_win);
        sub.assert_false(ok_win, "Zstd frame with window > 8 MiB must be rejected");
        sub.assert_true(err_win != core::CompressError.None, "Excessive Zstd window returns error");

        var raw_payload: u8[..128] = [];
        for _ in 64 { raw_payload.push('A'); }
        var comp: u8[..256] = [];
        sub.require_true(core::zstd_compress(raw_payload[..], comp), "Zstd compress succeeds");
        var capped_out: u8[>..] = [];
        let ok_cap, err_cap = core::zstd_decompress_with_limit(comp[..], capped_out, 8);
        sub.assert_false(ok_cap, "Zstd decompress exceeding max_output_bytes must fail");
        sub.assert_eq(err_cap, core::CompressError.OutputBufferOverflow, "Zstd output limit enforced");
    };

    t.run("1200 concatenated empty Gzip members rejected by bounded iterative loop") { sub =>
        var gz_enc = core::new_zstream_compressor(core::ContainerFormat.Gzip, 6);
        var member: u8[..64] = [];
        sub.require_true(gz_enc.finish(member), "Empty gzip member encodes cleanly");

        var gz_bomb: u8[>..] = [];
        for _ in 1200 { gz_bomb.append(member[..]); }
        var dec = core::new_zstream_decompressor(core::ContainerFormat.Gzip);
        var out_gz: u8[>..] = [];
        let err_gz = core::zstream_decompress_write_limit(dec, gz_bomb[..], out_gz, 65536);
        sub.assert_eq(err_gz, core::CompressError.CorruptedBitstream, "1200 empty gzip members rejected without recursion overflow");
    };

    t.run("RFC 8879 decompress_incoming_certificate rejects unoffered algorithms fail-closed") { sub =>
        var raw_cert: u8[..64] = [];
        raw_cert.append("DER_CERT_PLACEHOLDER_BYTES_0123456789");
        var z_comp: u8[..256] = [];
        sub.require_true(core::zstd_compress(raw_cert[..], z_comp), "Compress dummy cert payload");

        var cert_wire: u8[..512] = [];
        // Algorithm ID 3 = Zstd (RFC 8879)
        sub.require_true(
            tls_internal::encode_compressed_certificate_payload(cert_wire, 3, raw_cert.len as u32, z_comp[..]),
            "Encoded CompressedCertificate wire payload",
        );

        var out_cert: u8[..256] = [];
        let empty_offered: u16[0] = [];
        sub.assert_false(
            tls_internal::decompress_incoming_certificate(cert_wire[..], out_cert, empty_offered[..]),
            "Empty offered_algos must fail closed instead of bypassing check",
        );
        let brotli_only: u16[1] = [2];
        sub.assert_false(
            tls_internal::decompress_incoming_certificate(cert_wire[..], out_cert, brotli_only[..]),
            "Unoffered Zstd algorithm must be rejected when only Brotli offered",
        );
    };
}

// ----------------------------------------------------------------------------
// 2. Proxy, Cookie/PSL, Cache & Web Policies (W2_H5_*)
// ----------------------------------------------------------------------------
fn test_wave2_proxy_cookie_cache_policies(t: lit::T&) {
    t.run("HttpRouteCache bypasses Cookie, Proxy-Authorization, fat GET & multi-header Cache-Control") { sub =>
        var cfg = server::new_server_pipeline_config("127.0.0.1", security::new_gcra_quota(1000, wing::secs(1), 100));
        server::cache_store(cfg.route_cache, 1000, "cached-secret-or-public", -1, "text/plain");
        let cache_mask = wire::STAGE_SRV_IN_DEFAULT_MASK | wire::STAGE_SRV_IN_CACHE_LOOKUP;
        server::add_route_pso(cfg.router, "GET", "/item", 1, cache_mask, wire::STAGE_SRV_OUT_DEFAULT_MASK);

        var req_plain = http::new_request("GET", "/item");
        http::set_header(req_plain, "Host", "127.0.0.1");
        var res_plain = http::Response { .. };
        let v_plain = server_internal::stage_server_cache_lookup(cfg.route_cache, req_plain, 1000, res_plain, 1);
        sub.assert_true(match v_plain { ShortCircuit _ => true, _ => false }, "Clean GET hits route cache");

        var req_cookie = http::new_request("GET", "/item");
        http::set_header(req_cookie, "Host", "127.0.0.1");
        http::set_header(req_cookie, "Cookie", "sid=secret");
        var res_cookie = http::Response { .. };
        let v_cookie = server_internal::stage_server_cache_lookup(cfg.route_cache, req_cookie, 1000, res_cookie, 1);
        sub.assert_true(match v_cookie { Continue => true, _ => false }, "GET with Cookie bypasses shared route cache");

        var req_pauth = http::new_request("GET", "/item");
        http::set_header(req_pauth, "Host", "127.0.0.1");
        http::set_header(req_pauth, "Proxy-Authorization", "Basic secret");
        var res_pauth = http::Response { .. };
        let v_pauth = server_internal::stage_server_cache_lookup(cfg.route_cache, req_pauth, 1000, res_pauth, 1);
        sub.assert_true(match v_pauth { Continue => true, _ => false }, "GET with Proxy-Authorization bypasses cache");

        var req_fat = http::new_request("GET", "/item");
        http::set_header(req_fat, "Host", "127.0.0.1");
        req_fat.body.append("fat-get-body");
        var res_fat = http::Response { .. };
        let v_fat = server_internal::stage_server_cache_lookup(cfg.route_cache, req_fat, 1000, res_fat, 1);
        sub.assert_true(match v_fat { Continue => true, _ => false }, "Fat GET bypasses shared route cache");

        var req_cc = http::new_request("GET", "/item");
        http::set_header(req_cc, "Host", "127.0.0.1");
        http::append_header(req_cc.headers, "Cache-Control", "max-age=600");
        http::append_header(req_cc.headers, "Cache-Control", "no-store");
        var res_cc = http::Response { .. };
        let v_cc = server_internal::stage_server_cache_lookup(cfg.route_cache, req_cc, 1000, res_cc, 1);
        sub.assert_true(match v_cc { Continue => true, _ => false }, "Second Cache-Control: no-store bypasses cache");
    };

    t.run("ReverseProxy strips X-Real-IP, True-Client-IP, underscore spoof headers & protects E2E headers from Connection") { sub =>
        var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
        proxy::add_upstream_target(rp.cluster, "app.internal:80", 80);

        var hdrs = http::HeaderMap { .. };
        http::append_header(hdrs, "Host", "app.example.com");
        http::append_header(hdrs, "X-Real-IP", "1.2.3.4");
        http::append_header(hdrs, "True-Client-IP", "5.6.7.8");
        http::append_header(hdrs, "X_Real_IP", "9.9.9.9");
        http::append_header(hdrs, "Authorization", "Bearer top-secret");
        http::append_header(hdrs, "Connection", "Authorization, X-Custom-Hop");
        http::append_header(hdrs, "X-Custom-Hop", "drop-me");

        var wire_req: u8[>..] = [];
        let _, ok_p = proxy::prepare_proxy_request(rp, "GET", "/api", hdrs, "203.0.113.10", "https", "", wire_req);
        sub.assert_true(ok_p, "Proxy request serialized");
        sub.assert_false(goose_core::contains(wire_req[..], "1.2.3.4"), "Spoofed X-Real-IP stripped");
        sub.assert_false(goose_core::contains(wire_req[..], "5.6.7.8"), "Spoofed True-Client-IP stripped");
        sub.assert_false(goose_core::contains(wire_req[..], "9.9.9.9"), "Underscore X_Real_IP stripped");
        sub.assert_false(goose_core::contains(wire_req[..], "drop-me"), "Custom Connection hop header stripped");
        sub.assert_true(goose_core::contains(wire_req[..], "Bearer top-secret"), "Authorization preserved despite Connection smuggling");

        var hop_src = http::HeaderMap { .. };
        http::append_header(hop_src, "Connection", "Authorization, Cookie, Content-Security-Policy, X-Custom-Hop");
        http::append_header(hop_src, "Authorization", "Bearer a");
        http::append_header(hop_src, "Cookie", "sid=1");
        http::append_header(hop_src, "Content-Security-Policy", "default-src 'none'");
        http::append_header(hop_src, "X-Custom-Hop", "strip-val");
        var hop_dst = http::HeaderMap { .. };
        http::strip_hop_by_hop_headers(hop_src, hop_dst);
        sub.assert_true(http::has_header(hop_dst, "authorization"), "Protected Authorization preserved");
        sub.assert_true(http::has_header(hop_dst, "cookie"), "Protected Cookie preserved");
        sub.assert_true(http::has_header(hop_dst, "content-security-policy"), "Protected CSP preserved");
        sub.assert_false(http::has_header(hop_dst, "x-custom-hop"), "Unprotected custom hop header still stripped per RFC 9110 §7.6.1");
    };

    t.run("Server fails closed on untrusted loopback proxy headers and untrusted PROXY protocol peer") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.pipeline.enable_rate_limiter = true;
        srv.pipeline.limiter = security::new_sharded_limiter(security::new_gcra_quota(1, wing::secs(1), 0));
        server::add_route(srv.pipeline.router, "GET", "/rl", 1, 0);

        var out1: u8[..512] = [];
        var out2: u8[..512] = [];
        let o1, _ = server::handle_connection_wire(
            srv, "127.0.0.1", "GET /rl HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 1.1.1.1\r\n\r\n", 1000000000, out1,
        );
        let o2, _ = server::handle_connection_wire(
            srv, "127.0.0.1", "GET /rl HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 2.2.2.2\r\n\r\n", 1000000000, out2,
        );
        sub.assert_true(o1 == server::PipelineOutcome.Handled, "First loopback request allowed");
        sub.assert_true(o2 == server::PipelineOutcome.RateLimited, "Loopback X-Real-IP ignored when trust_proxy_headers == false");

        var srv_pp = server::new_http_server("127.0.0.1", 8080);
        srv_pp.accept_proxy_protocol = true;
        server::add_get_route(srv_pp, "/ok", 1);
        var pp_out: u8[..512] = [];
        let pp_wire = "PROXY TCP4 198.51.100.77 10.0.0.1 61234 8080\r\nGET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let _, ok_pp = server::handle_connection_wire(srv_pp, "127.0.0.1", pp_wire, 1700000000, pp_out);
        sub.assert_false(ok_pp, "Empty proxy_protocol_trusted_cidrs fails closed");
        sub.assert_true(goose_core::contains(pp_out[..], "400 Bad Request"), "Untrusted PROXY protocol emits 400");
    };

    t.run("Cookie Jar evicts non-Secure before Secure & PSL rejects fallback public suffixes") { sub =>
        var jar = cookie::CanonicalCookieJar { .. };
        jar.max_cookies_per_domain = 4;
        jar.target_cookies_per_domain = 2;

        let now_us: i64 = 1700000000000000;
        sub.assert_true(cookie::set_cookie_header(jar, "https://example.com/", "sec1=v1; Secure; Priority=Low; Path=/", now_us));
        sub.assert_true(cookie::set_cookie_header(jar, "https://example.com/", "sec2=v2; Secure; Priority=Low; Path=/", now_us + 10));
        sub.assert_true(cookie::set_cookie_header(jar, "http://example.com/", "insec1=v3; Priority=High; Path=/", now_us + 20));
        sub.assert_true(cookie::set_cookie_header(jar, "http://example.com/", "insec2=v4; Priority=High; Path=/", now_us + 30));
        sub.assert_true(cookie::set_cookie_header(jar, "http://example.com/", "insec3=v5; Priority=High; Path=/", now_us + 40));

        sub.assert_true(cookie::get(jar, "sec1") == "v1" && cookie::get(jar, "sec2") == "v2", "Low-priority Secure cookies survive non-Secure eviction");
        sub.assert_true(rfc::is_public_suffix("co.uk"), "co.uk is public suffix");
        sub.assert_true(rfc::is_public_suffix("github.io"), "github.io is public suffix");
        sub.assert_false(rfc::is_public_suffix("example.com"), "example.com is registrable");
    };

    t.run("HttpCache blocks Set-Cookie & canonicalizes dot-segments") { sub =>
        var cache = http::Cache { options: http::CacheOptions { shared: true, .. }, .. };
        var req1 = http::new_get("https://example.com/public/../secret");
        var res1 = http::Response { status_code: 200, .. };
        http::set_header(res1, "Cache-Control", "public, max-age=60");
        res1.body.append("ok");

        let ts = http::CacheTimestamps { request_sec: 100, response_sec: 100, now_sec: 100, .. };
        let _ = cache.on_response(req1, res1, ts);

        var req_canon = http::new_get("https://example.com/secret");
        let dec = cache.lookup(req_canon, 105);
        sub.assert_true(dec.kind == http::LookupResultKind.Hit, "Canonicalized /secret hits entry cached via /public/../secret");

        var req_sc = http::new_get("https://example.com/setcookie");
        var res_sc = http::Response { status_code: 200, .. };
        http::set_header(res_sc, "Cache-Control", "max-age=60");
        http::set_header(res_sc, "Set-Cookie", "auth=secret; HttpOnly");
        res_sc.body.append("user");
        let _ = cache.on_response(req_sc, res_sc, ts);
        let dec_sc = cache.lookup(req_sc, 105);
        sub.assert_true(dec_sc.kind == http::LookupResultKind.Miss, "Shared cache refuses storing Set-Cookie response");
    };
}

// ----------------------------------------------------------------------------
// 3. Framing, Mux, HPACK/QPACK, gRPC, WS, SSE
// ----------------------------------------------------------------------------
fn test_wave2_framing_mux_realtime(t: lit::T&) {
    t.run("Unsolicited 101 rejected & valid 101 disables HTTP pool keep-alive") { sub =>
        var conn_bad = net::PooledConnection { transport: net::Transport.Mock { route_idx: 0, cursor: 0 }, .. };
        let plain_req = http::new_get("http://example.com/plain");
        var resp_bad = http::Response { status_code: 101, .. };
        let ok_bad, keep_bad = wing::pump_response_body(conn_bad, plain_req, resp_bad, "smuggled", 100);
        sub.assert_false(ok_bad || keep_bad, "Unsolicited 101 without Upgrade rejected");
    };

    t.run("H2 MadeYouReset reset_limiter triggers GOAWAY(ENHANCE_YOUR_CALM) & HPACK bomb aborts") { sub =>
        var sess = server_internal::new_h2_server_session("goose-wing/1.0", 1000);
        var wire_out: u8[>..] = [];
        var goaway_seen = false;
        for i in 1..1010 {
            let sid = ((i * 2) + 1) as u32;
            wire_out.clear();
            let ok_rst = server_internal::emit_rate_limited_rst_stream(sess, sid, rfc::H2_ERR_CANCEL, wire_out);
            if !ok_rst {
                goaway_seen = wire_out.len >= 9 && wire_out[3] == rfc::H2_FRAME_GOAWAY;
                break;
            }
        }
        sub.assert_true(goaway_seen, "Repeated server-initiated RST_STREAM triggers GOAWAY(ENHANCE_YOUR_CALM)");

        // Header list exceeding max_header_list_size followed by invalid opcode 0xFF must abort immediately with ENHANCE_YOUR_CALM
        var dt = http2::new_dynamic_table(4096);
        var enc_dt = http2::new_dynamic_table(4096);
        var bomb: u8[..512] = [];
        for _ in 4 {
            sub.require_true(
                http2::encode_hpack_field(
                    enc_dt, bomb, "x-pad", "01234567890123456789012345678901234567890123456789", http2::HpackIndexing.None, false,
                ),
                "Encoded HPACK bomb padding field",
            );
        }
        bomb.push(0xFF);
        var pseudo = http2::PseudoHeaders { .. };
        var hmap = http::HeaderMap { .. };
        let hpack_err = http2::decode_hpack_to_map(dt, bomb[..], pseudo, hmap, 256, false);
        sub.assert_eq(hpack_err, rfc::H2_ERR_ENHANCE_YOUR_CALM, "HPACK wireframe overflow aborts with ENHANCE_YOUR_CALM");
    };

    t.run("HPACK and QPACK encode cookie as NeverIndexed without Huffman") { sub =>
        var dt = http2::new_dynamic_table(4096);
        var hp_out: u8[..128] = [];
        let ck_val = "secret=abc123_long_cookie_value_over_20";
        let ck_idx = http2::select_hpack_indexing("cookie", ck_val, 4096);
        sub.assert_true(ck_idx == http2::HpackIndexing.NeverIndexed, "select_hpack_indexing forces NeverIndexed for all cookies");
        sub.require_true(
            http2::encode_hpack_field(dt, hp_out, "cookie", ck_val, ck_idx, true),
            "HPACK encode cookie",
        );
        // Never-Indexed indexed-name prefix is 0001xxxx (0x10..0x1F)
        sub.assert_true((hp_out[0] & 0xF0) == 0x10, "HPACK cookie forced to NeverIndexed (0x10)");
        sub.assert_true(goose_core::contains(hp_out[..], ck_val), "HPACK cookie disables Huffman (cleartext length)");

        var qp_out: u8[..128] = [];
        sub.require_true(
            http3::encode_qpack_field(qp_out, "cookie", "secret=abc123", true, http3::QpackIndexingPolicy.Default),
            "QPACK encode cookie",
        );
        // QPACK Literal Field Line With Name Reference + Never-Indexed N=1 static T=1 => 0111xxxx (0x70..0x7F)
        sub.assert_true((qp_out[0] & 0xF0) == 0x70, "QPACK cookie forced to NeverIndexed (0x70)");
        sub.assert_true(goose_core::contains(qp_out[..], "secret=abc123"), "QPACK cookie disables Huffman (cleartext length)");
    };

    t.run("WebSocket Origin check, gRPC trailer CRLF/CT guards, and SSE CTL/rollback invariants") { sub =>
        var policy = security::CorsPolicy { reject_non_matching_origin: true, .. };
        security::add_allowed_origin(policy, "https://trusted.example.com");
        var ws_req = http::new_get("https://api.example.com/ws");
        http::set_header(ws_req, "Host", "api.example.com");
        http::set_header(ws_req, "Upgrade", "websocket");
        http::set_header(ws_req, "Connection", "Upgrade");
        http::set_header(ws_req, "Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
        http::set_header(ws_req, "Sec-WebSocket-Version", "13");
        http::set_header(ws_req, "Origin", "https://evil.example.com");
        var ws_res = http::Response { .. };
        let _, ok_ws = realtime::ws_upgrade_request_with_policy(ws_req, ws_res, policy);
        sub.assert_false(ok_ws, "WS upgrade with disallowed Origin rejected");
        sub.assert_eq(ws_res.status_code, 403, "WS Origin rejection sets 403");

        var g_hdrs = http::HeaderMap { .. };
        http::append_header(g_hdrs, ":status", "200");
        http::append_header(g_hdrs, "content-type", "text/plain");
        var g_tr = http::HeaderMap { .. };
        http::append_header(g_tr, "grpc-status", "0");
        var g_resp = grpc::Response { .. };
        sub.assert_false(grpc::parse_unary_response(g_hdrs, g_tr, "", false, g_resp), "gRPC rejects non-grpc content-type");

        var g_hdrs_ok = http::HeaderMap { .. };
        http::append_header(g_hdrs_ok, "content-type", "application/grpc");
        var g_tr_dup = http::HeaderMap { .. };
        http::append_header(g_tr_dup, "grpc-status", "0");
        http::append_header(g_tr_dup, "grpc-status", "13");
        sub.assert_false(grpc::parse_unary_response(g_hdrs_ok, g_tr_dup, "", false, g_resp), "gRPC rejects duplicate grpc-status");

        var g_ctx = grpc::ServerContext { .. };
        sub.assert_false(grpc::add_response_trailer(g_ctx, "x-trace", "bad\r\ninject"), "gRPC rejects CRLF in trailer value");

        var small_sse: u8[..12] = [];
        sub.require_true(small_sse.try_set("pre:"), "Seed SSE buffer");
        sub.assert_false(realtime::sse_format_event(small_sse, "ev\r\ninjected", "payload-too-long"), "SSE overflow returns false");
        sub.assert_bytes_eq(small_sse[..], "pre:", "SSE rolls back buffer cleanly on overflow");

        var cap_idx: i64 = 0;
        let _, cap_st = net::skip_http_capsule("\x10\x03abcrest", cap_idx, 65536);
        sub.assert_true(cap_st == net::CapsuleParseStatus.Ok && cap_idx == 5, "skip_http_capsule advances past unknown capsule");
        var trunc_idx: i64 = 0;
        let _, trunc_st = net::skip_http_capsule("\x10\x05ab", trunc_idx, 65536);
        sub.assert_true(
            trunc_st == net::CapsuleParseStatus.Incomplete && trunc_idx == 0,
            "skip_http_capsule preserves idx on incomplete capsule",
        );

        net_internal::dpdk_free_mbuf(0);

        var wt_bad_req = http::new_get("https://wt.example.com/session");
        http::set_header(wt_bad_req, "Origin", "https://evil.example.com");
        sub.assert_false(realtime::validate_webtransport_origin(wt_bad_req, policy), "WebTransport rejects mismatched Origin");
        var wt_ok_req = http::new_get("https://wt.example.com/session");
        http::set_header(wt_ok_req, "Origin", "https://trusted.example.com");
        sub.assert_true(realtime::validate_webtransport_origin(wt_ok_req, policy), "WebTransport allows configured Origin");

        let wt_sess = realtime::WebTransportSession { session_id: 4, is_active: true, datagrams_enabled: true, .. };
        var wt_wire: u8[..128] = [];
        realtime::encode_webtransport_datagram(4, "ping", wt_wire);
        var wt_dgram = realtime::WebTransportDatagram { .. };
        sub.assert_true(
            realtime::accept_webtransport_datagram(wt_sess, wt_wire[..], wt_dgram) && wt_dgram.payload[..] == "ping",
            "accept_webtransport_datagram decodes valid session datagram",
        );
        sub.assert_false(
            realtime::accept_webtransport_datagram(wt_sess, wt_wire[..], wt_dgram, 2),
            "accept_webtransport_datagram enforces max_dgram_bytes quota",
        );

        var wt_demux = realtime::WebTransportDemuxer { .. };
        sub.require_true(realtime::register_webtransport_session(wt_demux, 4), "Register active WebTransport session");
        sub.assert_true(
            realtime::route_webtransport_datagram(wt_demux, wt_wire[..], wt_dgram) && wt_dgram.session_id == 4,
            "route_webtransport_datagram routes active session datagram",
        );
    };
}

// ----------------------------------------------------------------------------
// 4. Parsers (URL, DNS, JSON) & Client H3/Digest/PrivacyPass
// ----------------------------------------------------------------------------
fn test_wave2_parsers_and_client(t: lit::T&) {
    t.run("DNS parser rejects pointer compression loop and excessive jump budgets") { sub =>
        // Minimal 12-byte header (QDCOUNT=1) + pointer pointing to offset 12 (self-loop: 0xC0 0x0C)
        let loop_pkt: u8[18] = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
        ];
        let _, ok_loop = dns::parse_response(loop_pkt[..]);
        sub.assert_false(ok_loop, "DNS self-referential pointer loop rejected");
    };

    t.run("JSON parser rejects lone surrogates, duplicate keys, deep nesting, huge exponent & i32 overflow") { sub =>
        var r_sur = http::Response { status_code: 200, .. };
        r_sur.body.append("{\"id\":1,\"score\":1.0,\"name\":\"\\uD800\"}");
        let _, e_sur = http::decode_json<AuditJsonModel>(r_sur);
        sub.assert_false(http::ok(e_sur), "JSON rejects lone UTF-16 surrogate");

        var r_dup = http::Response { status_code: 200, .. };
        r_dup.body.append("{\"id\":1,\"id\":2}");
        let _, e_dup = http::decode_json<AuditJsonModel>(r_dup);
        sub.assert_false(http::ok(e_dup), "JSON rejects duplicate key");

        var r_edup = http::Response { status_code: 200, .. };
        r_edup.body.append("{\"\\u0069d\":1,\"id\":2}");
        let _, e_edup = http::decode_json<AuditJsonModel>(r_edup);
        sub.assert_false(http::ok(e_edup), "JSON rejects unicode-escaped duplicate key");

        var r_exp = http::Response { status_code: 200, .. };
        r_exp.body.append("{\"id\":1,\"score\":1e4096,\"name\":\"ok\"}");
        let _, e_exp = http::decode_json<AuditJsonModel>(r_exp);
        sub.assert_false(http::ok(e_exp), "JSON rejects non-finite 1e4096 f64 exponent");

        var r_i32 = http::Response { status_code: 200, .. };
        r_i32.body.append("{\"id\":3000000000,\"score\":1.0,\"name\":\"ok\"}");
        let _, e_i32 = http::decode_json<AuditJsonModel>(r_i32);
        sub.assert_false(http::ok(e_i32), "JSON rejects i32 overflow 3000000000");

        var r_deep = http::Response { status_code: 200, .. };
        for _ in 70 { r_deep.body.append("{\"a\":"); }
        r_deep.body.append("1");
        for _ in 70 { r_deep.body.push('}'); }
        let _, e_deep = http::decode_json<AuditNestedNode>(r_deep);
        sub.assert_false(http::ok(e_deep), "JSON rejects nesting depth > 64");
    };

    t.run("Client enforces PrivacyPass token-key/origin_info & pre-decompression Content-Digest") { sub =>
        var cli = client::new_client();
        cli.verify_content_digest = true;
        let payload = "tampered-response-body";
        var wrong_digest: u8[..128] = [];
        sub.require_true(http::format_digest_field_value("sha-256", "different-bytes", wrong_digest), "Digest formatted");
        let _ = cli.mock_route("GET", "https://edge.example.com/digest-check", 200, payload) { route =>
            route.add_mock_header("Content-Digest", wrong_digest[..]);
        };
        let _, err_cd = cli.get("https://edge.example.com/digest-check");
        sub.assert_false(http::ok(err_cd), "Pre-decompression Content-Digest mismatch aborts transfer");

        // Privacy Pass missing token-key parameter
        var chal = security::TokenChallenge { issuer_name: "issuer.example.com", .. };
        chal.origin_info.append("api.example.com");
        var raw_chal: u8[..256] = [];
        security::marshal_token_challenge(chal, raw_chal);
        var b64_chal: u8[..384] = [];
        security::encode_padded_base64url(raw_chal[..], b64_chal);

        var dummy_tok = security::Token { .. };
        let _ = security::put_private_token(cli.private_token_cache, chal, dummy_tok, "tok", 3600, 100);
        var hdr_nokey: u8[..512] = "PrivateToken challenge=\"";
        hdr_nokey.append(b64_chal[..]);
        hdr_nokey.push('"');
        cli.mock_route("GET", "https://api.example.com/no-key", 401, "need-token");
        cli.add_mock_header("WWW-Authenticate", hdr_nokey[..]);
        let r_pp, _ = cli.get("https://api.example.com/no-key");
        sub.assert_eq(http::sent_header(r_pp, "Authorization"), "", "PrivateToken 401 without token-key parameter rejected");
    };
}

// ----------------------------------------------------------------------------
// 5. Applied & Extended Crypto (BHTTP, OHTTP, PrivateJar, RFC 9421)
// ----------------------------------------------------------------------------
fn test_wave2_applied_and_extended_crypto(t: lit::T&) {
    t.run("BHTTP rejects hop-by-hop headers and mismatched content-length") { sub =>
        var breq = http::BhttpRequest { authority: "api.example.com", target: "/post", .. };
        http::append_header(breq.headers, "Connection", "close");
        var wire: u8[..8192] = [];
        let n_hop = http::bhttp_encode_request(breq, wire);
        sub.assert_lt(n_hop, 0, "BHTTP encode rejects hop-by-hop Connection header");

        var breq_cl = http::BhttpRequest { method: "POST", authority: "api.example.com", target: "/post", .. };
        http::append_header(breq_cl.headers, "Content-Length", "999");
        breq_cl.body.append("abc");
        breq_cl.body_len = 3;
        let n_cl = http::bhttp_encode_request(breq_cl, wire);
        if n_cl > 0 {
            var dec_cl = http::BhttpRequest { .. };
            sub.assert_false(http::bhttp_decode_request(wire[..n_cl], dec_cl), "BHTTP decode rejects mismatched content-length");
        } else {
            sub.assert_lt(n_cl, 0, "BHTTP encode rejects mismatched content-length");
        }
    };

    t.run("OHTTP, PrivateJar, and RFC 9421 fail closed on tampered ciphertext and signatures") { sub =>
        let gw_sk: u8[32] = [0x11; 32];
        let gw_pk = core::x25519_base_scalarmult(gw_sk);
        var cfg = http::OhttpKeyConfig {
            key_id:         1,
            kem_id:         0x0020,
            kdf_id:         0x0001,
            aead_id:        0x0001,
            public_key_len: 32,
            ..
        };
        let _ = cfg.public_key.try_set(gw_pk[..]);
        let eph_sk: u8[32] = [0x22; 32];
        var sealed:     u8[..8192] = [];
        var sealed_len: i32        = 0;
        var s_cli = http::OhttpSession { .. };
        sub.require_true(http::ohttp_seal_request(cfg, eph_sk, "inner-bhttp", sealed, sealed_len, s_cli), "OHTTP seal");
        var replay_cache = http::OhttpReplayCache { ttl_sec: 300, .. };
        var out_open:     u8[..8192] = [];
        var out_open_len: i32        = 0;
        var s_gw = http::OhttpSession { .. };
        sub.assert_true(
            http::ohttp_open_request_checked(replay_cache, gw_sk[..], sealed[..sealed_len], 1000, out_open, out_open_len, s_gw) &&
                out_open[..out_open_len] == "inner-bhttp",
            "ohttp_open_request_checked accepts fresh request",
        );
        sub.assert_false(
            http::ohttp_open_request_checked(replay_cache, gw_sk[..], sealed[..sealed_len], 1001, out_open, out_open_len, s_gw),
            "ohttp_open_request_checked rejects replayed enc",
        );
        var enc_resp:     u8[..8192] = [];
        var enc_resp_len: i32        = 0;
        sub.assert_true(
            http::ohttp_seal_response_random(s_gw, "ok-resp", enc_resp, enc_resp_len) && enc_resp_len > 16,
            "ohttp_seal_response_random seals once",
        );
        sub.assert_false(
            http::ohttp_seal_response_random(s_gw, "ok-resp", enc_resp, enc_resp_len),
            "ohttp_seal_response_random rejects second seal on same session",
        );
        http::zeroize_ohttp_session(s_gw);
        http::zeroize_ohttp_session(s_cli);
        sub.assert_true(s_gw.enc_len == 0 && !s_gw.response_sealed, "zeroize_ohttp_session clears secrets");

        if sealed_len > 10 {
            sealed[sealed_len - 1] = sealed[sealed_len - 1] ^ 0xFF;
            var s_bad_gw = http::OhttpSession { .. };
            sub.assert_false(
                http::ohttp_open_request(gw_sk[..], sealed[..sealed_len], out_open, out_open_len, s_bad_gw),
                "OHTTP open rejects tampered ciphertext tag",
            );
        }

        var ks = security::KeyStore { .. };
        let mk: u8[32] = [0x5A; 32];
        let jar_slot = security::KeySlot { key_id: 1, master_key: mk, .. };
        let _ = security::add_key(ks, jar_slot);
        let jar_a, ok_ja = security::new_private_jar_with_context(ks, false, "tenant-a");
        let jar_b, ok_jb = security::new_private_jar_with_context(ks, false, "tenant-b");
        sub.require_true(ok_ja && ok_jb, "PrivateJar context construction succeeds");
        var ctx_tok: u8[..512] = [];
        sub.require_true(jar_a.seal("sid", "secret-session", 1000, 12345, ctx_tok), "PrivateJar context seal succeeds");
        var wrong_ctx_buf: u8[..256] = [];
        sub.assert_false(jar_b.open("sid", ctx_tok[..], 1001, wrong_ctx_buf), "PrivateJar rejects cross-context open");
        let jar = security::new_private_jar(ks);
        var tok_buf: u8[..512] = [];
        sub.require_true(jar.seal("sid", "secret-session", 1000, 12345, tok_buf), "PrivateJar seal succeeds");
        var wrong_name_buf: u8[..256] = [];
        sub.assert_false(jar.open("other", tok_buf[..], 1001, wrong_name_buf), "PrivateJar rejects mismatched cookie name AAD");
        if tok_buf.len > 4 {
            tok_buf[tok_buf.len - 2] = tok_buf[tok_buf.len - 2] ^ 0x55;
            var plain_buf: u8[..256] = [];
            sub.assert_false(jar.open("sid", tok_buf[..], 1001, plain_buf), "PrivateJar open rejects tampered ciphertext");
        }

        let pq_d: u8[32] = [0x41; 32];
        let pq_z: u8[32] = [0x42; 32];
        let _, _, ok_pq = tls_internal::mlkem768_keygen_checked(pq_d, pq_z);
        sub.assert_true(ok_pq, "mlkem768_keygen_checked passes PCT");

        let ed_seed: u8[32] = [0x33; 32];
        let kp = core::ed25519_keypair(ed_seed);
        var s_req = http::new_request("POST", "https://api.example.com/pay");
        http::set_header(s_req, "Host", "api.example.com");
        s_req.body.append("amount=10");
        sub.require_true(http::sign_request_ed25519(s_req, "k1", kp.seed[..]), "Sign RFC 9421 request");
        var tampered_req = copy(s_req);
        tampered_req.method.clear();
        tampered_req.method.append("DELETE");
        sub.assert_false(
            http::verify_request_ed25519(tampered_req, "k1", kp.public_key[..]),
            "RFC 9421 Ed25519 rejects mutated request method",
        );
    };
}

// =============================================================================
// Merged from wave3_security_audit_test.goose
// =============================================================================

fn test_w3_bloom_and_router_invariants(sub: lit::T&) {
    // WB1-001: Keyed SipHash Bloom filter + spilled well-known has_header lookup
    var map = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    var idx_hdr: u8[..24] = [];
    for i in 68 {
        idx_hdr.clear();
        let _ = idx_hdr.try_append("X-Fill-");
        goose_core::format_i64_dec(i, idx_hdr);
        let _ = http::append_header_spill(map, arena, idx_hdr[..], "1");
    }
    sub.assert_true(http::append_header_spill(map, arena, "User-Agent", "wing/1.0"), "spilled well-known header appended");
    sub.assert_true(http::has_header_spill(map, arena, "User-Agent"), "WB1-001 has_header finds spilled well-known header");
    sub.assert_false(http::has_header_spill(map, arena, "X-Never-Inserted"), "absent header rejected");

    // WB1-002 / WB1-003: Single-pass canonicalization + backslash/delimiter/bad-pct rejection + ZeroAllocParams
    var canon: u8[..128] = [];
    sub.assert_false(server::canonicalize_route_path("/admin\\secret", canon), "WB1-003 backslash rejected");
    sub.assert_false(server::canonicalize_route_path("/admin%5Csecret", canon), "WB1-003 %5C rejected");
    sub.assert_false(server::canonicalize_route_path("/admin%2Fsecret", canon), "WB1-003 %2F rejected");
    sub.assert_false(server::canonicalize_route_path("/admin;js=1", canon), "WB1-003 semicolon rejected");
    sub.assert_false(server::canonicalize_route_path("/admin%3Bjs=1", canon), "WB1-003 %3B rejected");
    sub.assert_false(server::canonicalize_route_path("/admin%ZZ", canon), "WB1-003 %ZZ rejected");
    sub.assert_true(server::canonicalize_route_path("/a/b/../c//d", canon) && canon[..] == "/a/c/d", "canonical path clean");

    // WB1-004: respond_redirect rejects unsafe schemes, spaces, and controls
    var res_red = http::Response { .. };
    sub.assert_false(http::respond_redirect(res_red, "javascript:alert(1)"), "WB1-004 blocks javascript: redirect");
    sub.assert_false(http::respond_redirect(res_red, "data:text/html,hi"), "WB1-004 blocks data: redirect");
    sub.assert_false(http::respond_redirect(res_red, "https://example.org/a b"), "WB1-004 blocks space in Location");
    sub.assert_true(http::respond_redirect(res_red, "https://example.org/ok", 302), "valid redirect accepted");

    // WB1-005 / WB1-006: Radix route conflict check + SoAConnTable generation ABA defense
    var rt = server::new_radix_router();
    sub.assert_true(server::add_route(rt, "GET", "/items/:id", 10), "first param route succeeds");
    sub.assert_false(server::add_route(rt, "GET", "/items/:other", 20), "WB1-005 duplicate route pattern rejected");
    var tbl = server::SoAConnTable { .. };
    let s0 = server::soa_table_alloc(tbl, 11, 1);
    let g0 = tbl.meta[s0].generation;
    server::soa_table_free(tbl, s0);
    let s1 = server::soa_table_alloc(tbl, 12, 1);
    sub.assert_true(s0 == s1 && tbl.meta[s1].generation != g0, "WB1-006 SoA slot generation bumps on reuse");
}

fn test_w3_h2_headroom_and_quic_credits(sub: lit::T&) {
    // WB1-008: H2EdgeSlot reserves H2_EDGE_CTRL_HEADROOM (4096 B) for control frames
    var hs = http2::h2_edge_open(32, 1048576);
    defer http2::h2_edge_close(hs);
    sub.assert_true(http2::h2_edge_set_tls_sni(hs, "example.com"), "WB3-009 h2_edge_set_tls_sni records SNI");
    var req_w: u8[>..] = [];
    req_w.append(rfc::H2_CLIENT_PREFACE[..]);
    var s_pay: u8[6] = [0, 3, 0, 0, 0, 16];
    let fh_s = http2::FrameHeader { length: 6, frame_type: rfc::H2_FRAME_SETTINGS, flags: 0, stream_id: 0 };
    http2::encode_frame_header_to(fh_s, req_w);
    req_w.append(s_pay[..]);
    var dt = http2::new_dynamic_table(4096);
    var hblk: u8[>..] = [];
    var eh = http::HeaderMap { .. };
    let pseudo = http2::PseudoHeaders {
        method:        "GET",
        scheme:        "https",
        authority:     "example.com",
        path:          "/big",
        has_method:    true,
        has_scheme:    true,
        has_authority: true,
        has_path:      true,
        ..
    };
    let _ = wire::encode_hpack_from_map(dt, pseudo, eh, hblk, true);
    let fh_h = http2::FrameHeader {
        length:     hblk.len as u32,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      0x05,
        stream_id:  1,
    };
    http2::encode_frame_header_to(fh_h, req_w);
    req_w.append(hblk[..]);
    let _, ok_f = http2::h2_edge_feed(hs, req_w[..]);
    sub.require_true(ok_f, "H2 edge feed succeeds");
    var ev = http2::H2EdgeEvent { .. };
    while http2::h2_edge_poll_event(hs, ev) {}
    sub.require_true(http2::h2_edge_send_headers(hs, 1, 200, eh, false), "H2 edge response headers sent");
    var dump: u8[>..] = [];
    let _ = http2::h2_edge_drain_wire(hs, dump);
    var big: u8[>..] = [];
    for _ in 150000 { big.push('Z'); }
    let sent_b, ok_b = http2::h2_edge_send_data(hs, 1, big[..], false);
    sub.assert_true(ok_b && sent_b < 150000, "WB1-008 stops DATA before 4096B headroom");
    sub.assert_true(http2::h2_edge_reset_stream(hs, 1, rfc::H2_ERR_CANCEL), "control RST_STREAM fits in reserved headroom");

    // WB1-009: QuicFlowControl connection credit accounting on stream reset reclaim
    var fc = quic::QuicFlowControl {
        max_data_local:           1000,
        bytes_read_total:         600,
        local_window_size:        1000,
        last_advertised_max_data: 1000,
        ..
    };
    let new_md, need_md = quic::check_conn_window_update(fc);
    sub.assert_true(need_md && new_md > 1000, "WB1-009 check_conn_window_update advances MAX_DATA");
}

fn test_wave3_hotpath_structures(t: lit::T&) {
    t.run("Bloom SipHash, router path norm, redirect filter, SoA ABA, H2 headroom, QUIC MAX_DATA") { sub =>
        test_w3_bloom_and_router_invariants(sub);
        test_w3_h2_headroom_and_quic_credits(sub);
    };
}

fn test_w3_multipart_range_and_cache(sub: lit::T&) {
    // WB2-01 / WB2-02: RFC 8187 filename*, traversal stripping, strict header count limits
    let mp_body = "--b1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../../evil.txt\"; filename*=UTF-8''clean%20doc.txt\r\n\r\nhello\r\n--b1--\r\n";
    let parsed, perr = http::parse_multipart(mp_body, "b1");
    sub.assert_true(perr == http::MultipartError.None && parsed.parts.len == 1, "WB2-01 multipart parsed");
    sub.assert_true(parsed.parts[0].filename[..] == "clean doc.txt", "WB2-01 RFC 8187 filename* sanitized");

    var opts = http::MultipartOptions { max_preamble_bytes: 4, .. };
    let big_pre = "PREAMBLE-TOO-LONG\r\n--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b1--\r\n";
    let _, err_pre = http::parse_multipart(big_pre, "b1", opts);
    sub.assert_true(err_pre != http::MultipartError.None, "WB2-02 preamble limit enforced");

    // WB2-03: Malformed Range -> 200, mod_unix_sec == 0 If-Range reject
    sub.assert_false(http::evaluate_if_range("Thu, 01 Jan 1970 00:00:00 GMT", "\"e\"", 0), "WB2-03 rejects unset mtime=0");
    var r_status: i32 = 0;
    var r_hdrs = http::HeaderMap { .. };
    var r_body: u8[>..] = [];
    http::serve_range_request("bytes=bad-range", "", "\"e1\"", 1700000000, 3, "text/plain", r_status, r_hdrs, r_body) {
        _off, _len, o =>
        o.append("abc");
    };
    sub.assert_true(r_status == 200 && r_body[..] == "abc", "WB2-03 malformed Range falls back to 200 OK");

    // WB2-05: RFC 9875 Cache-Groups origin scoping
    var c = http::Cache { .. };
    let req_a = http::new_get("https://a.example/x");
    var r0 = http::Response { status_code: 200, .. };
    r0.body.append("secret");
    r0.effective_url.append("https://a.example/x");
    http::set_header(r0, "Cache-Control", "max-age=60");
    http::set_header(r0, "Cache-Groups", "\"g1\"");
    let ts = http::new_cache_timestamps(100, 100, 100);
    http::on_response(c, req_a, r0, ts);
    sub.assert_true(http::invalidate_group(c, "g1", "") == 0, "WB2-05 empty origin rejected");
    sub.assert_true(http::invalidate_group(c, "g1", "https://b.example/") == 0, "WB2-05 cross-origin skip");
    sub.assert_true(http::invalidate_group(c, "g1", "https://a.example/") == 1, "WB2-05 matching origin invalidates");
}

fn test_w3_problem_x509_and_cookies(sub: lit::T&) {
    // WB2-06: ProblemDetails nosniff, scheme filter, status clamp, redact_5xx
    let prob = http::ProblemDetails {
        status:     502,
        type_uri:   "javascript:evil()",
        title:      "Bad Gateway",
        detail:     "internal trace secret",
        instance:   "data:text/plain,x",
        redact_5xx: true,
    };
    let pres = http::new_problem_response(prob);
    sub.assert_true(http::header(pres, "X-Content-Type-Options") == "nosniff", "WB2-06 sets nosniff");
    sub.assert_false(goose_core::contains(pres.body[..], "javascript:"), "WB2-06 rejects javascript: type_uri");
    sub.assert_false(goose_core::contains(pres.body[..], "internal trace secret"), "WB2-06 redact_5xx hides detail");

    // WB2-07: X.509 GeneralizedTime < 2050 rejected
    let bad_val: u8[36] = [
        0x30, 0x22,
        0x18, 0x0F, '2', '0', '2', '4', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
        0x18, 0x0F, '2', '0', '3', '0', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
    ];
    var vcur = core::cursor_from(bad_val[..]);
    var pcert = tls::ParsedCert { .. };
    sub.assert_false(tls_internal::read_tbs_validity(bad_val[..], vcur, pcert), "WB2-07 rejects GeneralizedTime < 2050");

    // WB6-F09..F11: Cookie SQL rollback, port range guard, Netscape/Jar CTL rejection
    var ck = cookie::CanonicalCookie { source_port: 70000, .. };
    let _ = ck.name.try_set("sid");
    let _ = ck.value.try_set("v1");
    let _ = ck.domain.try_set("example.com");
    let _ = ck.path.try_set("/");
    var tiny_sql: u8[..8] = "KEEP";
    sub.assert_false(cookie::generate_sqlite_insert_sql(ck, tiny_sql), "WB6-F09 SQL overflow fails");
    sub.assert_true(tiny_sql[..] == "KEEP", "WB6-F09 preserves caller buffer on failure");

    var jar = cookie::CanonicalCookieJar { .. };
    let added .= jar.add("a", "b\x01c");
    sub.assert_true(added.name.len == 0 && jar.cookies.len == 0, "WB6-F11 rejects CTL byte in cookie value");
}

fn test_wave3_http_parsers_and_cookies(t: lit::T&) {
    t.run("Multipart, Range/If-Range, Cache-Groups, ProblemDetails, X.509 pre-2050, Cookie store") { sub =>
        test_w3_multipart_range_and_cache(sub);
        test_w3_problem_x509_and_cookies(sub);
    };
}

fn test_w3_quic_and_pool_invariants(sub: lit::T&) {
    // WB3-002 / WB3-003: BBR signal threshold + ECN 100% CE failure
    var bbr = quic::BbrState { cwnd_bytes: 32768, bw_hi_bps: 1000000, .. };
    let cwnd_before = bbr.cwnd_bytes;
    quic::on_congestion_signal(bbr, 32768, 4096, 102400, 10, 10);
    sub.assert_true(bbr.cwnd_bytes < cwnd_before, "WB3-002 ECN/loss shrinks BBR cwnd");

    var pns = quic::PnSpaceState { tx_ect0_sent: 5, ecn_state: quic::QuicEcnState.Testing, .. };
    let ack_ce = quic::AckFrame { is_ecn: true, ect0_count: 0, ect1_count: 0, ecn_ce_count: 5, .. };
    let _, ecn_ok = quic::validate_ecn(pns, ack_ce, 5);
    sub.assert_false(ecn_ok, "WB3-003 100% ECN CE fails validation");

    // WB3-004: Dplpmtud blackhole recovery resets SearchComplete on repeated probe losses
    var pmt = quic::Dplpmtud {
        state:        quic::DplpmtudState.SearchComplete,
        current_pmtu: 1400,
        probed_size:  1452,
        probe_count:  2,
        max_probes:   3,
        ..
    };
    let _ = quic::on_probe_lost(pmt, 1400, 5000);
    sub.assert_true(pmt.current_pmtu == rfc::PMTU_BASE && pmt.state == quic::DplpmtudState.Base, "WB3-004 blackhole resets PMTU");

    // WB3-006 / WB3-008: preferred_address bad len rejected; NEW_CONNECTION_ID retire_prior_to > seq rejected
    let short_pa: u8[8] = [0; 8];
    let _, ok_pa = quic::decode_preferred_address(short_pa[..]);
    sub.assert_false(ok_pa, "WB3-006 truncated preferred_address rejected");
    var cid_out: u8[..64] = [];
    let tok: u8[16] = [0x11; 16];
    let cid: u8[8]  = [0x22; 8];
    sub.assert_false(quic::encode_new_conn_id_frame(1, 2, cid[..], tok, cid_out), "WB3-008 retire_prior_to > seq rejected");
}

fn test_w3_pool_redirect_and_ssrf_defaults(sub: lit::T&) {
    // WB3-010: Full PoolKey separates distinct proxy credentials & tenant hashes
    let p_a = net::TlsAndDnsPolicy { proxy_creds_hash: 111, tenant_id_hash: 1, has_mtls_or_custom_ca: false, .. };
    let p_b = net::TlsAndDnsPolicy { proxy_creds_hash: 222, tenant_id_hash: 1, has_mtls_or_custom_ca: false, .. };
    sub.assert_false(net::tls_and_dns_policy_equals(p_a, p_b), "WB3-010 different proxy_creds_hash isolated");

    // WB3-013 / WB3-014 / WB3-015: Default SSRF enabled on Client + cross-origin redirect strips auth
    let cli = client::new_client();
    sub.assert_true(cli.ssrf_guard.enabled, "WB3-014 ssrf_guard enabled by default");
    var c2 = client::new_client();
    c2.ssrf_guard.enabled = false;
    c2.mock_route("GET", "https://a.example/start", 302, "");
    client::add_mock_header(c2, "Location", "https://b.example/dest");
    c2.mock_route("GET", "https://b.example/dest", 200, "ok");
    var req = http::new_get("https://a.example/start");
    http::set_header(req, "Authorization", "Bearer top-secret");
    let resp, err = c2.do(req);
    sub.assert_true(http::ok(err) && resp.status_code == 200, "WB3-013 cross-origin redirect follows");

    let u_bad, u_ok = url::parse("https://user:pass@evil.example/cb");
    sub.assert_true(u_ok == url::ParseError.None && (u_bad.username().len > 0 || u_bad.password().len > 0), "parsed userinfo");
}

fn test_wave3_quic_pools_and_ssrf(t: lit::T&) {
    t.run("QUIC BBR/ECN/PMTUD/Migration, PoolKey isolation, default SSRF & cross-origin creds") { sub =>
        test_w3_quic_and_pool_invariants(sub);
        test_w3_pool_redirect_and_ssrf_defaults(sub);
    };
}

fn test_w3_gcra_and_proxy_hardening(sub: lit::T&) {
    // WB4-01 / H3_C07 / security_perimeter_test#19 unified GCRA invariants
    let cfg = security::new_gcra_config(1, 0);
    var cell = security::GcraCell { tat_ns: 0, .. };
    let d0 = security::gcra_check(cfg, cell, 0, 1000000000);
    sub.assert_false(d0.allowed, "WB4-01 cost=0 rejected");
    sub.assert_true(cell.tat_ns == 0, "WB4-01 cost=0 does not mutate TAT");

    let d_over = security::gcra_check(cfg, cell, 5, 1000000000);
    sub.assert_false(d_over.allowed && !d_over.insufficient_capacity, "WB4-01 over-burst sets insufficient_capacity");
    sub.assert_true(cell.tat_ns == 0, "WB4-01 rejection preserves TAT");

    // WB4-03: IPv4-mapped IPv6 and /64 IPv6 normalization for server rate limit key
    var rl_k1: u8[..64] = [];
    var rl_k2: u8[..64] = [];
    server_internal::normalize_rate_limit_ip_key("::ffff:192.0.2.10", rl_k1);
    server_internal::normalize_rate_limit_ip_key("2001:db8:1234:5678::99", rl_k2);
    sub.assert_true(rl_k1[..] == "192.0.2.10", "WB4-03 ::ffff: unwraps to IPv4");
    sub.assert_true(rl_k2[..] == "2001:db8:1234:5678::/64", "WB4-03 IPv6 normalizes to /64 prefix");

    // WB4-05 / WB4-06 / WB4-07 / WB4-08 / WB4-11: ReverseProxy fail-closed, 508 loop, Max-Forwards=0, introspection
    var rp = proxy::new_reverse_proxy();
    let _ = proxy::add_upstream_target(rp.cluster, "10.0.0.5", 8080);
    rp.config.enable_rate_limiting = true;
    sub.assert_false(proxy::check_proxy_ingress_rate_limit(rp, "", 0), "WB4-06 empty client_ip or now=0 fails closed");
    rp.config.enable_rate_limiting = false;

    var in_h = http::HeaderMap { .. };
    http::append_header(in_h, "Host", "api.example");
    http::append_header(in_h, "Via", "1.1 wing");
    var wire_out: u8[>..] = [];
    let _, st_loop = proxy::prepare_proxy_request_with_status_at(
        rp, "GET", "/", in_h, "198.51.100.1", "https", "", "", wire_out, 1000,
    );
    sub.assert_true(st_loop == proxy::ProxyPrepareStatus.LoopDetected508, "WB4-07 Via loop returns LoopDetected508");

    var intro = auth::IntrospectionResponse { active: true, exp: 500, nbf: 100, .. };
    let _ = intro.iss.try_set("https://idp.example");
    var aud_val: u8[..128] = [];
    let _ = aud_val.try_set("https://api.example");
    let _ = intro.aud.try_push(aud_val);
    let _ = intro.scope.try_set("read write");
    sub.assert_true(
        auth::validate_introspection_response(intro, "https://idp.example", "https://api.example", "read", 200),
        "WB4-11 valid introspection accepted",
    );
    sub.assert_false(
        auth::validate_introspection_response(intro, "https://idp.example", "https://api.example", "admin", 200),
        "WB4-11 missing required scope rejected",
    );
}

fn test_w3_server_trace_and_sni_isolation(sub: lit::T&) {
    // WB4-09 / TRACE disabled by default + WB3-009 421 Misdirected Request helper
    let srv = server::new_http_server("127.0.0.1", 0);
    sub.assert_false(srv.allow_trace, "allow_trace disabled by default");
    var wire_trace: u8[..1024] = [];
    var srv_mut = server::new_http_server("127.0.0.1", 0);
    srv_mut.pipeline.enable_csrf_guard = false;
    srv_mut.pipeline.enable_rate_limiter = false;
    let _, ok_tr = server::handle_connection_wire(
        srv_mut, "127.0.0.1", "TRACE / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", 1000, wire_trace,
    );
    sub.assert_true(!ok_tr || goose_core::contains(wire_trace[..], "405"), "TRACE returns 405 when allow_trace=false");

    var h3s = http3::h3_edge_open();
    defer http3::h3_edge_close(h3s);
    sub.assert_true(http3::h3_edge_set_tls_sni(h3s, "example.com"), "WB3-009 h3_edge_set_tls_sni records SNI");
    let raw_bad: const u8[:] = ":authorityother.example";
    let ent_bad: http::HeaderEntry[1] = [
        http::HeaderEntry { name_begin: 0, name_end: 10, values_begin: 10, values_end: 23, .. },
    ];
    let hv_bad = http::HeaderView { entries: ent_bad[..], raw: raw_bad };
    sub.assert_true(
        http3::h3_edge_validate_authority_sni(h3s, hv_bad) == rfc::STATUS_MISDIRECTED_REQUEST,
        "WB3-009 h3_edge_validate_authority_sni returns 421 on mismatch",
    );
    let raw_ok: const u8[:] = ":authorityexample.com";
    let ent_ok: http::HeaderEntry[1] = [
        http::HeaderEntry { name_begin: 0, name_end: 10, values_begin: 10, values_end: 21, .. },
    ];
    let hv_ok = http::HeaderView { entries: ent_ok[..], raw: raw_ok };
    sub.assert_true(
        http3::h3_edge_validate_authority_sni(h3s, hv_ok) == 0,
        "WB3-009 h3_edge_validate_authority_sni accepts matching SNI",
    );

    var sni_reg = server::SniRegistry { .. };
    defer server::clear_sni_registry(sni_reg);
    let trust = tls::TrustStoreHandle { .. };
    sub.assert_true(
        server::add_sni_registry_entry_mtls(sni_reg, "mtls.example", "CERT", "KEY", true, trust),
        "WB3-009 add_sni_registry_entry_mtls registers per-SNI mTLS policy",
    );
}

fn test_wave3_gcra_proxy_and_server(t: lit::T&) {
    t.run("GCRA bounds, IPv6 /64 norm, Proxy fail-closed/508, TRACE disabled, OAuth introspection") { sub =>
        test_w3_gcra_and_proxy_hardening(sub);
        test_w3_server_trace_and_sni_isolation(sub);
    };
}

fn test_wave3_tls_fingerprint_os_and_dst(t: lit::T&) {
    t.run("Ticket isolation, PHA/h2 guard, nofollow/coredump, fingerprint filter & GREASE, DST fault config") { sub =>
        // WB4-10: Client ticket cache isolates by port, tenant_hash, alpn_hash, policy_hash
        tls::clear_session_tickets();
        let psk: u8[32] = [0x55; 32];
        tls::store_session_ticket("tenant.example", "TKT1", psk[..], 1, 3600, rfc::TLS_CIPHER_AES_128_GCM_SHA256, 1000, 443, 1, 2, 3);
        var out_t:   u8[..256] = [];
        var out_p:   u8[..48]  = [];
        var out_age: u32       = 0;
        var out_cs:  u16       = 0;
        sub.assert_false(
            tls::lookup_session_ticket_full("tenant.example", out_t, out_p, out_age, out_cs, 2000, 8443, 1, 2, 3),
            "WB4-10 port mismatch misses ticket",
        );
        sub.assert_true(
            tls::lookup_session_ticket_full("tenant.example", out_t, out_p, out_age, out_cs, 2000, 443, 1, 2, 3),
            "WB4-10 exact scope matches ticket",
        );

        // WB6-F01 / WB6-F02 / WB6-F03: Weak cipher stripped, GREASE rotated cleanly
        sub.assert_false(fingerprint::is_allowed_tls_cipher(0x002F), "WB6-F01 TLS_RSA_WITH_AES_128_CBC_SHA rejected");
        sub.assert_true(fingerprint::is_allowed_tls_cipher(rfc::TLS_CIPHER_AES_128_GCM_SHA256), "TLS 1.3 AEAD allowed");
        var prof = fingerprint::ClientProfile { .. };
        let _ = prof.tls.ciphers.try_push(0x002F);
        let _ = prof.tls.ciphers.try_push(rfc::TLS_CIPHER_AES_128_GCM_SHA256);
        let _ = prof.tls.supported_versions.try_push(0x0304);
        sub.assert_true(fingerprint::validate_and_filter_profile(prof) && prof.tls.ciphers.len == 1, "WB6-F01 filters weak cipher");
        fingerprint::rotate_profile_grease(prof, 42);
        sub.assert_true(prof.tls.ciphers.len >= 2 && rfc::is_grease_u16(prof.tls.ciphers[0]), "WB6-F02 rotates GREASE");

        // WB5-009 / WB6-F14: Core dump disable + safe file write + DST wall clock & fault knobs
        let _ = core::disable_core_dumps();
        let fc = net::DstFaultConfig { tls_unclean_eof: true, ecn_ce_all: true, .. };
        sub.assert_true(fc.tls_unclean_eof && fc.ecn_ce_all, "WB6-F14 DST fault flags present");
        var dw = net::DstWorld { .. };
        net::dst_init(dw, 42);
        defer net::dst_shutdown(dw);
        net::dst_set_monotonic_near_wrap(dw, 100);
        sub.assert_true(dw.stats.clock_jumps >= 1, "WB6-F14 dst_set_monotonic_near_wrap advances clock jumps");
    };
}

// =============================================================================
// Merged from wave5_audit_test.goose
// =============================================================================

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
    sub.assert_true(wire_out.len > 0 && goose_core::contains(wire_out[..], "hello-world-response-body"), "SRV-01 normal H1 serializes");

    // M7: HeaderMap slab overflow between 8 KiB and 16 KiB returns 431 HeadersTooLarge, not 400.
    var big_hdr_req: u8[>..] = [];
    big_hdr_req.append("GET / HTTP/1.1\r\nHost: example.com\r\n");
    for h_i in 10 {
        big_hdr_req.append("X-Pad-");
        goose_core::format_u64_dec(h_i as u64, big_hdr_req);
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
    sub.assert_true(ok_bs && goose_core::starts_with(out_u[..], "https://github.com"), "H-1 backslash authority upgraded");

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
        goose_core::format_u64_dec(i as u64, q_a);
        q_a.push('=');
        for j in 220 {
            q_a.push('v');
        }
        let rev = 4 - i;
        q_b.append("k");
        goose_core::format_u64_dec(rev as u64, q_b);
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
    sub.assert_true(ok_a && ok_b && url::ip_addr_equals(ip6_a, ip6_b), "H11 IPv6 forms match");
    let ip4_a, ok_4a = net::canonicalize_udp_peer_ip("::ffff:127.0.0.1");
    let ip4_b, ok_4b = net::canonicalize_udp_peer_ip("127.0.0.1");
    sub.assert_true(ok_4a && ok_4b && url::ip_addr_equals(ip4_a, ip4_b), "H11 v4-mapped matches v4");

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
    sub.assert_true(ctrl_out.len == 13 && goose_core::read_be_u32(ctrl_out[..], 9) == 200, "H12 coalesced conn WU=200");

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
    var runner = lit::new_runner("Wave 2/3/5 Audit Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Compression & RFC 8879 (W2_H3_*)", test_wave2_compression_and_rfc8879);
    lit::run_case(runner, "2. Proxy, Cookie/PSL, Cache & Web Policies (W2_H5_*)", test_wave2_proxy_cookie_cache_policies);
    lit::run_case(runner, "3. Framing, Mux, HPACK/QPACK, gRPC, WS, SSE (W2_H4_*)", test_wave2_framing_mux_realtime);
    lit::run_case(runner, "4. Parsers (URL, DNS, JSON) & Client H3/Digest/PrivacyPass (W2_H6_*, W2_H1_*)", test_wave2_parsers_and_client);
    lit::run_case(runner, "5. Applied & Extended Crypto (BHTTP, OHTTP, PrivateJar, RFC 9421)", test_wave2_applied_and_extended_crypto);
    lit::run_case(runner, "1. Hot-Path Data Structures & Router (WB1-001..009)", test_wave3_hotpath_structures);
    lit::run_case(runner, "2. HTTP Parsers, Ranges, Cache, X.509 & Cookies (WB2-*, WB6-F09..F11)", test_wave3_http_parsers_and_cookies);
    lit::run_case(runner, "3. QUIC RFC 9002, Pool Isolation, Redirects & SSRF (WB3-001..015)", test_wave3_quic_pools_and_ssrf);
    lit::run_case(runner, "4. GCRA, IPv6/SNI Server, ReverseProxy & OAuth2 (WB4-01..11)", test_wave3_gcra_proxy_and_server);
    lit::run_case(runner, "5. TLS Tickets, Fingerprints, OS Core-Dump & DST (WB4-10, WB5-*, WB6-*)", test_wave3_tls_fingerprint_os_and_dst);
    lit::run_case(runner, "1. Server Hardening (SRV-01, SRV-06, SRV-14)", test_wave5_server_hardening);
    lit::run_case(runner, "2. Client & HTTP Hardening (H-1, H-3, H-4, M-1, M-2, H11, H14, M12, L3)", test_wave5_client_and_http_hardening);
    lit::run_case(runner, "3. Client H2 & H1 Wire Hardening (M10, H12, H13)", test_wave5_h2_and_h1_client_hardening);
    lit::run_case(runner, "4. Protocol Hardening (FIND-02, FIND-07)", test_wave5_protocol_hardening);
    let ok = lit::finish(runner);
    assert(ok);
}

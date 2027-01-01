// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Security Regression Suite: v0.4.0 Wave 4B QUIC & Server Code Scanning Alerts (#564-#612)
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace wire = wing_wire;

struct V04TestStage {
    short_circuit_pre_route: bool = false,
}

fn wing_server::on_server_stage(
    stage: V04TestStage&,
    phase: wire::ServerHookPhase,
    _cfg:  server::ServerPipelineConfig&,
    _req:  const http::Request&,
    _ctx:  server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    if phase == wire::ServerHookPhase.PreRoute && stage.short_circuit_pre_route {
        res.status_code = rfc::STATUS_FORBIDDEN;
        res.body.append("forbidden details");
        return wire::StageVerdict.ShortCircuit { status_code: rfc::STATUS_FORBIDDEN as u16 };
    }
    if phase == wire::ServerHookPhase.RouteHandler {
        res.status_code = rfc::STATUS_OK;
        http::set_header(res, rfc::HEADER_CONTENT_TYPE, "text/plain");
        res.body.append("ok");
    }
    return wire::StageVerdict.Continue;
}

fn wing_core::on_link_event<H>(_stage: V04TestStage&, _host: H&, _ev: const core::LinkEvent&) {}

struct V04AsyncHost {
    sent_bytes:  i64 = 0,
    close_count: i64 = 0,
}

fn link_send(host: V04AsyncHost&, _link: core::IoLink, data: const u8[:]) -> i32, core::IoError {
    host.sent_bytes += data.len;
    return data.len as i32, core::IoError.None;
}

fn link_close(host: V04AsyncHost&, _link: core::IoLink) -> bool {
    host.close_count += 1;
    return true;
}

fn link_set_rx_paused(_host: V04AsyncHost&, _link: core::IoLink, _paused: bool) -> bool {
    return true;
}

fn open_test_loopback() -> i64, i64, i64 {
    let lis = net::tcp_listen("127.0.0.1", 0, 8);
    guard lis > 0 else { return -1, -1, -1; }
    let port = net::tcp_getsockname_port(lis);
    guard port > 0 else {
        net::tcp_close(lis);
        return -1, -1, -1;
    }
    let cli = net::tcp_connect("127.0.0.1", port, 1000);
    guard cli > 0 else {
        net::tcp_close(lis);
        return -1, -1, -1;
    }
    let srv = net::tcp_accept(lis, 1000);
    guard srv > 0 else {
        net::tcp_close(cli);
        net::tcp_close(lis);
        return -1, -1, -1;
    }
    return lis, cli, srv;
}

fn read_fd_into(fd: i64, out: u8[>..]&, max_reads: i64 = 8) {
    var buf: u8[..4096] = [];
    for _ in max_reads {
        buf.clear();
        let n = net::tcp_recv(fd, buf, 4096, 150);
        if n <= 0 { break; }
        out.append(buf[..n]);
    }
}

// #590 (AGY-GOOSE-SRV-001): Monotonic uptime passed as now_ns MUST NOT bypass auth expiration.
fn test_srv_590_monotonic_auth_wall_clock(t: lit::T&) {
    t.run("#590 JWT, Ed25519, and cookie stages reject expired credentials under monotonic uptime") { sub =>
        var cfg = server::new_default_server_pipeline_config("api.example.com");
        let secret = "0123456789abcdef0123456789abcdef";
        let _ = auth::add_symmetric_key(cfg.jwks, "k1", auth::JwtAlg.HS256, secret);
        cfg.jwt_options = auth::default_jwt_validation_options(auth::JwtAlg.HS256);

        var hdr = auth::new_jwt_header(auth::JwtAlg.HS256, "k1");
        var claims = auth::JwtClaims { exp: 100000, .. };
        let _ = claims.sub.try_set("expired-user");
        var tok: u8[..512] = [];
        sub.assert_true(auth::sign_jwt_hmac(hdr, claims, secret, tok), "signed expired HS256 JWT");

        var req_jwt = http::new_get("/v1");
        req_jwt.bearer(tok[..]);
        var ext = server_internal::RequestExtensions { .. };
        var res_jwt = http::Response { .. };
        let v_jwt = server_internal::stage_server_auth_jwt(
            cfg.jwks, cfg.jwt_options, req_jwt, ext, 10000000000, res_jwt,
        );
        let is_401 = match v_jwt {
            ShortCircuit sc => sc.status_code == 401,
            _ => false,
        };
        sub.assert_true(is_401 && res_jwt.status_code == 401, "expired JWT rejected even when now_ns=10s uptime");

        let seed: u8[32] = [0x33; 32];
        let pub_k = core::ed25519_public_key(seed);
        let _ = cfg.sig_key_id.try_set("k-ed");
        let _ = cfg.sig_public_key.try_set(pub_k[..]);
        var req_sig = http::new_request("GET", "https://api.example.com/v1");
        var sp = http::SignatureParams { label: "sig1", created: 50, expires: 100000, .. };
        sp.components.push("@method");
        let _ = sp.alg.try_set("ed25519");
        let _ = sp.key_id.try_set("k-ed");
        sub.assert_true(http::sign_request(req_sig, sp, seed[..]), "signed expired Ed25519 request");
        var res_sig = http::Response { .. };
        sub.assert_false(
            server_internal::evaluate_server_integrity_and_crypto(cfg, req_sig, 50000000000, res_sig),
            "expired Ed25519 signature rejected under 50s monotonic uptime",
        );
        sub.assert_eq(res_sig.status_code, 401, "Ed25519 expiry sets 401");

        let key: u8[32] = [0x11; 32];
        let slot = security::KeySlot { key_id: 1, master_key: key, .. };
        sub.assert_true(security::add_key(cfg.private_jar.store, slot), "added cookie jar key");
        var sealed: u8[..256] = [];
        sub.assert_true(security::seal(cfg.private_jar, "session", "uid=old", 1000, 7, sealed), "sealed old cookie");
        var cookie_hdr: u8[..300] = [];
        cookie_hdr.append("session=");
        cookie_hdr.append(sealed[..]);
        var req_ck = http::new_get("/ck");
        http::set_header(req_ck, "Cookie", cookie_hdr[..]);
        server::add_route(
            cfg.router, "GET", "/ck", 1,
            server_internal::ENTRY_COOKIES,
            server::DEFAULT_ROUTE_PSO_MASK | server::STAGE_INGRESS_AUTH_COOKIE,
        );
        cfg.server_pso_capabilities |= server::STAGE_INGRESS_AUTH_COOKIE;
        cfg.sig_public_key.clear();
        var res_ck = http::Response { .. };
        var fut = server_internal::new_inline_handler_future(0);
        var stage = V04TestStage { .. };
        var timer = server_internal::new_connection_timer(2000, 100);
        var sctx = server::ServerStageCtx { now_ns: 2000000000, .. };
        let _ = server::execute_server_pipeline_async(
            cfg, timer, "127.0.0.1", req_ck, 2000000000, res_ck, fut, sctx, stage,
        );
        sub.assert_eq(cfg.ext_pool.slots[0].session_data.len, 0, "expired session cookie rejected under 2s uptime");
    };
}

// #592 (AGY-GOOSE-SRV-003): Custom HTTP method dot-segment traversal bypass in RadixRouter.
fn test_srv_592_custom_method_dot_traversal(t: lit::T&) {
    t.run("#592 Custom tchar methods .. and %2e%2e cannot traverse into other custom methods") { sub =>
        var router = server::new_radix_router();
        sub.assert_true(server::add_route(router, "PROPFIND", "/admin", 77), "registered PROPFIND /admin");
        sub.assert_true(server::add_route(router, "PROPFIND", "/items/{id}", 88), "registered PROPFIND /items/{id}");

        var params = http::ZeroAllocParams { .. };
        var canon: u8[..256] = [];
        let ok_res = server::match_route(router, "PROPFIND", "/admin", params, canon);
        sub.assert_true(server::is_match_found(ok_res), "legitimate PROPFIND /admin matches");

        let ok_param = server::match_route(router, "PROPFIND", "/items/42", params, canon);
        sub.assert_true(server::is_match_found(ok_param), "legitimate PROPFIND /items/42 matches");
        sub.assert_eq(http::param_val(params, 0, canon[..]), "42", "param id extracted cleanly");

        let trav1 = server::match_route(router, "..", "/PROPFIND/admin", params, canon);
        sub.assert_false(server::is_match_found(trav1), "method '..' on /PROPFIND/admin MUST NOT match");

        let trav2 = server::match_route(router, "%2e%2e", "/PROPFIND/admin", params, canon);
        sub.assert_false(server::is_match_found(trav2), "method '%2e%2e' on /PROPFIND/admin MUST NOT match");

        let trav3 = server::match_route(router, ".", "/PROPFIND/admin", params, canon);
        sub.assert_false(server::is_match_found(trav3), "method '.' on /PROPFIND/admin MUST NOT match");

        let trav4 = server::match_route(router, "..", "/PROPFIND/items/42", params, canon);
        sub.assert_false(server::is_match_found(trav4), "method '..' on /PROPFIND/items/42 MUST NOT match");
    };
}

// #597 (AGY-GOOSE-SRV-008): Compound and multi-header Transfer-Encoding framing.
fn test_srv_597_compound_transfer_encoding(t: lit::T&) {
    t.run("#597 Compound and multi-header Transfer-Encoding chunked emits chunked framing") { sub =>
        var res1 = http::Response { status_code: 200, .. };
        http::set_header(res1, "Transfer-Encoding", "gzip, chunked");
        res1.body.append("hello");
        var wire1: u8[..1024] = [];
        sub.assert_true(
            server_internal::try_serialize_http1_response(res1, "wing", wire1),
            "compound TE serialized",
        );
        sub.assert_contains(wire1[..], "Transfer-Encoding: gzip, chunked\r\n", "preserves compound TE header");
        sub.assert_contains(wire1[..], "\r\n\r\n5\r\nhello\r\n0\r\n\r\n", "chunked body emitted for gzip, chunked");

        var res2 = http::Response { status_code: 200, .. };
        let _ = res2.headers.append_header("Transfer-Encoding", "gzip");
        let _ = res2.headers.append_header("Transfer-Encoding", "chunked");
        res2.presence_mask = http::RES_PRESENCE_TRANSFER_ENCODING;
        res2.body.append("abc");
        var wire2: u8[..1024] = [];
        sub.assert_true(
            server_internal::try_serialize_http1_response(res2, "wing", wire2),
            "multi-header TE serialized",
        );
        sub.assert_contains(wire2[..], "\r\n\r\n3\r\nabc\r\n0\r\n\r\n", "chunked body emitted for multi-header TE");

        var res3 = http::Response { status_code: 200, .. };
        http::set_header(res3, "Transfer-Encoding", "gzip");
        res3.body.append("raw");
        var wire3: u8[..1024] = [];
        sub.assert_true(
            server_internal::try_serialize_http1_response(res3, "wing", wire3),
            "non-chunked TE serialized",
        );
        sub.assert_contains(wire3[..], "Connection: close\r\n", "non-chunked TE forces Connection: close");
    };
}

// #598 (AGY-GOOSE-SRV-009): send_http1_response_iov suppresses empty-status bodies and matches Content-Length.
fn test_srv_598_send_http1_response_iov(t: lit::T&) {
    t.run("#598 send_http1_response_iov suppresses 204 body and matches Content-Length to body_iov") { sub =>
        let lis1, cli1, srv1 = open_test_loopback();
        sub.assert_true(lis1 > 0 && cli1 > 0 && srv1 > 0, "loopback pair 1 opened");
        defer net::tcp_close(lis1);
        defer net::tcp_close(cli1);
        defer net::tcp_close(srv1);

        var res204 = http::Response { status_code: 204, .. };
        var iov204 = core::new_iovec_array();
        iov204.iovec_push("smuggled");
        var hdr204: u8[..1024] = [];
        let sent204 = server::send_http1_response_iov(srv1, res204, "wing", iov204, hdr204);
        sub.assert_true(sent204 > 0, "204 response sent");
        let _ = net::tcp_shutdown(srv1, net::SHUT_WR);
        var got204: u8[>..] = [];
        read_fd_into(cli1, got204);
        sub.assert_true(goose_core::find(got204[..], "smuggled") < 0, "204 MUST NOT emit body_iov bytes");

        let lis2, cli2, srv2 = open_test_loopback();
        sub.assert_true(lis2 > 0 && cli2 > 0 && srv2 > 0, "loopback pair 2 opened");
        defer net::tcp_close(lis2);
        defer net::tcp_close(cli2);
        defer net::tcp_close(srv2);

        var res200 = http::Response { status_code: 200, .. };
        res200.body.append("stale_res_body_must_not_affect_cl");
        var iov200 = core::new_iovec_array();
        iov200.iovec_push("hi");
        iov200.iovec_push("!");
        var hdr200: u8[..1024] = [];
        let sent200 = server::send_http1_response_iov(srv2, res200, "wing", iov200, hdr200);
        sub.assert_true(sent200 > 0, "200 response sent");
        let _ = net::tcp_shutdown(srv2, net::SHUT_WR);
        var got200: u8[>..] = [];
        read_fd_into(cli2, got200);
        sub.assert_contains(got200[..], "Content-Length: 3\r\n", "Content-Length matches body_iov total (3)");
        sub.assert_contains(got200[..], "\r\n\r\nhi!", "body_iov payload transmitted");
    };
}

// #599 (AGY-GOOSE-SRV-010): Mid-connection H1 -> H2 preface confusion rejected.
fn test_srv_599_mid_conn_h2_preface_confusion(t: lit::T&) {
    t.run("#599 handle_connection_pipe rejects mid-connection H2 preface after H1 keep-alive") { sub =>
        var srv = server::new_http_server("wing");
        server::add_route(srv.pipeline.router, "GET", "/ping", 1);
        var pipe = core::new_pipe_buffer();
        var h2_sess = server_internal::new_h2_server_session("wing", 1000);
        defer server_internal::cleanup_h2_server_session(h2_sess, srv.pipeline);
        var wire_out: u8[>..] = [];
        var stage = V04TestStage { .. };

        let req1 = "GET /ping HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let _, _ = pipe.write(req1);
        let c1, ok1 = server::handle_connection_pipe(srv, "127.0.0.1", pipe, 1000, wire_out, h2_sess, stage);
        sub.assert_true(ok1 && c1 == 1, "first H1 request handled");
        sub.assert_true(h2_sess.h1_mode_locked, "h1_mode_locked set after H1 request");
        sub.assert_eq(pipe.consumed, 0, "pipe.consumed reset to 0 after draining request");

        wire_out.clear();
        let h2_pref = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let _, _ = pipe.write(h2_pref);
        let _, _ = server::handle_connection_pipe(srv, "127.0.0.1", pipe, 2000, wire_out, h2_sess, stage);
        sub.assert_false(h2_sess.preface_handled, "mid-connection H2 preface MUST NOT switch connection to H2");
    };
}

// #600 (AGY-GOOSE-SRV-011) & #601 (AGY-GOOSE-SRV-012): HEAD suppression on short-circuit & RFC 9530 Content-Digest.
fn test_srv_600_601_head_and_content_digest(t: lit::T&) {
    t.run("#600 HEAD suppresses body on PreRoute short-circuit and ingress digest failure") { sub =>
        var cfg = server::new_default_server_pipeline_config("api.example.com");
        server::add_route(cfg.router, "GET", "/doc", 1);
        var timer = server_internal::new_connection_timer(2000, 100);
        var req = http::new_request("HEAD", "/doc");
        var res = http::Response { .. };
        var fut = server_internal::new_inline_handler_future(0);
        var stage = V04TestStage { short_circuit_pre_route: true };
        var sctx = server::ServerStageCtx { .. };
        let _ = server::execute_server_pipeline_async(cfg, timer, "127.0.0.1", req, 1000, res, fut, sctx, stage);
        sub.assert_eq(res.status_code, 403, "PreRoute short-circuit status 403 preserved");
        sub.assert_eq(res.body.len, 0, "HEAD response body suppressed on PreRoute short-circuit");
        sub.assert_eq(http::header(res, "Content-Length"), "17", "HEAD Content-Length preserved");
    };

    t.run("#601 Content-Digest hashes encoded wire bytes before gzip decompression (RFC 9530)") { sub =>
        let plain = "hello compressed world for rfc 9530 digest";
        var gz_buf: u8[..512] = [];
        sub.assert_true(core::gzip_compress(plain, gz_buf), "gzip compressed payload");

        let dig_enc = core::sha256(gz_buf[..]);
        var b64_enc: u8[..128] = [];
        core::base64_encode(dig_enc[..], b64_enc);
        var hdr_enc: u8[..160] = [];
        hdr_enc.append("sha-256=:");
        hdr_enc.append(b64_enc[..]);
        hdr_enc.push(':');

        var req_ok = http::new_request("POST", "/upload");
        http::set_header(req_ok, rfc::HEADER_CONTENT_ENCODING, "gzip");
        http::set_header(req_ok, rfc::HEADER_CONTENT_DIGEST, hdr_enc[..]);
        let mask = wire::STAGE_SRV_IN_CONTENT_DIGEST | wire::STAGE_SRV_IN_DECOMPRESS;
        var st_ok, ok_init = server::begin_server_body_stream(req_ok, mask);
        sub.assert_true(ok_init, "begin_server_body_stream succeeded");
        var cfg = server::new_default_server_pipeline_config("api.example.com");
        var sctx = server::ServerStageCtx { .. };
        var res_ok = http::Response { .. };
        var noop = wire::NoOpStage {};
        let v_ok = server::feed_server_body_chunk_with_stage(cfg, st_ok, req_ok, sctx, gz_buf[..], true, res_ok, noop);
        let is_cont = match v_ok {
            Continue => true,
            _ => false,
        };
        sub.assert_true(is_cont, "Content-Digest over encoded gzip bytes succeeds");

        let dig_raw = core::sha256(plain);
        var b64_raw: u8[..128] = [];
        core::base64_encode(dig_raw[..], b64_raw);
        var hdr_raw: u8[..160] = [];
        hdr_raw.append("sha-256=:");
        hdr_raw.append(b64_raw[..]);
        hdr_raw.push(':');
        var req_bad = http::new_request("POST", "/upload");
        http::set_header(req_bad, rfc::HEADER_CONTENT_ENCODING, "gzip");
        http::set_header(req_bad, rfc::HEADER_CONTENT_DIGEST, hdr_raw[..]);
        var st_bad, ok_init2 = server::begin_server_body_stream(req_bad, mask);
        sub.assert_true(ok_init2, "begin_server_body_stream initialized for plaintext-digest check");
        var res_bad = http::Response { .. };
        let v_bad = server::feed_server_body_chunk_with_stage(
            cfg, st_bad, req_bad, sctx, gz_buf[..], true, res_bad, noop,
        );
        let is_400 = match v_bad {
            ShortCircuit sc => sc.status_code == 400,
            _ => false,
        };
        sub.assert_true(is_400, "Content-Digest computed over decompressed plaintext rejected with 400");
    };
}

// #602 (AGY-GOOSE-SRV-013): HTTP/3 QUIC flow-control accounting and final size in ResponseStream.
fn test_srv_602_h3_stream_flow_control(t: lit::T&) {
    t.run("#602 stream_begin_http3 and stream_write_http3 debit QUIC credit including H3 frame headers") { sub =>
        var st204 = server::make_http3_response_stream(0, 1024, 1024);
        var res204 = http::Response { status_code: 204, .. };
        let s204 = server::stream_begin(st204, res204);
        sub.assert_true(s204 == server::StreamWriteStatus.Ok, "H3 204 begin succeeds");
        sub.assert_true(st204.quic_stream.bytes_sent > 0, "H3 204 debits HEADERS frame bytes");
        sub.assert_eq(
            st204.quic_stream.bytes_sent,
            st204.quic_flow.bytes_sent_total,
            "H3 conn and stream flow control match",
        );

        var st_tiny = server::make_http3_response_stream(0, 2, 2);
        var res_tiny = http::Response { status_code: 200, .. };
        let s_tiny = server::stream_begin(st_tiny, res_tiny);
        sub.assert_true(
            s_tiny == server::StreamWriteStatus.WouldBlock,
            "H3 begin returns WouldBlock when QUIC credit < HEADERS wire size",
        );
        sub.assert_false(st_tiny.headers_sent, "headers_sent stays false on WouldBlock");

        var st200 = server::make_http3_response_stream(0, 100, 100);
        var res200 = http::Response { status_code: 200, .. };
        sub.assert_true(server::stream_begin(st200, res200) == server::StreamWriteStatus.Ok, "H3 200 begin ok");
        let after_hdr = st200.quic_stream.bytes_sent;
        let rem_before = quic::remaining_stream_credit(st200.quic_stream);
        var big_pay: u8[..128] = [];
        for _ in 120 { big_pay.push('A'); }
        let wrote, st_w = server::stream_write(st200, big_pay[..]);
        sub.assert_true(wrote > 0 && st_w == server::StreamWriteStatus.WouldBlock, "H3 write clamps to credit");
        sub.assert_true(
            st200.quic_stream.bytes_sent <= 100 && st200.quic_flow.bytes_sent_total <= 100,
            "H3 wire bytes (HEADERS + DATA framing + payload) never exceed peer MAX_DATA/MAX_STREAM_DATA",
        );
        sub.assert_true(
            st200.quic_stream.bytes_sent > after_hdr + (wrote as u64),
            "H3 DATA frame header bytes accounted in bytes_sent",
        );
        sub.assert_true(rem_before >= (st200.quic_stream.bytes_sent - after_hdr), "credit respected");
    };
}

// #603, #604, #605: H2 mux HalfClosedRemote HEADERS, zero-quota trailers/slab lease, Extended CONNECT cap.
fn test_srv_603_604_605_h2_mux(t: lit::T&) {
    t.run("#603 HalfClosedRemote second HEADERS emits RST_STREAM(STREAM_CLOSED) without GOAWAY") { sub =>
        var cfg = server::new_default_server_pipeline_config("api.example.com");
        var sess = server_internal::new_h2_server_session("wing", 1000);
        defer server_internal::cleanup_h2_server_session(sess, cfg);
        sess.preface_handled = true;

        var hpack_block: u8[..64] = [];
        hpack_block.push(0x82); // :method GET
        hpack_block.push(0x86); // :scheme http
        hpack_block.push(0x84); // :path /

        var frame1: u8[..64] = [];
        let f1_hdr = http2::FrameHeader {
            length:     hpack_block.len as u32,
            frame_type: rfc::H2_FRAME_HEADERS,
            flags:      rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM,
            stream_id:  1,
        };
        var f1_raw: u8[9] = [0; 9];
        http2::encode_frame_header(f1_hdr, f1_raw);
        frame1.append(f1_raw[..]);
        frame1.append(hpack_block[..]);

        var out1: u8[>..] = [];
        let _, ok1 = server_internal::ingest_h2_server_frames(sess, cfg, frame1[..], 1000, out1);
        sub.assert_true(ok1, "first HEADERS(END_STREAM) opens stream 1 in HalfClosedRemote");

        var out2: u8[>..] = [];
        let _, ok2 = server_internal::ingest_h2_server_frames(sess, cfg, frame1[..], 1001, out2);
        sub.assert_true(ok2, "second HEADERS on HalfClosedRemote stream does NOT kill connection");
        sub.assert_true(out2.len >= 13, "RST_STREAM frame emitted");
        let r_hdr, r_err = http2::parse_frame_header(out2[..]);
        sub.assert_true(
            r_err == rfc::H2_ERR_NO_ERROR && r_hdr.frame_type == rfc::H2_FRAME_RST_STREAM,
            "emitted RST_STREAM (not GOAWAY)",
        );
        sub.assert_eq(r_hdr.stream_id, 1, "RST_STREAM targets stream 1");
        sub.assert_eq(goose_core::read_be_u32(out2[..], 9), rfc::H2_ERR_STREAM_CLOSED, "RST_STREAM error is STREAM_CLOSED");
    };

    t.run("#604 Zero send quota flushes trailing HEADERS and expires SpillSlab lease") { sub =>
        var cfg = server::new_default_server_pipeline_config("api.example.com");
        var sess = server_internal::new_h2_server_session("wing", 1000);
        defer server_internal::cleanup_h2_server_session(sess, cfg);
        sess.preface_handled = true;

        // Case A: zero send quota + pending trailers only
        let s_idx, ok_s = server_internal::find_or_alloc_stream(sess, 1);
        sub.assert_true(ok_s, "allocated H2 stream 1");
        let p_idx = server_internal::h2_stream_pool_idx(sess, s_idx as i64);
        let st .= server_internal::g_h2_srv_streams[p_idx].value;
        st.headers_sent = true;
        let ext_i = server_internal::ensure_h2_stream_ext(st);
        sub.assert_true(ext_i >= 0, "allocated H2 stream extra");
        st.pending_has_trailers = true;
        let _ = server_internal::g_h2_srv_stream_ext[ext_i].value.trailers.append_header("x-trail", "done");
        sess.conn.conn_send_window = 0;

        var out_tr: u8[>..] = [];
        server_internal::flush_pending_server_stream(sess, cfg, s_idx as i64, out_tr);
        sub.assert_true(out_tr.len >= 9, "trailing HEADERS flushed with 0 send quota");
        let th, t_err = http2::parse_frame_header(out_tr[..]);
        sub.assert_true(
            t_err == rfc::H2_ERR_NO_ERROR && th.frame_type == rfc::H2_FRAME_HEADERS,
            "emitted trailing HEADERS frame",
        );
        sub.assert_true((th.flags & rfc::H2_FLAG_END_STREAM) != 0, "trailing HEADERS carries END_STREAM");

        // Case B: zero send quota + expired SpillSlab lease
        let s2_idx, ok_s2 = server_internal::find_or_alloc_stream(sess, 3);
        sub.assert_true(ok_s2, "allocated H2 stream 3");
        let p2_idx = server_internal::h2_stream_pool_idx(sess, s2_idx as i64);
        let st2 .= server_internal::g_h2_srv_streams[p2_idx].value;
        st2.headers_sent = true;
        sub.assert_true(
            server_internal::lease_spill_slab_with_data(cfg.slab_pool, st2, "queued-body"),
            "leased SpillSlab for stream 3",
        );
        st2.slab_lease_deadline_ns = 1;
        var out_sl: u8[>..] = [];
        server_internal::flush_pending_server_stream(sess, cfg, s2_idx as i64, out_sl);
        sub.assert_true(out_sl.len >= 13, "RST_STREAM emitted for expired SpillSlab under 0 quota");
        let sh, s_err = http2::parse_frame_header(out_sl[..]);
        sub.assert_true(
            s_err == rfc::H2_ERR_NO_ERROR && sh.frame_type == rfc::H2_FRAME_RST_STREAM,
            "expired SpillSlab emits RST_STREAM",
        );
        sub.assert_eq(goose_core::read_be_u32(out_sl[..], 9), rfc::H2_ERR_CANCEL, "error code is CANCEL");
    };

    t.run("#605 H2 Extended CONNECT HeaderMap overflow emits RST_STREAM instead of truncating") { sub =>
        var cfg = server::new_default_server_pipeline_config("api.example.com");
        var sess = server_internal::new_h2_server_session("wing", 1000);
        defer server_internal::cleanup_h2_server_session(sess, cfg);
        sess.conn.enable_connect_protocol = 1;

        var pseudo = http2::PseudoHeaders {
            has_method:    true,
            has_scheme:    true,
            has_authority: true,
            has_path:      true,
            has_protocol:  true,
            ..
        };
        let _ = pseudo.method.try_set("CONNECT");
        let _ = pseudo.scheme.try_set("https");
        let _ = pseudo.authority.try_set("example.com");
        let _ = pseudo.path.try_set("/ws");
        let _ = pseudo.protocol.try_set("websocket");

        var dec = http::HeaderMap { .. };
        for i in 62 {
            var nm: u8[..16] = [];
            nm.append("x-h");
            (i as i64).format_i64_dec(nm);
            let _ = dec.append_header(nm[..], "v");
        }
        var out_ov: u8[>..] = [];
        let flags = server_internal::H2HeaderCommitFlags { end_stream: false, .. };
        let ok_app = server_internal::apply_h2_request_block(sess, cfg, 1, pseudo, dec, flags, out_ov);
        sub.assert_true(ok_app, "stream reset cleanly without crashing connection");
        sub.assert_true(out_ov.len >= 13, "RST_STREAM emitted on HeaderMap overflow");
        let rh, rh_err = http2::parse_frame_header(out_ov[..]);
        sub.assert_true(
            rh_err == rfc::H2_ERR_NO_ERROR && rh.frame_type == rfc::H2_FRAME_RST_STREAM,
            "overflow produces RST_STREAM",
        );
    };
}

// #595, #606, #607, #608, #609, #610, #612: Transport, timeouts, wire overflow, and async continuations.
fn test_srv_transport_and_async_fixes(t: lit::T&) {
    t.run("#606 consume_tls_socket_proxy_protocol times out on silent peer and parses split header") { sub =>
        var srv = server::new_http_server("wing");
        srv.accept_proxy_protocol = true;
        srv.read_header_timeout_ms = 60;
        var cidr: u8[..64] = [];
        let _ = cidr.try_set("127.0.0.1/32");
        let _ = srv.proxy_protocol_trusted_cidrs.try_push(cidr);

        let lis1, cli1, sfd1 = open_test_loopback();
        sub.assert_true(lis1 > 0 && cli1 > 0 && sfd1 > 0, "loopback for silent peer opened");
        defer net::tcp_close(lis1);
        defer net::tcp_close(cli1);
        defer net::tcp_close(sfd1);
        var pip1: u8[..64] = [];
        let t0 = core::monotonic_now();
        let ok_silent = server_internal::consume_tls_socket_proxy_protocol(srv, sfd1, pip1);
        let dt_ms = core::as_millis(core::duration_since(core::monotonic_now(), t0));
        sub.assert_false(ok_silent, "silent trusted peer times out instead of hanging");
        sub.assert_true(dt_ms < 2000, "timeout bounded by read_header_timeout_ms");

        let lis2, cli2, sfd2 = open_test_loopback();
        sub.assert_true(lis2 > 0 && cli2 > 0 && sfd2 > 0, "loopback for split PROXY header opened");
        defer net::tcp_close(lis2);
        defer net::tcp_close(cli2);
        defer net::tcp_close(sfd2);
        let p1 = "PROXY TCP4 203.0.113.7 127.0.0.1 12345 443\r\n";
        let _ = net::tcp_send(cli2, p1[..14]);
        let _ = net::tcp_send(cli2, p1[14..]);
        var pip2: u8[..64] = [];
        let ok_split = server_internal::consume_tls_socket_proxy_protocol(srv, sfd2, pip2);
        sub.assert_true(ok_split, "split PROXY header parsed cleanly");
        sub.assert_eq(pip2[..], "203.0.113.7", "client IP extracted from split PROXY header");
    };

    t.run("#595, #607, #608, #609, #610 deadline, H2 send failure, buffered pipe step, wire overflow") { sub =>
        var srv = server::new_http_server("wing");
        srv.read_header_timeout_ms = 50;
        srv.read_body_timeout_ms = 50;
        srv.idle_timeout_ms = 50;
        let old_ns = goose_core::sub_sat_u64(core::monotonic_now().as_nanos(), 200000000);
        sub.assert_true(
            server_internal::is_listener_conn_deadline_exceeded(srv, "GET / HTTP/1.1\r\n", old_ns, old_ns),
            "#607 incomplete headers exceed read_header_timeout_ms",
        );
        sub.assert_true(
            server_internal::is_listener_conn_deadline_exceeded(
                srv, "POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc", old_ns, old_ns,
            ),
            "#607 incomplete body exceeds read_body_timeout_ms",
        );
        sub.assert_true(
            server_internal::is_listener_conn_deadline_exceeded(srv, "", old_ns, old_ns),
            "#607 empty idle buffer exceeds idle_timeout_ms",
        );

        // #595: step_idle_connection_poll increments idle_ticks and does not reset it
        var idle_ticks: i64 = 3;
        var noop = wire::NoOpStage {};
        srv.max_connections = 1;
        server_internal::step_idle_connection_poll(-1, srv, noop, 0, 50, idle_ticks);
        sub.assert_eq(idle_ticks, 4, "#595 idle_ticks always increments");

        // #608: step_h2_server_session_buf_sess fails closed when socket send fails
        var h2_s = server_internal::new_h2_server_session("wing", 1000);
        defer server_internal::cleanup_h2_server_session(h2_s, srv.pipeline);
        var h2_in: u8[..64] = [];
        h2_in.append("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        var h2_out: u8[>..] = [];
        let ok_bad_fd = server_internal::step_h2_server_session_buf_sess(
            -1, srv, h2_s, "127.0.0.1", h2_in, 1000000000, h2_out, noop,
        );
        sub.assert_false(ok_bad_fd, "#608 step_h2_server_session_buf_sess returns false on send failure");

        // #609: step_pipe_loop_conn dispatches buffered pipelined request without blocking on recv
        server::add_route(srv.pipeline.router, "GET", "/ping", 1);
        let lis, cli, sfd = open_test_loopback();
        sub.assert_true(lis > 0 && cli > 0 && sfd > 0, "loopback for buffered pipe test opened");
        defer net::tcp_close(lis);
        defer net::tcp_close(cli);
        defer net::tcp_close(sfd);
        var pipe = core::new_pipe_buffer();
        var cork = core::new_cork_buffer();
        var big_out: u8[>..] = [];
        var h2_p = server_internal::new_h2_server_session("wing", 1000);
        defer server_internal::cleanup_h2_server_session(h2_p, srv.pipeline);
        let _, _ = pipe.write("GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n");
        var stage = V04TestStage { .. };
        let t_p0 = core::monotonic_now();
        let ok_step = server_internal::step_pipe_loop_conn(srv, sfd, "127.0.0.1", pipe, cork, big_out, h2_p, stage);
        let dt_p = core::as_millis(core::duration_since(core::monotonic_now(), t_p0));
        sub.assert_true(ok_step, "#609 buffered request dispatched without waiting on recv");
        sub.assert_true(dt_p < 200, "#609 dispatched immediately (< 200ms)");
        var got_p: u8[>..] = [];
        read_fd_into(cli, got_p, 2);
        sub.assert_contains(got_p[..], "HTTP/1.1 200 OK", "#609 response flushed to client");

        // #610: handle_connection_wire returns ok=false when wire_out overflows
        var tiny_out: u8[..16] = [];
        let _, ok_ov = server::handle_connection_wire(
            srv, "127.0.0.1", "GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n", 1000, tiny_out, stage,
        );
        sub.assert_false(ok_ov, "#610 handle_connection_wire returns ok=false on wire_out overflow");
    };

    t.run("#612 AsyncServerReactor schedules continuation for > 16 pipelined H1 requests") { sub =>
        var srv = server::new_http_server("wing");
        server::add_route(srv.pipeline.router, "GET", "/p", 1);
        var reactor = server::AsyncServerReactor { .. };
        var host = V04AsyncHost { .. };
        var app = V04TestStage { .. };
        let link = core::make_io_link(core::IO_OWNER_HTTP_SERVER, 1, 0);
        let cidx = server::async_reactor_register_client_link(reactor, link);
        sub.assert_true(cidx >= 0, "registered async client link");

        var burst: u8[>..] = [];
        for _ in 20 {
            burst.append("GET /p HTTP/1.1\r\nHost: localhost\r\n\r\n");
        }
        server_internal::handle_http_data_event(host, srv, reactor, app, link, burst[..]);
        sub.assert_eq(reactor.total_served, 16, "first batch serves 16 pipelined requests");
        sub.assert_eq(reactor.http_pending_conns.len, 1, "continuation queued for remaining 4 requests");

        server_internal::drain_async_http_continuations(host, srv, reactor, app);
        sub.assert_eq(reactor.total_served, 20, "continuation finishes all 20 pipelined requests");
        sub.assert_eq(reactor.http_pending_conns.len, 0, "continuation queue drained");
    };
}

// ---- QUIC Wave 4B Security Regressions (#564-#589) -----------------------

fn qv04_build_sealed_initial(
    odcid:   const u8[:],
    scid:    const u8[:],
    payload: const u8[:],
    out_pkt: u8[..1500]&,
) -> bool {
    out_pkt.clear();
    var cli = quic::new_client_connection(odcid, scid);
    guard quic::install_initial_keys(cli, odcid, rfc::QUIC_VERSION_1) else { return false; }
    var plain: u8[..1500] = [];
    guard plain.try_append(payload) else { return false; }
    if plain.len < 1140 {
        guard quic::encode_padding_frame(plain, (1140 - plain.len) as u64) else { return false; }
    }
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.Initial,
        version:       rfc::QUIC_VERSION_1,
        packet_number: 0,
        ..
    };
    guard hdr.dcid.try_set(odcid) && hdr.scid.try_set(scid) else { return false; }
    return quic::seal_packet(cli.tx_initial_space, hdr, 2, plain[..], out_pkt);
}

fn qv04_build_sealed_1rtt(
    tx_space: const quic::PnSpaceState&,
    dcid:     const u8[:],
    pn:       u64,
    payload:  const u8[:],
    out_pkt:  u8[..1500]&,
) -> bool {
    out_pkt.clear();
    var hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.OneRtt,
        version:       rfc::QUIC_VERSION_1,
        packet_number: pn,
        ..
    };
    guard hdr.dcid.try_set(dcid) else { return false; }
    return quic::seal_packet(tx_space, hdr, 2, payload, out_pkt);
}

fn qv04_find_ep_slot(conn_id: u64) -> i64 {
    for i in quic::g_quic_ep_conns.len {
        if quic::g_quic_ep_conns[i].value.active && quic::g_quic_ep_conns[i].value.conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

fn test_quic_v04_alert_564_ep_migration_and_client_spoof(t: lit::T&) {
    let cli_cfg = quic::QuicEndpointConfig { accept_incoming: false, .. };
    var cli_ep, ok_open = quic::quic_endpoint_open(cli_cfg);
    t.assert_true(ok_open, "#564 client endpoint opens");
    defer quic::quic_endpoint_close(cli_ep);

    var tls_cfg = tls::ClientHandshakeConfig { .. };
    let _ = tls_cfg.server_name.try_set("example.test");
    let cid, ok_conn = quic::quic_endpoint_dial(cli_ep, "127.0.0.1", 4433, "\x02h3", tls_cfg, 1000000000);
    t.assert_true(ok_conn, "#564 client connect ok");
    let c_idx = qv04_find_ep_slot(cid);
    t.assert_true(c_idx >= 0, "#564 client slot found");

    // Off-path attacker spoofs Initial from foreign IP/port using observed ODCID
    let orig_dcid = copy(quic::g_quic_ep_conns[c_idx].value.conn.dcid);
    let cli_scid = copy(quic::g_quic_ep_conns[c_idx].value.conn.scid);
    var srv_spoof = quic::new_server_connection("EVILSCID");
    t.assert_true(
        quic::install_initial_keys(srv_spoof, orig_dcid[..], rfc::QUIC_VERSION_1),
        "#564 install spoof initial keys",
    );
    var spoof_plain: u8[..32] = [];
    t.assert_true(quic::encode_ping_frame(spoof_plain), "#564 encode spoof ping");
    var spoof_hdr = quic::QuicHeader {
        header_type:   quic::QuicHeaderType.Initial,
        version:       rfc::QUIC_VERSION_1,
        packet_number: 0,
        ..
    };
    t.assert_true(spoof_hdr.dcid.try_set(cli_scid[..]) && spoof_hdr.scid.try_set("EVILSCID"), "#564 spoof hdr");
    var spoof_pkt: u8[..1500] = [];
    t.assert_true(
        quic::seal_packet(srv_spoof.tx_initial_space, spoof_hdr, 2, spoof_plain[..], spoof_pkt),
        "#564 seal spoof initial",
    );
    let handled_spoof = quic::quic_endpoint_feed_datagram(
        cli_ep, spoof_pkt[..], "198.51.100.99", 9999, 1001000000,
    );
    t.assert_false(handled_spoof, "#564 spoofed foreign Initial rejected by client");
    t.assert_false(quic::g_quic_ep_conns[c_idx].value.client_dcid_locked, "#564 client DCID not locked by spoof");
    t.assert_bytes_eq(quic::g_quic_ep_conns[c_idx].value.conn.dcid[..], orig_dcid[..], "#564 client DCID unchanged");

    // Server-side 1-RTT migration guards: pre-confirmation and probing-only must not migrate
    let srv_cfg = quic::QuicEndpointConfig { accept_incoming: true, .. };
    var srv_ep, ok_srv_open = quic::quic_endpoint_open(srv_cfg);
    t.assert_true(ok_srv_open, "#564 server endpoint opens");
    defer quic::quic_endpoint_close(srv_ep);
    let srv_c_idx = quic::alloc_ep_conn_slot();
    t.assert_true(srv_c_idx >= 0, "#564 alloc server slot");
    let srv_cid: u64 = 999001;
    let sslot .= quic::g_quic_ep_conns[srv_c_idx].value;
    sslot = quic::QuicEpConnSlot {
        active:    true,
        ep_idx:    srv_ep.slot_idx,
        ep_gen:    srv_ep.generation,
        conn_id:   srv_cid,
        conn:      quic::new_server_connection("SRVCID01"),
        peer_port: 5000,
        ..
    };
    let _ = sslot.peer_ip.try_set("127.0.0.1");
    sslot.conn.state = quic::QuicConnState.Established;
    sslot.conn.validated_address = true;
    quic::g_quic_ep_endpoints[srv_ep.slot_idx].value.active_conns += 1;
    quic::ep_index_conn_slot(srv_c_idx);

    let app_sec: u8[32] = [0x42; 32];
    t.assert_true(
        quic_internal::quic_derive_and_install_keys(
            sslot.conn.app_space, app_sec[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
        ),
        "#564 install server RX 1-RTT keys",
    );
    var cli_tx = quic::PnSpaceState { space_id: quic::PnSpaceId.ApplicationData, .. };
    t.assert_true(
        quic_internal::quic_derive_and_install_keys(
            cli_tx, app_sec[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
        ),
        "#564 install client TX 1-RTT keys",
    );

    // 1) Pre-confirmation non-probing 1-RTT packet from new IP must NOT start probing or migrate
    var ping_plain: u8[..32] = [];
    t.assert_true(quic::encode_ping_frame(ping_plain), "#564 ping frame");
    var pkt1: u8[..1500] = [];
    t.assert_true(qv04_build_sealed_1rtt(cli_tx, "SRVCID01", 1, ping_plain[..], pkt1), "#564 seal pkt1");
    t.assert_true(
        quic::quic_endpoint_feed_datagram(srv_ep, pkt1[..], "203.0.113.5", 5555, 1002000000),
        "#564 pre-confirm pkt1 handled",
    );
    t.assert_false(sslot.conn.migration.has_probing_path, "#564 no probing before handshake_confirmed");
    t.assert_bytes_eq(sslot.peer_ip[..], "127.0.0.1", "#564 peer_ip unchanged before confirmation");

    // 2) After confirmation, probing-only 1-RTT packet (PATH_CHALLENGE + PADDING) must NOT trigger migration
    quic::ep_hs_mark_server_established(sslot.hs_phase);
    var probe_plain: u8[..32] = [];
    let ch_tok: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    t.assert_true(quic::encode_path_challenge_frame(ch_tok, probe_plain), "#564 encode PATH_CHALLENGE");
    t.assert_true(quic::encode_padding_frame(probe_plain, 4), "#564 encode PADDING");
    var pkt2: u8[..1500] = [];
    t.assert_true(qv04_build_sealed_1rtt(cli_tx, "SRVCID01", 2, probe_plain[..], pkt2), "#564 seal pkt2");
    t.assert_true(
        quic::quic_endpoint_feed_datagram(srv_ep, pkt2[..], "203.0.113.5", 5555, 1003000000),
        "#564 probing-only pkt2 handled",
    );
    t.assert_false(sslot.conn.migration.has_probing_path, "#564 probing-only packet does not start migration");
    t.assert_bytes_eq(sslot.peer_ip[..], "127.0.0.1", "#564 peer_ip unchanged after probing-only");

    // 3) After confirmation, non-probing 1-RTT packet initiates PATH_CHALLENGE probing without premature peer_ip hijack
    var pkt3: u8[..1500] = [];
    t.assert_true(qv04_build_sealed_1rtt(cli_tx, "SRVCID01", 3, ping_plain[..], pkt3), "#564 seal pkt3");
    t.assert_true(
        quic::quic_endpoint_feed_datagram(srv_ep, pkt3[..], "203.0.113.5", 5555, 1004000000),
        "#564 non-probing pkt3 handled",
    );
    t.assert_true(sslot.conn.migration.has_probing_path, "#564 non-probing packet initiates path probing");
    t.assert_bytes_eq(sslot.peer_ip[..], "127.0.0.1", "#564 peer_ip kept until PATH_RESPONSE completes");
}

fn test_quic_v04_alert_565_srv_migration_guards(t: lit::T&) {
    var srv_ep = quic::quic_server_open("\x02h3", 8);
    t.assert_true(srv_ep.generation != 0, "#565 server endpoint opens");
    defer quic::quic_server_close(srv_ep);

    let s_h, ok_sh = core::nest_arena_acquire(
        quic::g_quic_srv_conns, quic::g_quic_srv_conns_fs, 0, quic::QuicSrvConnSlot { .. },
    );
    t.assert_true(ok_sh, "#565 acquire server slot");
    let s_idx = s_h.slot_idx;
    let sslot .= quic::g_quic_srv_conns[s_idx].value;
    sslot = quic::QuicSrvConnSlot {
        active:    true,
        ep_idx:    srv_ep.slot_idx,
        ep_gen:    srv_ep.generation,
        conn_id:   888001,
        peer_port: 6000,
        ..
    };
    quic::init_conn_inplace(sslot.conn, "SRVEP001", rfc::QUIC_VERSION_1);
    let _ = sslot.peer_ip.try_set("127.0.0.1");
    sslot.conn.state = quic::QuicConnState.Established;
    sslot.conn.validated_address = true;
    quic::g_quic_srv_endpoints[srv_ep.slot_idx].value.active_conns += 1;
    quic::srv_index_conn_slot(s_idx);

    let app_sec: u8[32] = [0x53; 32];
    t.assert_true(
        quic_internal::quic_derive_and_install_keys(
            sslot.conn.app_space, app_sec[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
        ),
        "#565 install server RX keys",
    );
    var cli_tx = quic::PnSpaceState { space_id: quic::PnSpaceId.ApplicationData, .. };
    t.assert_true(
        quic_internal::quic_derive_and_install_keys(
            cli_tx, app_sec[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
        ),
        "#565 install client TX keys",
    );

    // Pre-confirmation 1-RTT PING from new IP must not migrate
    var ping_p: u8[..16] = [];
    t.assert_true(quic::encode_ping_frame(ping_p), "#565 encode ping");
    var pkt1: u8[..1500] = [];
    t.assert_true(qv04_build_sealed_1rtt(cli_tx, "SRVEP001", 1, ping_p[..], pkt1), "#565 seal pkt1");
    t.assert_true(
        quic::quic_server_feed_datagram(srv_ep, pkt1[..], "198.51.100.7", 7777, 1001000000),
        "#565 pre-confirm pkt1 handled",
    );
    t.assert_false(sslot.conn.migration.has_probing_path, "#565 no migration before handshake_confirmed");
    t.assert_bytes_eq(sslot.peer_ip[..], "127.0.0.1", "#565 peer_ip unchanged before confirmation");

    // Confirmed + probing-only packet must not migrate
    sslot.handshake_confirmed = true;
    var pad_p: u8[..16] = [];
    t.assert_true(quic::encode_padding_frame(pad_p, 8), "#565 encode padding");
    var pkt2: u8[..1500] = [];
    t.assert_true(qv04_build_sealed_1rtt(cli_tx, "SRVEP001", 2, pad_p[..], pkt2), "#565 seal pkt2");
    t.assert_true(
        quic::quic_server_feed_datagram(srv_ep, pkt2[..], "198.51.100.7", 7777, 1002000000),
        "#565 probing-only pkt2 handled",
    );
    t.assert_false(sslot.conn.migration.has_probing_path, "#565 probing-only packet does not start migration");
    t.assert_bytes_eq(sslot.peer_ip[..], "127.0.0.1", "#565 peer_ip unchanged on probing-only");

    // Confirmed + non-probing packet initiates probing without prematurely overwriting peer_ip or validated_address
    var pkt3: u8[..1500] = [];
    t.assert_true(qv04_build_sealed_1rtt(cli_tx, "SRVEP001", 3, ping_p[..], pkt3), "#565 seal pkt3");
    t.assert_true(
        quic::quic_server_feed_datagram(srv_ep, pkt3[..], "198.51.100.7", 7777, 1003000000),
        "#565 non-probing pkt3 handled",
    );
    t.assert_true(sslot.conn.migration.has_probing_path, "#565 probing started for new path");
    t.assert_true(sslot.probe_uses_probing_addr, "#565 probe targets probing_path");
    t.assert_true(sslot.conn.validated_address, "#565 validated_address preserved until PATH_RESPONSE");
    t.assert_bytes_eq(sslot.peer_ip[..], "127.0.0.1", "#565 peer_ip preserved until PATH_RESPONSE");
}

fn test_quic_v04_alert_567_key_update_phase_guard(t: lit::T&) {
    var conn = quic::new_client_connection("KU_DCID1", "KU_SCID1");
    conn.state = quic::QuicConnState.Established;
    let sec: u8[32] = [0x33; 32];
    t.assert_true(
        quic_internal::quic_derive_and_install_keys(
            conn.tx_app_space, sec[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
        ),
        "#567 install tx app keys",
    );
    t.assert_true(
        quic_internal::quic_derive_and_install_keys(
            conn.app_space, sec[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
        ),
        "#567 install rx app keys",
    );
    t.assert_true(quic::initiate_key_update(conn.tx_app_space, rfc::QUIC_VERSION_1), "#567 1st key update ok");
    t.assert_true(conn.tx_app_space.key_phase, "#567 key_phase flipped to 1");
    t.assert_false(
        quic::initiate_key_update(conn.tx_app_space, rfc::QUIC_VERSION_1),
        "#567 2nd unacked key update rejected (no 1-bit parity wrap)",
    );
    t.assert_true(conn.tx_app_space.key_phase, "#567 key_phase still 1");
    t.assert_eq(conn.tx_app_space.key_update_count, 1, "#567 key_update_count stays 1");

    // Send a packet in phase 1 and receive ACK -> phase confirmed -> next update allowed
    quic::record_sent(conn, quic::PnSpaceId.ApplicationData, 10, 1200, true, 1000);
    let ack = quic::AckFrame { largest_acked: 10, first_ack_range: 0, .. };
    t.assert_true(quic::on_ack(conn, ack, 2000, quic::PnSpaceId.ApplicationData), "#567 ack phase-1 packet");
    t.assert_true(conn.tx_app_space.phase_ack_confirmed, "#567 phase_ack_confirmed set");
    t.assert_true(quic::initiate_key_update(conn.tx_app_space, rfc::QUIC_VERSION_1), "#567 next key update ok");
}

fn test_quic_v04_alert_568_sent_packets_saturation(t: lit::T&) {
    var conn = quic::new_client_connection("SATDCID1", "SATSCID1");
    conn.state = quic::QuicConnState.Established;
    for pn_i in 135 {
        let pn = pn_i as u64;
        quic::record_sent(conn, quic::PnSpaceId.ApplicationData, pn, 1200, true, 1000 + pn);
    }
    t.assert_eq(conn.app_space.largest_sent_pn, 134, "#568 largest_sent_pn advances past 128 cap");
    let ack = quic::AckFrame { largest_acked: 134, first_ack_range: 6, .. };
    t.assert_true(
        quic::on_ack(conn, ack, 5000, quic::PnSpaceId.ApplicationData),
        "#568 ACK for PN > 128 accepted without false PROTOCOL_VIOLATION",
    );
    t.assert_eq(conn.state, quic::QuicConnState.Established, "#568 connection remains Established");
}

fn test_quic_v04_alert_571_mp_status_no_slot_exhaustion(t: lit::T&) {
    var conn = quic::new_server_connection("MPSTAT01");
    conn.state = quic::QuicConnState.Established;
    conn.mp.negotiated = true;
    conn.mp.local_max_path_id = 10;
    conn.mp.remote_max_path_id = 10;
    conn.mp.effective_max_path_id = 10;

    var wire: u8[..64] = [];
    for pid_i in 1..7 {
        wire.clear();
        t.assert_true(
            quic::encode_path_status_frame(pid_i as u64, quic::QuicPathStatus.Backup, 1, wire),
            "#571 encode PATH_STATUS_BACKUP",
        );
        let res = quic::process_payload(conn, wire[..], quic::QuicHeaderType.OneRtt, 1000);
        t.assert_true(res.handled, "#571 unsolicited PATH_STATUS_BACKUP handled safely");
    }
    t.assert_eq(conn.mp.paths.len, 0, "#571 unsolicited PATH_STATUS allocates 0 slots");
    let p_idx = quic::mp_ensure_path_slot(conn.mp, 1);
    t.assert_true(p_idx >= 0, "#571 mp.paths still allocatable for real path 1");
    t.assert_true(
        quic::mp_apply_path_status(conn.mp, 1, quic::QuicPathStatus.Backup, 2),
        "#571 PATH_STATUS applies to existing slot",
    );
}

fn test_quic_v04_alert_572_573_rejected_initial_no_event_flood(t: lit::T&) {
    var bad_payload: u8[..64] = [];
    t.assert_true(
        quic::encode_stream_frame(0, 0, "BAD", bad_payload, quic::QuicStreamFlags { with_len: true, .. }),
        "#572/573 encode illegal STREAM frame",
    );
    var bad_init: u8[..1500] = [];
    t.assert_true(
        qv04_build_sealed_initial("ODCID572", "CSCID572", bad_payload[..], bad_init),
        "#572/573 seal bad Initial",
    );

    let ep_cfg = quic::QuicEndpointConfig { accept_incoming: true, .. };
    var ep, ok_ep = quic::quic_endpoint_open(ep_cfg);
    t.assert_true(ok_ep, "#572 open QuicEndpoint server");
    defer quic::quic_endpoint_close(ep);
    t.assert_false(
        quic::quic_endpoint_feed_datagram(ep, bad_init[..], "192.0.2.10", 12345, 1000000000),
        "#572 rejected new Initial returns false",
    );
    var ep_ev = quic::QuicEndpointEvent { .. };
    t.assert_false(
        quic::quic_endpoint_poll_event(ep, ep_ev),
        "#572 rejected new Initial emits 0 ConnectionClosed events",
    );

    var srv = quic::quic_server_open("\x02h3", 8);
    t.assert_true(srv.generation != 0, "#573 open QuicServerEndpoint");
    defer quic::quic_server_close(srv);
    t.assert_false(
        quic::quic_server_feed_datagram(srv, bad_init[..], "192.0.2.11", 12346, 1000000000),
        "#573 rejected new Initial returns false",
    );
    var srv_ev = quic::QuicServerEvent { .. };
    t.assert_false(
        quic::quic_server_poll_event(srv, srv_ev),
        "#573 rejected new Initial emits 0 ConnectionClosed events",
    );
}

fn test_quic_v04_alert_574_ecn_conservation(t: lit::T&) {
    var sp0 = quic::PnSpaceState { tx_ect0_sent: 0, ecn_state: quic::QuicEcnState.Testing, .. };
    let ack_spoof0 = quic::AckFrame { is_ecn: true, ect0_count: 0, ecn_ce_count: 1, .. };
    let _, ok0 = quic::validate_ecn(sp0, ack_spoof0, 0);
    t.assert_false(ok0, "#574 ECN-CE rejected when tx_ect0_sent == 0");
    t.assert_eq(sp0.ecn_state, quic::QuicEcnState.Failed, "#574 ecn_state transitioned to Failed");

    var sp5 = quic::PnSpaceState { tx_ect0_sent: 5, ecn_state: quic::QuicEcnState.Capable, .. };
    let ack_over = quic::AckFrame { is_ecn: true, ect0_count: 3, ecn_ce_count: 3, .. };
    let _, ok_over = quic::validate_ecn(sp5, ack_over, 5);
    t.assert_false(ok_over, "#574 ect0 + ce > tx_ect0_sent rejected");
    t.assert_eq(sp5.ecn_state, quic::QuicEcnState.Failed, "#574 ecn_state Failed on sum overflow");

    var sp_ok = quic::PnSpaceState { tx_ect0_sent: 5, ecn_state: quic::QuicEcnState.Capable, .. };
    let ack_valid = quic::AckFrame { is_ecn: true, ect0_count: 4, ecn_ce_count: 1, .. };
    let ce_d, ok_valid = quic::validate_ecn(sp_ok, ack_valid, 5);
    t.assert_true(ok_valid && ce_d == 1, "#574 valid ect0 + ce <= tx_ect0_sent accepted");
}

fn test_quic_v04_alert_575_bbr_zero_ack_loss_and_inflight_hi(t: lit::T&) {
    var bbr = quic::BbrState {
        mode:       quic::BbrMode.ProbeBwCruise,
        bw_hi_bps:  80000000,
        min_rtt_us: 50000,
        cwnd_bytes: 500000,
        ..
    };
    quic::on_congestion_signal(bbr, 10000, 1200, 0, 0, 0);
    t.assert_eq(bbr.mode, quic::BbrMode.ProbeBwDown, "#575 zero-ACK loss triggers ProbeBwDown");
    t.assert_eq(bbr.inflight_hi_bytes, 7000, "#575 zero-ACK loss sets inflight_hi_bytes");

    var bbr2 = quic::BbrState {
        mode:       quic::BbrMode.ProbeBwCruise,
        bw_hi_bps:  80000000,
        min_rtt_us: 50000,
        cwnd_bytes: 500000,
        ..
    };
    quic::on_congestion_signal(bbr2, 1, 1200, 1200, 0, 1);
    t.assert_true(bbr2.inflight_hi_bytes >= quic::BBR_MIN_CWND_BYTES, "#575 inflight_hi_bytes never 0 sentinel");
    quic::update_pacing_and_cwnd(bbr2);
    t.assert_eq(bbr2.cwnd_bytes, quic::BBR_MIN_CWND_BYTES, "#575 cwnd capped by non-zero inflight_hi_bytes");
}

fn test_quic_v04_alert_576_mp_tx_no_unacked_eviction_and_loss_cwnd(t: lit::T&) {
    var slot = quic::QuicMpPathSlot { active: true, path_id: 1, .. };
    for pn_i in 40 {
        quic::mp_record_path_tx_packet(slot, pn_i as u64, 1200, true, 1000 + (pn_i as u64) * 10);
    }
    t.assert_eq(slot.bytes_in_flight, 48000, "#576 bytes_in_flight not deflated past 32 cap");
    t.assert_eq(slot.tx_largest_sent_pn, 39, "#576 tx_largest_sent_pn tracks packet 39");

    let cwnd_before = slot.cwnd_bytes;
    slot.tx_has_acked = true;
    slot.tx_largest_acked_pn = 10;
    t.assert_true(quic::mp_detect_lost_path_packets(slot, 50000), "#576 lost path packets detected");
    t.assert_true(slot.cwnd_bytes < cwnd_before, "#576 loss reduces multipath cwnd_bytes");
    t.assert_true(slot.cwnd_bytes >= quic::QUIC_MP_MIN_CWND, "#576 cwnd stays >= QUIC_MP_MIN_CWND");
}

fn test_quic_v04_alert_577_578_crypto_cipher_validation_and_zeroize(t: lit::T&) {
    var sp = quic::PnSpaceState { space_id: quic::PnSpaceId.ApplicationData, .. };
    let sec: u8[32] = [0x99; 32];
    t.assert_false(
        quic_internal::quic_derive_and_install_keys(sp, sec[..], 0x1304, rfc::QUIC_VERSION_1, true),
        "#578 unsupported cipher suite 0x1304 rejected in key install",
    );
    t.assert_false(sp.keys_installed, "#578 keys_installed remains false");

    var ns: u8[..48] = [];
    var nk: u8[..32] = [];
    var ni: u8[..12] = [];
    t.assert_false(
        quic_internal::quic_derive_next_key_update(0x1304, rfc::QUIC_VERSION_1, sec[..], ns, nk, ni),
        "#578 unsupported cipher suite 0x1304 rejected in key update",
    );

    // #577: post-AEAD rejection clears out_plaintext after zeroization
    var conn = quic::new_server_connection("ZERO5771");
    var hdr = quic::QuicHeader { header_type: quic::QuicHeaderType.OneRtt, packet_number: 1, .. };
    var plain: u8[..16384] = [];
    t.assert_true(plain.try_append("SECRET_PLAINTEXT"), "#577 seed plaintext");
    let err_b, ok_b = quic_internal::validate_post_decrypt_one_rtt(conn, hdr, 0x58, 0, 1, plain);
    t.assert_false(ok_b, "#577 bad reserved bits rejected");
    t.assert_eq(err_b, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "#577 PROTOCOL_VIOLATION returned");
    t.assert_eq(plain.len, 0, "#577 plaintext zeroized and cleared");
}

fn test_quic_v04_alert_579_reset_token_shared_and_mp_isolation(t: lit::T&) {
    var conn = quic::new_client_connection("CID00001", "SCID0001");
    let shared_tok: u8[16] = [0xAA; 16];
    t.assert_true(quic_internal::register_peer_cid_and_token(conn, 1, "CID00002", shared_tok[..]), "#579 reg seq 1");
    t.assert_true(
        quic_internal::register_peer_cid_and_token(conn, 2, "CID00003", shared_tok[..]),
        "#579 reg seq 2 shared tok",
    );
    t.assert_true(quic_internal::evict_peer_cids_prior_to(conn, 2), "#579 retire_prior_to 2");

    var sr: u8[21] = [0x40; 21];
    for i in 16 { sr[5 + i] = shared_tok[i]; }
    t.assert_true(
        quic_internal::is_stateless_reset_datagram(conn, sr[..]),
        "#579 shared reset token still recognized for active seq 2",
    );

    // Partial mutation check when peer_cids is full (cap 8)
    for k in 7 {
        var cid_b: u8[8]  = ['C', 'I', 'D', 'F', 'I', 'L', 'L', ('0' + (k as u8))];
        var tok_b: u8[16] = [(0x10 + k) as u8; 16];
        t.assert_true(
            quic_internal::register_peer_cid_and_token(conn, 10 + (k as u64), cid_b[..], tok_b[..]),
            "#579 fill cap",
        );
    }
    let tok_cnt_before = conn.peer_reset_tokens.len;
    let tok_fail: u8[16] = [0xEE; 16];
    t.assert_false(
        quic_internal::register_peer_cid_and_token(conn, 99, "OVERFLOW", tok_fail[..]),
        "#579 overflow peer_cids rejected",
    );
    t.assert_eq(conn.peer_reset_tokens.len, tok_cnt_before, "#579 peer_reset_tokens not mutated on overflow");

    // Multipath reset token isolation
    conn.mp.negotiated = true;
    conn.mp.local_max_path_id = 4;
    let p_idx = quic::mp_ensure_path_slot(conn.mp, 1);
    t.assert_true(p_idx >= 0, "#579 alloc mp path 1");
    let mp_tok: u8[16] = [0xDD; 16];
    let res_mp = quic_internal::apply_mp_peer_cid_update(conn, conn.mp.paths[p_idx], 0, 0, "MPCID001", mp_tok[..]);
    t.assert_true(res_mp.handled, "#579 mp cid update ok");
    t.assert_eq(conn.peer_reset_tokens.len, tok_cnt_before, "#579 path-0 peer_reset_tokens not polluted by mp path");
    var sr_mp: u8[21] = [0x40; 21];
    for i in 16 { sr_mp[5 + i] = mp_tok[i]; }
    t.assert_true(
        quic_internal::is_stateless_reset_datagram(conn, sr_mp[..]),
        "#579 multipath reset token still recognized via slot.peer_reset_token",
    );
}

fn test_quic_v04_alert_580_581_migration_ascii_ip_and_disabled(t: lit::T&) {
    var mgr = quic::QuicMigrationManager { .. };
    var pref = quic::QuicPreferredAddress {
        ipv4:      [93, 184, 216, 34],
        ipv4_port: 443,
        ..
    };
    let _ = pref.cid.try_set("PREFCID1");
    let tok: u8[8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    t.assert_true(quic::probe_preferred_address(mgr, pref, false, tok), "#580 probe_preferred_address ok");
    t.assert_bytes_eq(mgr.probing_path.remote_addr.ip[..], "93.184.216.34", "#580 IP stored as ASCII string");

    // #581: on_path_response zeroizes challenge_data
    t.assert_true(quic::on_path_response(mgr, tok[..]), "#581 on_path_response succeeds");
    var any_nz = false;
    for b in mgr.probing_path.challenge_data {
        if b != 0 { any_nz = true; }
    }
    t.assert_false(any_nz, "#581 challenge_data zeroized after on_path_response");

    // #581: migration_disabled blocks complete() and start_probing()
    mgr.migration_disabled = true;
    t.assert_false(quic::complete(mgr), "#581 complete blocked when migration_disabled");
    quic::fail_probing(mgr);
    let cand = quic::new_endpoint_addr("93.184.216.35", 4433);
    quic::start_probing(mgr, cand, tok);
    t.assert_false(mgr.has_probing_path, "#581 start_probing blocked when migration_disabled");
}

fn test_quic_v04_alert_585_retry_token_zero_now_ns(t: lit::T&) {
    let ep_cfg = quic::QuicEndpointConfig { accept_incoming: true, enable_retry: true, .. };
    var ep, ok_ep = quic::quic_endpoint_open(ep_cfg);
    t.assert_true(ok_ep, "#585 open endpoint with retry");
    defer quic::quic_endpoint_close(ep);
    let eslot .= quic::g_quic_ep_endpoints[ep.slot_idx].value;
    var tok: u8[..128] = [];
    t.assert_true(
        quic::seal_ep_retry_token(eslot, "ODCID585", "192.0.2.5", 4444, 1000000000, "RSCID585", tok),
        "#585 seal retry token",
    );
    var hdr = quic::QuicHeader { header_type: quic::QuicHeaderType.Initial, .. };
    let _ = hdr.dcid.try_set("RSCID585");
    let _ = hdr.token.try_set(tok[..]);
    var out_odcid: u8[..20] = [];
    var is_nt = false;
    t.assert_false(
        quic::open_ep_retry_token(eslot, hdr, "192.0.2.5", 4444, 0, out_odcid, is_nt),
        "#585 now_ns == 0 rejected (no expiry bypass)",
    );
    t.assert_false(
        quic::open_ep_retry_token(eslot, hdr, "192.0.2.5", 4444, 25000000000, out_odcid, is_nt),
        "#585 expired token rejected",
    );
    t.assert_true(
        quic::open_ep_retry_token(eslot, hdr, "192.0.2.5", 4444, 2000000000, out_odcid, is_nt),
        "#585 valid timestamp token accepted",
    );
}

fn test_quic_v04_alert_586_tx_rollback_on_seal_failure(t: lit::T&) {
    let ep_cfg = quic::QuicEndpointConfig { accept_incoming: true, enable_multipath: true, .. };
    var ep, ok_ep = quic::quic_endpoint_open(ep_cfg);
    t.assert_true(ok_ep, "#586 open endpoint");
    defer quic::quic_endpoint_close(ep);
    let c_idx = quic::alloc_ep_conn_slot();
    t.assert_true(c_idx >= 0, "#586 alloc slot");
    let cslot .= quic::g_quic_ep_conns[c_idx].value;
    cslot = quic::QuicEpConnSlot {
        active:          true,
        ep_idx:          ep.slot_idx,
        ep_gen:          ep.generation,
        conn_id:         586001,
        conn:            quic::new_server_connection("RB586001"),
        peer_port:       5000,
        hs_phase:        quic::QuicEpHandshakePhase.ConfirmedQueuedDone,
        flow_tx_mask:    quic::QUIC_EP_FLOW_TX_MAX_DATA,
        max_data_tx_val: 131072,
        ..
    };
    let _ = cslot.peer_ip.try_set("127.0.0.1");
    let _ = cslot.conn.dcid.try_set("PEER5861");
    cslot.conn.state = quic::QuicConnState.Established;
    cslot.conn.validated_address = true;
    cslot.conn.peer_max_datagram_frame_size = 1200;
    cslot.conn.mp.negotiated = true;
    quic::g_quic_ep_endpoints[ep.slot_idx].value.active_conns += 1;

    let sec: u8[32] = [0x66; 32];
    t.assert_true(
        quic_internal::quic_derive_and_install_keys(
            cslot.conn.tx_app_space, sec[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, rfc::QUIC_VERSION_1, true,
        ),
        "#586 install tx keys",
    );
    // Force AEAD confidentiality limit so ep_seal_and_track_packet fails
    cslot.conn.tx_app_space.aead_encrypted_packets = rfc::QUIC_AES_GCM_CONFIDENTIALITY_LIMIT;

    var dg = quic::QuicEpPendingDgramTx { path_id: -1, .. };
    let _ = dg.data.try_set("KEEP_ME");
    t.assert_true(cslot.pending_dgram_tx.try_push(dg), "#586 queue datagram");

    var out_pkt: u8[..1500] = [];
    var ack_el = false;
    t.assert_false(
        quic::try_emit_ep_app_packet(cslot, c_idx, 1200, 1000, out_pkt, ack_el),
        "#586 app packet seal fails at AEAD limit",
    );
    t.assert_true(quic::ep_hs_is_done_queued(cslot.hs_phase), "#586 handshake_done_queued rolled back");
    t.assert_true((cslot.flow_tx_mask & quic::QUIC_EP_FLOW_TX_MAX_DATA) != 0, "#586 need_max_data_tx rolled back");
    t.assert_eq(cslot.pending_dgram_tx.len, 1, "#586 pending_dgram_tx preserved on path 0 failure");

    // Also verify multipath single path TX rollback preserves pending_dgram_tx and status flags
    let p_idx = quic::mp_ensure_path_slot(cslot.conn.mp, 1);
    t.assert_true(p_idx >= 0, "#586 alloc path 1");
    let _ = cslot.conn.mp.paths[p_idx].peer_dcid.try_set("MP586DC1");
    let _ = cslot.conn.mp.paths[p_idx].peer_ip.try_set("127.0.0.2");
    cslot.conn.mp.paths[p_idx].peer_port = 5001;
    cslot.conn.mp.paths[p_idx].has_peer_dcid = true;
    cslot.conn.mp.paths[p_idx].validated = true;
    cslot.conn.mp.paths[p_idx].lifecycle = quic::QuicMpPathLifecycle.Active;
    cslot.conn.mp.paths[p_idx].status_tx_pending = true;
    cslot.conn.mp.paths[p_idx].tx_encrypted_packets = rfc::QUIC_AES_GCM_CONFIDENTIALITY_LIMIT;
    out_pkt.clear();
    t.assert_false(
        quic::try_emit_ep_single_mp_path_pkt(cslot, c_idx, p_idx, 1200, 1000, out_pkt, ack_el),
        "#586 mp path packet seal fails at AEAD limit",
    );
    t.assert_eq(cslot.pending_dgram_tx.len, 1, "#586 pending_dgram_tx preserved on mp failure");
    t.assert_true(cslot.conn.mp.paths[p_idx].status_tx_pending, "#586 mp status_tx_pending rolled back");
}

fn test_quic_v04_alert_587_open_local_stream_zero_default(t: lit::T&) {
    var tbl = quic::new_stream_table(quic::QuicRole.Client);
    let _, _, ok_bidi0 = quic::open_local_stream(tbl, true);
    let _, _, ok_uni0 = quic::open_local_stream(tbl, false);
    t.assert_false(ok_bidi0, "#587 bidi open blocked before peer TP / MAX_STREAMS");
    t.assert_false(ok_uni0, "#587 uni open blocked before peer TP / MAX_STREAMS");

    tbl.remote_max_streams_bidi = 2;
    tbl.has_remote_max_streams_bidi = true;
    let id0, _, ok0 = quic::open_local_stream(tbl, true);
    let id4, _, ok4 = quic::open_local_stream(tbl, true);
    let _, _, ok8 = quic::open_local_stream(tbl, true);
    t.assert_true(ok0 && id0 == 0, "#587 stream 0 opens after peer limit");
    t.assert_true(ok4 && id4 == 4, "#587 stream 4 opens within limit 2");
    t.assert_false(ok8, "#587 stream 8 blocked at peer limit 2");
}

fn test_quic_v04_alert_589_dplpmtud_stale_probe_count(t: lit::T&) {
    var d = quic::Dplpmtud { .. };
    t.assert_true(quic::on_probe_acked(d, rfc::PMTU_BASE, 100), "#589 base ack -> Search");
    t.assert_true(quic::on_probe_acked(d, 1280, 200), "#589 1280 ack -> probing 1420");
    t.assert_eq(d.current_pmtu, 1280, "#589 current_pmtu is 1280");
    t.assert_true(quic::on_probe_lost(d, d.probed_size, 300), "#589 loss 1");
    t.assert_true(quic::on_probe_lost(d, d.probed_size, 400), "#589 loss 2");
    let failed_size = d.probed_size;
    t.assert_false(quic::on_probe_lost(d, failed_size, 500), "#589 loss 3 -> SearchComplete");
    t.assert_eq(d.state, quic::DplpmtudState.SearchComplete, "#589 entered SearchComplete");
    t.assert_eq(d.probe_count, 0, "#589 probe_count reset on SearchComplete");
    t.assert_eq(d.probed_size, 1280, "#589 probed_size reset to current_pmtu");

    // Stale in-flight loss for failed_size must NOT trigger false blackhole reset to PMTU_BASE
    t.assert_false(quic::on_probe_lost(d, failed_size, 600), "#589 stale failed probe loss ignored");
    t.assert_eq(d.state, quic::DplpmtudState.SearchComplete, "#589 stays in SearchComplete");
    t.assert_eq(d.current_pmtu, 1280, "#589 current_pmtu preserved at 1280");
}

fn run_quic_v04_security_tests(t: lit::T&) {
    t.run("QUIC-001 (#564): Unauthenticated 1-RTT migration & Client Initial spoofing") { sub =>
        test_quic_v04_alert_564_ep_migration_and_client_spoof(sub);
    };
    t.run("QUIC-002 (#565): QuicServerEndpoint probing-only & pre-confirm migration") { sub =>
        test_quic_v04_alert_565_srv_migration_guards(sub);
    };
    t.run("QUIC-004 (#567): Key Update 1-bit phase parity guard") { sub =>
        test_quic_v04_alert_567_key_update_phase_guard(sub);
    };
    t.run("QUIC-005 (#568): sent_packets saturation preserves largest_sent_pn") { sub =>
        test_quic_v04_alert_568_sent_packets_saturation(sub);
    };
    t.run("QUIC-008 (#571): Unsolicited PATH_STATUS does not exhaust mp.paths") { sub =>
        test_quic_v04_alert_571_mp_status_no_slot_exhaustion(sub);
    };
    t.run("QUIC-009/010 (#572/#573): Rejected new Initials emit zero global events") { sub =>
        test_quic_v04_alert_572_573_rejected_initial_no_event_flood(sub);
    };
    t.run("QUIC-011 (#574): ECN count conservation (ect0 + ce <= tx_ect0_sent)") { sub =>
        test_quic_v04_alert_574_ecn_conservation(sub);
    };
    t.run("QUIC-012 (#575): BBR zero-ACK loss and non-zero inflight_hi_bytes") { sub =>
        test_quic_v04_alert_575_bbr_zero_ack_loss_and_inflight_hi(sub);
    };
    t.run("QUIC-013 (#576): Multipath TX preserves bytes_in_flight & cuts cwnd on loss") { sub =>
        test_quic_v04_alert_576_mp_tx_no_unacked_eviction_and_loss_cwnd(sub);
    };
    t.run("QUIC-014/015 (#577/#578): Cipher suite validation & post-AEAD plaintext zeroize") { sub =>
        test_quic_v04_alert_577_578_crypto_cipher_validation_and_zeroize(sub);
    };
    t.run("QUIC-016 (#579): Shared reset tokens, cap rollback, and multipath isolation") { sub =>
        test_quic_v04_alert_579_reset_token_shared_and_mp_isolation(sub);
    };
    t.run("QUIC-017/018 (#580/#581): Preferred address ASCII IP, migration_disabled, token zeroize") { sub =>
        test_quic_v04_alert_580_581_migration_ascii_ip_and_disabled(sub);
    };
    t.run("QUIC-022 (#585): Retry token expiry enforced when now_ns == 0") { sub =>
        test_quic_v04_alert_585_retry_token_zero_now_ns(sub);
    };
    t.run("QUIC-023 (#586): App and multipath TX state rolled back on sealing failure") { sub =>
        test_quic_v04_alert_586_tx_rollback_on_seal_failure(sub);
    };
    t.run("QUIC-024 (#587): open_local_stream defaults peer limit to 0 before TP") { sub =>
        test_quic_v04_alert_587_open_local_stream_zero_default(sub);
    };
    t.run("QUIC-026 (#589): DPLPMTUD SearchComplete resets probe_count & probed_size") { sub =>
        test_quic_v04_alert_589_dplpmtud_stale_probe_count(sub);
    };
}

fn main() {
    var runner = lit::new_runner("v0.4.0 Wave 4B QUIC & Server Security Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "Server #590: Monotonic Auth Wall Clock", test_srv_590_monotonic_auth_wall_clock);
    lit::run_case(runner, "Server #592: Custom Method Dot Traversal", test_srv_592_custom_method_dot_traversal);
    lit::run_case(runner, "Server #597: Compound Transfer-Encoding", test_srv_597_compound_transfer_encoding);
    lit::run_case(runner, "Server #598: send_http1_response_iov", test_srv_598_send_http1_response_iov);
    lit::run_case(runner, "Server #599: Mid-Connection H2 Preface", test_srv_599_mid_conn_h2_preface_confusion);
    lit::run_case(runner, "Server #600 & #601: HEAD & Content-Digest", test_srv_600_601_head_and_content_digest);
    lit::run_case(runner, "Server #602: H3 QUIC Flow Control", test_srv_602_h3_stream_flow_control);
    lit::run_case(runner, "Server #603-#605: H2 Mux Hardening", test_srv_603_604_605_h2_mux);
    lit::run_case(runner, "Server #595/#606-#612: Transport & Async", test_srv_transport_and_async_fixes);
    lit::run_case(runner, "QUIC #564-#589: Wave 4B Security Regressions", run_quic_v04_security_tests);
    lit::finish(runner);
}

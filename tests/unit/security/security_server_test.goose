// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Security Regression Suite: Server Alerts #380-#390
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace wire = wing_wire;

struct BigCorkStage {
    _unused: u8 = 0,
}

struct ProxyEchoStage {
    _unused: u8 = 0,
}

fn wing_server::on_server_stage(
    _stage: ProxyEchoStage&,
    phase:  wire::ServerHookPhase,
    cfg:    server::ServerPipelineConfig&,
    _req:   const http::Request&,
    ctx:    server::ServerStageCtx&,
    res:    http::Response&,
) -> wire::StageVerdict {
    guard phase == wire::ServerHookPhase.RouteHandler else {
        return wire::StageVerdict.Continue;
    }
    res.status_code = rfc::STATUS_OK;
    let ip = server::peer_ip(cfg, ctx);
    http::set_header(res, "X-Peer-IP", ip);
    res.body.append(ip);
    return wire::StageVerdict.Continue;
}

fn wing_server::on_server_stage(
    _stage: BigCorkStage&,
    phase:  wire::ServerHookPhase,
    _cfg:   server::ServerPipelineConfig&,
    _req:   const http::Request&,
    ctx:    server::ServerStageCtx&,
    res:    http::Response&,
) -> wire::StageVerdict {
    guard phase == wire::ServerHookPhase.RouteHandler else {
        return wire::StageVerdict.Continue;
    }
    if ctx.handler_id == 91 {
        res.status_code = rfc::STATUS_OK;
        http::set_header(res, rfc::HEADER_CONTENT_TYPE, "text/plain");
        res.body.append("ok");
    } else if ctx.handler_id == 92 {
        res.status_code = rfc::STATUS_OK;
        http::set_header(res, rfc::HEADER_CONTENT_TYPE, "text/plain");
        for _ in 17000 {
            res.body.push('Z');
        }
    }
    return wire::StageVerdict.Continue;
}

struct MockAsyncHost {
    close_count: i64 = 0,
    send_count:  i64 = 0,
}

fn link_send(host: MockAsyncHost&, _link: core::IoLink, data: const u8[:]) -> i32, core::IoError {
    host.send_count += 1;
    return data.len as i32, core::IoError.None;
}

fn link_close(host: MockAsyncHost&, _link: core::IoLink) -> bool {
    host.close_count += 1;
    return true;
}

struct WsAuthTestStage {
    deny_auth: bool = false,
}

fn wing_server::on_server_stage(
    stage: WsAuthTestStage&,
    phase: wire::ServerHookPhase,
    _cfg:  server::ServerPipelineConfig&,
    _req:  const http::Request&,
    _ctx:  server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    if phase == wire::ServerHookPhase.WsUpgradeAuth && stage.deny_auth {
        res.status_code = rfc::STATUS_UNAUTHORIZED;
        res.body.append("ws auth denied");
        return wire::StageVerdict.ShortCircuit { status_code: rfc::STATUS_UNAUTHORIZED as u16 };
    }
    return wire::StageVerdict.Continue;
}

struct MockKtlsSender {
    actions:     i32[..16] = [],
    step:        i64       = 0,
    record_type: u8        = 0,
    captured:    u8[>..]   = [],
}

fn wing_server_internal::ktls_send_record(
    sender:      MockKtlsSender&,
    _conn:       i64,
    wire:        const u8[:],
    record_type: u8,
) -> i32 {
    sender.record_type = record_type;
    guard sender.step < sender.actions.len else {
        sender.captured.append(wire);
        return wire.len as i32;
    }
    let act = sender.actions[sender.step];
    sender.step += 1;
    if act > 0 {
        let take = min(act as i64, wire.len);
        sender.captured.append(wire[..take]);
        return take as i32;
    }
    return act;
}

fn open_loopback_pair() -> i64, i64, i64 {
    let lis = net::tcp_listen("127.0.0.1", 0, 8);
    if lis <= 0 { return -1, -1, -1; }
    let port = net::tcp_getsockname_port(lis);
    if port == 0 {
        net::tcp_close(lis);
        return -1, -1, -1;
    }
    let cli = net::tcp_connect("127.0.0.1", port, 1000);
    if cli <= 0 {
        net::tcp_close(lis);
        return -1, -1, -1;
    }
    let srv_fd = net::tcp_accept(lis, 1000);
    if srv_fd <= 0 {
        net::tcp_close(cli);
        net::tcp_close(lis);
        return -1, -1, -1;
    }
    return lis, cli, srv_fd;
}

fn read_until_eof(fd: i64, out: u8[>..]&) {
    var buf: u8[..4096] = [];
    for _ in 16 {
        buf.clear();
        let n = net::tcp_recv(fd, buf, 4096, 200);
        if n <= 0 { break; }
        out.append(buf[..n]);
    }
}

fn count_occurrences(hay: const u8[:], needle: const u8[:]) -> i64 {
    guard needle.len > 0 else { return 0; }
    var count: i64 = 0;
    var pos:   i64 = 0;
    while pos + needle.len <= hay.len {
        let idx = goose_core::find(hay[pos..], needle);
        if idx < 0 { break; }
        count += 1;
        pos += idx + needle.len;
    }
    return count;
}

inline fn is_short_circuit_code(v: wire::StageVerdict, expected: u16) -> bool {
    return match v {
        ShortCircuit sc => sc.status_code == expected,
        _ => false,
    };
}

inline fn is_pipe_step_error(r: server_internal::PipeStepResult) -> bool {
    return match r {
        Error => true,
        _ => false,
    };
}

inline fn is_stream_turn_parse_fail(r: server_internal::StreamTurnResult) -> bool {
    return match r {
        ParseFail => true,
        _ => false,
    };
}

// ----------------------------------------------------------------------------
// Alert #380: H1HeaderParseCache Bloom filter preservation
// ----------------------------------------------------------------------------
fn test_alert_380_header_memoization_bloom(t: lit::T&) {
    t.run("Alert #380: H1 cache save/restore preserves HeaderMap.bloom for custom headers") { sub =>
        defer { server::g_h1_parse_cache = server_internal::H1HeaderParseCache { .. }; }
        server::g_h1_parse_cache = server_internal::H1HeaderParseCache { enabled: true, .. };

        var rest_buf: u8[..256] = [];
        rest_buf.append("Host: api.example.com\r\n");
        rest_buf.append("Content-Digest: sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:\r\n");
        rest_buf.append("DPoP: proof.jwt.token\r\nX-Real-IP: 203.0.113.9\r\n\r\n");
        let rest_headers = rest_buf[..];

        var req1 = http::Request { .. };
        var trk1 = http::HeaderPresenceTracker { .. };
        let ok1 = server::parse_http1_headers_stream(rest_headers, req1, trk1);
        sub.assert_true(ok1, "first parse populates header map and cache");
        server_internal::save_cached_headers_stream(rest_headers, req1, trk1);

        var req2 = http::Request { .. };
        var trk2 = http::HeaderPresenceTracker { .. };
        sub.assert_true(
            server_internal::try_restore_cached_headers_stream(rest_headers, req2, trk2),
            "cold request restores cached headers",
        );
        sub.assert_true(http::has_header(req2, "Content-Digest"), "has_header finds Content-Digest");
        sub.assert_true(http::has_header(req2, "DPoP"), "has_header finds DPoP");
        sub.assert_true(http::has_header(req2, "X-Real-IP"), "has_header finds X-Real-IP");
        sub.assert_eq(http::header(req2, "DPoP"), "proof.jwt.token", "http::header reads DPoP");
        sub.assert_eq(http::find_header(req2.headers, "X-Real-IP"), "203.0.113.9", "find_header reads X-Real-IP");

        req2.headers.bloom.clear();
        sub.assert_false(http::has_header(req2, "DPoP"), "cleared bloom hides custom header before restore");
        sub.assert_true(
            server_internal::try_restore_cached_headers_stream(rest_headers, req2, trk2),
            "already-loaded cache path restores bloom",
        );
        sub.assert_eq(http::header(req2, "DPoP"), "proof.jwt.token", "bloom restored on already-loaded request");
    };

    t.run("Alert #380: Memoized H1 pipeline rejects forged Content-Digest on cache hit") { sub =>
        defer { server::g_h1_parse_cache = server_internal::H1HeaderParseCache { .. }; }
        server::g_h1_parse_cache = server_internal::H1HeaderParseCache { .. };

        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.enable_header_memoization = true;
        srv.pipeline.verify_request_digest = true;
        server::add_post_route(srv, "/memo-digest", 1);

        var forged_buf: u8[..256] = [];
        forged_buf.append("POST /memo-digest HTTP/1.1\r\nHost: api.example.com\r\n");
        forged_buf.append("Content-Digest: sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:\r\n");
        forged_buf.append("DPoP: proof.jwt\r\nContent-Length: 3\r\n\r\nabc");
        let forged_wire = forged_buf[..];

        var out1: u8[>..] = [];
        let _, _ = server::handle_connection_wire(srv, "127.0.0.1", forged_wire, 1000000000, out1);
        sub.assert_contains(out1[..], "400 Bad Request", "initial forged digest returns 400");

        var out2: u8[>..] = [];
        let _, _ = server::handle_connection_wire(srv, "127.0.0.1", forged_wire, 1000000001, out2);
        sub.assert_contains(out2[..], "400 Bad Request", "memoized hit still verifies Content-Digest and returns 400");
    };
}

// ----------------------------------------------------------------------------
// Alert #383: CORS stage preflight rejection
// ----------------------------------------------------------------------------
fn test_alert_383_cors_preflight_rejection(t: lit::T&) {
    t.run("Alert #383: stage_server_cors short-circuits invalid preflight and empty ACRM") { sub =>
        var policy = security::CorsPolicy {
            reject_non_matching_origin: false,
            allowed_methods:            "GET, POST",
            allowed_headers:            "Authorization",
            ..
        };
        let _ = security::add_allowed_origin(policy, "https://app.example.com");

        var req_bad_method = http::new_request("OPTIONS", "/api");
        http::set_header(req_bad_method, rfc::HEADER_ORIGIN, "https://app.example.com");
        http::set_header(req_bad_method, rfc::HEADER_ACCESS_CONTROL_REQUEST_METHOD, "DELETE");
        var res1 = http::Response { .. };
        let v1 = server_internal::stage_server_cors(policy, true, req_bad_method, res1);
        sub.assert_true(is_short_circuit_code(v1, 403), "RejectedPreflightMethod short-circuits 403");

        var req_bad_hdr = http::new_request("OPTIONS", "/api");
        http::set_header(req_bad_hdr, rfc::HEADER_ORIGIN, "https://app.example.com");
        http::set_header(req_bad_hdr, rfc::HEADER_ACCESS_CONTROL_REQUEST_METHOD, "POST");
        http::set_header(req_bad_hdr, rfc::HEADER_ACCESS_CONTROL_REQUEST_HEADERS, "X-Forbidden");
        var res2 = http::Response { .. };
        let v2 = server_internal::stage_server_cors(policy, true, req_bad_hdr, res2);
        sub.assert_true(is_short_circuit_code(v2, 403), "RejectedPreflightHeaders short-circuits 403");

        var req_empty_acrm_bad_orig = http::new_request("OPTIONS", "/api");
        http::set_header(req_empty_acrm_bad_orig, rfc::HEADER_ORIGIN, "https://evil.example");
        http::set_header(req_empty_acrm_bad_orig, rfc::HEADER_ACCESS_CONTROL_REQUEST_METHOD, "");
        var res3 = http::Response { .. };
        let v3 = server_internal::stage_server_cors(policy, true, req_empty_acrm_bad_orig, res3);
        sub.assert_true(
            is_short_circuit_code(v3, 403),
            "OPTIONS with empty ACRM and rejected origin short-circuits 403 even when reject_non_matching_origin=false",
        );

        var req_empty_acrm_ok_orig = http::new_request("OPTIONS", "/api");
        http::set_header(req_empty_acrm_ok_orig, rfc::HEADER_ORIGIN, "https://app.example.com");
        http::set_header(req_empty_acrm_ok_orig, rfc::HEADER_ACCESS_CONTROL_REQUEST_METHOD, "");
        var res4 = http::Response { .. };
        let v4 = server_internal::stage_server_cors(policy, true, req_empty_acrm_ok_orig, res4);
        sub.assert_true(is_short_circuit_code(v4, 403), "OPTIONS with empty ACRM and allowed origin short-circuits 403");

        var req_ok = http::new_request("OPTIONS", "/api");
        http::set_header(req_ok, rfc::HEADER_ORIGIN, "https://app.example.com");
        http::set_header(req_ok, rfc::HEADER_ACCESS_CONTROL_REQUEST_METHOD, "POST");
        http::set_header(req_ok, rfc::HEADER_ACCESS_CONTROL_REQUEST_HEADERS, "Authorization");
        var res5 = http::Response { .. };
        let v5 = server_internal::stage_server_cors(policy, true, req_ok, res5);
        sub.assert_true(is_short_circuit_code(v5, 204), "Valid preflight short-circuits 204");
    };
}

// ----------------------------------------------------------------------------
// Alert #382: Duplicate blank-first digest smuggling & empty body validation
// ----------------------------------------------------------------------------
fn test_alert_382_digest_smuggling_and_empty_body(t: lit::T&) {
    t.run("Alert #382: Blank first Content-Digest/Repr-Digest + forged second fails") { sub =>
        var cfg = server::new_default_server_pipeline_config("api.example.com");
        cfg.verify_request_digest = true;

        var req_cd = http::new_request("POST", "/upload");
        req_cd.body.append("payload");
        http::append_header(req_cd.headers, rfc::HEADER_CONTENT_DIGEST, "");
        http::append_header(
            req_cd.headers,
            rfc::HEADER_CONTENT_DIGEST,
            "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
        );
        var res_cd = http::Response { .. };
        sub.assert_false(
            server_internal::evaluate_server_integrity_and_crypto(cfg, req_cd, 1000000000, res_cd),
            "blank first Content-Digest followed by forged second fails",
        );
        sub.assert_eq(res_cd.status_code, 400, "forged Content-Digest sets 400");

        var req_rd = http::new_request("POST", "/upload");
        req_rd.body.append("payload");
        http::append_header(req_rd.headers, rfc::HEADER_REPR_DIGEST, "");
        http::append_header(
            req_rd.headers,
            rfc::HEADER_REPR_DIGEST,
            "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
        );
        var res_rd = http::Response { .. };
        sub.assert_false(
            server_internal::evaluate_server_integrity_and_crypto(cfg, req_rd, 1000000000, res_rd),
            "blank first Repr-Digest followed by forged second fails",
        );
        sub.assert_eq(res_rd.status_code, 400, "forged Repr-Digest sets 400");
    };

    t.run("Alert #382: Empty body validates Content-Digest and Content-Encoding") { sub =>
        var cfg = server::new_default_server_pipeline_config("api.example.com");
        var noop = wire::NoOpStage {};

        var req_bad = http::new_request("POST", "/empty");
        http::append_header(req_bad.headers, rfc::HEADER_CONTENT_DIGEST, "");
        http::append_header(
            req_bad.headers,
            rfc::HEADER_CONTENT_DIGEST,
            "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
        );
        let st_bad, ok_bs_bad = server::begin_server_body_stream(req_bad, wire::STAGE_SRV_IN_CONTENT_DIGEST);
        sub.assert_true(ok_bs_bad && st_bad.verify_digest, "begin_server_body_stream inspects combined Content-Digest");
        var sctx_dig = server::ServerStageCtx { ingress_mask: wire::STAGE_SRV_IN_CONTENT_DIGEST, .. };
        var res_bad = http::Response { .. };
        sub.assert_false(
            server_internal::verify_pipeline_body_stream(cfg, req_bad, sctx_dig, res_bad, noop),
            "verify_pipeline_body_stream rejects forged Content-Digest on empty body",
        );
        sub.assert_eq(res_bad.status_code, 400, "forged empty-body Content-Digest returns 400");

        var req_ok = http::new_request("POST", "/empty");
        http::set_header(req_ok, rfc::HEADER_CONTENT_DIGEST, "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:");
        var res_ok = http::Response { .. };
        sub.assert_true(
            server_internal::verify_pipeline_body_stream(cfg, req_ok, sctx_dig, res_ok, noop),
            "verify_pipeline_body_stream accepts valid SHA-256 of empty body",
        );

        var req_enc = http::new_request("POST", "/empty");
        http::set_header(req_enc, rfc::HEADER_CONTENT_ENCODING, "br");
        let _, ok_enc = server::begin_server_body_stream(req_enc, wire::STAGE_SRV_IN_DECOMPRESS);
        sub.assert_false(ok_enc, "begin_server_body_stream rejects unsupported Content-Encoding");
        var sctx_dec = server::ServerStageCtx { ingress_mask: wire::STAGE_SRV_IN_DECOMPRESS, .. };
        var res_enc = http::Response { .. };
        sub.assert_false(
            server_internal::verify_pipeline_body_stream(cfg, req_enc, sctx_dec, res_enc, noop),
            "verify_pipeline_body_stream rejects unsupported Content-Encoding on empty body",
        );
        sub.assert_eq(res_enc.status_code, 400, "unsupported Content-Encoding on empty body returns 400");
    };
}

// ----------------------------------------------------------------------------
// Alert #387: CorkBuffer overflow consumes executed request
// ----------------------------------------------------------------------------
fn test_alert_387_cork_overflow_consumes_request(t: lit::T&) {
    t.run("Alert #387: Pipe step consumes executed /big request when CorkBuffer overflows") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        server::add_get_route(srv, "/ok", 91);
        server::add_get_route(srv, "/big", 92);
        var stage = BigCorkStage {};

        var pipe1 = core::new_pipe_buffer();
        core::write(pipe1, "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\nGET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n");
        var req1 = http::Request { .. };
        var res1 = http::Response { .. };
        var cork1 = core::new_cork_buffer();
        var handled1: i64 = 0;
        let step1 = server_internal::process_pipelined_pipe_step(
            srv, "127.0.0.1", pipe1, req1, res1, 1000000000, handled1, cork1, stage,
        );
        sub.assert_true(is_pipe_step_error(step1), "overflow with total_handled==0 returns Error");
        sub.assert_eq(handled1, 0, "total_handled remains 0 on overflow");
        sub.assert_eq(pipe1.readable_len(), 0, "pipe drained so executed /big request cannot re-execute");
        sub.assert_contains(cork1.cork_as_slice(), "500 Internal Server Error", "emits 500 error on empty cork");

        var pipe2 = core::new_pipe_buffer();
        core::write(pipe2, "GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\nGET /big HTTP/1.1\r\nHost: localhost\r\n\r\n");
        var cork2 = core::new_cork_buffer();
        var h2_sess = server_internal::new_h2_server_session("goose-wing/1.0", 1000);
        let n2, ok2 = server::handle_connection_pipe(srv, "127.0.0.1", pipe2, 1000000000, cork2, h2_sess, stage);
        sub.assert_false(ok2, "pipelined overflow after /ok returns ok=false to close connection");
        sub.assert_eq(n2, 1, "first /ok request counted as handled");
        sub.assert_eq(pipe2.readable_len(), 0, "second executed /big request consumed from pipe");
        sub.assert_contains(cork2.cork_as_slice(), "200 OK", "first 200 OK response preserved in cork");
    };

    t.run("Alert #387: Fast L0 stream turn advances consumed on CorkBuffer overflow") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        server::add_get_route(srv, "/big", 92);
        var stage = BigCorkStage {};

        let wire_big = "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var req = http::Request { .. };
        var res = http::Response { .. };
        var cork = core::new_cork_buffer();
        let meta = server_internal::StreamTurnMeta {
            client_ip:   "127.0.0.1",
            wire_in_len: wire_big.len,
            now_ns:      1000000000,
            ..
        };
        var turn = server_internal::StreamTurnState {
            total_handled: 1,
            ..
        };
        let turn_res, step_consumed = server_internal::process_pipelined_stream_turn(
            srv, wire_big, req, res, cork, stage, meta, turn,
        );
        sub.assert_true(is_stream_turn_parse_fail(turn_res), "overflow returns ParseFail to close");
        sub.assert_eq(step_consumed, wire_big.len, "step_consumed equals full executed request length");
        sub.assert_eq(turn.total_consumed, wire_big.len, "total_consumed advances past executed request");
        sub.assert_true(turn.conn_wants_close, "conn_wants_close set on CorkBuffer overflow");
    };
}

// ----------------------------------------------------------------------------
// Alert #388: HTTP/1.1 streaming TE + CL conflict and incomplete fixed length
// ----------------------------------------------------------------------------
fn test_alert_388_stream_te_cl_and_incomplete_body(t: lit::T&) {
    t.run("Alert #388: Rejects Transfer-Encoding: gzip, chunked + CL and short stream_end") { sub =>
        var s_te = server::make_http1_response_stream(-1, "goose-wing");
        var res_te = http::Response { status_code: rfc::STATUS_OK, .. };
        http::set_header(res_te, rfc::HEADER_TRANSFER_ENCODING, "gzip, chunked");
        http::set_header(res_te, rfc::HEADER_CONTENT_LENGTH, "5");
        let st_te = server_internal::stream_begin_http1(s_te, res_te);
        sub.assert_true(st_te == server::StreamWriteStatus.Error, "composite TE + CL rejected by stream_begin_http1");
        sub.assert_false(s_te.headers_sent, "headers_sent stays false on TE rejection");
        sub.assert_eq(s_te.cork.buffer.cork_pending(), 0, "no desynced headers written to cork");

        var s_fix = server::make_http1_response_stream(-1, "goose-wing");
        var res_fix = http::Response { status_code: rfc::STATUS_OK, .. };
        http::set_header(res_fix, rfc::HEADER_CONTENT_LENGTH, "10");
        sub.assert_true(
            server_internal::stream_begin_http1(s_fix, res_fix) == server::StreamWriteStatus.Ok,
            "fixed Content-Length stream begins cleanly",
        );
        let wn, wst = server::stream_write(s_fix, "1234");
        sub.assert_eq(wn, 4, "wrote 4 of 10 bytes");
        sub.assert_true(wst == server::StreamWriteStatus.Ok, "partial write returns Ok");
        sub.assert_true(
            server_internal::stream_end_http1(s_fix) == server::StreamWriteStatus.Error,
            "stream_end_http1 rejects incomplete body",
        );
        sub.assert_true(
            server::stream_end(s_fix) == server::StreamWriteStatus.Error,
            "stream_end propagates Error when body_bytes_sent != Content-Length",
        );
        sub.assert_false(s_fix.ended, "ended stays false on incomplete fixed stream");

        let wn2, wst2 = server::stream_write(s_fix, "567890");
        sub.assert_eq(wn2, 6, "wrote remaining 6 bytes");
        sub.assert_true(wst2 == server::StreamWriteStatus.Ok, "final write returns Ok");
        sub.assert_true(server::stream_end(s_fix) == server::StreamWriteStatus.Ok, "complete stream ends Ok");
        sub.assert_true(s_fix.ended, "ended set true once exact Content-Length written");
    };
}

// ----------------------------------------------------------------------------
// Alert #390: Async flush_async_http_tx honors pending_h1_sync and parked_count
// ----------------------------------------------------------------------------
fn test_alert_390_async_flush_tx_pending_guards(t: lit::T&) {
    t.run("Alert #390: close_after_tx waits for pending_h1_sync and parked_count") { sub =>
        var host = MockAsyncHost { .. };
        var srv = server::new_http_server("127.0.0.1", 8080);
        var reactor = server::AsyncServerReactor { .. };
        let link = core::make_io_link(core::IO_OWNER_HTTP_SERVER, 1, 0);
        let cidx = server::async_reactor_register_client_link(reactor, link);
        sub.assert_true(cidx >= 0, "registered async client link");

        reactor.conns[cidx].close_after_tx = true;
        reactor.conns[cidx].tx_len = 0;
        reactor.conns[cidx].pending_h1_sync = true;
        reactor.conns[cidx].parked_count = 0;
        server_internal::flush_async_http_tx(host, srv, reactor, cidx);
        sub.assert_true(reactor.conns[cidx].in_use, "pending_h1_sync keeps connection open when tx_len==0");
        sub.assert_eq(host.close_count, 0, "host_close not called while pending_h1_sync is true");

        reactor.conns[cidx].pending_h1_sync = false;
        reactor.conns[cidx].parked_count = 1;
        server_internal::flush_async_http_tx(host, srv, reactor, cidx);
        sub.assert_true(reactor.conns[cidx].in_use, "parked_count>0 keeps connection open when tx_len==0");
        sub.assert_eq(host.close_count, 0, "host_close not called while parked_count > 0");

        reactor.conns[cidx].parked_count = 0;
        server_internal::flush_async_http_tx(host, srv, reactor, cidx);
        sub.assert_false(reactor.conns[cidx].in_use, "connection closes once tx_len==0 and no requests pending");
        sub.assert_eq(host.close_count, 1, "host_close called exactly once when drained");
    };
}

// ----------------------------------------------------------------------------
// Alert #389: reactor_accept_rio_tls_fd frees slot_pool index when slot >= 256
// ----------------------------------------------------------------------------
fn test_alert_389_rio_tls_slot_pool_no_leak(t: lit::T&) {
    t.run("Alert #389: Saturated RIO TLS reject recycles slot_pool index >= 256") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        var wk = server_internal::ReactorWorkerContext { .. };
        var table = server::SoAConnTable { .. };
        var leftover_pool = slice_pool<u8> {};
        var timer_wheel = core::TickTimerWheel { .. };
        var tls_cfg = tls::ServerHandshakeConfig { .. };
        var slot_pool = server_internal::ReactorSlotPool {
            next_slot: net::REACTOR_RIO_SLOTS,
            max_slots: net::REACTOR_RIO_SLOTS + 2,
            ..
        };
        var total_served: i64 = 0;

        let lis = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lis, 0, "loopback listener opened");
        defer net::tcp_close(lis);
        let port = net::tcp_getsockname_port(lis);
        sub.assert_true(port > 0, "ephemeral listener port resolved");

        for _ in 5 {
            let cli = net::tcp_connect("127.0.0.1", port, 1000);
            sub.assert_gt(cli, 0, "loopback client connected");
            let srv_fd = net::tcp_accept(lis, 1000);
            sub.assert_gt(srv_fd, 0, "loopback server fd accepted");
            server_internal::reactor_accept_rio_tls_fd(
                wk, srv, srv_fd, -1, table, leftover_pool, slot_pool, timer_wheel, tls_cfg, total_served,
            );
            net::tcp_close(cli);
            sub.assert_eq(net::tcp_getsockname_port(srv_fd), 0 as u16, "rejected fd closed");
        }

        sub.assert_eq(total_served, 5, "all 5 rejected accepts counted");
        sub.assert_eq(
            slot_pool.next_slot,
            net::REACTOR_RIO_SLOTS + 1,
            "slot_pool next_slot did not leak past first rejected index",
        );
        sub.assert_eq(slot_pool.free_slots.len, 1, "rejected slot returned to free_slots");
        let reused = server_internal::alloc_reactor_conn_slot(slot_pool, table);
        sub.assert_eq(reused, net::REACTOR_RIO_SLOTS, "recycled slot index 256 remains reusable");
    };
}

// ----------------------------------------------------------------------------
// Alert #386: io_uring short SEND CQE shifts & re-queues remaining bytes
// ----------------------------------------------------------------------------
fn test_alert_386_uring_short_tx_requeue(t: lit::T&) {
    t.run("Alert #386: URING SEND short write preserves slab and re-queues unsent tail") { sub =>
        let slot: i64 = 3;
        var srv = server::new_http_server("127.0.0.1", 8080);
        var wk = server_internal::ReactorWorkerContext { .. };
        defer {
            net::reactor_reset_accel_slot(wk.accel, slot);
            wk.accel.uring_sqe_batch.clear();
            wk.accel.uring_fd = -1;
            wk.accel.mode = net::ReactorAccelMode.PollFallback;
            wk.accel.slot_uring_tx_rem_len[slot] = 0;
            wk.accel.slot_uring_tx_gen[slot] = 0;
        }
        wk.accel.mode = net::ReactorAccelMode.IoUring;
        wk.accel.uring_fd = 1;
        wk.accel.uring_sqe_batch.clear();
        net::init_uring_tx_pool(wk.accel);

        var table = server::SoAConnTable { .. };
        var leftover_pool = slice_pool<u8> {};
        var slot_pool = server_internal::ReactorSlotPool { .. };
        var total_served: i64 = 0;
        sub.assert_true(server::soa_table_ensure_slot(table, slot), "slot ensured in SoAConnTable");
        table.fds[slot] = 77;
        wk.accel.slot_accel[slot] = true;
        wk.accel.slot_gen[slot] = 1;
        wk.accel.slot_uring_tx_rem_len[slot] = 0;
        wk.accel.slot_uring_tx_gen[slot] = 0;

        let wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPING";
        sub.assert_true(
            net::reactor_submit_accel_tx(wk.accel, slot, 77, wire),
            "initial io_uring TX queued",
        );
        let bid = wk.accel.slot_tx_buf_id[slot];
        sub.assert_true(bid >= 0, "TX slab buffer assigned");
        sub.assert_eq(wk.accel.slot_uring_tx_rem_len[slot], wire.len, "tracks full wire len");
        let free_before = wk.accel.tx_small_free_len;
        wk.accel.uring_sqe_batch.clear();

        let tok = net::reactor_accel_slot_token(wk.accel, slot);
        let short_cqe = net_internal::UringCqe {
            user_data: net::REACTOR_URING_TAG_SEND | tok,
            res:       17,
            flags:     0,
        };
        server_internal::reactor_dispatch_uring_send_cqe(
            wk, srv, short_cqe, table, leftover_pool, slot_pool, total_served,
        );
        sub.assert_true(server_internal::is_active_slot(table, slot), "slot stays open on partial SEND");
        sub.assert_true(wk.accel.slot_tx_inflight[slot], "TX stays inflight");
        sub.assert_eq(wk.accel.slot_tx_buf_id[slot], bid, "slab buffer retained");
        sub.assert_eq(
            wk.accel.tx_small_free_len,
            free_before,
            "slab buffer not returned to free list early",
        );
        sub.assert_eq(wk.accel.slot_uring_tx_rem_len[slot], 25, "remaining length decremented");
        sub.assert_eq(wk.accel.uring_sqe_batch.len, 1, "re-queued short write SQE");
        let sqe = wk.accel.uring_sqe_batch[0];
        sub.assert_eq(sqe.fd, 77 as i32, "re-queued SQE targets slot fd");
        sub.assert_eq(sqe.len, 25 as u32, "re-queued SQE carries 25 unsent bytes");
        sub.assert_eq(sqe.user_data, net::REACTOR_URING_TAG_SEND | tok, "re-queued SQE keeps slot token");
        let base_off, _ = net::uring_tx_buf_span(bid);
        sub.assert_eq(
            wk.accel.slab[base_off..(base_off + 25)],
            "Content-Length: 4\r\n\r\nPING",
            "slab shifted remaining unsent bytes to base offset",
        );

        let final_cqe = net_internal::UringCqe {
            user_data: net::REACTOR_URING_TAG_SEND | tok,
            res:       25,
            flags:     0,
        };
        server_internal::reactor_dispatch_uring_send_cqe(
            wk, srv, final_cqe, table, leftover_pool, slot_pool, total_served,
        );
        sub.assert_false(wk.accel.slot_tx_inflight[slot], "TX completes after tail");
        sub.assert_eq(wk.accel.slot_tx_buf_id[slot], -1 as i16, "slab detached");
        sub.assert_eq(
            wk.accel.tx_small_free_len,
            free_before + 1,
            "slab returned to free list once tail completes",
        );
        sub.assert_eq(wk.accel.slot_uring_tx_rem_len[slot], 0, "remaining length cleared");
    };
}

// ----------------------------------------------------------------------------
// Alert #385: reactor_send_slot_wire kTLS partial writes & EAGAIN retries
// ----------------------------------------------------------------------------
fn test_alert_385_ktls_partial_and_eagain(t: lit::T&) {
    t.run("Alert #385: kTLS send drains partial writes and transient EAGAIN (-2)") { sub =>
        let slot: i64 = 2;
        var wk = server_internal::ReactorWorkerContext { .. };
        defer { wk.accel.slot_ktls_rx[slot] = false; }
        var table = server::SoAConnTable { .. };
        sub.assert_true(server::soa_table_ensure_slot(table, slot), "slot ensured");
        wk.accel.slot_ktls_rx[slot] = true;

        let wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLO";
        var sender = MockKtlsSender { .. };
        let _ = sender.actions.try_push(4);
        let _ = sender.actions.try_push(-2);
        let _ = sender.actions.try_push(-2);
        let _ = sender.actions.try_push(7);
        let _ = sender.actions.try_push(-2);
        let _ = sender.actions.try_push(10);

        sub.assert_true(
            server_internal::reactor_send_slot_wire(wk, sender, table, slot, 99, wire),
            "kTLS drain succeeds across partial writes and transient EAGAIN",
        );
        sub.assert_eq(sender.record_type, rfc::TLS_CONTENT_APPLICATION_DATA, "uses TLS app data record");
        sub.assert_eq(sender.captured[..], wire, "all wire[sent..] slices delivered in order");

        var fail_sender = MockKtlsSender { .. };
        let _ = fail_sender.actions.try_push(6);
        let _ = fail_sender.actions.try_push(-5);
        sub.assert_false(
            server_internal::reactor_send_slot_wire(wk, fail_sender, table, slot, 99, wire),
            "fatal negative errno fails closed after partial write",
        );
    };
}

// ----------------------------------------------------------------------------
// Alert #381: reactor_process_slot_plaintext enforces PROXY protocol for H2
// ----------------------------------------------------------------------------
fn test_alert_381_reactor_proxy_protocol_h2(t: lit::T&) {
    t.run("Alert #381: Untrusted/unproxied H2 preface rejected; trusted PROXY+H2 accepted") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.accept_proxy_protocol = true;
        var cidr: u8[..64] = [];
        cidr.append("10.0.0.0/8");
        sub.assert_true(srv.proxy_protocol_trusted_cidrs.try_push(cidr), "trusted CIDR pushed");

        var wk = server_internal::ReactorWorkerContext { .. };
        var table = server::SoAConnTable { .. };
        var leftover_pool = slice_pool<u8> {};
        var slot_pool = server_internal::ReactorSlotPool { .. };
        var cork_wire:    u8[>..] = [];
        var total_served: i64     = 0;
        var noop = wire::NoOpStage {};
        var chunk = server_internal::ReactorIngressBuf { .. };
        server_internal::ensure_reactor_ingress_buf(chunk);
        let h2_preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

        let lis1, cli1, fd1 = open_loopback_pair();
        sub.assert_true(lis1 > 0 && cli1 > 0 && fd1 > 0, "loopback pair 1 open");
        defer { net::tcp_close(cli1); net::tcp_close(lis1); }
        sub.assert_true(server::soa_table_ensure_slot(table, 0), "slot 0 ensured");
        table.fds[0] = fd1;
        table.meta[0].generation = 1;
        table.soa_table_set_peer_ip(0, "198.51.100.7");
        chunk.bytes[..h2_preface.len].copy_from(h2_preface);
        chunk.len = h2_preface.len;
        let step0 = server_internal::ReactorSlotStep { epfd: -1, slot: 0, conn: fd1, now_ns: 1000000000 };
        server_internal::reactor_process_slot_plaintext(
            wk, srv, table, leftover_pool, slot_pool, step0, chunk, cork_wire, total_served, noop,
        );
        sub.assert_false(table.meta[0].is_h2, "untrusted direct H2 preface blocked");
        sub.assert_false(server_internal::is_active_slot(table, 0), "untrusted peer slot closed");
        sub.assert_eq(srv.requests_processed, 0 as u64, "no H2 ingress processed");
        sub.assert_true(goose_core::contains(cork_wire[..], "400 Bad Request"), "emits 400 Bad Request");

        let lis2, cli2, fd2 = open_loopback_pair();
        sub.assert_true(lis2 > 0 && cli2 > 0 && fd2 > 0, "loopback pair 2 open");
        defer { net::tcp_close(cli2); net::tcp_close(lis2); }
        sub.assert_true(server::soa_table_ensure_slot(table, 1), "slot 1 ensured");
        table.fds[1] = fd2;
        table.meta[1].generation = 2;
        table.soa_table_set_peer_ip(1, "10.0.0.5");
        chunk.bytes[..h2_preface.len].copy_from(h2_preface);
        chunk.len = h2_preface.len;
        let step1 = server_internal::ReactorSlotStep { epfd: -1, slot: 1, conn: fd2, now_ns: 1000000000 };
        server_internal::reactor_process_slot_plaintext(
            wk, srv, table, leftover_pool, slot_pool, step1, chunk, cork_wire, total_served, noop,
        );
        sub.assert_false(table.meta[1].is_h2, "trusted peer direct un-proxied H2 preface rejected");
        sub.assert_false(server_internal::is_active_slot(table, 1), "missing PROXY header closes slot");

        let lis3, cli3, fd3 = open_loopback_pair();
        sub.assert_true(lis3 > 0 && cli3 > 0 && fd3 > 0, "loopback pair 3 open");
        defer { net::tcp_close(fd3); net::tcp_close(cli3); net::tcp_close(lis3); }
        sub.assert_true(server::soa_table_ensure_slot(table, 2), "slot 2 ensured");
        table.fds[2] = fd3;
        table.meta[2].generation = 3;
        table.soa_table_set_peer_ip(2, "10.0.0.5");
        let proxied_h2 = "PROXY TCP4 203.0.113.9 10.0.0.5 54321 443\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        chunk.bytes[..proxied_h2.len].copy_from(proxied_h2);
        chunk.len = proxied_h2.len;
        let step2 = server_internal::ReactorSlotStep { epfd: -1, slot: 2, conn: fd3, now_ns: 1000000000 };
        server_internal::reactor_process_slot_plaintext(
            wk, srv, table, leftover_pool, slot_pool, step2, chunk, cork_wire, total_served, noop,
        );
        sub.assert_true(server_internal::is_active_slot(table, 2), "trusted PROXY + H2 keeps slot open");
        sub.assert_true(table.meta[2].is_h2, "trusted PROXY + H2 enters H2 ingress");
        sub.assert_eq(table.soa_table_get_peer_ip(2), "203.0.113.9", "rewrites slot peer IP from PROXY header");
        sub.assert_eq(srv.requests_processed, 1 as u64, "H2 ingress processed once");
        sub.assert_gt(cork_wire.len, 0, "H2 server settings preface queued");
    };
}

// ----------------------------------------------------------------------------
// Alert #384: serve_http1_upgraded_ws clears out_wire and avoids double-close
// ----------------------------------------------------------------------------
fn test_alert_384_ws_upgrade_single_flush_and_no_double_close(t: lit::T&) {
    t.run("Alert #384: WS rejection clears out_wire and avoids duplicate 401/403") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        var ws_beh = realtime::WsBehavior { .. };
        sub.assert_true(server::add_ws_route(srv, "/ws", ws_beh), "WS route added");
        var stage = WsAuthTestStage { deny_auth: true };
        var in_buf:      u8[..16384] = [];
        var ws_frag_buf: u8[..16384] = [];
        var out_wire:    u8[..16384] = [];

        let lis1, cli1, fd1 = open_loopback_pair();
        sub.assert_true(lis1 > 0 && cli1 > 0 && fd1 > 0, "loopback pair 1 open");
        defer { net::tcp_close(cli1); net::tcp_close(lis1); }

        in_buf.append("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n");
        in_buf.append("Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n");
        in_buf.append("Sec-WebSocket-Version: 13\r\n\r\n");
        sub.assert_false(
            server_internal::process_ready_http1_connection_buf(
                fd1, srv, "127.0.0.1", stage, in_buf, ws_frag_buf, out_wire,
            ),
            "rejected WS upgrade returns false to stop keep-alive",
        );
        sub.assert_eq(out_wire.len, 0, "out_wire cleared after flushing 401");
        server_internal::flush_http1_cork_buf(fd1, out_wire);
        net::tcp_close(fd1);
        var rx1: u8[>..] = [];
        read_until_eof(cli1, rx1);
        sub.assert_true(goose_core::contains(rx1[..], "HTTP/1.1 401"), "401 Unauthorized sent");
        sub.assert_eq(count_occurrences(rx1[..], "HTTP/1.1 "), 1, "no duplicate 401 response");

        srv.pipeline.cors_policy.reject_non_matching_origin = true;
        stage.deny_auth = false;
        in_buf.clear();
        ws_frag_buf.clear();
        out_wire.clear();
        let lis2, cli2, fd2 = open_loopback_pair();
        sub.assert_true(lis2 > 0 && cli2 > 0 && fd2 > 0, "loopback pair 2 open");
        defer { net::tcp_close(cli2); net::tcp_close(lis2); }

        in_buf.append("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n");
        in_buf.append("Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n");
        in_buf.append("Sec-WebSocket-Version: 13\r\nOrigin: https://evil.example\r\n\r\n");
        sub.assert_false(
            server_internal::process_ready_http1_connection_buf(
                fd2, srv, "127.0.0.1", stage, in_buf, ws_frag_buf, out_wire,
            ),
            "Origin-rejected WS upgrade returns false",
        );
        sub.assert_eq(out_wire.len, 0, "out_wire cleared after flushing 403");
        server_internal::flush_http1_cork_buf(fd2, out_wire);
        net::tcp_close(fd2);
        var rx2: u8[>..] = [];
        read_until_eof(cli2, rx2);
        sub.assert_true(goose_core::contains(rx2[..], "HTTP/1.1 403"), "403 Forbidden sent");
        sub.assert_eq(count_occurrences(rx2[..], "HTTP/1.1 "), 1, "no duplicate 403 response");
    };

    t.run("Alert #384: Accepted WS exit clears out_wire and leaves fd open for caller close") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        var ws_beh = realtime::WsBehavior { .. };
        sub.assert_true(server::add_ws_route(srv, "/ws", ws_beh), "WS route added");
        var stage = WsAuthTestStage { deny_auth: false };
        var in_buf:      u8[..16384] = [];
        var ws_frag_buf: u8[..16384] = [];
        var out_wire:    u8[..16384] = [];

        let lis, cli, fd = open_loopback_pair();
        sub.assert_true(lis > 0 && cli > 0 && fd > 0, "loopback pair open");
        defer { net::tcp_close(cli); net::tcp_close(lis); }
        let _ = net::tcp_shutdown(cli, net::SHUT_WR);

        in_buf.append("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n");
        in_buf.append("Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n");
        in_buf.append("Sec-WebSocket-Version: 13\r\n\r\n");
        var req = http::new_request("GET", "");
        let pst, consumed = server::parse_http1_wire_request_with_limits(
            in_buf[..], req, srv.max_header_bytes, srv.max_body_bytes,
        );
        sub.assert_true(pst == server::H1WireParseStatus.Ok && consumed > 0, "WS upgrade parsed");
        sub.assert_true(
            server_internal::serve_http1_upgraded_ws(
                fd, srv, req, consumed, stage, in_buf, ws_frag_buf, out_wire,
            ),
            "serve_http1_upgraded_ws handled upgraded WS session",
        );
        sub.assert_eq(out_wire.len, 0, "out_wire cleared on WS session exit");
        sub.assert_true(
            net::tcp_getsockname_port(fd) != 0 as u16,
            "conn_fd remains valid for caller's single tcp_close",
        );
        net::tcp_close(fd);
        sub.assert_eq(net::tcp_getsockname_port(fd), 0 as u16, "caller single close closes fd cleanly");
        var rx: u8[>..] = [];
        read_until_eof(cli, rx);
        sub.assert_true(goose_core::contains(rx[..], "HTTP/1.1 101"), "101 Switching Protocols sent");
        sub.assert_eq(count_occurrences(rx[..], "HTTP/1.1 "), 1, "single HTTP/1.1 status line");
    };
}

// ----------------------------------------------------------------------------
// Batch 3B-1: Server Alerts #465, #472, #467, #471, #476
// ----------------------------------------------------------------------------
fn test_alert_465_pipe_proxy_and_h2_preface_persistence(t: lit::T&) {
    t.run("Alert #465: Partial PROXY, keep-alive peer IP, and split H2 preface persist") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.accept_proxy_protocol = true;
        var cidr: u8[..64] = [];
        cidr.append("127.0.0.1/32");
        sub.assert_true(srv.proxy_protocol_trusted_cidrs.try_push(cidr), "trusted CIDR pushed");
        sub.assert_true(
            server::add_route(srv.pipeline.router, "GET", "/ip", 101, server::ROUTE_ENTRY_CONN),
            "route added",
        );

        var stage = ProxyEchoStage {};
        var pipe1 = core::new_pipe_buffer();
        var wire1: u8[>..] = [];
        var h2_1 = server_internal::new_h2_server_session("goose-wing/1.0", 1000);

        core::write(pipe1, "PROXY TCP4 198.51.100.");
        let n_part, ok_part = server::handle_connection_pipe(srv, "127.0.0.1", pipe1, 1000000000, wire1, h2_1, stage);
        sub.assert_true(ok_part && n_part == 0 && wire1.len == 0, "partial PROXY preface waits without 400");
        sub.assert_false(h2_1.proxy_done, "proxy_done remains false until complete PROXY preface");

        core::write(pipe1, "42 127.0.0.1 12345 80\r\nGET /ip HTTP/1.1\r\nHost: a\r\n\r\n");
        let n_first, ok_first = server::handle_connection_pipe(srv, "127.0.0.1", pipe1, 1000000000, wire1, h2_1, stage);
        sub.assert_true(ok_first && n_first == 1, "first proxied H1 request handled");
        sub.assert_contains(wire1[..], "X-Peer-IP: 198.51.100.42", "first request observes PROXY client IP");

        wire1.clear();
        core::write(pipe1, "GET /ip HTTP/1.1\r\nHost: a\r\n\r\n");
        let n_ka, ok_ka = server::handle_connection_pipe(srv, "127.0.0.1", pipe1, 1000000000, wire1, h2_1, stage);
        sub.assert_true(ok_ka && n_ka == 1, "keep-alive H1 request handled");
        sub.assert_contains(wire1[..], "X-Peer-IP: 198.51.100.42", "keep-alive preserves PROXY client IP");

        var pipe2 = core::new_pipe_buffer();
        var wire2: u8[>..] = [];
        var h2_2 = server_internal::new_h2_server_session("goose-wing/1.0", 1000);
        core::write(pipe2, "PROXY TCP4 203.0.113.9 127.0.0.1 12345 80\r\n");
        let _, ok_p2 = server::handle_connection_pipe(srv, "127.0.0.1", pipe2, 1000000000, wire2, h2_2, stage);
        sub.assert_true(ok_p2 && h2_2.proxy_done, "standalone PROXY preface marks proxy_done");

        core::write(pipe2, rfc::H2_CLIENT_PREFACE);
        let _, ok_h2 = server::handle_connection_pipe(srv, "127.0.0.1", pipe2, 1000000000, wire2, h2_2, stage);
        sub.assert_true(ok_h2 && h2_2.preface_handled, "split H2 preface detected after PROXY preface");
        sub.assert_gt(wire2.len, 0, "server H2 SETTINGS preface emitted");
    };
}

fn test_alert_472_page_ring_persistent_h2_session(t: lit::T&) {
    t.run("Alert #472: PageRingBuffer persists H2ServerSession and PROXY IP across reads") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.accept_proxy_protocol = true;
        var cidr: u8[..64] = [];
        cidr.append("127.0.0.1/32");
        sub.assert_true(srv.proxy_protocol_trusted_cidrs.try_push(cidr), "trusted CIDR pushed");
        sub.assert_true(
            server::add_route(srv.pipeline.router, "GET", "/ring", 102, server::ROUTE_ENTRY_CONN),
            "ring route added",
        );

        var ring = core::PageRingBuffer { .. };
        sub.assert_true(ring.page_ring_init(65536), "PageRingBuffer initialized");
        defer ring.page_ring_close();
        var peek_chunk = server_internal::ReactorIngressBuf { .. };
        var stage = ProxyEchoStage {};
        var h2_sess = server_internal::new_h2_server_session("goose-wing/1.0", 1000);
        var wire_out: u8[>..] = [];

        var turn1: u8[>..] = [];
        turn1.append("PROXY TCP4 198.51.100.77 127.0.0.1 9999 443\r\n");
        turn1.append(rfc::H2_CLIENT_PREFACE);
        let set_hdr = http2::FrameHeader { length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: 0, stream_id: 0 };
        http2::encode_frame_header_to(set_hdr, turn1);
        let wp1 = ring.page_ring_write(turn1[..]);
        sub.assert_eq(wp1, turn1.len, "turn1 written to ring");
        let _, ok1 = server::handle_connection_page_ring_scratch_h2(
            srv, "127.0.0.1", ring, 1000000000, wire_out, peek_chunk, h2_sess, stage,
        );
        sub.assert_true(ok1 && h2_sess.preface_handled, "H2 preface persists on session");
        sub.assert_eq(h2_sess.proxy_ip[..], "198.51.100.77", "PROXY source IP persisted");

        wire_out.clear();
        // HPACK: :method GET (0x82), :scheme https (0x87), :authority localhost, :path /ring
        let hpack_blk: u8[20] = [
            0x82, 0x87,
            0x01, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
            0x04, 0x05, '/', 'r', 'i', 'n', 'g',
        ];
        var turn2: u8[..64] = [];
        let flags_eh_es: u8 = rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM;
        let req_hdr = http2::FrameHeader {
            length:     hpack_blk.len as u32,
            frame_type: rfc::H2_FRAME_HEADERS,
            flags:      flags_eh_es,
            stream_id:  1,
        };
        http2::encode_frame_header_to(req_hdr, turn2);
        sub.assert_true(turn2.try_append(hpack_blk[..]), "encode H2 GET /ring frame");
        let wp2 = ring.page_ring_write(turn2[..]);
        sub.assert_eq(wp2, turn2.len, "turn2 written to ring");
        let c2, ok2 = server::handle_connection_page_ring_scratch_h2(
            srv, "127.0.0.1", ring, 1000000000, wire_out, peek_chunk, h2_sess, stage,
        );
        sub.assert_true(ok2 && c2 > 0, "multi-turn H2 request handled cleanly");
        sub.assert_contains(wire_out[..], "198.51.100.77", "persistent H2 turn preserves PROXY IP");
    };
}

fn test_alert_467_h1_send_overflow_no_body_leak_and_trace_close(t: lit::T&) {
    t.run("Alert #467: Header overflow fails closed without leaking body or keeping TRACE open") { sub =>
        var res = http::Response { status_code: rfc::STATUS_OK, .. };
        res.body.append("SECRET_BODY");
        var tiny_hdr: u8[..16] = [];

        let lis, cli, srv_fd = open_loopback_pair();
        sub.assert_true(lis > 0 && cli > 0 && srv_fd > 0, "loopback pair open");
        defer { net::tcp_close(cli); net::tcp_close(lis); }
        let sent = server::send_http1_response(srv_fd, res, "goose-wing", tiny_hdr);
        let sent_ewb = server::send_http1_end_without_body(srv_fd, res, "goose-wing", tiny_hdr, 11, false);
        net::tcp_close(srv_fd);
        var cli_rx: u8[>..] = [];
        read_until_eof(cli, cli_rx);
        sub.assert_true(sent < 0 && sent_ewb < 0, "header buffer overflow returns negative error");
        sub.assert_eq(cli_rx.len, 0, "raw body NOT sent without headers");

        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.allow_trace = false;
        var pipe = core::new_pipe_buffer();
        core::write(pipe, "TRACE / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        var small_wire: u8[..32] = [];
        var req = http::Request { .. };
        var r2 = http::Response { .. };
        var handled: i64 = 0;
        var noop = wire::NoOpStage {};
        let step = server_internal::process_pipelined_pipe_step(
            srv, "127.0.0.1", pipe, req, r2, 1000000000, handled, small_wire, noop,
        );
        sub.assert_true(is_pipe_step_error(step), "TRACE serialization overflow returns PipeStepResult.Error");
    };
}

fn test_alert_471_router_no_u16_wrap(t: lit::T&) {
    t.run("Alert #471: Router rejects >65535-byte path without u16 cursor wraparound") { sub =>
        var router = server::new_radix_router();
        sub.assert_true(server::add_route(router, "GET", "/files/{*rest}", 77), "catch-all route added");
        var tree = server::new_radix_tree();
        sub.assert_true(server::insert_route(tree, "/files/{*rest}", 77), "radix tree route added");
        var packed: server::PackedRoute..[>..] = [];
        sub.assert_true(server::compile_packed_route_tree(tree, packed), "packed route compiled");

        var long_path: u8[>..] = [];
        long_path.append("/files/");
        for _ in 65540 {
            long_path.push('a');
        }
        var params = http::ZeroAllocParams { .. };
        let r_radix = server::match_route(router, "GET", long_path[..], params);
        let r_packed = server::match_packed_route(packed, long_path[..], params);
        sub.assert_false(server::is_match_found(r_radix), "RadixRouter rejects >65535 path without u16 wrap");
        sub.assert_false(server::is_match_found(r_packed), "PackedRouter rejects >65535 path without u16 wrap");
    };
}

fn test_alert_476_reactor_tls_hs_over_16k(t: lit::T&) {
    t.run("Alert #476: Reactor stages TLS handshake ingress exceeding 16648 bytes") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        var wk = server_internal::ReactorWorkerContext { .. };
        var wk = server_internal::ReactorWorkerContext { .. };
        var table = server::SoAConnTable { .. };
        var leftover_pool = slice_pool<u8> {};
        var slot_pool = server_internal::ReactorSlotPool { .. };
        var cork_wire:    u8[>..] = [];
        var total_served: i64     = 0;
        var noop = wire::NoOpStage {};
        var tls_cfg = tls::ServerHandshakeConfig { .. };
        var chunk = server_internal::ReactorIngressBuf { .. };
        server_internal::ensure_reactor_ingress_buf(chunk);

        let lis, cli, fd = open_loopback_pair();
        sub.assert_true(lis > 0 && cli > 0 && fd > 0, "loopback pair open");
        defer { net::tcp_close(fd); net::tcp_close(cli); net::tcp_close(lis); }
        sub.assert_true(server::soa_table_ensure_slot(table, 0), "slot 0 ensured");
        table.fds[0] = fd;
        table.meta[0].generation = 1;

        var hs_cfg = tls::ServerHandshakeConfig { .. };
        let ep, ok_ep = tls::server_handshake_start(hs_cfg);
        // Empty config should fail cleanly, whereas with valid in-memory handshake buffer slot we verify staging capacity.
        let _ = ep;
        let _ = ok_ep;
        table.meta[0].tls_hs = server_internal::REACTOR_TLS_HS_WAIT_SNI;
        // 17,000 bytes: partial ClientHello fragment across 16384B record + extra handshake bytes (<16380 msg_len)
        //Wait: pass an incomplete 16,384B TLS record header followed by 616 bytes? An incomplete 1st record (>rx_tmp.len=16648 total chunk) must check REACTOR_TLS_CT_CAP smoothly:
        chunk.bytes[0] = rfc::TLS_CONTENT_HANDSHAKE;
        chunk.bytes[1] = 0x03; chunk.bytes[2] = 0x01;
        chunk.bytes[3] = 0x40; chunk.bytes[4] = 0x00; // 16384B fragment
        chunk.bytes[5] = 0x01; // ClientHello
        chunk.bytes[6] = 0x00; chunk.bytes[7] = 0x3F; chunk.bytes[8] = 0xF0; // msg_len = 16368
        chunk.len = 16648;
        let feed_step = server_internal::ReactorSlotStep { epfd: -1, slot: 0, conn: fd, now_ns: 1000000000 };
        server_internal::reactor_feed_tls_hs_staged(
            wk, srv, table, leftover_pool, slot_pool, feed_step, tls_cfg, chunk, total_served, noop,
        );
        sub.assert_true(server_internal::is_active_slot(table, 0), "16648B partial TLS ClientHello stays active");

        chunk.len = 17000;
        let stage_buf .= wk.tls_hs_stage_buf;
        sub.assert_eq(stage_buf.len, 65536, "lazy TLS handshake staging buffer holds full REACTOR_INGRESS_CAP");
        // Verify oversized 17000B chunk is safely checked without instant abort before feeding (closes only if CT_CAP exceeded on second wave).
        server_internal::reactor_feed_tls_hs_staged(
            wk, srv, table, leftover_pool, slot_pool, feed_step, tls_cfg, chunk, total_served, noop,
        );
        sub.assert_eq(chunk.len, 0, "chunk drained into staged handshake buffer");
    };
}

// ----------------------------------------------------------------------------
// Batch 3B-2: Server Alerts #466, #469, #473, #474, #475
// ----------------------------------------------------------------------------
fn test_alert_466_reset_request_fast_clears_headers_and_mask(t: lit::T&) {
    t.run("Alert #466: reset_server_request_fast wipes headers and presence_mask") { sub =>
        var req = http::new_request("GET", "/secret");
        http::set_header(req, "Authorization", "Bearer top-secret");
        http::set_header(req, "X-Custom", "sensitive");
        req.presence_mask = http::HDR_PRESENCE_HOST;

        server::reset_server_request_fast(req);
        sub.assert_eq(req.headers.entries.len, 0, "headers cleared on reset");
        sub.assert_false(http::has_header(req.headers, "authorization"), "Authorization cleared");
        sub.assert_false(http::has_header(req.headers, "x-custom"), "X-Custom cleared");
        sub.assert_eq(req.presence_mask, 0 as u32, "presence_mask reset to 0");
    };
}

fn test_alert_469_h2_header_copy_rejects_overflow(t: lit::T&) {
    t.run("Alert #469: copy_stream_headers_and_trailers returns false on HeaderMap overflow") { sub =>
        var st = server_internal::H2ServerStream { stream_id: 1, active: true, .. };
        sub.assert_true(st.authority.try_set("api.example.com"), "set stream authority");
        for i in 64 {
            var n: u8[..24] = [];
            n.append("x-hdr-");
            i.format_i64_dec(n);
            sub.assert_true(http::append_header(st.headers, n[..], "v"), "fill 64 headers");
        }
        var out_req = http::new_request("GET", "/");
        sub.assert_false(
            server_internal::copy_stream_headers_and_trailers(st, out_req),
            "synthesized host + 64 entries fails closed instead of dropping headers",
        );
    };
}

fn test_alert_473_h2_rst_overflow_propagates_failure(t: lit::T&) {
    t.run("Alert #473: buffer_unsent_response_tail propagates RST_STREAM wire overflow") { sub =>
        var sess = server_internal::new_h2_server_session("goose-wing/1.0", 1000);
        var pipeline = server::ServerPipelineConfig { .. };
        defer server_internal::cleanup_h2_server_session(sess, pipeline);
        let s0, ok0 = server_internal::find_or_alloc_stream(sess, 1);
        sub.assert_true(ok0, "allocate primary stream 1");
        let p0 = server_internal::h2_stream_pool_idx(sess, s0 as i64);
        sub.assert_true(p0 >= 0, "resolve primary stream pool slot");
        for i in 1..5 {
            let si, oki = server_internal::find_or_alloc_stream(sess, ((i as u32) * 2) + 1);
            sub.assert_true(oki, "allocate auxiliary stream");
            let pi = server_internal::h2_stream_pool_idx(sess, si as i64);
            if pi >= 0 {
                server_internal::g_h2_srv_streams[pi].value.spill_slab_idx = 0;
            }
        }

        var res = http::Response { status_code: rfc::STATUS_OK, .. };
        for _ in 9000 {
            res.body.push('z');
        }
        var tiny_wire: u8[..8] = [];
        let ok_buf = if p0 >= 0 {
            server_internal::buffer_unsent_response_tail(
                sess, pipeline, server_internal::g_h2_srv_streams[p0].value, 1, 0, res, false, tiny_wire,
            )
        } else {
            true
        };
        sub.assert_false(
            ok_buf,
            "buffer_unsent_response_tail returns false when RST_STREAM overflows out_wire",
        );
    };
}

fn test_alert_474_refused_headers_without_end_advances_last_stream_id(t: lit::T&) {
    t.run("Alert #474: Refused HEADERS without END_HEADERS advances last_peer_stream_id") { sub =>
        var sess = server_internal::new_h2_server_session("goose-wing/1.0", 1000);
        var pipeline = server::ServerPipelineConfig { .. };
        sess.conn.last_peer_stream_id = 1;
        let hdr = http2::FrameHeader {
            length:     4,
            frame_type: rfc::H2_FRAME_HEADERS,
            flags:      0,
            stream_id:  5,
        };
        let payload: u8[4] = [0x82, 0x87, 0x84, 0x41];
        var off:      i64     = 0;
        var out_wire: u8[>..] = [];
        let ok = server_internal::handle_ingress_header_error(
            sess, pipeline, hdr, payload[..], rfc::H2_ERR_REFUSED_STREAM, 13, 1000, off, out_wire,
        );
        sub.assert_true(ok, "refused HEADERS fragment accumulated cleanly");
        sub.assert_eq(sess.header_accum_stream_id, 5 as u32, "accumulates refused stream 5");
        sub.assert_eq(sess.conn.last_peer_stream_id, 5 as u32, "last_peer_stream_id advanced to 5");
    };
}

fn test_alert_475_stash_parked_request_rejects_over_4k_body(t: lit::T&) {
    t.run("Alert #475: stash_parked_request fails closed when body exceeds max async body cap") { sub =>
        var reactor = server::AsyncServerReactor { .. };
        var src = http::new_request("POST", "/upload");
        src.body.resize(server_internal::ASYNC_REACTOR_MAX_RX_CAP + 1, 'x');
        var parked = server_internal::ParkedHttpRequest { .. };
        sub.assert_false(
            server_internal::stash_parked_request(reactor, parked, src),
            "oversized body rejected instead of silently truncated",
        );
        sub.assert_eq(parked.req_body_len, 0, "parked req_body_len left empty on failure");
        sub.assert_eq(parked.req_body_cap, 0, "parked req_body_cap left zero on failure");
    };
}

fn test_alert_490_ws_owned_fd_idle_and_lifetime_timeouts(t: lit::T&) {
    t.run("Alert #490: owned-fd WS session enforces max_lifetime, idle_timeout, and close timeout") { sub =>
        var close_reply: u8[..256] = [];
        let now_ns = core::monotonic_now().as_nanos();

        // 1. Expired max_lifetime_s triggers timeout close without calling tcp_close on invalid fd (-1).
        var ws_life = realtime::WebSocketSession {
            is_client:          false,
            max_lifetime_s:     5,
            elapsed_lifetime_s: 5,
            idle_timeout_s:     60,
            ..
        };
        var timers_life = realtime::WsSessionTimerState {
            start_ns:         now_ns,
            last_activity_ns: now_ns,
            last_ping_ns:     now_ns,
        };
        sub.assert_false(
            server_internal::step_ws_owned_fd_timers(-1, ws_life, timers_life, close_reply),
            "expired max_lifetime_s returns false",
        );
        sub.assert_true(ws_life.is_closed, "max_lifetime_s sets ws.is_closed");

        // 2. Expired idle_timeout_s triggers timeout close.
        var ws_idle = realtime::WebSocketSession {
            is_client:      false,
            idle_timeout_s: 1,
            ..
        };
        var timers_idle = realtime::WsSessionTimerState {
            start_ns:         now_ns,
            last_activity_ns: 0,
            last_ping_ns:     0,
        };
        sub.assert_false(
            server_internal::step_ws_owned_fd_timers(-1, ws_idle, timers_idle, close_reply),
            "expired idle_timeout_s returns false",
        );
        sub.assert_true(ws_idle.is_closed, "idle_timeout_s sets ws.is_closed");

        // 3. Expired close handshake terminates session even with idle_timeout_s = 0.
        var ws_close = realtime::WebSocketSession {
            is_client:        false,
            idle_timeout_s:   0,
            close_sent:       true,
            close_sent_ms:    1,
            close_timeout_ms: 10,
            ..
        };
        var timers_close = realtime::WsSessionTimerState {
            start_ns:         now_ns,
            last_activity_ns: now_ns,
            last_ping_ns:     now_ns,
        };
        sub.assert_false(
            server_internal::step_ws_owned_fd_timers(-1, ws_close, timers_close, close_reply),
            "expired close handshake returns false",
        );
        sub.assert_true(ws_close.is_closed, "expired close handshake sets ws.is_closed");
    };
}

fn test_staged_tls_hs_deferred_close_and_leftover_sync(t: lit::T&) {
    t.run("Staged TLS HS guards deferred close and reloads leftover without duplicating stale chunk") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        var wk = server_internal::ReactorWorkerContext { .. };
        var wk = server_internal::ReactorWorkerContext { .. };
        var table = server::SoAConnTable { .. };
        var leftover_pool = slice_pool<u8> {};
        var slot_pool = server_internal::ReactorSlotPool { .. };
        var total_served: i64 = 0;
        var noop = wire::NoOpStage {};
        var tls_cfg = tls::ServerHandshakeConfig { .. };
        server_internal::ensure_reactor_ingress_buf(wk.chunk);

        let lis, cli, fd = open_loopback_pair();
        sub.assert_true(lis > 0 && cli > 0 && fd > 0, "loopback pair open");
        defer { net::tcp_close(fd); net::tcp_close(cli); net::tcp_close(lis); }
        sub.assert_true(server::soa_table_ensure_slot(table, 0), "slot 0 ensured");
        table.fds[0] = fd;
        table.meta[0].generation = 1;
        table.meta[0].has_tls = true;

        let tslot = tls::alloc_cipher_slot();
        sub.assert_true(tslot != 0xFFFF, "cipher slot allocated");
        defer tls::free_cipher_slot(tslot);
        table.meta[0].tls_slot = tslot;
        table.meta[0].tls_hs = -1;

        server_internal::ensure_wk_tls_hs_stage_buf(wk);
        let hs_stage .= wk.tls_hs_stage_buf;
        let rec_hdr: u8[8] = [0x17, 0x03, 0x03, 0x00, 0x20, 0x01, 0x02, 0x03];
        for b, i in rec_hdr {
            hs_stage[i] = b;
        }
        let stale = "GET /dup HTTP/1.1\r\n\r\n";
        for b, i in stale {
            wk.chunk.bytes[i] = b;
        }
        wk.chunk.len = stale.len;
        sub.assert_true(
            server_internal::reactor_save_leftover(wk, table, leftover_pool, 0, "GET /tail"),
            "saved leftover into slice_pool",
        );

        wk.accel.slot_close_after_tx[0] = true;
        defer { wk.accel.slot_close_after_tx[0] = false; }
        let hs_step = server_internal::ReactorTlsHsStep {
            epfd:     -1,
            slot:     0,
            conn:     fd,
            hs_stage: hs_stage,
            rx_len:   8,
            now_ns:   1000000000,
        };
        var off: i64 = 0;
        sub.assert_false(
            server_internal::reactor_step_tls_hs_chunk(
                wk, srv, table, leftover_pool, slot_pool, hs_step, off, tls_cfg, total_served, noop,
            ),
            "deferred close stops staged TLS HS chunk immediately",
        );
        sub.assert_eq(off, 0, "deferred close leaves hs_stage offset untouched");
        sub.assert_eq(wk.chunk.len, stale.len, "deferred close does not mutate chunk");

        wk.accel.slot_close_after_tx[0] = false;
        let cont = server_internal::reactor_step_tls_hs_chunk(
            wk, srv, table, leftover_pool, slot_pool, hs_step, off, tls_cfg, total_served, noop,
        );
        let _ = cont;
        sub.assert_eq(wk.chunk.len, 9, "leftover reloaded without stale chunk duplicate");
        sub.assert_eq(wk.chunk.bytes[..9], "GET /tail", "chunk holds exact reloaded leftover");
        sub.assert_eq(table.meta[0].leftover_len, 9, "incomplete TLS rx re-saves leftover length 9");
        let saved_off = table.meta[0].leftover_off;
        sub.assert_true(saved_off >= 0 && saved_off + 9 <= leftover_pool.items.len, "leftover offset in bounds");
        sub.assert_eq(
            leftover_pool.items[saved_off..saved_off + 9],
            "GET /tail",
            "re-saved leftover matches exact tail",
        );
    };
}

fn test_alert_500_tls_reactor_ignores_decrypted_proxy_protocol(t: lit::T&) {
    t.run("Alert #500: TLS reactor slot never parses decrypted payload as PROXY protocol") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.accept_proxy_protocol = true;
        var cidr: u8[..64] = [];
        cidr.append("10.0.0.0/8");
        sub.assert_true(srv.proxy_protocol_trusted_cidrs.try_push(cidr), "trusted CIDR pushed");

        var wk = server_internal::ReactorWorkerContext { .. };
        var table = server::SoAConnTable { .. };
        var leftover_pool = slice_pool<u8> {};
        var slot_pool = server_internal::ReactorSlotPool { .. };
        var cork_wire:    u8[>..] = [];
        var total_served: i64     = 0;
        var noop = wire::NoOpStage {};
        var chunk = server_internal::ReactorIngressBuf { .. };
        server_internal::ensure_reactor_ingress_buf(chunk);

        let lis, cli, fd = open_loopback_pair();
        sub.assert_true(lis > 0 && cli > 0 && fd > 0, "loopback pair open");
        defer { net::tcp_close(fd); net::tcp_close(cli); net::tcp_close(lis); }
        sub.assert_true(server::soa_table_ensure_slot(table, 0), "slot 0 ensured");
        table.fds[0] = fd;
        table.meta[0].generation = 1;
        table.meta[0].has_tls = true;
        table.soa_table_set_peer_ip(0, "10.0.0.5");

        let spoof = "PROXY TCP4 203.0.113.9 10.0.0.1 12345 443\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n";
        chunk.bytes[..spoof.len].copy_from(spoof);
        chunk.len = spoof.len;
        let step = server_internal::ReactorSlotStep { epfd: -1, slot: 0, conn: fd, now_ns: 1000000000 };
        server_internal::reactor_process_slot_plaintext(
            wk, srv, table, leftover_pool, slot_pool, step, chunk, cork_wire, total_served, noop,
        );
        sub.assert_eq(table.peers[0].peer_ip[..], "10.0.0.5", "TLS decrypted payload cannot spoof peer_ips");
        sub.assert_false(
            server_internal::is_slot_proxy_verified(table, 0, fd),
            "TLS slot does not mark proxy_verified from app bytes",
        );
    };
}

fn test_pr46_fast_drain_deadline_and_ws_upgrade_rebase(t: lit::T&) {
    t.run("PR #46: fast drain clears GET deadline and rebases chunk before WS upgrade") { sub =>
        var srv = server::new_http_server("127.0.0.1", 8080);
        srv.pipeline.enable_rate_limiter = false;
        srv.pipeline.enable_csrf_guard = false;
        srv.pipeline.enable_cors = false;
        srv.read_header_timeout_ms = 5000;
        server::add_static_get_route(srv, "/plaintext", "text/plain", "ok", 1001);
        let ws_beh = realtime::WsBehavior { .. };
        sub.assert_true(server::add_ws_route(srv, "/ws", ws_beh), "ws route added");

        var wk = server_internal::ReactorWorkerContext { .. };
        var table = server::SoAConnTable { .. };
        var leftover_pool = slice_pool<u8> {};
        var slot_pool = server_internal::ReactorSlotPool { .. };
        var cork_wire:    u8[>..] = [];
        var total_served: i64     = 0;
        var noop = wire::NoOpStage {};
        var chunk = server_internal::ReactorIngressBuf { .. };
        server_internal::ensure_reactor_ingress_buf(chunk);

        let lis, cli, fd = open_loopback_pair();
        sub.assert_true(lis > 0 && cli > 0 && fd > 0, "loopback pair 1 open");
        defer { net::tcp_close(fd); net::tcp_close(cli); net::tcp_close(lis); }
        sub.assert_true(server::soa_table_ensure_slot(table, 0), "slot 0 ensured");
        table.fds[0] = fd;
        table.meta[0].generation = 1;
        table.meta[0].phase_deadline_ms = 12345;

        let now_ns: u64 = 1700000000000000000;
        let now_ms: i64 = 1700000000000;
        var pipe_post: u8[..256] = [];
        pipe_post.append("GET /plaintext HTTP/1.1\r\nHost: example.com\r\n\r\n");
        pipe_post.append("POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\n123");
        chunk.bytes[..pipe_post.len].copy_from(pipe_post[..]);
        chunk.len = pipe_post.len;
        let step1 = server_internal::ReactorSlotStep { epfd: -1, slot: 0, conn: fd, now_ns: now_ns };
        server_internal::reactor_process_slot_plaintext(
            wk, srv, table, leftover_pool, slot_pool, step1, chunk, cork_wire, total_served, noop,
        );
        sub.assert_eq(
            table.meta[0].phase_deadline_ms,
            now_ms + 5000,
            "completed fast GET cleared stale deadline before incomplete POST",
        );

        var wk2 = server_internal::ReactorWorkerContext { .. };
        var table2 = server::SoAConnTable { .. };
        var leftover2 = slice_pool<u8> {};
        var slot_pool2 = server_internal::ReactorSlotPool { .. };
        var served2: i64 = 0;
        server_internal::ensure_reactor_ingress_buf(wk2.chunk);
        let lis2, cli2, fd2 = open_loopback_pair();
        sub.assert_true(lis2 > 0 && cli2 > 0 && fd2 > 0, "loopback pair 2 open");
        defer { net::tcp_close(fd2); net::tcp_close(cli2); net::tcp_close(lis2); }
        sub.assert_true(server::soa_table_ensure_slot(table2, 0), "slot 0 table2 ensured");
        table2.fds[0] = fd2;
        table2.meta[0].generation = 1;

        var ws_head: u8[..512] = [];
        ws_head.append("GET /plaintext HTTP/1.1\r\nHost: example.com\r\n\r\n");
        ws_head.append("GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
        ws_head.append("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        let ping_frame: u8[6] = [0x89, 0x80, 0x01, 0x02, 0x03, 0x04];
        wk2.chunk.bytes[..ws_head.len].copy_from(ws_head[..]);
        wk2.chunk.bytes[ws_head.len..ws_head.len + ping_frame.len].copy_from(ping_frame[..]);
        wk2.chunk.len = ws_head.len + ping_frame.len;
        let step2 = server_internal::ReactorSlotStep { epfd: -1, slot: 0, conn: fd2, now_ns: now_ns };
        server_internal::reactor_process_slot_plaintext(
            wk2, srv, table2, leftover2, slot_pool2, step2, wk2.chunk, wk2.wire_cork, served2, noop,
        );
        sub.assert_true(table2.meta[0].is_ws, "pipelined WS upgrade promoted after drained GET");
        sub.assert_eq(table2.fds[0], fd2, "WS slot stays open after pipelined PING frame");
        sub.assert_eq(table2.meta[0].leftover_len, 0, "no HTTP or WS frame bytes left in leftovers");
        var ws_rx:   u8[..4096] = [];
        var ws_part: u8[..1024] = [];
        let pong_frame: u8[2] = [0x8A, 0x00];
        var pong_cnt: i64 = 0;
        var has_200 = false;
        var has_101 = false;
        for _ in 4 {
            ws_part.clear();
            let ws_n = net::tcp_recv(cli2, ws_part, 1024, 200);
            if ws_n <= 0 { break; }
            guard ws_rx.try_append(ws_part[..ws_n]) else { break; }
            pong_cnt = count_occurrences(ws_rx[..], pong_frame[..]);
            has_200 = goose_core::contains(ws_rx[..], "HTTP/1.1 200 OK");
            has_101 = goose_core::contains(ws_rx[..], "HTTP/1.1 101");
            if has_200 && has_101 && pong_cnt >= 1 { break; }
        }
        sub.assert_true(has_200 && has_101 && pong_cnt == 1, "received 200, 101, and exactly one PONG");
        assert(
            table.meta[0].phase_deadline_ms == now_ms + 5000 &&
            table2.meta[0].is_ws && table2.fds[0] == fd2 && table2.meta[0].leftover_len == 0 &&
            has_200 && has_101 && pong_cnt == 1,
        );
    };
}

fn test_h2_nest_aba_trim_and_reactor_buf_trim(t: lit::T&) {
    t.run("H2 stream NestSlot ABA safety, arena trim, and reactor thread buf trim") { sub =>
        var sess = server_internal::new_h2_server_session("goose-wing/1.0", 1000);
        var pipeline = server::ServerPipelineConfig { .. };
        let s0, ok0 = server_internal::find_or_alloc_stream(sess, 1);
        sub.assert_true(ok0 && s0 >= 0, "allocate H2 stream 1");
        let stale_st_h = sess.stream_slots[s0 as i64];
        sub.assert_true(stale_st_h.generation != 0, "stream NestHandle has non-zero generation");
        let p0 = server_internal::h2_stream_pool_idx(sess, s0 as i64);
        sub.assert_true(p0 >= 0, "stream pool index valid");
        let ext0 = server_internal::ensure_h2_stream_ext(server_internal::g_h2_srv_streams[p0].value);
        sub.assert_true(ext0 >= 0, "stream ext allocated");
        let stale_ext_h = server_internal::g_h2_srv_streams[p0].value.ext_h;
        sub.assert_true(stale_ext_h.generation != 0, "ext NestHandle has non-zero generation");

        server_internal::cleanup_h2_server_session(sess, pipeline);
        server_internal::trim_h2_srv_stream_pools();
        sub.assert_eq(server_internal::g_h2_srv_streams.len, 0, "stream arena trimmed at live_count 0");
        sub.assert_eq(server_internal::g_h2_srv_stream_ext.len, 0, "ext arena trimmed at live_count 0");

        let s1, ok1 = server_internal::find_or_alloc_stream(sess, 3);
        sub.assert_true(ok1 && s1 >= 0, "re-allocate H2 stream 3");
        let p1 = server_internal::h2_stream_pool_idx(sess, s1 as i64);
        let ext1 = server_internal::ensure_h2_stream_ext(server_internal::g_h2_srv_streams[p1].value);
        sub.assert_true(p1 == 0 && ext1 == 0, "reused slot index 0 after trim");
        sub.assert_eq(
            core::nest_lookup(server_internal::g_h2_srv_streams[..], stale_st_h),
            -1,
            "stale stream NestHandle rejected after trim and reuse",
        );
        sub.assert_eq(
            core::nest_lookup(server_internal::g_h2_srv_stream_ext[..], stale_ext_h),
            -1,
            "stale ext NestHandle rejected after trim and reuse",
        );
        server_internal::cleanup_h2_server_session(sess, pipeline);
        server_internal::trim_h2_srv_stream_pools();

        server::g_reactor_cork_bufs.push([]);
        server::g_reactor_tls_plain_bufs.push([]);
        server::g_reactor_tls_seal_bufs.push([]);
        server::g_reactor_tls_rx_bufs.push([0; 16648]);
        server::g_reactor_tls_hs_bufs.push([0; 65536]);
        server_internal::g_reactor_wire_cork.push('x');
        server::trim_reactor_thread_bufs();
        sub.assert_eq(server::g_reactor_cork_bufs.len, 0, "cork bufs trimmed");
        sub.assert_eq(server::g_reactor_tls_plain_bufs.len, 0, "tls plain bufs trimmed");
        sub.assert_eq(server::g_reactor_tls_seal_bufs.len, 0, "tls seal bufs trimmed");
        sub.assert_eq(server::g_reactor_tls_rx_bufs.len, 0, "tls rx bufs trimmed");
        sub.assert_eq(server::g_reactor_tls_hs_bufs.len, 0, "tls hs bufs trimmed");
        sub.assert_eq(server_internal::g_reactor_wire_cork.len, 0, "wire cork trimmed");
    };
}

fn main() {
    var runner = lit::new_runner("Server Security Scan Regressions (#380-#390)", lit::Verbosity.Verbose);

    lit::run_case(runner, "Alert #380: H1 Header Memoization Bloom", test_alert_380_header_memoization_bloom);
    lit::run_case(runner, "Alert #383: CORS Preflight Rejection", test_alert_383_cors_preflight_rejection);
    lit::run_case(runner, "Alert #382: Digest Smuggling & Empty Body", test_alert_382_digest_smuggling_and_empty_body);
    lit::run_case(runner, "Alert #387: CorkBuffer Overflow Request Drain", test_alert_387_cork_overflow_consumes_request);
    lit::run_case(runner, "Alert #388: HTTP/1.1 Stream TE/CL & Short End", test_alert_388_stream_te_cl_and_incomplete_body);
    lit::run_case(runner, "Alert #390: Async Flush TX Pending Guards", test_alert_390_async_flush_tx_pending_guards);
    lit::run_case(runner, "Alert #389: RIO TLS Slot Pool No Leak", test_alert_389_rio_tls_slot_pool_no_leak);
    lit::run_case(runner, "Alert #386: io_uring Short TX Requeue", test_alert_386_uring_short_tx_requeue);
    lit::run_case(runner, "Alert #385: kTLS Partial & EAGAIN Drain", test_alert_385_ktls_partial_and_eagain);
    lit::run_case(runner, "Alert #381: Reactor PROXY Protocol H2 Guard", test_alert_381_reactor_proxy_protocol_h2);
    lit::run_case(runner, "Alert #384: WS Single Flush & No Double Close", test_alert_384_ws_upgrade_single_flush_and_no_double_close);
    lit::run_case(runner, "Alert #465: Pipe PROXY & H2 Preface Persistence", test_alert_465_pipe_proxy_and_h2_preface_persistence);
    lit::run_case(runner, "Alert #472: PageRingBuffer Persistent H2 Session", test_alert_472_page_ring_persistent_h2_session);
    lit::run_case(runner, "Alert #467: H1 Overflow No Body Leak & TRACE Close", test_alert_467_h1_send_overflow_no_body_leak_and_trace_close);
    lit::run_case(runner, "Alert #471: Router Rejects >65535 Path No u16 Wrap", test_alert_471_router_no_u16_wrap);
    lit::run_case(runner, "Alert #476: Reactor Stages >16648B TLS Handshake Ingress", test_alert_476_reactor_tls_hs_over_16k);
    lit::run_case(runner, "Alert #466: reset_server_request_fast Clears Headers & Mask", test_alert_466_reset_request_fast_clears_headers_and_mask);
    lit::run_case(runner, "Alert #469: H2 Stream Header Copy Rejects Overflow", test_alert_469_h2_header_copy_rejects_overflow);
    lit::run_case(runner, "Alert #473: H2 RST_STREAM Wire Overflow Propagates Failure", test_alert_473_h2_rst_overflow_propagates_failure);
    lit::run_case(runner, "Alert #474: Refused HEADERS Without END_HEADERS Updates ID", test_alert_474_refused_headers_without_end_advances_last_stream_id);
    lit::run_case(runner, "Alert #475: stash_parked_request Rejects >4KiB Body", test_alert_475_stash_parked_request_rejects_over_4k_body);
    lit::run_case(
        runner,
        "Alert #490: Owned-fd WS idle and lifetime timeouts",
        test_alert_490_ws_owned_fd_idle_and_lifetime_timeouts,
    );
    lit::run_case(
        runner,
        "PR #35 Security: Staged TLS HS deferred close & leftover sync",
        test_staged_tls_hs_deferred_close_and_leftover_sync,
    );
    lit::run_case(
        runner,
        "Alert #500: TLS reactor ignores decrypted PROXY protocol spoof",
        test_alert_500_tls_reactor_ignores_decrypted_proxy_protocol,
    );
    lit::run_case(
        runner,
        "PR #46: fast drain deadline clear and WS upgrade chunk rebase",
        test_pr46_fast_drain_deadline_and_ws_upgrade_rebase,
    );
    lit::run_case(
        runner,
        "PR #2: H2 NestSlot ABA trim and reactor thread buf trim",
        test_h2_nest_aba_trim_and_reactor_buf_trim,
    );

    let ok = lit::finish(runner);
    assert(ok);
}

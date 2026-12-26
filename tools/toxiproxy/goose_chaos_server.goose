// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone Live Goose-Wing Server for Toxiproxy Chaos & Security Attacks Testing.
// Handles HTTP/1.1, WebSocket (RFC 6455), and HTTP/2 (RFC 9113) natively in Goose!
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace server = wing_server;
namespace wire = wing_wire;

struct ChaosEchoStage {
    active:           bool = true,
    flaky_calls:      u64  = 0,
    flaky_post_calls: u64  = 0,
    keepalive_calls:  u64  = 0,
}

fn handle_digest_chaos_stage(req: const http::Request&, res: http::Response&) -> wire::StageVerdict {
    let auth_hdr = req.header("Authorization");
    if auth_hdr.len == 0 {
        res.status_code = 401;
        http::set_header(res, "Connection", "close");
        http::set_header(
            res,
            "WWW-Authenticate",
            "Digest realm=\"chaos-realm\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", qop=\"auth\", algorithm=SHA-256, opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
        );
        http::set_header(res, "Set-Cookie", "auth_sid=dig_77; Path=/");
        res.body.append("NEED_DIGEST");
        return wire::StageVerdict.ShortCircuit { status_code: 401 };
    }
    http::set_header(res, "Connection", "keep-alive");
    let ok_d = find(auth_hdr, "username=\"admin\"") >= 0 &&
        find(auth_hdr, "realm=\"chaos-realm\"") >= 0 &&
        find(auth_hdr, "algorithm=SHA-256") >= 0 &&
        find(auth_hdr, "uri=\"/digest-chaos\"") >= 0 &&
        find(auth_hdr, "response=\"") >= 0;
    let ck = req.header("Cookie");
    if ok_d && find(ck, "auth_sid=dig_77") >= 0 {
        res.body.append("DIGEST_CHAOS_OK");
        return wire::StageVerdict.ShortCircuit { status_code: 200 };
    }
    res.status_code = 403;
    res.body.append("BAD_DIGEST_OR_COOKIE");
    return wire::StageVerdict.ShortCircuit { status_code: 403 };
}

fn handle_cache_chaos_stage(req: const http::Request&, res: http::Response&) -> wire::StageVerdict {
    http::set_header(res, "Connection", "keep-alive");
    http::set_header(res, "ETag", "\"chaos-etag-v1\"");
    if req.header("If-None-Match") == "\"chaos-etag-v1\"" {
        res.status_code = 304;
        http::set_header(res, "Cache-Control", "max-age=60");
        http::set_header(res, "X-Revalidated", "yes");
        return wire::StageVerdict.ShortCircuit { status_code: 304 };
    }
    http::set_header(res, "Cache-Control", "max-age=10");
    http::set_header(res, "X-Revalidated", "no");
    res.body.append("CACHED_CHAOS_BODY_V1");
    return wire::StageVerdict.ShortCircuit { status_code: 200 };
}

fn handle_chunked_chaos_stage(res: http::Response&) -> wire::StageVerdict {
    http::set_header(res, "Transfer-Encoding", "chunked");
    http::set_header(res, "Trailer", "X-Chaos-Trailer");
    http::set_header(res, "Connection", "close");
    http::add_trailer(res, "X-Chaos-Trailer", "verified");
    res.body.append("CHUNK_A_CHUNK_B");
    return wire::StageVerdict.ShortCircuit { status_code: 200 };
}

fn handle_sse_chaos_stage(req: const http::Request&, res: http::Response&) -> wire::StageVerdict {
    http::set_header(res, "Content-Type", "text/event-stream");
    http::set_header(res, "Connection", "close");
    if req.header("Last-Event-ID") == "ev-chaos-1" {
        res.body.append("id: ev-chaos-2\nevent: done\ndata: resumed-part\n\n");
    } else {
        res.body.append("retry: 1200\nid: ev-chaos-1\nevent: update\ndata: line1\ndata: line2\n\n");
    }
    return wire::StageVerdict.ShortCircuit { status_code: 200 };
}

fn handle_flaky_post_chaos_stage(
    stage: ChaosEchoStage&,
    req:   const http::Request&,
    res:   http::Response&,
) -> wire::StageVerdict {
    stage.flaky_post_calls = goose_core::add_sat_u64(stage.flaky_post_calls, 1);
    if (stage.flaky_post_calls & 1) == 1 {
        res.status_code = 503;
        res.body.append("TEMP_POST_ERR");
        return wire::StageVerdict.ShortCircuit { status_code: 503 };
    }
    if req.header("Idempotency-Key") == "idem-chaos-88" {
        res.body.append("IDEM_POST_OK:");
        res.body.append(req.body[..]);
        return wire::StageVerdict.ShortCircuit { status_code: 200 };
    }
    res.status_code = 400;
    res.body.append("MISSING_IDEM_KEY");
    return wire::StageVerdict.ShortCircuit { status_code: 400 };
}

fn handle_proxy_up_chaos_stage(req: const http::Request&, res: http::Response&) -> wire::StageVerdict {
    let xff = req.header("X-Forwarded-For");
    let via = req.header("Via");
    let dropped = req.header("X-Hop-Drop");
    if find(xff, "203.0.113.9") >= 0 && via.len > 0 && dropped.len == 0 {
        res.body.append("PROXY_FAILOVER_OK");
        return wire::StageVerdict.ShortCircuit { status_code: 200 };
    }
    res.status_code = 400;
    res.body.append("BAD_PROXY_HEADERS");
    return wire::StageVerdict.ShortCircuit { status_code: 400 };
}

fn handle_keepalive_chaos_stage(stage: ChaosEchoStage&, res: http::Response&) -> wire::StageVerdict {
    stage.keepalive_calls = goose_core::add_sat_u64(stage.keepalive_calls, 1);
    if (stage.keepalive_calls & 1) == 1 {
        http::set_header(res, "Connection", "keep-alive");
    } else {
        http::set_header(res, "Connection", "close");
    }
    res.body.append("KEEPALIVE_OK");
    return wire::StageVerdict.ShortCircuit { status_code: 200 };
}

fn wing_server::on_server_stage(
    stage: ChaosEchoStage&,
    phase: wire::ServerHookPhase,
    _cfg:  server::ServerPipelineConfig&,
    req:   const http::Request&,
    _ctx:  server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    guard phase == wire::ServerHookPhase.PreRoute && req.url[..] != "/shutdown" else {
        return wire::StageVerdict.Continue;
    }
    res.status_code = 200;
    http::set_header(res, "Content-Type", "text/plain");
    res.body.clear();
    if req.url[..] == "/echo" {
        res.body.append("ECHO:");
        res.body.append(req.body[..]);
    } else if req.url[..] == "/chunked-resp" {
        return handle_chunked_chaos_stage(res);
    } else if req.url[..] == "/sse-chaos" {
        return handle_sse_chaos_stage(req, res);
    } else if req.url[..] == "/redirect-start" {
        res.status_code = 302;
        http::set_header(res, "Location", "/redirect-final");
        http::set_header(res, "Set-Cookie", "chaos_cookie=token_99; Path=/");
        res.body.append("REDIRECTING");
        return wire::StageVerdict.ShortCircuit { status_code: 302 };
    } else if req.url[..] == "/redirect-final" {
        if find(req.header("Cookie"), "chaos_cookie=token_99") < 0 {
            res.status_code = 403;
            res.body.append("MISSING_COOKIE");
            return wire::StageVerdict.ShortCircuit { status_code: 403 };
        }
        res.body.append("REDIRECT_COOKIE_OK");
    } else if req.url[..] == "/flaky" {
        stage.flaky_calls = goose_core::add_sat_u64(stage.flaky_calls, 1);
        if (stage.flaky_calls & 1) == 1 {
            res.status_code = 503;
            res.body.append("TEMP_UNAVAILABLE");
            return wire::StageVerdict.ShortCircuit { status_code: 503 };
        }
        res.body.append("RETRY_RECOVERED_OK");
    } else if req.url[..] == "/flaky-post" {
        return handle_flaky_post_chaos_stage(stage, req, res);
    } else if req.url[..] == "/digest-chaos" {
        return handle_digest_chaos_stage(req, res);
    } else if req.url[..] == "/cache-chaos" {
        return handle_cache_chaos_stage(req, res);
    } else if req.url[..] == "/proxy-up" {
        return handle_proxy_up_chaos_stage(req, res);
    } else if req.url[..] == "/keepalive" {
        return handle_keepalive_chaos_stage(stage, res);
    } else {
        res.body.append("OK");
    }
    return wire::StageVerdict.ShortCircuit { status_code: 200 };
}

fn main() {
    let port_env = net::get_env_port(0);
    let listener = net::tcp_listen("0.0.0.0", port_env, 128);
    if listener <= 0 {
        print("ERROR_FAILED_TO_LISTEN\n");
        return;
    }
    let port = net::tcp_getsockname_port(listener);

    var server = server::new_http_server("0.0.0.0", port);
    let _ = server.server_name.try_set("goose-chaos/1.0");
    let ws_behavior = realtime::WsBehavior {
        max_payload_length: 16777216,
        idle_timeout_s:     30,
        ..
    };
    let _ = server::add_ws_route(server, "/ws", ws_behavior);
    server::add_static_get_route(server, "/ping", "text/plain", "OK", 101);
    server::add_static_route(server.pipeline.router, "POST", "/echo", "text/plain", "ECHO:H2ClientSlicedPayload_777", 202);
    server::add_static_route(server.pipeline.router, "POST", "/h2-large", "text/plain", "H2_LARGE_MULTIFRAME_OK", 203);
    server.allow_shutdown_route = true;
    server::add_static_get_route(server, "/shutdown", "text/plain", "BYE\n", 99);

    var echo_stage = ChaosEchoStage { .. };
    print("READY_PORT:", port, "\n");
    server::serve_http_listener(listener, server, echo_stage, 500);
    net::tcp_close(listener);
}

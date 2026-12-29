# Goose-wing cookbook

Copy-pasteable recipes for `goose-wing`, with API names, struct fields, and
imports verified against the source tree. See
[caller_reference.md](caller_reference.md) for buffer limits and edge-case
contracts.

Every root entrypoint requires `Lemon4ksan/goose-core@v0.1.2`. All roots except
[`wing_base.goose`](../wing_base.goose), [`wing_dns.goose`](../wing_dns.goose),
[`wing_spar.goose`](../wing_spar.goose), and
[`core_base.goose`](../core_base.goose) also require
`Lemon4ksan/goose-url@v0.1.0`, and all roots except
[`wing_base.goose`](../wing_base.goose), [`wing_dns.goose`](../wing_dns.goose),
[`rfc.goose`](../rfc.goose), [`wing_spar.goose`](../wing_spar.goose),
[`wing_h1.goose`](../wing_h1.goose), and [`core_base.goose`](../core_base.goose)
require `SorinS/goose-crypto@v1.0.0`:

```goose
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
```

The recipes below assume a file located one directory below the repository root
(such as `examples/*.goose`); adjust the `from ".."` path to match your package
layout.

## 1. HTTP/1.1 client GET and POST

Goal: send GET and JSON POST requests with a request timeout, redirect mode, and
redirect cap, then decode the JSON body.

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), `wing`.

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace client = wing_client;
namespace fingerprint = wing_fingerprint;

struct CreateOrderReq {
    symbol:   const u8[:] = "",
    quantity: i64         = 1,
}

struct OrderReply {
    id:     i64      = 0,
    status: u8[..64] = [],
}

fn main() {
    var sess = client::new_client(client::Config {
        base_url:           "https://api.example.com",
        profile:            fingerprint::Profile.Wing,
        timeout_ms:         10000,
        connect_timeout_ms: 3000,
        follow_redirects:   true,
        redirect_mode:      client::RedirectMode.Follow,
        max_redirects:      5,
        ..
    });
    defer sess.close();
    defer sess.zeroize_auth();

    let res_get, err_get = sess.get("/v1/status");
    guard err_get.ok() && res_get.is_success() else {
        print("GET failed: ", err_get.message);
        return;
    }
    print("body=", res_get.text());

    let payload = CreateOrderReq { symbol: "BTC-USDT", quantity: 5 };
    let res_post, err_post = sess.post("/v1/orders") { req =>
        req.bearer("replace-with-token");
        req.query("dry_run", "false");
        req.timeout_ms(5000);
        req.json(payload);
    };
    guard err_post.ok() && res_post.is_success() else {
        print("POST failed: ", err_post.message);
        return;
    }
    var reply = OrderReply { .. };
    let jerr = res_post.json(reply);
    if jerr.ok() {
        print("id=", reply.id, " status=", reply.status);
    }
}
```

Gotcha: `client::Config.allow_loopback_ssrf` defaults to `false`, so requests to
`127.0.0.1` or `::1` are blocked unless you set it to `true` or call
`sess.set_allow_loopback_ssrf(true)`. Calling `defer sess.zeroize_auth()` wipes
stored auth headers on exit (see [`cli/client.goose`](../cli/client.goose) and
[`examples/unified_demo.goose`](../examples/unified_demo.goose)).

## 2. HTTP/1.1 server with `RadixRouter` and JSON response

Goal: register GET, POST, and parameterized routes on `HttpServer` and return a
JSON response from `wing_server::on_server_stage` (works both in-memory via
`handle_connection_wire` and over TCP via `serve_reactor_with_stage`).

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), `wing`.

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace http = wing_http;
namespace net = wing_net;
namespace server = wing_server;
namespace wire = wing_wire;

struct AppStage {
    served: u64 = 0,
}

fn wing_server::on_server_stage(
    stage: AppStage&,
    phase: wire::ServerHookPhase,
    cfg:   server::ServerPipelineConfig&,
    req:   const http::Request&,
    ctx:   server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    guard phase == wire::ServerHookPhase.RouteHandler else {
        return wire::StageVerdict.Continue;
    }
    if ctx.handler_id == 1 {
        let id, ok_id = server::route_param(cfg, ctx, "id");
        res.status_code = if ok_id { 200 } else { 400 };
        res.set_header("Content-Type", "application/json");
        res.body.clear();
        res.body.append("{\"id\":\"");
        res.body.append(if ok_id { id } else { "" });
        res.body.append("\"}");
        stage.served += 1;
        return wire::StageVerdict.ShortCircuit { status_code: res.status_code as u16 };
    }
    return wire::StageVerdict.Continue;
}

fn main() {
    var srv = server::new_http_server("127.0.0.1", 8080);
    server::add_static_get_route(srv, "/healthz", "application/json", "{\"ok\":true}", 10);
    let _ = server::add_route(srv.pipeline.router, "GET", "/items/:id", 1);
    server::add_post_route(srv, "/items", 2);

    var stage = AppStage { .. };
    var wire_out: u8[>..] = [];
    let raw = "GET /items/42 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nSec-Fetch-Site: same-origin\r\n\r\n";
    let _, ok = server::handle_connection_wire(srv, "127.0.0.1", raw, 1000000000, wire_out, stage);
    print("ok=", ok, " bytes=", wire_out.len);

    // Live socket loop (call instead of handle_connection_wire):
    // let listener = net::tcp_listen("127.0.0.1", 8080, 128);
    // defer net::tcp_close(listener);
    // server::init_run_state(srv);
    // let _ = server::serve_reactor_with_stage(srv, listener, stage);
}
```

Gotcha: `srv.pipeline.enable_csrf_guard` defaults to `true`, so raw test
requests without a matching `Origin` or `Sec-Fetch-Site` header are rejected
unless configured. Notice that `server::add_route` on
[`server/router.goose`](../server/router.goose) handles `:id` parameters, while
`server::add_static_get_route` serves pre-rendered responses directly (see
[`examples/standalone_server.goose`](../examples/standalone_server.goose) and
[`cli/server.goose`](../cli/server.goose)).

## 3. Server middleware and pipeline config

Goal: configure GCRA rate limiting, CORS, Fetch Metadata CSRF defense, Slowloris
deadlines, size caps, and response isolation headers through
`ServerPipelineConfig`.

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), `wing`.

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace security = wing_security;
namespace server = wing_server;
namespace http = wing_http;

fn main() {
    let base_quota = security::new_gcra_quota(200, wing::secs(1), 50);
    var srv = server::new_http_server_with_quota("127.0.0.1", 8080, base_quota);

    // Optional tighter tier limiter in slot 0..3.
    let auth_quota = security::new_gcra_quota(10, wing::secs(1), 5);
    let _ = server::configure_tier_limiter(srv.pipeline, 0, auth_quota);

    // CORS allowlist.
    srv.pipeline.enable_cors = true;
    srv.pipeline.cors_policy.allow_credentials = true;
    srv.pipeline.cors_policy.reject_non_matching_origin = true;
    let _ = security::add_allowed_origin(srv.pipeline.cors_policy, "https://app.example.com");

    // Fetch Metadata CSRF guard.
    srv.pipeline.enable_csrf_guard = true;
    let _ = security::add_trusted_origin(srv.pipeline.csrf_guard, "https://app.example.com");
    let _ = security::add_exempt_path(srv.pipeline.csrf_guard, "/webhooks/stripe");

    // Slowloris and payload bounds.
    srv.pipeline.enable_slowloris_timer = true;
    srv.pipeline.deadline_ns = 15000000000;
    srv.pipeline.max_header_bytes = 16384;
    srv.pipeline.max_body_bytes = 1048576;

    // Emit Vary and Strict-Transport-Security on a protected response.
    var res = http::Response { .. };
    security::apply_isolation_headers(res);
}
```

Gotcha: `security::new_gcra_quota(limit, period_ns, burst)` takes nanoseconds
for `period_ns` (use `wing::secs(1)` or `wing::millis(100)`). For plain CLI or
machine-to-machine APIs without browser `Sec-Fetch-Site` headers, set
`srv.pipeline.enable_csrf_guard = false`, as
[`cli/server.goose`](../cli/server.goose) does. See
[`server/pipeline.goose`](../server/pipeline.goose),
[`security/cors.goose`](../security/cors.goose),
[`security/csrf.goose`](../security/csrf.goose), and
[`security/rate_limiter.goose`](../security/rate_limiter.goose).

## 4. TLS 1.3 server with OCSP stapling and optional or required mTLS

Goal: share one refcounted OpenSSL `TlsServerCtx` across connections with
default and per-SNI OCSP stapling plus `TlsClientAuthMode.Optional` or
`TlsClientAuthMode.Required`, then inspect the verified client certificate chain
(`PeerCertChain`).

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), `wing` (or
`wing_tls` for Sans-IO TLS without sockets).

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace tls = wing_tls;
namespace server = wing_server;

fn setup_shared_ctx(
    ca_file:       const u8[:],
    def_cert_file: const u8[:],
    def_key_file:  const u8[:],
    api_cert_pem:  const u8[:],
    api_key_pem:   const u8[:],
    def_ocsp_der:  const u8[:],
    api_ocsp_der:  const u8[:],
) {
    var cfg = tls::TlsServerCtxConfig {
        client_auth_mode: tls::TlsClientAuthMode.Optional,
        ..
    };
    assert(cfg.ca_file.try_set(ca_file));
    assert(cfg.cert_pem_file.try_set(def_cert_file));
    assert(cfg.key_pem_file.try_set(def_key_file));

    var sctx, st = tls::tls_server_ctx_create(cfg);
    assert(st == tls::TlsBackendStatus.Ok);
    defer tls::tls_server_ctx_close(sctx);

    assert(
        tls::tls_server_ctx_add_sni_cert_pem(sctx, "api.example.com", api_cert_pem, api_key_pem) ==
        tls::TlsBackendStatus.Ok,
    );
    assert(tls::tls_server_ctx_set_default_ocsp_response(sctx, def_ocsp_der) == tls::TlsBackendStatus.Ok);
    assert(
        tls::tls_server_ctx_set_sni_ocsp_response(sctx, "api.example.com", api_ocsp_der) ==
        tls::TlsBackendStatus.Ok,
    );

    var ep, ep_st = tls::tls_server_ctx_open_endpoint(sctx);
    assert(ep_st == tls::TlsBackendStatus.Ok);
    defer tls::tls_endpoint_close(ep);

    // After driving the handshake on `ep`:
    if tls::tls_endpoint_client_authenticated(ep) {
        var chain = tls::PeerCertChain { .. };
        if tls::tls_endpoint_peer_cert_chain_der(ep, chain) {
            print("leaf_der_bytes=", chain.leaf_der.len);
        }
    }
}

fn setup_http_server_sni(
    srv:          server::HttpServer&,
    cert_pem:     const u8[:],
    key_pem:      const u8[:],
    ca_der:       const u8[:],
    ocsp_der:     const u8[:],
) {
    let _ = server::configure_server_mtls_mode(srv, "/ca.pem", tls::TlsClientAuthMode.Optional);
    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, ca_der));
    defer tls::trust_store_release(trust);

    assert(
        server::add_sni_registry_entry_mtls_mode(
            srv.sni_registry, "opt.sni.test", cert_pem, key_pem,
            tls::TlsClientAuthMode.Optional, trust, 0x1234,
        ),
    );
    assert(server::set_sni_registry_ocsp_response(srv.sni_registry, "opt.sni.test", ocsp_der));
    defer server::clear_sni_registry(srv.sni_registry);
}
```

Gotcha: `tls_server_ctx_set_default_ocsp_response` and
`tls_server_ctx_set_sni_ocsp_response` cap `ocsp_der.len <= 4096`, and
`configure_server_mtls_mode` rejects an empty `ca_pem_file` whenever `mode !=
TlsClientAuthMode.None`. For QUIC servers, staple via
`tls::tls_ocsp_staple_create` and `tls::quic_tls_server_set_ocsp_response`. See
[`tests/lit/crypto_tls/verify_tls_ocsp_mtls_chain.goose`](../tests/lit/crypto_tls/verify_tls_ocsp_mtls_chain.goose),
[`tls/backend.goose`](../tls/backend.goose), and
[`server/sni.goose`](../server/sni.goose).

## 5. HTTP/2, HTTP/3, and QUIC edge endpoints

Goal: drive Sans-IO HTTP/2 (`H2EdgeSession`), QUIC (`QuicServerEndpoint`), and
HTTP/3 (`H3EdgeSession`) servers without coupling the codec to sockets.

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), and `wing` (or
`wing_http2` when you only need HTTP/2).

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace quic = wing_quic;

fn drive_h2(wire_in: const u8[:], wire_out: u8[>..]&) {
    var sess = http2::h2_edge_open(128, 65535, false);
    defer http2::h2_edge_close(sess);

    let consumed, ok = http2::h2_edge_feed(sess, wire_in);
    guard ok && consumed >= 0 else { return; }

    var ev = http2::H2EdgeEvent { .. };
    while http2::h2_edge_poll_event(sess, ev) {
        if ev.kind == http2::H2EdgeEventKind.RequestHead {
            var hdrs = http::HeaderMap { .. };
            let _ = http::append_header(hdrs, "content-type", "text/plain");
            let _ = http2::h2_edge_send_headers(sess, ev.stream_id, 200, hdrs, true);
        }
    }
    let _ = http2::h2_edge_drain_wire(sess, wire_out);
}

fn drive_quic_and_h3(
    dgram:     const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
    stream_id: u64,
    bidi_data: const u8[:],
    h3_out:    u8[>..]&,
) {
    var qep = quic::quic_server_open("\x02h3", 256, 30000, false);
    defer quic::quic_server_close(qep);
    let _ = quic::quic_server_feed_datagram(qep, dgram, peer_ip, peer_port, now_ns);

    var tx_pkt: u8[..1500] = [];
    var tx_ip: u8[..64] = [];
    var tx_port: u16 = 0;
    while quic::quic_server_poll_transmit(qep, now_ns, tx_pkt, tx_ip, tx_port) {
        // Send tx_pkt[..] over UDP to tx_ip:tx_port.
    }

    var h3 = http3::h3_edge_open();
    defer http3::h3_edge_close(h3);
    if http3::h3_edge_feed_bidi_stream(h3, stream_id, bidi_data, true) {
        var ev = http3::H3EdgeEvent { .. };
        while http3::h3_edge_poll_event(h3, ev) {
            if ev.kind == http3::H3EdgeEventKind.RequestHead {
                var hdrs = http::HeaderMap { .. };
                let _ = http::append_header(hdrs, "content-type", "text/plain");
                let _ = http3::h3_edge_encode_response_headers(h3, 200, hdrs, h3_out, ev.stream_id);
            }
        }
    }
}
```

Gotcha: install TLS credentials on each accepted QUIC connection with
`quic::quic_server_set_credentials_pem(qep, conn_id, cert_pem, key_pem)` before
completing the handshake. ALPN wire format is length-prefixed (`"\x02h3"`). See
[`http2/server_session.goose`](../http2/server_session.goose),
[`http3/server_session.goose`](../http3/server_session.goose), and
[`quic/server_endpoint.goose`](../quic/server_endpoint.goose).

## 6. WebSocket and SSE streaming

Goal: route pub/sub topics and encode/unmask RFC 6455 WebSocket frames, and
format or parse W3C `text/event-stream` (SSE) chunks.

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), `wing`.

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

fn main() {
    // WebSocket pub/sub and frame codec.
    var tree = realtime::TopicTree { .. };
    tree.subscribe(101, "chat/general");
    tree.subscribe(999, "chat/#");
    var matched_fds: i64[..512] = [];
    tree.find_subscribers("chat/general", matched_fds);

    let mask_key: u8[4] = [0x1A, 0x2B, 0x3C, 0x4D];
    var masked_wire: u8[..256] = [];
    realtime::encode_ws_frame(masked_wire, rfc::WS_OPCODE_TEXT, "{\"msg\":\"hi\"}", true, mask_key);
    let hdr, hdr_ok = realtime::parse_ws_frame_header(masked_wire[..]);
    if hdr_ok {
        var payload: u8[..256] = [];
        payload.append(masked_wire[(hdr.header_len as i64)..]);
        realtime::mask_websocket_payload(payload[..], hdr.mask_key);
        print("ws=", payload[..]);
    }

    // SSE format and streaming parse.
    var sse_wire: u8[..512] = [];
    let _ = realtime::sse_format_event(sse_wire, "tick", "{\"n\":1}", "evt-1", 3000);

    var parser = realtime::SseParser { .. };
    var events: realtime::SseEvent[..8] = [];
    realtime::sse_feed(parser, sse_wire[..], events);
    realtime::sse_flush(parser);
    print("sse_count=", events.len);
}
```

Gotcha: client-to-server WebSocket frames must set `masked = true` (RFC 6455
Section 5.3). Calling `realtime::sse_flush` discards any incomplete trailing
event that lacks a terminating blank line while preserving `last_event_id` and
`retry_ms`. See
[`examples/websocket_chat.goose`](../examples/websocket_chat.goose),
[`realtime/websocket.goose`](../realtime/websocket.goose), and
[`realtime/sse.goose`](../realtime/sse.goose).

## 7. Reverse proxy and load balancing

Goal: balance HTTP/1.1 upstream traffic with `LbPolicy`, strip hop-by-hop
headers (including custom headers named in `Connection`), and trip health status
after repeated failures.

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), `wing`.

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace http = wing_http;
namespace proxy = wing_proxy;

fn main() {
    var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
    rp.config.via_pseudonym.clear();
    rp.config.via_pseudonym.append("wing-gateway/2.0");

    rp.cluster.add_upstream_target("10.0.1.10:8080", 8080);
    rp.cluster.add_upstream_target("10.0.1.11:8080", 8080);

    var client_headers = http::HeaderMap { .. };
    let _ = http::append_header(client_headers, "Host", "api.example.com");
    let _ = http::append_header(client_headers, "Connection", "keep-alive, X-Debug-Trace");
    let _ = http::append_header(client_headers, "X-Debug-Trace", "internal-only");

    var upstream_wire: u8[..4096] = [];
    let target_idx, ok = rp.prepare_proxy_request(
        "POST", "/api/v1/resource", client_headers,
        "198.51.100.77", "https", "{\"id\":42}", upstream_wire,
    );
    if ok {
        rp.cluster.release_upstream_connection(target_idx);
    }

    // Mark target 0 unhealthy after repeated errors.
    rp.cluster.record_upstream_failure(0);
    rp.cluster.record_upstream_failure(0);
    rp.cluster.record_upstream_failure(0);
    let next_idx, next_ok = rp.cluster.select_upstream();
    if next_ok {
        rp.cluster.release_upstream_connection(next_idx);
    }
}
```

Gotcha: always call `rp.cluster.release_upstream_connection(target_idx)` after
each forwarded request or manual `select_upstream()` so active-connection counts
stay accurate for `LeastConnections`. Other `LbPolicy` variants are
`RandomTwoChoice`, `ConsistentHash`, and `WeightedRoundRobin`. See
[`examples/reverse_proxy_gateway.goose`](../examples/reverse_proxy_gateway.goose)
and [`proxy/load_balancer.goose`](../proxy/load_balancer.goose).

## 8. gRPC and Connect handlers and client

Goal: register and dispatch a unary gRPC handler, issue a unary client call, and
encode/decode Connect streaming envelope frames.

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), `wing`.

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace client = wing_client;
namespace grpc = wing_grpc;
namespace http = wing_http;
namespace rfc = wing_rfc;

fn handle_unary(
    handler_id:  u16,
    ctx:         grpc::ServerContext&,
    req_payload: const u8[:],
    res_payload: u8[>..]&,
) -> grpc::Status {
    if handler_id == 1 {
        if grpc::get_metadata(ctx, "authorization").len == 0 {
            return grpc::error(grpc::StatusCode.Unauthenticated, "Missing token");
        }
        grpc::add_response_metadata(ctx, "x-engine", "wing");
        res_payload.append(req_payload);
        return grpc::ok();
    }
    return grpc::error(grpc::StatusCode.Unimplemented, "Unknown method");
}

fn main() {
    // Server dispatch.
    var disp = grpc::new_server_dispatcher();
    grpc::register_unary(disp, "helloworld.Greeter", "SayHello", 1);

    var req = http::new_request("POST", "/helloworld.Greeter/SayHello") { r =>
        r.set_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
        r.set_header("authorization", "Bearer demo");
    };
    grpc::encode_lpm("world", req.body, false);

    var res = http::Response { .. };
    let _ = grpc::dispatch_unary(disp, req, 1000000000, res, handle_unary);

    // Client call (uses an existing client::Session).
    var sess = client::new_client();
    defer sess.close();
    let cfg = grpc::new_call_config("helloworld.Greeter", "SayHello");
    var rpc_res = grpc::Response { .. };
    let _ = grpc::unary_call(sess, "https://grpc.example.com", cfg, "world", rpc_res);

    // Connect streaming envelope (0x00 data, 0x02 EndStream JSON).
    var conn_wire: u8[..256] = [];
    let _ = grpc::encode_connect_stream_frame("{}", conn_wire, false, "gzip");
    var trailers = http::HeaderMap { .. };
    let _ = grpc::encode_connect_end_stream(grpc::StatusCode.Ok, "", trailers, conn_wire);
    var out_msg: u8[..256] = [];
    var end_s = false;
    var comp = false;
    let _, ok_c = grpc::decode_connect_stream_frame(conn_wire[..], 0, out_msg, end_s, comp);
    print("connect_ok=", ok_c);
}
```

Gotcha: pure gRPC error replies are serialized as Trailers-Only in the initial
response headers (`http::header(res, rfc::HEADER_GRPC_STATUS)`), but successful
replies carry `grpc-status` in trailers
(`http::trailer(res, rfc::HEADER_GRPC_STATUS)`). See
[`examples/grpc_service.goose`](../examples/grpc_service.goose),
[`grpc/client.goose`](../grpc/client.goose), and
[`grpc/connect.goose`](../grpc/connect.goose).

## 9. Auth and cookies

Goal: verify a compact JWT via JWKS, generate/check strict S256 PKCE pairs,
create and replay-check DPoP proofs, store browser cookies, and AEAD-seal
cookies with `PrivateJar`.

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), and `wing` (or
`wing_auth` for standalone JWT, PKCE, and DPoP without cookies/sockets).

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace auth = wing_auth;
namespace cookie = wing_cookie;
namespace security = wing_security;

fn auth_and_cookie_ops(
    jwks_json: const u8[:],
    jwt_token: const u8[:],
    dpop_seed: const u8[32]&,
    jar_key:   const u8[32]&,
    now_sec:   i64,
) {
    // JWT verification against JWKS.
    var jwks = auth::Jwks { .. };
    if auth::parse_jwks_json(jwks_json, jwks) {
        let opts = auth::JwtValidationOptions {
            expected_alg: auth::JwtAlg.EdDSA,
            require_exp:  true,
            ..
        };
        var hdr = auth::JwtHeader { .. };
        var claims = auth::JwtClaims { .. };
        let jerr = auth::verify_jwt(jwks, jwt_token, opts, now_sec, hdr, claims);
        if jerr == auth::JwtError.None {
            print("sub=", claims.sub[..]);
        }
    }

    // Strict S256 PKCE (RFC 9700 Section 2.1.1).
    let pair, ok_pkce = auth::create_pkce_pair("", "S256");
    if ok_pkce {
        let valid = auth::validate_code_challenge_strict(pair.verifier[..], pair.challenge[..]);
        print("pkce=", valid);
    }

    // DPoP proof creation and per-jkt replay cache.
    var proof: u8[..2048] = [];
    let ok_p = auth::create_dpop_proof(
        dpop_seed[..], "POST", "https://api.example.com/v1", "", "", now_sec, "jti-1", proof,
    );
    if ok_p {
        var replay = auth::DPoPReplayCache { .. };
        let ok_v = auth::verify_dpop_proof_with_replay_cache(
            replay, proof[..], dpop_seed[..], "POST", "https://api.example.com/v1", now_sec,
        );
        print("dpop=", ok_v);
    }

    // RFC 6265 cookie jar.
    let now_us = now_sec * 1000000;
    var cjar = cookie::CanonicalCookieJar { .. };
    let _ = cjar.set_cookie_header(
        "https://api.example.com/v1",
        "sid=abc; Secure; HttpOnly; SameSite=Strict",
        now_us,
    );
    var hdr_out: u8[>..] = [];
    cjar.build_cookie_header("https://api.example.com/v1/orders", now_us, hdr_out);

    // Encrypted cookie jar (module: security/crypto_jar.goose; types: PrivateJar, SignedJar).
    var store = security::KeyStore { .. };
    let slot = security::KeySlot { key_id: 1, master_key: jar_key, created_at_sec: now_sec, .. };
    assert(security::add_key(store, slot));
    let pjar = security::new_private_jar(store, false);
    var sealed: u8[..512] = [];
    var opened: u8[..512] = [];
    if security::seal(pjar, "sid", "user=42", now_sec, 98765, sealed) {
        let _ = security::open(pjar, "sid", sealed[..], now_sec, opened);
    }
}
```

Gotcha: there is no struct named `CryptoJar` in code; the types inside
[`security/crypto_jar.goose`](../security/crypto_jar.goose) are `PrivateJar`
(XChaCha20-Poly1305 default, or HKDF-AES-GCM when `use_hkdf_aes` is `true`) and
`SignedJar`. `security::add_key` rejects an all-zero `master_key`. See
[`auth/jwks.goose`](../auth/jwks.goose),
[`auth/pkce.goose`](../auth/pkce.goose),
[`auth/dpop.goose`](../auth/dpop.goose), and
[`examples/cookie_demo.goose`](../examples/cookie_demo.goose).

## 10. Custom DNS and SSRF guard

Goal: encode DNS queries, format DoH GET/POST payloads or DoT length-prefixed
frames, parse and cache DNS responses, and block private, metadata, or
non-canonical targets before dialing.

Root imports: `std`, `crypto` (`SorinS/goose-crypto@v1.0.0`), and `wing` (or
`wing_dns` when you only need DNS without `security`).

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "..";

namespace dns = wing_dns;
namespace rfc = wing_rfc;
namespace security = wing_security;

fn dns_and_ssrf_check(raw_dns_reply: const u8[:], now_sec: i64) {
    // Wire query, DoH GET URL, DoT frame.
    var query_wire: u8[..512] = [];
    let _ = dns::build_query("api.example.com", rfc::DNS_QTYPE_A, 1, query_wire);

    var doh_url: u8[..1024] = [];
    let _ = dns::build_doh_get_url(
        "https://cloudflare-dns.com/dns-query", "api.example.com", rfc::DNS_QTYPE_A, doh_url,
    );

    var dot_frame: u8[..514] = [];
    let _ = dns::encode_dot_frame(query_wire[..], dot_frame);

    let resp, ok_resp = dns::parse_response(raw_dns_reply);
    if ok_resp {
        var cache = dns::Cache { .. };
        let _ = dns::cache_response(cache, resp, now_sec);
    }

    // SSRF guard before dialing any user-supplied host/IP or port.
    let policy = security::new_ssrf_guard_policy();
    let blocked_host = security::is_forbidden_internal_host("169.254.169.254");
    let blocked_ip = security::is_private_or_reserved_ip("10.0.0.1");
    let blocked_meta = security::is_cloud_metadata_or_reserved_ip("[::1]");
    let non_canon = security::is_non_canonical_ipv4("0177.0.0.1");
    let bad_port = security::is_dangerous_service_port(6379);
    print(
        "enabled=", policy.enabled,
        " blocked=", blocked_host || blocked_ip || blocked_meta || non_canon || bad_port,
    );
}
```

Gotcha: `dns::build_doh_get_url` forces `tx_id = 0` for HTTP cacheability and
rejects non-`https://` endpoints (RFC 8484 Section 3 and 4.1). For custom DoT
streams, pass any `<Io>` transport implementing read/write to
`dns::dot_exchange_stream`. See [`dns/wire.goose`](../dns/wire.goose),
[`dns/doh.goose`](../dns/doh.goose), [`dns/dot.goose`](../dns/dot.goose),
[`dns/cache.goose`](../dns/cache.goose), and
[`security/ssrf.goose`](../security/ssrf.goose).

## 11. Zero-crypto, zero-global `wing_spar`

Goal: run Sans-IO HTTP/1.1, HTTP/2, and H2-to-H1 `ProxyBridge` over zero-copy
`Quill` header tables with zero globals, zero `[>..]`, zero `goose-crypto`, and
only the 118-line [`shim/core_base.c`](../shim/core_base.c) sidecar from
[`wing_spar.build`](../wing_spar.build).

Root imports: `std`, `goose_core` (`Lemon4ksan/goose-core@v0.1.2`), `wing_spar`
(no `import crypto` or `import url` needed).

```goose
import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import wing_spar from "..";

namespace spar = wing_spar;

fn step_h1_request(wire_in: const u8[:], out: u8[:], now_ns: u64) {
    var conn = spar::H1Conn { role: spar::Role.Server, strip_hop_by_hop: false, .. };
    var consumed: i64 = 0;
    let eff = spar::h1_step(conn, spar::Input.Bytes { data: wire_in, eof: false }, consumed, out, now_ns);
    match eff {
        Deliver d => {
            match d.ev {
                Headers h => {
                    for e in h.head.entries {
                        print(spar::quill_name(h.head, e), ": ", spar::quill_val(h.head, e));
                    }
                },
                _ => {},
            };
        },
        _ => {},
    };
}

fn step_h2_and_proxy(c_wire: const u8[:], s_wire: const u8[:], out: u8[:], now_ns: u64) {
    var h2_srv = spar::H2Conn { role: spar::Role.Server, .. };
    var c2: i64 = 0;
    let _ = spar::h2_step(h2_srv, spar::Input.Bytes { data: c_wire, eof: false }, c2, out, now_ns);

    var bridge = spar::ProxyBridge { .. };
    var cp: i64 = 0;
    let r_cli = spar::proxy_step_client(bridge, c_wire, false, cp, out, now_ns);
    let r_up = spar::proxy_step_upstream(bridge, s_wire, false, cp, out, now_ns);
    let _ = spar::proxy_flush_client(bridge, out, now_ns);
    let _ = spar::proxy_tick(bridge, now_ns, out);
    print("cli_tx=", r_cli.tx_len, " up_tx=", r_up.tx_len);
}

fn main() {
    let ok = spar::run_spar_dst_suite(0x5A17C0FFEE123456);
    assert(ok);
}
```

Gotcha: slices inside `Effect.Deliver` (`QuillView`, `head`, `chunk`,
`trailers`) borrow `input.data` or codec-internal `quill.entries`/`scratch` and
expire on the next `h1_step` or `h2_step` call on that codec; read or transcode
them before stepping again. Fatal errors emit `Effect.Send` (4xx or GOAWAY)
first and `Effect.Close` on the following step or `Input.Flush`. To construct
synthetic requests for deterministic tests, see `spar::tunnel_build_req`,
`spar::tunnel_push_hdr`, and `spar::ChaosConfig` in
[`tests/lit/wire_cross/verify_spar_dst.goose`](../tests/lit/wire_cross/verify_spar_dst.goose).

## 12. Composing subsystems with `wing_base` (dotted imports)

Goal: import multiple `goose-wing` subsystems (`dns`, `tls`, `http2`, `wire`,
`core.gcra`) in one file without hitting Goose's `same root` error or compiling
the full 237-module umbrella.

Root imports: `std`, `goose_core` (plus `url` and `crypto` only when importing
subsystems that use them), and `wing_base`.

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing_base from "..";
import wing_base.dns;
import wing_base.tls;
import wing_base.http2;
import wing_base.wire;
import wing_base.core.gcra;

namespace core = wing_core;
namespace dns = wing_dns;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace http2 = wing_http2;
namespace wire = wing_wire;

struct MiniReq {
    method:    u8[..16]  = [],
    url:       u8[..256] = [],
    is_http10: bool      = false,
}

fn main() {
    var query: u8[..512] = [];
    assert(dns::build_query("example.com", rfc::DNS_QTYPE_A, 1, query));

    var req = MiniReq { .. };
    assert(wire::parse_http1_request_line("GET /v1/health HTTP/1.1", req));

    let cfg = core::new_gcra_config(100, 10);
    var cell = core::GcraCell { .. };
    assert(core::gcra_check(cfg, cell, 1, 1000000000).allowed);

    let _ = tls::EchConfig { .. };
    let _ = http2::FrameHeader { .. };
}
```

Gotcha: Goose rejects two sourced imports from the same repository (`import
wing_tls from "..."; import wing_http2 from "...";`). Anchor once on `wing_base`
(or `wing_core`) and add dotted subsystem imports. For DNS-only builds, omit
`crypto` and `url` and import either `wing_dns` directly or `wing_base` +
`wing_base.dns`. See [`migration_v08.md`](migration_v08.md).

## 13. Common pitfalls checklist

- Missing external package declarations: every root file needs
  `import goose_core from "Lemon4ksan/goose-core@v0.1.2";`. Roots other than
  `wing_base`, `wing_dns`, `wing_spar`, and `core_base` also need
  `import url from "Lemon4ksan/goose-url@v0.1.0";`, and roots other than
  `wing_base`, `wing_dns`, `rfc`, `wing_spar`, `wing_h1`, and `core_base` need
  `import crypto from "SorinS/goose-crypto@v1.0.0";`.
- `import core;` pulls mutable globals and heavy dependencies: `g_sim`
  ([`core/time/sim.goose`](../core/time/sim.goose)), `g_opaque_nonce_counter`
  (`Lemon4ksan/goose-url@v0.1.0`), `G_BROTLI_DICT_IDX`
  ([`core/compress/brotli.goose`](../core/compress/brotli.goose)), and
  `G_CTABLES` ([`core/compress/zstd.goose`](../core/compress/zstd.goose)).
  `import core.ufcs;` also pulls `core.crypto` and `url`
  ([`core/ufcs.goose`](../core/ufcs.goose)), and `core::ByteBuilder` embeds
  `u8[>..]` ([`core/io/cursor.goose`](../core/io/cursor.goose)). For global-free
  or crypto-free code, import `goose_core` and `core_base`
  ([`core_base.goose`](../core_base.goose),
  [`core/ufcs_base.goose`](../core/ufcs_base.goose)).
- Silent buffer drops: never guard a push with `if buf.len < buf.cap` and no
  `else`. Check `guard buf.try_push(x) else { return ..., false; }`,
  `try_append`, or `try_set` instead.
- `HeaderMap` Bloom filter sync: insert headers via `http::append_header` or
  `http::set_header` (which update `HeaderBloomFilter` via `add_header` inside
  [`http/headers.goose`](../http/headers.goose)). Pushing directly onto
  `map.entries` leaves the 256-bit Bloom filter stale so lookups return misses.
- `saved_dt` on `http2::decode_hpack_to_map`: `decode_hpack_to_map_impl` clears
  `out_pseudo`, `out_headers`, and `out_arena` on failure, but does not roll
  back `dt` after `insert_header` runs
  ([`http2/hpack.goose`](../http2/hpack.goose),
  [`logbook/quirks.md`](logbook/quirks.md)). Snapshot `let saved_dt = copy(dt);`
  and restore on error if a caller continues after a decode failure; the encoder
  in [`http2/server_session.goose`](../http2/server_session.goose) already does
  this.
- Goose `v2026.5` vs `v2026.6` compatibility: CI pins `aardappel/goose v2026.5`
  ([`.github/actions/setup-goose/action.yml`](../.github/actions/setup-goose/action.yml)).
  Write no integer suffixes (`1u64`, `0xFFu32`) and no `usize`/`isize`; cast
  narrowing or sign-changing expressions with `as!` (including hex literals
  `>= 0x8000000000000000` cast as `as! i64`); call `dst.copy_from(src)` instead
  of deprecated `copy_into`; use caret `^k` only inside slice bounds
  (`s[..^1]`).

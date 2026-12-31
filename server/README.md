# `server`

Package `server` (`namespace server;`) implements HTTP/1.1, HTTP/2, HTTP/3,
WebSocket, and Server-Sent Events (SSE) servers in `goose-wing` without heap
allocation.

Internal framing, connection pools, HTTP/2 multiplexing, and event-loop plumbing
live in `namespace server_internal;` across thematic `*_internal.goose` modules.

## Quick start

Create an `HttpServer`, register routes, open a listening socket, and start the
reactor loop:

```goose
import wing;

var srv = server::new_http_server("127.0.0.1", 8080);
server::add_static_get_route(srv, "/healthz", "text/plain", "ok");
server::add_get_route(srv, "/users/:id", 10);

let listener = server::reactor_listen_accelerated(srv);
guard listener > 0 else { return; }
let _ = server::serve_reactor(srv, listener);
```

For large benchmarks or stack-constrained threads, initialize an `HttpServer` in
place with `server::init_http_server_inplace(srv, "127.0.0.1", 8080)`.

## Task recipes

### HTTP/1.1, HTTP/2, and TLS 1.3 server

Configure timeouts, payload ceilings, socket flags, and a TLS backend before
listening. `serve_tls` and `serve_reactor_tls` negotiate `h2` and `http/1.1`
over ALPN and return `431` or `413` when headers or bodies exceed limits.

```goose
var srv = server::new_http_server("0.0.0.0", 8443);
server::set_server_timeouts(srv, 30000, 5000, 15000, 5000);
server::set_server_limits(srv, 16384, 1048576, 4096, 100);
server::set_server_header_visibility(srv, server::ServerHeaderPolicy.OmitServer);
server::set_server_socket_options(srv, server::ServerSocketOptions {
    listen_backlog: 256,
    so_reuseport:   true,
    tcp_nodelay:    true,
});

let _ = server::configure_server_tls_backend(
    srv,
    tls::TlsBackendKind.PureGoose,
    tls::TlsMinVersion.Tls13,
    "cert.pem",
    "key.pem",
);
let _ = server::set_server_tls_alpn(srv, "\x02h2\x08http/1.1");

let listener = server::listen_http_server(srv);
let _ = server::serve_tls(srv, listener, tls_cfg);
```

### Routing and middleware pipeline

Register static or parameterized routes (`:id`, `{id}`, `*filepath`) on
`srv.pipeline.router` or group them under a shared prefix. Implement
`server::on_server_stage` on a user stage struct to run hooks at `PreRoute`,
`PostAuth`, `RouteHandler`, `ResumeHandler`, `PreSerialize`, `AfterResponse`,
and `OnError`.

```goose
struct ApiStage {}

fn on_server_stage(
    stage: ApiStage&,
    phase: wire::ServerHookPhase,
    cfg:   server::ServerPipelineConfig&,
    req:   const http::Request&,
    ctx:   server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    guard phase == wire::ServerHookPhase.RouteHandler else {
        return wire::StageVerdict.Continue;
    }
    if ctx.handler_id == 10 {
        let user_id = server::route_param_or(cfg, ctx, req.url[..], "id", "0");
        res.status_code = 200;
        http::set_header(res, "Content-Type", "text/plain");
        let _ = res.body.try_set(user_id);
    }
    return wire::StageVerdict.Continue;
}

var srv = server::new_http_server("127.0.0.1", 8080);
let api = server::make_route_group("/api/v1");
let _ = server::add_group_route(srv.pipeline.router, api, "GET", "/users/:id", 10);
var stage = ApiStage {};
let _ = server::serve_reactor_with_stage(srv, listener, stage);
```

### WebSocket and SSE handlers

Register WebSocket routes with `add_ws_route` and broadcast frames across
MQTT-style topic wildcards (`+` and `#`) using `subscribe` and `publish_text`.
For Server-Sent Events over HTTP/1.1 chunked encoding, stream events through
`ServerCork`.

```goose
// WebSocket route and topic pub/sub
let _ = server::add_ws_route(srv, "/chat", realtime::WsBehavior { handler_id: 20, .. });
let _ = server::subscribe(srv, client_fd, "rooms/+/messages");
let _ = server::publish_text(srv, "rooms/general/messages", "hello");

// Server-Sent Events over HTTP/1.1 chunked transfer
var cork = server::new_server_cork(client_fd);
var res = server::init_text_stream_response();
let _ = server::cork_begin_http1_chunked(cork, res, "goose-wing");
let _ = server::cork_write_sse_chunk(cork, "hello", "message", "1");
let _ = server::cork_end_http1_chunked(cork);
```

### Streaming responses and graceful shutdown

Use `ResponseStream` to send bodies larger than 16 KB with explicit flow-control
backpressure across HTTP/1.1, HTTP/2, and HTTP/3. Check `should_stop` after
`init_run_state` to exit cleanly on `SIGINT` or `SIGTERM`.

```goose
var stream = server::make_http2_response_stream(stream_id, 65535, 65535, 16384, sock_fd);
var res = http::Response { status_code: 200, .. };
http::set_header(res, "Content-Type", "application/octet-stream");
let _ = server::stream_begin(stream, res);

let written, st = server::stream_write(stream, payload);
if st == server::StreamWriteStatus.WouldBlock {
    server::stream_on_window_update(stream, conn_delta, stream_delta);
}
let _ = server::stream_end(stream);

// Graceful shutdown in a custom loop
server::init_run_state(srv);
while !server::should_stop(srv) {
    // serve connections or step async_reactor_step(...)
}
```

### Edge filtering, caching, and SNI

Attach L7 prefix/header rules to `srv.pipeline.edge_filter`, configure
stale-while-revalidate caching in `srv.pipeline.route_cache`, and register exact
or wildcard TLS certificates (`*.example.com`) with `add_server_name`.

```goose
let block_admin = server::make_edge_filter_rule(
    "block-admin",
    "/admin",
    server::EdgeFilterVerdict.BlockForbidden,
);
let _ = server::add_edge_filter_rule(srv.pipeline.edge_filter, block_admin);

srv.pipeline.route_cache = server::new_http_route_cache(1000, 5000);
let _ = server::cache_store(srv.pipeline.route_cache, now_ms, body, 10, "application/json", "/items");

let _ = server::add_server_name(srv, "*.example.com", cert_pem, key_pem);
let creds, found = server::resolve_sni_credentials(srv, "api.example.com");
```

## Public API reference

### 1. Server lifecycle, limits, and TLS (`server/server.goose`)

Constructs and configures `HttpServer`, applies timeouts, payload limits,
TLS/mTLS policies, and runs synchronous or Sans-IO serving entrypoints.

```goose
struct HttpServer {
    ...
    max_h2_sessions: i32 = 0, // 0 => 128 default; opt-in ceiling 4096
    ...
}
enum ServerHeaderPolicy { Standard, OmitServer, OmitDate, OmitBoth }
enum H1WireParseStatus { Ok, Incomplete, BadRequest, HeadersTooLarge, ContentTooLarge }
struct ServerSocketOptions {
    listen_backlog: i32 = 128, so_reuseport: bool = false, tcp_nodelay: bool = true
}

fn new_http_server(host_str: const u8[:] = "127.0.0.1", port_num: u16 = 8080) -> HttpServer
fn destroy_http_server(server: HttpServer&)
fn trim_server_thread_pools()
fn init_http_server_inplace(server: HttpServer&, host_str: const u8[:] = "127.0.0.1", port_num: u16 = 8080)
fn new_http_server_with_quota<Q>(host_str: const u8[:], port_num: u16, quota: Q) -> HttpServer
fn set_header_memoization(server: HttpServer&, enabled: bool)
fn set_server_timeouts(srv: HttpServer&, idle_ms: u64, read_header_ms: u32, read_body_ms: u32, tls_hs_ms: u32 = 5000)
fn set_server_limits(srv: HttpServer&, max_header_bytes: i64, max_body_bytes: i64, max_connections: i32, max_h2_streams: u32 = 100)
fn set_server_header_visibility(srv: HttpServer&, policy: ServerHeaderPolicy)
fn set_server_socket_options(srv: HttpServer&, opts: const ServerSocketOptions&)
fn configure_server_tls_backend(srv: HttpServer&, kind: tls::TlsBackendKind, min_ver: tls::TlsMinVersion = tls::TlsMinVersion.Tls13, cert_pem: const u8[:] = "", key_pem: const u8[:] = "") -> bool
fn configure_server_mtls(srv: HttpServer&, ca_pem_file: const u8[:], require_client_cert: bool = true) -> bool
fn set_server_tls_alpn(srv: HttpServer&, alpn_wire: const u8[:]) -> bool
fn set_server_tls_keylog_file(srv: HttpServer&, path: const u8[:]) -> bool
fn listen_http_server(srv: const HttpServer&) -> i64
fn listen_unix(server: HttpServer&, path: const u8[:], backlog: i32 = 128) -> i64
fn adopt_socket(server: HttpServer&, raw_fd: i64) -> i64
fn init_run_state(server: HttpServer&)
fn should_stop(server: const HttpServer&) -> bool
fn serve(server: HttpServer&, listener_fd: i64, max_connections: i64 = 0) -> i64
fn serve_with_stage<Stage>(server: HttpServer&, listener_fd: i64, stage: Stage&, max_connections: i64 = 0) -> i64
fn serve_tls(server: HttpServer&, listener_fd: i64, tls_config: const tls::ServerHandshakeConfig&, max_connections: i64 = 0) -> i64
fn accept_tls_backend_connection(srv: const HttpServer&, client_fd: i64, alpn_wire: const u8[:] = "", timeout_ms: u32 = 0) -> net::Transport, u8[..64], tls::TlsBackendStatus
fn handle_connection_wire<B>(server: HttpServer&, client_ip: const u8[:], wire_in: const u8[:], now_ns: u64, wire_out: B&) -> PipelineOutcome, bool
fn serve_static_mmap_file<B>(filepath: const u8[:], content_type: const u8[:], server_name: const u8[:], wire_out: B&) -> bool
```

`HttpServer.max_h2_sessions` defaults to `0`, which resolves to
`REACTOR_MAX_H2_SESSIONS` (`128`) in `server/reactor.goose`. Set it between `1`
and `REACTOR_MAX_H2_SESSIONS_CEIL` (`4096`) to opt into higher per-worker HTTP/2
session limits (`h2_sessions` grows lazily from 0 bytes up to that ceiling).
`destroy_http_server` idempotently resets and releases thread-local `TopicTree`
and `SharedWsCompressor` slots owned by `server`; `trim_server_thread_pools`
shrinks trailing unused slots and rebuilds their free-index stacks.

### 2. Reactors, async host loop, and HTTP/3 (`server/reactor.goose`, `server/async_reactor.goose`, `server/soa_timer.goose`)

Drives non-blocking OS event loops (`io_uring`, RIO, `kqueue`, `epoll`),
inversion-of-control `AsyncServerReactor` loops, 4096-slot `SoAConnTable`
timers, and HTTP/3 UDP/L2 endpoints.

```goose
root struct AsyncServerReactor { ... }
root struct SoAConnTable { ... }
enum H3L2Backend { UdpFallback, AfXdp, Dpdk }
struct H3L2Config { ... }
struct H3ServerEndpoint { ... }

fn reactor_listen_accelerated(server: const HttpServer&, backlog: i32 = 0) -> i64
fn serve_reactor(server: HttpServer&, listener_fd: i64, max_connections: i64 = 0) -> i64
fn serve_reactor_with_stage<Stage>(server: HttpServer&, listener_fd: i64, stage: Stage&, max_connections: i64 = 0) -> i64
fn serve_reactor_tls(server: HttpServer&, listener_fd: i64, tls_config: const tls::ServerHandshakeConfig&, max_connections: i64 = 0) -> i64
fn serve_reactor_tls_with_stage<Stage>(server: HttpServer&, listener_fd: i64, tls_config: const tls::ServerHandshakeConfig&, stage: Stage&, max_connections: i64 = 0) -> i64
fn async_reactor_listen_http(host: net::Host&, reactor: AsyncServerReactor&, addr: core::ConnectAddr, backlog: i32 = 128) -> bool
fn async_reactor_step<App>(host: net::Host&, server: HttpServer&, reactor: AsyncServerReactor&, app: App&, timeout_ms: i64, now_ns: u64) -> i32
fn serve_reactor_with_app<App>(host: net::Host&, server: HttpServer&, reactor: AsyncServerReactor&, addr: core::ConnectAddr, app: App&, backlog: i32 = 128, max_iters: i64 = 0, poll_timeout_ms: i64 = 10) -> bool
fn serve_reactor_with_io<Stage, Driver>(host: net::Host&, server: HttpServer&, reactor: AsyncServerReactor&, addr: core::ConnectAddr, stage: Stage, driver: Driver, backlog: i32 = 128, max_iters: i64 = 0, poll_timeout_ms: i64 = 10) -> bool
fn new_h3_server_endpoint(settings: http3::Settings = http3::Settings { .. }) -> H3ServerEndpoint
fn handle_h3_quic_datagram<B>(server: HttpServer&, ep: H3ServerEndpoint&, client_ip: const u8[:], datagram: const u8[:], now_ns: u64, out_wire: B&) -> bool
fn serve_h3(server: HttpServer&, udp_fd: i64, max_datagrams: i64 = 1) -> i64
fn serve_h3_l2(server: HttpServer&, ep: H3ServerEndpoint&, cfg: const H3L2Config&, xsk: net_internal::AfXdpSocket&, max_packets: i64 = 64) -> i64
fn soa_table_alloc(table: SoAConnTable&, fd: i64, timeout_tick: u8) -> i64
fn soa_table_free(table: SoAConnTable&, slot: i64)
fn soa_table_touch(table: SoAConnTable&, slot: i64, new_tick: u8)
fn soa_table_sweep_expired(table: SoAConnTable&, wheel: const core::TickTimerWheel&, out_expired: i64[:]) -> i64
```

### 3. Routing and route groups (`server/router.goose`, `server/server.goose`)

Matches static paths in an L0 register table and dynamic `:param` or `*wildcard`
paths in a method-segregated radix trie.

```goose
struct RadixRouter { ... }
struct RouteGroup { ... }
enum RouteMatchResult {
    Found { handler_id: i32, entries_mask: u32, pso_mask: u64, ingress_mask: u64, egress_mask: u64 },
    NotFound,
    MethodNotAllowed { allow_header: u8[..64] }
}

fn new_radix_router() -> RadixRouter
fn add_route(router: RadixRouter&, method: const u8[:], path: const u8[:], handler_id: i32, entries_mask: u32 = 0, pso_mask: u64 = DEFAULT_ROUTE_PSO_MASK) -> bool
fn add_route_pso(router: RadixRouter&, method: const u8[:], path: const u8[:], handler_id: i32, pso_mask: u64) -> bool
fn add_static_route(router: RadixRouter&, method: const u8[:], path: const u8[:], content_type: const u8[:], body: const u8[:], handler_id: i32 = 0) -> bool
fn add_get_route(server: HttpServer&, path: const u8[:], handler_id: i32)
fn add_static_get_route(server: HttpServer&, path: const u8[:], content_type: const u8[:], body: const u8[:], handler_id: i32 = 0)
fn add_post_route(server: HttpServer&, path: const u8[:], handler_id: i32)
fn add_put_route(server: HttpServer&, path: const u8[:], handler_id: i32)
fn add_delete_route(server: HttpServer&, path: const u8[:], handler_id: i32)
fn make_route_group(prefix: const u8[:], pso_mask: u64 = DEFAULT_ROUTE_PSO_MASK, ingress_mask: u64 = wire::STAGE_SRV_IN_DEFAULT_MASK, egress_mask: u64 = wire::STAGE_SRV_OUT_DEFAULT_MASK) -> RouteGroup
fn add_group_route(router: RadixRouter&, group: const RouteGroup&, method: const u8[:], sub_path: const u8[:], handler_id: i32) -> bool
fn match_route(router: const RadixRouter&, method: const u8[:], path: const u8[:], params: http::ZeroAllocParams&) -> RouteMatchResult
```

### 3b. Opt-in multi-worker runner (`server/workers.goose`)

Share-nothing `SO_REUSEPORT` multi-worker launcher. Intentionally not imported
by `wing.goose` because Goose's TinyCC JIT (`goose run`) rejects any program
containing `thread_fn` or `thread_spawn`; compile executables importing
`server.workers` with `goose build`. Each worker calls `destroy_http_server` and
`trim_server_thread_pools` on exit.

```goose
import wing;
import server.workers;

struct ReactorWorkerPoolConfig {
    worker_count:               i32                   = 0,
    max_connections_per_worker: i64                   = 0,
    listen_backlog:             i32                   = 128,
    tcp_nodelay:                bool                  = true,
    accel_mode:                 net::ReactorAccelMode = net::ReactorAccelMode.Auto,
}

fn serve_workers(srv: const HttpServer&, cfg: ReactorWorkerPoolConfig = ReactorWorkerPoolConfig { .. }) -> i64
```

### 3c. Packed route snapshot (`server/packed_router.goose`)

Compiles a builder `RadixTree` bottom-up into a self-relative variable-size enum
arena (`PackedRoute..[>..]`) linked via backward varint offsets
(`PackedRoute..&<varint>?`), supporting zero-copy `bytes_of` and verified
`from_bytes` snapshots.

```goose
struct PackedRouteMeta {
    handler_id:   i32 = -1,
    entries_mask: u32 = 0,
    pso_mask:     u64 = 0,
    ingress_mask: u64 = 0,
    egress_mask:  u64 = 0,
}

enum PackedRoute { Leaf, Branch, Param, CatchAll, Sib }

fn compile_packed_route_tree(tree: const RadixTree&, out: PackedRoute..[>..]&) -> bool
fn find_packed_route_root(arena: const PackedRoute..[>..]&) -> const PackedRoute..?
fn match_packed_route(arena: const PackedRoute..[>..]&, path: const u8[:], params: http::ZeroAllocParams&) -> RouteMatchResult
```

### 4. Middleware pipeline and request context (`server/pipeline.goose`)

Configures per-route security and middleware stages, extracts typed request
context values, and supports async request suspension and resumption.

```goose
enum PipelineOutcome {
    Handled, Pending, RateLimited, CsrfRejected, CorsPreflight,
    MethodNotAllowed, RouteNotFound, SlowlorisClosed, ExpectationFailed
}
struct ServerPipelineConfig { ... }
struct ServerStageCtx { ... }

fn new_default_server_pipeline_config(target_host: const u8[:]) -> ServerPipelineConfig
fn configure_tier_limiter(cfg: ServerPipelineConfig&, tier_idx: u8, quota: security::GcraQuota) -> bool
fn route_param(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&, url: const u8[:], name: const u8[:]) -> const u8[:], bool
fn route_param_or(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&, url: const u8[:], name: const u8[:], fallback: const u8[:]) -> const u8[:]
fn peer_ip(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&) -> const u8[:]
fn auth_subject(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&) -> const u8[:]
fn auth_claims(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&) -> auth::JwtClaims, bool
fn session_data(cfg: const ServerPipelineConfig&, ctx: const ServerStageCtx&) -> const u8[:]
fn suspend_server_request(sctx: ServerStageCtx&) -> bool
fn on_server_stage<First, Next>(chain: wire::StageChain<First, Next>&, phase: wire::ServerHookPhase, cfg: ServerPipelineConfig&, req: const http::Request&, ctx: ServerStageCtx&, res: http::Response&) -> wire::StageVerdict
fn on_server_body_chunk<First, Next>(chain: wire::StageChain<First, Next>&, cfg: ServerPipelineConfig&, req: const http::Request&, ctx: ServerStageCtx&, chunk: const u8[:], is_last: bool, res: http::Response&) -> wire::StageVerdict
fn execute_pipeline(cfg: ServerPipelineConfig&, conn_timer: server_internal::ConnectionTimer&, client_ip: const u8[:], req: const http::Request&, now_ns: u64, res: http::Response&, out_future: server_internal::InlineHandlerFuture&) -> PipelineOutcome
fn execute_server_pipeline_with_stage<UserStage>(cfg: ServerPipelineConfig&, conn_timer: server_internal::ConnectionTimer&, client_ip: const u8[:], req: const http::Request&, now_ns: u64, res: http::Response&, out_future: server_internal::InlineHandlerFuture&, user_stage: UserStage&) -> PipelineOutcome
fn resume_server_pipeline_egress<UserStage>(cfg: ServerPipelineConfig&, req: const http::Request&, now_ns: u64, sctx: ServerStageCtx&, res: http::Response&, user_stage: UserStage&) -> PipelineOutcome
```

### 5. WebSocket pub/sub and SSE corking (`server/server.goose`, `server/cork.goose`)

Manages WebSocket route registration, deferred upgrades, wildcard pub/sub
routing, and 16 KB corked chunked/SSE output.

```goose
struct ServerCork { ... }

fn add_ws_route(server: HttpServer&, path: const u8[:], behavior: const realtime::WsBehavior& = realtime::WsBehavior { .. }) -> bool
fn defer_ws_upgrade(req: const http::Request&, client_ip: const u8[:], fd: i64, now_ns: u64) -> realtime::WsUpgradeContext, bool
fn complete_ws_upgrade<B>(ctx: const realtime::WsUpgradeContext&, out_wire: B&, selected_subprotocol: const u8[:] = "", negotiate_deflate: bool = false) -> bool
fn subscribe(server: HttpServer&, sock_fd: i64, topic_pattern: const u8[:]) -> bool
fn unsubscribe(server: HttpServer&, sock_fd: i64, topic_pattern: const u8[:]) -> bool
fn unsubscribe_all(server: HttpServer&, sock_fd: i64) -> i32
fn publish(server: HttpServer&, topic: const u8[:], message: const u8[:], opcode: u8 = rfc::WS_OPCODE_TEXT) -> i64
fn publish_text(server: HttpServer&, topic: const u8[:], text: const u8[:]) -> i64
fn publish_binary(server: HttpServer&, topic: const u8[:], data: const u8[:]) -> i64
fn find_subscribers(server: const HttpServer&, topic: const u8[:], out_fds: i64[..512]&) -> i64
fn new_server_cork(fd: i64) -> ServerCork
fn init_text_stream_response(status_code: i32 = 200) -> http::Response
fn cork_begin_http1_chunked(sc: ServerCork&, res: const http::Response&, server_name: const u8[:] = "goose-wing") -> i32
fn cork_write_http1_chunk(sc: ServerCork&, chunk: const u8[:]) -> i32
fn cork_write_sse_chunk(sc: ServerCork&, data: const u8[:], event: const u8[:] = "", id: const u8[:] = "", retry_ms: i32 = -1, include_id: bool = false) -> i32
fn cork_end_http1_chunked(sc: ServerCork&) -> i32
```

### 6. Streaming responses and flow control (`server/stream.goose`, `server/stream_consumer.goose`)

Streams unbounded response bodies and request-body pull windows with uniform
backpressure across HTTP/1.1, HTTP/2, and HTTP/3.

```goose
enum StreamProtocol { Http1, Http2, Http3 }
enum StreamWriteStatus { Ok, WouldBlock, Closed, Error }
struct ResponseStream { ... }
enum WindowProtocol { Http1, Http2, Http3 }
struct WindowReplenishment { ... }
struct RequestStreamWindow { ... }

fn make_http1_response_stream(sock_fd: i64 = -1, server_name: const u8[:] = "goose-wing") -> ResponseStream
fn make_http2_response_stream(stream_id: u32, conn_window: i64 = 65535, stream_window: i64 = 65535, max_frame_size: u32 = 16384, sock_fd: i64 = -1, server_name: const u8[:] = "goose-wing") -> ResponseStream
fn make_http3_response_stream(stream_id: u64, conn_credit: u64 = 65536, stream_credit: u64 = 65536, sock_fd: i64 = -1, server_name: const u8[:] = "goose-wing") -> ResponseStream
fn stream_begin(stream: ResponseStream&, res: http::Response&) -> StreamWriteStatus
fn stream_write(stream: ResponseStream&, chunk: const u8[:]) -> i64, StreamWriteStatus
fn stream_flush(stream: ResponseStream&) -> StreamWriteStatus
fn stream_end(stream: ResponseStream&) -> StreamWriteStatus
fn stream_drain_wire(stream: ResponseStream&, dst: u8[:]) -> i64
fn stream_on_window_update(stream: ResponseStream&, conn_delta: i64, stream_delta: i64)
fn stream_on_quic_max_data(stream: ResponseStream&, new_max_data: u64, new_max_stream_data: u64)
fn stream_can_write(stream: const ResponseStream&) -> i64
fn make_request_stream_window(protocol: WindowProtocol, stream_id: u64, stream_window: u64 = 65536, conn_window: u64 = 65536, update_threshold_pct: u32 = 50) -> RequestStreamWindow
fn request_window_on_ingress(win: RequestStreamWindow&, received_bytes: u64) -> bool
fn request_window_available(win: const RequestStreamWindow&) -> u64
fn request_window_on_consume(win: RequestStreamWindow&, consumed_bytes: u64) -> WindowReplenishment
fn request_window_encode_h2_updates<B>(win: const RequestStreamWindow&, rep: const WindowReplenishment&, out: B&) -> bool
fn request_window_encode_quic_updates<B>(win: const RequestStreamWindow&, rep: const WindowReplenishment&, out: B&) -> bool
```

### 7. Edge filtering, route caching, and SNI (`server/edge_filter.goose`, `server/cache.goose`, `server/sni.goose`)

Inspects requests before routing, caches pre-serialized responses with
stale-while-revalidate windows, and resolves multi-domain TLS certificates.

```goose
enum EdgeFilterVerdict { Pass, BlockForbidden, ThrottleRate, DropConnection }
struct EdgeFilterRule { ... }
struct EdgeFilter { ... }
enum CacheLookup { HitFresh, HitStaleNeedsUpdate, Miss }
struct HttpRouteCache { ... }
struct SniRegistry { ... }
struct SniCredentials { cert_pem: const u8[:], key_pem: const u8[:] }

fn make_edge_filter_rule(name: const u8[:], path_prefix: const u8[:], verdict: EdgeFilterVerdict) -> EdgeFilterRule
fn add_edge_filter_rule(filter: EdgeFilter&, rule: EdgeFilterRule) -> bool
fn evaluate_edge_filter(filter: EdgeFilter&, method: const u8[:], path: const u8[:], headers: const http::HeaderMap&) -> EdgeFilterVerdict
fn new_http_route_cache(lower_ms: u64 = 1000, upper_ms: u64 = 5000) -> HttpRouteCache
fn cache_lookup(c: HttpRouteCache&, now_ms: u64, req_handler_id: i32 = -1, url_key: const u8[:] = "") -> CacheLookup
fn cache_store(c: HttpRouteCache&, now_ms: u64, data: const u8[:], handler_id: i32 = -1, content_type: const u8[:] = "", url_key: const u8[:] = "", etag: const u8[:] = "") -> bool
fn cache_invalidate(c: HttpRouteCache&)
fn add_server_name<S>(server: S&, pattern: const u8[:], cert_pem: const u8[:], key_pem: const u8[:]) -> bool
fn remove_server_name<S>(server: S&, pattern: const u8[:]) -> bool
fn resolve_sni_credentials<S>(server: const S&, hostname: const u8[:]) -> SniCredentials, bool
```

### 8. Internal cross-file contracts

Cross-file functions shared across `server/*.goose` (both `wing_server` helpers
and `wing_server_internal` or `wing_server_prof` routines):

| Symbol | File | Namespace | Role |
| :--- | :--- | :--- | :--- |
| `async_reactor_register_client_link` | `server/async_reactor.goose` | `wing_server` | Registers a client `IoLink` in `AsyncServerReactor` |
| `route_cache_entry_gidx` | `server/cache.goose` | `wing_server` | Computes backing arena index for a cache entry |
| `cork_send_raw` | `server/cork.goose` | `wing_server` | Sends a single byte slice directly on a socket fd |
| `cork_send_raw2` | `server/cork.goose` | `wing_server` | Sends head and body slices together on a socket fd |
| `server_cork_flush` | `server/cork.goose` | `wing_server` | Flushes buffered `ServerCork` bytes to its socket |
| `server_cork_write` | `server/cork.goose` | `wing_server` | Appends or sends one byte slice via `ServerCork` |
| `server_cork_write2` | `server/cork.goose` | `wing_server` | Appends or sends head and body via `ServerCork` |
| `is_h2_client_preface` | `server/h1_codec.goose` | `wing_server` | Checks full 24-byte RFC 9113 client preface match |
| `is_partial_h2_client_preface` | `server/h1_codec.goose` | `wing_server` | Checks prefix match for HTTP/2 client preface |
| `parse_http1_headers_stream` | `server/h1_codec.goose` | `wing_server` | Parses HTTP/1.1 request header block from wire |
| `parse_http1_request_line` | `server/h1_codec.goose` | `wing_server` | Parses HTTP/1.1 method, target, and version line |
| `parse_http1_wire_request_with_limits` | `server/h1_codec.goose` | `wing_server` | Parses full HTTP/1.1 request under size limits |
| `serialize_bad_request_error` | `server/h1_codec.goose` | `wing_server` | Writes a 400 Bad Request HTTP/1.1 response |
| `serialize_content_too_large_error` | `server/h1_codec.goose` | `wing_server` | Writes a 413 Content Too Large HTTP/1.1 response |
| `serialize_headers_too_large_error` | `server/h1_codec.goose` | `wing_server` | Writes a 431 Headers Too Large HTTP/1.1 response |
| `serialize_http1_response` | `server/h1_codec.goose` | `wing_server` | Serializes an HTTP/1.1 response into an output sink |
| `validate_host_header_structure` | `server/h1_codec.goose` | `wing_server` | Checks RFC 9110 syntax of a `Host` header value |
| `clear_parsed_wire_response` | `server/h1_codec_internal.goose` | `wing_server_internal` | Resets parsed response fields before decoding |
| `clear_request_headers_state` | `server/h1_codec_internal.goose` | `wing_server_internal` | Clears request header map and framing flags |
| `has_smuggling_conflict` | `server/h1_codec_internal.goose` | `wing_server_internal` | Checks framing bitmask for CL and TE conflicts |
| `inspect_h1_wire_header_limit` | `server/h1_codec_internal.goose` | `wing_server_internal` | Checks if wire headers exceed configured byte cap |
| `inspect_response_framing_headers` | `server/h1_codec_internal.goose` | `wing_server_internal` | Inspects response CL and TE framing headers |
| `parse_http1_request_headers` | `server/h1_codec_internal.goose` | `wing_server_internal` | Parses HTTP/1.1 request headers into `Req` |
| `parse_http1_request_headers_fixed` | `server/h1_codec_internal.goose` | `wing_server_internal` | Parses request headers into fixed-capacity map |
| `parse_http1_response_headers_block` | `server/h1_codec_internal.goose` | `wing_server_internal` | Parses HTTP/1.1 response header lines |
| `parse_http1_wire_chunked_body_with_limit` | `server/h1_codec_internal.goose` | `wing_server_internal` | Decodes chunked request body under byte limit |
| `parse_http1_wire_header_line` | `server/h1_codec_internal.goose` | `wing_server_internal` | Parses one HTTP/1.1 request header line |
| `parse_http1_wire_status_line` | `server/h1_codec_internal.goose` | `wing_server_internal` | Parses HTTP/1.1 status line into `Res` |
| `purge_conflicting_cl_from_response` | `server/h1_codec_internal.goose` | `wing_server_internal` | Removes conflicting `Content-Length` headers |
| `save_cached_headers_stream` | `server/h1_codec_internal.goose` | `wing_server_internal` | Saves parsed headers into `H1HeaderParseCache` |
| `scan_crlfcrlf_incremental` | `server/h1_codec_internal.goose` | `wing_server_internal` | Finds end-of-headers terminator incrementally |
| `scan_h1_framing_probe` | `server/h1_codec_internal.goose` | `wing_server_internal` | Probes wire header block for framing metadata |
| `scan_h1_header_pair` | `server/h1_codec_internal.goose` | `wing_server_internal` | Splits one header line into name and value slices |
| `swar_find_space` | `server/h1_codec_internal.goose` | `wing_server_internal` | Finds next ASCII space byte using SWAR scan |
| `try_restore_cached_headers_stream` | `server/h1_codec_internal.goose` | `wing_server_internal` | Restores memoized headers on repeated wire match |
| `validate_decodeable_chunked_te` | `server/h1_codec_internal.goose` | `wing_server_internal` | Checks `Transfer-Encoding` ends with `chunked` |
| `validate_host_fast` | `server/h1_codec_internal.goose` | `wing_server_internal` | Fast-path validator for ASCII `Host` header value |
| `validate_optional_host_port` | `server/h1_codec_internal.goose` | `wing_server_internal` | Validates optional numeric port on `Host` |
| `validate_request_target_chars` | `server/h1_codec_internal.goose` | `wing_server_internal` | Rejects disallowed bytes in HTTP request target |
| `validate_span_te_header` | `server/h1_codec_internal.goose` | `wing_server_internal` | Validates `Transfer-Encoding` span in request |
| `verify_headers_terminator_consumed` | `server/h1_codec_internal.goose` | `wing_server_internal` | Confirms cursor passed CRLF header terminator |
| `detect_response_presence_mask` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Computes bitmask of present response headers |
| `policy_omits_date_header` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Checks if header policy omits `Date` |
| `policy_omits_server_header` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Checks if header policy omits `Server` |
| `response_has_chunked_te` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Checks if response sets chunked transfer coding |
| `response_has_te_header` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Checks if response contains `Transfer-Encoding` |
| `try_serialize_content_length_header` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Appends `Content-Length` header line to buffer |
| `try_serialize_empty_close_response` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Serializes header-only response closing conn |
| `try_serialize_http1_chunked_response` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Serializes chunked HTTP/1.1 response to buffer |
| `try_serialize_http1_headers` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Serializes HTTP/1.1 status line and headers |
| `try_serialize_http1_response` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Serializes full HTTP/1.1 response without date |
| `try_serialize_http1_response_with_date` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Serializes full HTTP/1.1 response with date |
| `try_serialize_http1_status_and_meta` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Appends status line, `Server`, and `Date` lines |
| `update_server_cached_date` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Refreshes cached RFC 9110 HTTP date string |
| `wire_buf_avail` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Returns remaining writable bytes in output sink |
| `wire_buf_pipeline_can_continue` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Checks if pipelined output sink keeps accepting |
| `wire_buf_rollback` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Truncates output sink back to saved length |
| `wire_buf_try_append` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Appends bytes to output sink without truncation |
| `count_active_conn_spill_slabs` | `server/h2_mux_frames_internal.goose` | `wing_server_internal` | Counts spill slabs leased by one H2 session |
| `flush_pending_ingress_windows` | `server/h2_mux_frames_internal.goose` | `wing_server_internal` | Emits queued HTTP/2 `WINDOW_UPDATE` frames |
| `process_ingress_continuation` | `server/h2_mux_frames_internal.goose` | `wing_server_internal` | Decodes inbound HTTP/2 `CONTINUATION` fragment |
| `process_ingress_data` | `server/h2_mux_frames_internal.goose` | `wing_server_internal` | Validates and buffers inbound HTTP/2 `DATA` frame |
| `process_ingress_headers` | `server/h2_mux_frames_internal.goose` | `wing_server_internal` | Decodes inbound HTTP/2 `HEADERS` frame |
| `process_ingress_settings` | `server/h2_mux_frames_internal.goose` | `wing_server_internal` | Applies inbound HTTP/2 `SETTINGS` parameters |
| `process_ingress_window_update` | `server/h2_mux_frames_internal.goose` | `wing_server_internal` | Applies inbound HTTP/2 `WINDOW_UPDATE` delta |
| `rst_and_terminate_stream` | `server/h2_mux_frames_internal.goose` | `wing_server_internal` | Emits `RST_STREAM` and releases stream state |
| `complete_pending_h2_stream_response` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Completes suspended H2 stream after wake |
| `emit_h2_stream_response` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Writes H2 response headers, data, and trailers |
| `execute_h2_stream_async` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Runs server pipeline for an H2 stream request |
| `flush_h2_stream_tails` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Flushes remaining queued H2 response data frames |
| `h2_stream_conflicts_with_sni` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Checks if `:authority` mismatches TLS SNI host |
| `h2c_csv_has_token` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Checks comma-separated token list for h2c value |
| `handle_h2_server_ingress` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Ingests H2 frames and runs ready streams |
| `ingest_h2_server_frames` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Parses and dispatches buffered H2 wire frames |
| `next_ready_h2_stream` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Finds next H2 stream ready for execution |
| `strip_authority_port_and_dot` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Removes optional port and trailing dot from host |
| `try_upgrade_h1_to_h2c` | `server/h2_mux_streams_internal.goose` | `wing_server_internal` | Attempts RFC 9113 HTTP/1.1 to h2c upgrade |
| `append_h2_inline_body` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Appends bytes into inline H2 stream body buffer |
| `apply_decoded_pseudo_to_stream` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Copies decoded pseudo-headers into H2 stream |
| `cleanup_h2_server_session` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Releases all streams and slabs for H2 session |
| `detach_h2_stream_at` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Removes an H2 stream slot from active session |
| `emit_goaway` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes an HTTP/2 `GOAWAY` frame |
| `emit_ping_ack` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes an HTTP/2 `PING` ACK frame |
| `emit_response_data` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes HTTP/2 `DATA` frames respecting window |
| `emit_rst_stream` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes an HTTP/2 `RST_STREAM` frame |
| `emit_server_settings` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes server initial HTTP/2 `SETTINGS` frame |
| `emit_settings_ack` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes an empty HTTP/2 `SETTINGS` ACK frame |
| `emit_window_update` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes an HTTP/2 `WINDOW_UPDATE` frame |
| `ensure_h2_stream_ext` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Lazily allocates `H2ServerStreamExtra` slot |
| `find_active_h2_stream_by_id` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Finds active H2 stream index by stream ID |
| `find_or_alloc_stream` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Looks up or allocates stream slot for ID |
| `flush_server_control_frames` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Drains queued H2 session control frames |
| `h2_stream_pool_idx` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Returns pool slot index for local stream index |
| `initiate_graceful_shutdown` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Sends graceful `GOAWAY` for H2 session shutdown |
| `lease_spill_slab_with_data` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Leases spill slab and copies initial bytes |
| `maybe_release_h2_stream_ext_if_empty` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Frees stream extra slot when no fields remain |
| `new_h2_server_session` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Creates and initializes a new `H2ServerSession` |
| `reset_h2_server_session_inplace` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Resets an `H2ServerSession` in place for reuse |
| `spill_h2_inline_body` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Moves inline H2 stream body bytes into slab pool |
| `terminate_server_stream` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Releases stream extra state, slabs, and slot |
| `trim_h2_srv_stream_pools` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Trims unused trailing H2 stream pool storage |
| `try_emit_response_headers` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes HTTP/2 response `HEADERS` block |
| `try_emit_response_trailers` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Encodes HTTP/2 trailing `HEADERS` block |
| `validate_decoded_map_bounds` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Checks decoded header map stays within limits |
| `wire_out_has_space` | `server/h2_mux_types_internal.goose` | `wing_server_internal` | Checks if output sink fits required frame bytes |
| `advance_high_water_mark` | `server/internal.goose` | `wing_server_internal` | Advances high-water mark to include slot index |
| `attach_cache_lru_tail` | `server/internal.goose` | `wing_server_internal` | Appends route cache entry index to LRU tail |
| `build_elapsed_wheel_mask` | `server/internal.goose` | `wing_server_internal` | Builds 256-bit mask of elapsed timer buckets |
| `classify_cache_age` | `server/internal.goose` | `wing_server_internal` | Classifies cache entry age as fresh/stale/miss |
| `collect_wheel_bucket_expired` | `server/internal.goose` | `wing_server_internal` | Collects expired connection slots from bucket |
| `detach_cache_lru` | `server/internal.goose` | `wing_server_internal` | Unlinks route cache entry from LRU list |
| `feed_fixed_length_http_stream` | `server/internal.goose` | `wing_server_internal` | Feeds fixed-length HTTP body bytes to consumer |
| `has_non_empty_header_value` | `server/internal.goose` | `wing_server_internal` | Checks header map for non-empty field value |
| `is_active_slot` | `server/internal.goose` | `wing_server_internal` | Checks if an `SoAConnTable` slot is active |
| `is_valid_slot` | `server/internal.goose` | `wing_server_internal` | Checks if slot index is within table bounds |
| `is_valid_sni_hostname` | `server/internal.goose` | `wing_server_internal` | Validates normalized SNI lookup hostname |
| `is_valid_sni_pattern` | `server/internal.goose` | `wing_server_internal` | Validates exact or wildcard SNI cert pattern |
| `populate_cache_entry` | `server/internal.goose` | `wing_server_internal` | Copies rendered response fields into cache entry |
| `push_inactive_soa_slot` | `server/internal.goose` | `wing_server_internal` | Appends one inactive slot across SoA columns |
| `reset_soa_slot_fields` | `server/internal.goose` | `wing_server_internal` | Initializes fd and tick fields on an SoA slot |
| `route_entry_matches` | `server/internal.goose` | `wing_server_internal` | Matches cache entry against handler ID and URL |
| `soa_free_find_lowest` | `server/internal.goose` | `wing_server_internal` | Finds lowest free slot index below limit |
| `soa_table_columns_aligned` | `server/internal.goose` | `wing_server_internal` | Checks all `SoAConnTable` columns share length |
| `soa_wheel_relink` | `server/internal.goose` | `wing_server_internal` | Moves active SoA slot to a new wheel bucket |
| `step_chunked_http_stream_frame` | `server/internal.goose` | `wing_server_internal` | Advances chunked request-body stream consumer |
| `sync_active_cache_entry` | `server/internal.goose` | `wing_server_internal` | Updates active cache index metadata from entry |
| `touch_cache_lru` | `server/internal.goose` | `wing_server_internal` | Moves cache entry index to LRU tail on hit |
| `trim_soa_high_water_mark` | `server/internal.goose` | `wing_server_internal` | Lowers SoA table high-water mark past free tail |
| `write_cork_chunked_response_stream` | `server/internal.goose` | `wing_server_internal` | Writes chunked HTTP/1.1 headers via `ServerCork` |
| `allows_fast_l0_static` | `server/pipeline.goose` | `wing_server` | Checks if stage permits fast L0 static GET path |
| `allows_fast_server_req` | `server/pipeline.goose` | `wing_server` | Checks if stage permits fast request path |
| `begin_server_body_stream` | `server/pipeline.goose` | `wing_server` | Initializes incremental body-stream state |
| `client_accepts_encoding` | `server/pipeline.goose` | `wing_server` | Checks `Accept-Encoding` list for token match |
| `execute_server_pipeline_async` | `server/pipeline.goose` | `wing_server` | Runs pipeline with async suspension support |
| `feed_server_body_chunk_with_stage` | `server/pipeline.goose` | `wing_server` | Feeds one body chunk into stage hook |
| `has_expect_100_continue` | `server/pipeline.goose` | `wing_server` | Checks request for `Expect: 100-continue` |
| `init_server_pipeline_config_inplace` | `server/pipeline.goose` | `wing_server` | Initializes `ServerPipelineConfig` in place |
| `new_server_pipeline_config` | `server/pipeline.goose` | `wing_server` | Creates `ServerPipelineConfig` with base quota |
| `on_server_custom_slot` | `server/pipeline.goose` | `wing_server` | Default no-op hook for custom stage bindings |
| `on_server_fast_request` | `server/pipeline.goose` | `wing_server` | Fast-path stage callback for simple requests |
| `validate_pipeline_expect_header` | `server/pipeline.goose` | `wing_server` | Rejects unsupported `Expect` header tokens |
| `build_route_cache_key` | `server/pipeline_egress_internal.goose` | `wing_server_internal` | Formats route cache lookup key for request |
| `decompress_buffered_server_stream` | `server/pipeline_egress_internal.goose` | `wing_server_internal` | Decompresses buffered request body stream |
| `dispatch_egress_pipeline` | `server/pipeline_egress_internal.goose` | `wing_server_internal` | Runs egress compression, ETag, and headers |
| `extract_sha256_content_digest` | `server/pipeline_egress_internal.goose` | `wing_server_internal` | Extracts SHA-256 bytes from `Content-Digest` |
| `feed_server_body_chunk` | `server/pipeline_egress_internal.goose` | `wing_server_internal` | Appends and inspects one request body chunk |
| `has_route_cache_blocking_request_headers` | `server/pipeline_egress_internal.goose` | `wing_server_internal` | Checks headers that prevent route cache use |
| `stage_server_cache_lookup` | `server/pipeline_egress_internal.goose` | `wing_server_internal` | Looks up cached response for pipeline request |
| `stage_server_cache_store` | `server/pipeline_egress_internal.goose` | `wing_server_internal` | Stores eligible response in route cache |
| `canonicalize_pipeline_ingress_url` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Canonicalizes request URL for pipeline stages |
| `extract_forwarded_element_ip` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Extracts `for=` IP from one `Forwarded` item |
| `has_custom_forwarding_header` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Checks request for non-standard proxy headers |
| `is_ip_in_cidr_list` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Matches IP slice against configured CIDR list |
| `is_trusted_proxy_peer` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Checks if peer IP belongs to trusted proxies |
| `normalize_forwarded_ip` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Unquotes and normalizes forwarded IP address |
| `resolve_auth_wall_ns` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Resolves wall clock in ns for auth checks |
| `resolve_auth_wall_sec` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Resolves wall clock in seconds for auth checks |
| `stage_server_auth_cookie` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Runs encrypted session-cookie auth stage |
| `stage_server_auth_jwt` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Runs Bearer JWT verification auth stage |
| `stage_server_cors` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Runs CORS preflight and header stage |
| `stage_server_csrf` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Runs CSRF origin and token validation stage |
| `stage_server_edge_filter` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Runs L7 `EdgeFilter` rules on request |
| `stage_server_expect_100` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Handles `Expect: 100-continue` ingress check |
| `stage_server_ratelimit_ip` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Applies per-IP GCRA rate limit stage |
| `stage_server_ratelimit_route` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Applies per-route GCRA rate limit stage |
| `stage_server_ratelimit_subject` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Applies per-subject GCRA rate limit stage |
| `stage_server_route_match` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Matches request against router in pipeline |
| `stage_server_slowloris` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Checks connection Slowloris read deadline |
| `truncate_bytes` | `server/pipeline_ingress_internal.goose` | `wing_server_internal` | Caps byte slice length to given maximum |
| `apply_route_payload` | `server/pipeline_internal.goose` | `wing_server_internal` | Copies static route payload into `Response` |
| `complete_pipeline_egress_and_hooks` | `server/pipeline_internal.goose` | `wing_server_internal` | Runs egress stages and `AfterResponse` hooks |
| `dispatch_ingress_pipeline` | `server/pipeline_internal.goose` | `wing_server_internal` | Runs ordered ingress stages for one request |
| `finalize_post_auth_and_egress` | `server/pipeline_internal.goose` | `wing_server_internal` | Runs route handler, post-auth, and egress |
| `handle_head_method_suppression` | `server/pipeline_internal.goose` | `wing_server_internal` | Clears body while keeping metadata for `HEAD` |
| `maybe_store_server_route_cache` | `server/pipeline_internal.goose` | `wing_server_internal` | Caches response when route cache rules permit |
| `notify_pipeline_timer_end` | `server/pipeline_internal.goose` | `wing_server_internal` | Marks request end on `ConnectionTimer` |
| `resolve_pipeline_route_match` | `server/pipeline_internal.goose` | `wing_server_internal` | Runs route match and populates stage context |
| `resolve_route_effective_pso` | `server/pipeline_internal.goose` | `wing_server_internal` | Combines route PSO mask with capability mask |
| `acquire_extensions` | `server/pool.goose` | `wing_server_internal` | Acquires pooled `RequestExtensions` slot index |
| `acquire_spill_slab` | `server/pool.goose` | `wing_server_internal` | Acquires pooled `SpillSlab` index or `-1` |
| `alloc_connection_slot` | `server/pool.goose` | `wing_server_internal` | Allocates slot in `ReactorConnectionPool` |
| `check_connection_tick` | `server/pool.goose` | `wing_server_internal` | Checks if `ConnectionTimer` deadline expired |
| `complete_inline_future` | `server/pool.goose` | `wing_server_internal` | Marks an `InlineHandlerFuture` as completed |
| `current_pool_thread_tag` | `server/pool.goose` | `wing_server_internal` | Returns owner tag for current worker thread |
| `free_connection_slot` | `server/pool.goose` | `wing_server_internal` | Returns slot to `ReactorConnectionPool` |
| `new_connection_timer` | `server/pool.goose` | `wing_server_internal` | Creates a `ConnectionTimer` with deadline |
| `new_inline_handler_future` | `server/pool.goose` | `wing_server_internal` | Creates an `InlineHandlerFuture` with tag |
| `notify_request_end` | `server/pool.goose` | `wing_server_internal` | Decrements active request count on timer |
| `notify_request_start` | `server/pool.goose` | `wing_server_internal` | Increments active request count on timer |
| `release_extensions` | `server/pool.goose` | `wing_server_internal` | Releases pooled `RequestExtensions` slot |
| `release_spill_slab` | `server/pool.goose` | `wing_server_internal` | Returns one `SpillSlab` slot to pool |
| `release_spill_slab_chain` | `server/pool.goose` | `wing_server_internal` | Releases linked chain of `SpillSlab` slots |
| `reset_connection_pool_inplace` | `server/pool.goose` | `wing_server_internal` | Resets `ReactorConnectionPool` slots in place |
| `spill_slab_append_avail` | `server/pool.goose` | `wing_server_internal` | Copies available bytes into `SpillSlab` buffer |
| `spill_slab_clear_data` | `server/pool.goose` | `wing_server_internal` | Clears length of a `SpillSlab` payload buffer |
| `spill_slab_compact_data` | `server/pool.goose` | `wing_server_internal` | Removes consumed prefix bytes from `SpillSlab` |
| `spill_slab_data` | `server/pool.goose` | `wing_server_internal` | Returns read-only payload slice of `SpillSlab` |
| `spill_slab_next` | `server/pool.goose` | `wing_server_internal` | Returns next linked slab index for `SpillSlab` |
| `spill_slab_set_next` | `server/pool.goose` | `wing_server_internal` | Sets next linked slab index on `SpillSlab` |
| `spill_slab_try_set_data` | `server/pool.goose` | `wing_server_internal` | Replaces `SpillSlab` bytes if capacity fits |
| `lit_prof_enter` | `server/prof_hooks.goose` | `wing_server_prof` | Weak-linked C hook entering profiler span |
| `lit_prof_leave` | `server/prof_hooks.goose` | `wing_server_prof` | Weak-linked C hook leaving profiler span |
| `lit_rdtsc` | `server/prof_hooks.goose` | `wing_server_prof` | Weak-linked C hook reading CPU cycle counter |
| `alloc_worker_h2_session` | `server/reactor.goose` | `wing_server` | Allocates lazy worker HTTP/2 session slot |
| `ensure_worker_h2_session` | `server/reactor.goose` | `wing_server` | Makes sure H2 session exists for reactor slot |
| `free_worker_h2_session` | `server/reactor.goose` | `wing_server` | Frees worker HTTP/2 session slot and state |
| `handle_h3_quic_datagram_peer` | `server/reactor.goose` | `wing_server` | Handles one HTTP/3 QUIC datagram with peer IP |
| `release_worker_h2_session` | `server/reactor.goose` | `wing_server` | Detaches and frees H2 session from slot |
| `slot_transport` | `server/reactor.goose` | `wing_server` | Builds `net::Transport` view for SoA slot |
| `encode_quic_version_negotiation` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Writes QUIC Version Negotiation reply packet |
| `h3_cleanup_edge_state` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Closes and frees `H3EdgeServerState` resources |
| `h3_cleanup_small_state` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Closes and frees `H3EdgeSmallState` resources |
| `h3_flush_quic_udp_tx` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Flushes pending QUIC packets over UDP socket |
| `h3_read_pem_file_into` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Reads PEM cert or key file into byte buffer |
| `h3_step_quic_events` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Drives QUIC endpoint events for edge server |
| `h3_step_small_quic_events` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Drives QUIC events for small edge server |
| `reactor_step_rio_completions` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Drains Windows RIO CQ entries for reactor |
| `reactor_step_uring_completions` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Drains Linux `io_uring` CQEs for reactor |
| `serve_h3_af_xdp` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Runs HTTP/3 L2 loop over Linux AF_XDP socket |
| `serve_h3_dpdk` | `server/reactor_accel_internal.goose` | `wing_server_internal` | Runs HTTP/3 L2 loop over DPDK backend |
| `drain_async_http_continuations` | `server/reactor_async_internal.goose` | `wing_server_internal` | Drains runnable async HTTP connection work |
| `drain_async_ws_continuations` | `server/reactor_async_internal.goose` | `wing_server_internal` | Drains runnable async WebSocket work |
| `emit_app_pump` | `server/reactor_async_internal.goose` | `wing_server_internal` | Invokes application pump callback on host |
| `handle_async_reactor_event` | `server/reactor_async_internal.goose` | `wing_server_internal` | Dispatches one `NetHost` event to reactor |
| `has_complete_ws_frame` | `server/reactor_async_internal.goose` | `wing_server_internal` | Checks if buffer holds a full WebSocket frame |
| `calc_async_tx_stall_wait_ms` | `server/reactor_async_internal.goose` | `wing_server_internal` | Bounds poll timeout by earliest TX-stall deadline |
| `sweep_async_reactor_timeouts` | `server/reactor_async_internal.goose` | `wing_server_internal` | Closes timed-out async HTTP connections |
| `alloc_reactor_tls_hs_slot` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Allocates slot for in-progress TLS handshake |
| `arm_slot_phase_deadline` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Sets phase timeout tick for an SoA slot |
| `clear_slot_phase_deadline` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Clears active phase timeout tick on slot |
| `detach_reactor_tls_hs_slot` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Detaches TLS handshake slot from connection |
| `ensure_reactor_chunk_cap` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Grows ingress chunk buffer to needed capacity |
| `ensure_reactor_ingress_buf` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Initializes worker reactor ingress buffer |
| `ensure_wk_tls_bufs` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Allocates worker TLS staging and RX buffers |
| `ensure_wk_tls_hs_stage_buf` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Allocates worker TLS handshake staging buffer |
| `ensure_wk_tls_rx_buf` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Allocates worker TLS plaintext receive buffer |
| `free_reactor_conn_slot` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Returns reactor connection slot to free list |
| `next_non_zero_gen_u16` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Increments `u16` generation skipping zero |
| `next_non_zero_seq_u32` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Increments `u32` sequence skipping zero |
| `pooled_buf_append` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Appends bytes to span inside pooled buffer |
| `pooled_buf_consume` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Consumes prefix bytes from pooled buffer span |
| `pooled_buf_free` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Frees span back to pooled byte buffer |
| `pooled_buf_slice` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Returns slice view of pooled buffer span |
| `reactor_accept_plain_fd` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Registers accepted plaintext fd in reactor |
| `reactor_alloc_active_tls_ep` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Stores active `TlsEndpoint` in worker pool |
| `reactor_alloc_or_evict_slot` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Allocates SoA slot or evicts oldest idle one |
| `reactor_alloc_ws_slot` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Allocates WebSocket session slot for worker |
| `reactor_append_slot_tls_ct` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Appends TLS ciphertext bytes for a slot |
| `reactor_cleanup_all` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Closes and frees all active reactor slots |
| `reactor_cleanup_slot` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Releases socket, TLS, H2, and buffers for slot |
| `reactor_consume_slot_tls_ct` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Consumes decrypted TLS ciphertext prefix |
| `reactor_disarm_kq_write` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Disarms `kqueue` write filter for socket fd |
| `reactor_drain_listener` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Accepts queued connections from listener fd |
| `reactor_free_slot_leftover` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Frees leftover HTTP bytes pooled for slot |
| `reactor_free_slot_tls_ct` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Frees pooled TLS ciphertext span for slot |
| `reactor_init_slot_record` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Initializes metadata fields of new SoA slot |
| `reactor_poll_sweep` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Sweeps expired reactor slots on poll tick |
| `reactor_prepare_loop` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Prepares worker state and listener for loop |
| `reactor_resolve_slot_peer_ip` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Resolves peer IP string for reactor slot |
| `reactor_step_drain_gate` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Advances graceful drain state after loop step |
| `reactor_sync_leftover_telemetry` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Copies leftover pool counters onto `HttpServer` |
| `release_reactor_tls_hs_slot` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Releases TLS handshake slot back to pool |
| `resolve_reactor_header_sec` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Computes header timeout in whole seconds |
| `resolve_reactor_idle_sec` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Computes idle timeout in whole seconds |
| `resolve_reactor_slot_cap` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Resolves effective worker connection slot cap |
| `resolve_slot_phase_timeout_sec` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Resolves timeout seconds for slot phase |
| `is_partial_proxy_preface` | `server/reactor_io_internal.goose` | `wing_server_internal` | Checks partial PROXY protocol header prefix |
| `is_slot_closing_after_tx` | `server/reactor_plaintext.goose` | `wing_server_internal` | Checks if slot closes once TX queue drains |
| `reactor_accept_single_tls_fd` | `server/reactor_events.goose` | `wing_server_internal` | Accepts one TLS fd and starts handshake slot |
| `reactor_close_and_inc` | `server/reactor_io_internal.goose` | `wing_server_internal` | Closes slot fd and increments closed counter |
| `reactor_dispatch_events` | `server/reactor_events.goose` | `wing_server_internal` | Dispatches ready poller events to handlers |
| `reactor_drain_pending_ws_slots` | `server/reactor_dispatch.goose` | `wing_server_internal` | Flushes queued outbound WebSocket frames |
| `reactor_flush_slot_tx` | `server/reactor_io_internal.goose` | `wing_server_internal` | Flushes pending TX buffer bytes for slot |
| `reactor_handle_completed_rx` | `server/reactor_events.goose` | `wing_server_internal` | Processes completed async RX buffer for slot |
| `reactor_handle_ingress` | `server/reactor_tls.goose` | `wing_server_internal` | Reads ingress bytes and routes to H1/H2/WS |
| `reactor_init_accepted_tls_slot_state` | `server/reactor_events.goose` | `wing_server_internal` | Initializes TLS state fields on accepted slot |
| `reactor_load_leftover` | `server/reactor_io_internal.goose` | `wing_server_internal` | Loads pooled leftover HTTP bytes into chunk |
| `reactor_process_slot_plaintext` | `server/reactor_plaintext.goose` | `wing_server_internal` | Runs H1, H2, or WS logic on plaintext bytes |
| `reactor_request_slot_close` | `server/reactor_io_internal.goose` | `wing_server_internal` | Marks slot to close after pending TX flushes |
| `reactor_send_slot_wire` | `server/reactor_io_internal.goose` | `wing_server_internal` | Sends wire bytes over socket or kTLS sender |
| `fail` | `server/reply.goose` | `wing_server` | Constructs a failed `Reply<T>` from `DomainError` |
| `write_out_reply` | `server/reply.goose` | `wing_server` | Writes `Reply<EmptyBody>` plus JSON output value |
| `write_reply` | `server/reply.goose` | `wing_server` | Writes `Reply<T>` status, headers, and body |
| `canonicalize_route_path` | `server/router.goose` | `wing_server` | Normalizes slashes and dot segments in path |
| `init_radix_router_inplace` | `server/router.goose` | `wing_server` | Initializes `RadixRouter` trees in place |
| `insert_route` | `server/router.goose` | `wing_server` | Inserts route pattern and masks into `RadixTree` |
| `is_match_found` | `server/router.goose` | `wing_server` | Checks if `RouteMatchResult` is `Found` |
| `match_path` | `server/router.goose` | `wing_server` | Matches raw path against one `RadixTree` |
| `match_path_resolved` | `server/router.goose` | `wing_server` | Matches canonicalized path against `RadixTree` |
| `match_route_canonical` | `server/router.goose` | `wing_server` | Matches canonical path across router methods |
| `remap_canon_param_spans` | `server/router.goose` | `wing_server` | Maps canonical param spans back to raw path |
| `extract_valid_route_path_component` | `server/router_internal.goose` | `wing_server_internal` | Extracts and checks path component of target |
| `find_param_delimiter` | `server/router_internal.goose` | `wing_server_internal` | Finds next `:param`, `{param}`, or `*` marker |
| `has_valid_route_braces` | `server/router_internal.goose` | `wing_server_internal` | Checks balanced `{` and `}` in route pattern |
| `insert_route_dynamic_step` | `server/router_internal.goose` | `wing_server_internal` | Inserts one param or wildcard trie node |
| `is_dot_dot_segment` | `server/router_internal.goose` | `wing_server_internal` | Checks if path segment equals `..` |
| `pop_route_backtrack` | `server/router_internal.goose` | `wing_server_internal` | Pops saved backtrack frame during route match |
| `pso_mask_to_srv_egress` | `server/router_internal.goose` | `wing_server_internal` | Extracts server egress mask from 64-bit PSO |
| `pso_mask_to_srv_ingress` | `server/router_internal.goose` | `wing_server_internal` | Extracts server ingress mask from 64-bit PSO |
| `resolve_effective_route_path` | `server/router_internal.goose` | `wing_server_internal` | Resolves canonical route path into output buf |
| `resolve_effective_route_path_borrow` | `server/router_internal.goose` | `wing_server_internal` | Borrows path or canonicalizes into scratch |
| `set_endpoint_handler` | `server/router_internal.goose` | `wing_server_internal` | Stores handler ID and masks on trie node |
| `split_dynamic_route_segment` | `server/router_internal.goose` | `wing_server_internal` | Splits dynamic segment around param marker |
| `srv_masks_to_pso_mask` | `server/router_internal.goose` | `wing_server_internal` | Packs ingress and egress masks into PSO mask |
| `step_route_node` | `server/router_internal.goose` | `wing_server_internal` | Advances radix trie matcher by one step |
| `strip_query_and_fragment` | `server/router_internal.goose` | `wing_server_internal` | Slices off `?query` and `#fragment` tail |
| `strip_scheme_and_authority` | `server/router_internal.goose` | `wing_server_internal` | Slices off `scheme://authority` prefix |
| `traverse_or_insert_static` | `server/router_internal.goose` | `wing_server_internal` | Follows or inserts static trie edge segment |
| `add_route_masks` | `server/router_l0_internal.goose` | `wing_server_internal` | Adds route with explicit ingress/egress masks |
| `build_allow_header` | `server/router_l0_internal.goose` | `wing_server_internal` | Builds `Allow` header list for 405 responses |
| `build_static_route_payload_frames` | `server/router_l0_internal.goose` | `wing_server_internal` | Pre-builds wire response for static GET route |
| `find_router_method_tree_index` | `server/router_l0_internal.goose` | `wing_server_internal` | Finds tree index for a method name slice |
| `find_static_payload_index` | `server/router_l0_internal.goose` | `wing_server_internal` | Finds pre-built payload index by handler ID |
| `get_static_route_payload` | `server/router_l0_internal.goose` | `wing_server_internal` | Returns pre-built static payload for handler |
| `match_custom_method_canonical` | `server/router_l0_internal.goose` | `wing_server_internal` | Matches canonical path on custom method tree |
| `match_custom_method_tree` | `server/router_l0_internal.goose` | `wing_server_internal` | Matches raw path on custom method tree |
| `match_l0` | `server/router_l0_internal.goose` | `wing_server_internal` | Matches static path in L0 register table |
| `match_tree_with_l0` | `server/router_l0_internal.goose` | `wing_server_internal` | Tries L0 static table before radix trie walk |
| `resolve_method_not_allowed_or_not_found` | `server/router_l0_internal.goose` | `wing_server_internal` | Returns 405 with `Allow` or 404 result |
| `alloc_temp_h2_session` | `server/server.goose` | `wing_server` | Allocates temporary H2 session for wire call |
| `find_ws_route` | `server/server.goose` | `wing_server` | Finds registered WebSocket route index by path |
| `handle_connection_page_ring_scratch_h2` | `server/server.goose` | `wing_server` | Handles H2 connection over page-ring scratch |
| `handle_connection_pipe` | `server/server.goose` | `wing_server` | Handles connection over `core` pipe streams |
| `handle_connection_wire_pipelined_stream` | `server/server.goose` | `wing_server` | Runs pipelined HTTP/1 wire turn loop |
| `handle_connection_wire_pipelined_stream_append` | `server/server.goose` | `wing_server` | Appends pipelined HTTP/1 wire responses without clearing output |
| `handle_wire_pipelined_stream_inner` | `server/server.goose` | `wing_server` | Executes inner pipelined stream turn loop |
| `handle_wire_pipelined_stream_reused` | `server/server.goose` | `wing_server` | Runs pipelined loop reusing request storage |
| `has_ready_http1_request` | `server/server.goose` | `wing_server` | Checks buffer for complete HTTP/1.1 request |
| `is_chunked_body_ready` | `server/server.goose` | `wing_server` | Checks if chunked body reached zero chunk |
| `is_http1_request_ready` | `server/server.goose` | `wing_server` | Checks if full HTTP/1.1 body arrived in buffer |
| `is_trusted_proxy_protocol_peer` | `server/server.goose` | `wing_server` | Checks if peer may send PROXY protocol header |
| `reset_server_request_fast` | `server/server.goose` | `wing_server` | Clears request fields on hot turn reuse path |
| `response_wire_has_connection_close` | `server/server.goose` | `wing_server` | Checks wire response for `Connection: close` |
| `tls_flush_cork` | `server/server.goose` | `wing_server` | Flushes cork buffer over active TLS slot |
| `tls_recv_pipe` | `server/server.goose` | `wing_server` | Receives decrypted TLS bytes into pipe buffer |
| `try_append_recv_chunk` | `server/server.goose` | `wing_server` | Appends received bytes into input buffer |
| `can_try_fast_l0_static` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Checks if fast L0 static GET path is eligible |
| `drain_fast_l0_static_stream` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Serves back-to-back L0 static GET requests |
| `drain_fast_server_req_stream` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Serves fast pipelined requests with stage |
| `drain_pipelined_stream_turns` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Drains pipelined HTTP/1.1 turns from stream |
| `finish_single_pipeline_turn` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Finalizes response write for one pipeline turn |
| `is_noop_server_stage` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Checks if stage type is `wire::NoOpStage` |
| `try_fast_server_req_enabled` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Checks if fast server request path is active |
| `try_prepare_single_pipeline_turn` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Prepares request for one pipelined turn |
| `apply_shutdown_connection_close` | `server/server_h1_internal.goose` | `wing_server_internal` | Adds `Connection: close` during shutdown |
| `authorize_ws_upgrade_stage` | `server/server_h1_internal.goose` | `wing_server_internal` | Runs stage authorization for WS upgrade |
| `check_and_apply_connection_close` | `server/server_h1_internal.goose` | `wing_server_internal` | Propagates `Connection: close` to response |
| `classify_h1_pipe_parse_failure` | `server/server_h1_internal.goose` | `wing_server_internal` | Maps H1 parse error to wire error reply |
| `dispatch_parsed_pipe_step` | `server/server_h1_internal.goose` | `wing_server_internal` | Dispatches one parsed pipelined H1 request |
| `dispatch_pipelined_request` | `server/server_h1_internal.goose` | `wing_server_internal` | Routes and executes one pipelined H1 request |
| `emit_h1_parse_status_error` | `server/server_h1_internal.goose` | `wing_server_internal` | Writes 400, 413, or 431 for H1 parse status |
| `execute_single_h1_wire_turn` | `server/server_h1_internal.goose` | `wing_server_internal` | Runs one full HTTP/1.1 wire turn with stage |
| `finish_single_h1_wire_turn` | `server/server_h1_internal.goose` | `wing_server_internal` | Serializes response ending one H1 wire turn |
| `inspect_h1_expect_100_prebody` | `server/server_h1_internal.goose` | `wing_server_internal` | Checks pre-body `Expect: 100-continue` rules |
| `is_http1_ingress_ready_or_over_limit` | `server/server_h1_internal.goose` | `wing_server_internal` | Checks request readiness or header overflow |
| `is_possible_http_method_prefix` | `server/server_h1_internal.goose` | `wing_server_internal` | Checks if bytes start a valid HTTP method |
| `materialize_ws_session` | `server/server_h1_internal.goose` | `wing_server_internal` | Builds `WebSocketSession` from upgrade handoff |
| `nanos_to_http_date_sec` | `server/server_h1_internal.goose` | `wing_server_internal` | Converts nanoseconds to epoch seconds |
| `refresh_http_server_date` | `server/server_h1_internal.goose` | `wing_server_internal` | Updates cached HTTP date string on server |
| `reset_server_response_fast` | `server/server_h1_internal.goose` | `wing_server_internal` | Clears response fields on hot turn reuse |
| `resolve_accept_conn_limit` | `server/server_h1_internal.goose` | `wing_server_internal` | Resolves max accepted connection count |
| `resolve_server_header_policy` | `server/server_h1_internal.goose` | `wing_server_internal` | Resolves effective `ServerHeaderPolicy` |
| `resolve_server_recv_timeout_ms` | `server/server_h1_internal.goose` | `wing_server_internal` | Resolves socket receive timeout in ms |
| `serialize_overflow_error_if_empty` | `server/server_h1_internal.goose` | `wing_server_internal` | Writes 431/413 reply if output is empty |
| `strip_pipelined_crlf` | `server/server_h1_internal.goose` | `wing_server_internal` | Skips leading CRLF bytes between H1 turns |
| `strip_required_proxy_preface` | `server/server_h1_internal.goose` | `wing_server_internal` | Parses and strips required PROXY header |
| `try_emit_100_continue_prefix` | `server/server_h1_internal.goose` | `wing_server_internal` | Writes `100 Continue` prefix if requested |
| `try_handle_pipelined_websocket_with_stage` | `server/server_h1_internal.goose` | `wing_server_internal` | Detects and upgrades pipelined WS request |
| `try_prepare_fixed_turn_req` | `server/server_h1_internal.goose` | `wing_server_internal` | Prepares fixed-header request for turn |
| `try_prepare_single_h1_wire_turn` | `server/server_h1_internal.goose` | `wing_server_internal` | Parses and validates one H1 wire request turn |
| `try_reject_disallowed_trace` | `server/server_h1_internal.goose` | `wing_server_internal` | Rejects `TRACE` with 405 when disallowed |
| `try_reject_invalid_ws_upgrade` | `server/server_h1_internal.goose` | `wing_server_internal` | Rejects malformed WS upgrade request |
| `try_reject_sni_host_mismatch` | `server/server_h1_internal.goose` | `wing_server_internal` | Rejects `Host` mismatching TLS SNI with 421 |
| `apply_ws_behavior_limits` | `server/server_transport_internal.goose` | `wing_server_internal` | Copies WS route limits onto active session |
| `build_sni_server_handshake_config` | `server/server_transport_internal.goose` | `wing_server_internal` | Builds TLS handshake config with SNI certs |
| `configure_accepted_tcp_conn` | `server/server_transport_internal.goose` | `wing_server_internal` | Sets socket options on accepted TCP fd |
| `consume_tls_socket_proxy_protocol` | `server/server_transport_internal.goose` | `wing_server_internal` | Consumes PROXY protocol preface on TLS fd |
| `drive_listener_proxy_preface` | `server/server_transport_internal.goose` | `wing_server_internal` | Drives PROXY preface read on accepted fd |
| `flush_http1_cork_buf` | `server/server_transport_internal.goose` | `wing_server_internal` | Flushes HTTP/1.1 output buffer to socket fd |
| `handle_h2_pipe_ingress` | `server/server_transport_internal.goose` | `wing_server_internal` | Runs H2 server ingress over pipe buffers |
| `handle_page_ring_h2_preface` | `server/server_transport_internal.goose` | `wing_server_internal` | Handles H2 preface over page-ring buffer |
| `init_listener_peer_and_proxy` | `server/server_transport_internal.goose` | `wing_server_internal` | Initializes peer IP and PROXY state on accept |
| `is_invalid_connection_preface` | `server/server_transport_internal.goose` | `wing_server_internal` | Detects invalid HTTP/1.1 or HTTP/2 preface |
| `is_listener_conn_deadline_exceeded` | `server/server_transport_internal.goose` | `wing_server_internal` | Checks idle or read deadline on listener fd |
| `is_valid_alpn_wire` | `server/server_transport_internal.goose` | `wing_server_internal` | Checks length-prefixed ALPN wire encoding |
| `negotiate_ws_route_compression` | `server/server_transport_internal.goose` | `wing_server_internal` | Negotiates permessage-deflate for WS route |
| `poll_http_connection_ingress_buf` | `server/server_transport_internal.goose` | `wing_server_internal` | Reads socket bytes into connection buffer |
| `populate_server_tls_backend_config` | `server/server_transport_internal.goose` | `wing_server_internal` | Copies server TLS settings to backend config |
| `prepare_h2_server_preface` | `server/server_transport_internal.goose` | `wing_server_internal` | Emits initial HTTP/2 server `SETTINGS` bytes |
| `process_ready_http1_connection_buf` | `server/server_transport_internal.goose` | `wing_server_internal` | Processes ready H1 request from input buffer |
| `serialize_and_init_ws_upgrade` | `server/server_transport_internal.goose` | `wing_server_internal` | Serializes 101 reply and builds WS session |
| `serve_page_ring_loop` | `server/server_transport_internal.goose` | `wing_server_internal` | Runs page-ring connection read/write loop |
| `serve_pipe_loop` | `server/server_transport_internal.goose` | `wing_server_internal` | Runs pipe-buffered connection loop |
| `server_accept_tls_handshake_with_sni` | `server/server_transport_internal.goose` | `wing_server_internal` | Runs TLS accept handshake resolving SNI cert |
| `step_tls_loop_conn_sess` | `server/server_transport_internal.goose` | `wing_server_internal` | Advances TLS session step in accept loop |
| `try_prebody_100_continue_buf` | `server/server_transport_internal.goose` | `wing_server_internal` | Sends `100 Continue` before body read |
| `verify_mmap_transfer_complete` | `server/server_transport_internal.goose` | `wing_server_internal` | Checks full mmap static file write finished |
| `lookup_sni_ocsp_handle` | `server/sni.goose` | `wing_server` | Returns OCSP staple handle for SNI hostname |
| `resolve_sni_mtls_policy` | `server/sni.goose` | `wing_server` | Resolves per-host mTLS policy override |
| `resolve_sni_registry` | `server/sni.goose` | `wing_server` | Returns matching SNI cert slot from registry |
| `sni_registry_count` | `server/sni.goose` | `wing_server` | Returns count of registered SNI cert slots |
| `sni_registry_has_mtls_override` | `server/sni.goose` | `wing_server` | Checks if any SNI slot overrides mTLS policy |
| `soa_table_ensure_slot` | `server/soa_timer.goose` | `wing_server` | Grows lazy SoA columns to include slot index |
| `soa_table_get_peer_ip` | `server/soa_timer.goose` | `wing_server` | Reads peer IP slice stored for SoA slot |
| `soa_table_get_tls_sni` | `server/soa_timer.goose` | `wing_server` | Reads TLS SNI hostname slice for SoA slot |
| `soa_table_set_peer_ip` | `server/soa_timer.goose` | `wing_server` | Writes peer IP bytes for SoA slot |
| `soa_table_set_tls_sni` | `server/soa_timer.goose` | `wing_server` | Writes TLS SNI hostname for SoA slot |
| `cork_flush_error_code` | `server/stream_internal.goose` | `wing_server_internal` | Maps cork flush return code to stream error |
| `replenish_single_window` | `server/stream_internal.goose` | `wing_server_internal` | Computes flow-control window update delta |
| `stream_begin_http1` | `server/stream_internal.goose` | `wing_server_internal` | Starts HTTP/1.1 streaming response headers |
| `stream_begin_http2` | `server/stream_internal.goose` | `wing_server_internal` | Starts HTTP/2 streaming response headers |
| `stream_begin_http3` | `server/stream_internal.goose` | `wing_server_internal` | Starts HTTP/3 streaming response headers |
| `stream_emit_h2_frame` | `server/stream_internal.goose` | `wing_server_internal` | Emits one framed HTTP/2 stream chunk |
| `stream_end_http1` | `server/stream_internal.goose` | `wing_server_internal` | Writes final zero-length HTTP/1.1 chunk |
| `stream_flush_pending_ctrl` | `server/stream_internal.goose` | `wing_server_internal` | Flushes queued control bytes for stream |
| `stream_write_http1` | `server/stream_internal.goose` | `wing_server_internal` | Writes one HTTP/1.1 streaming body chunk |
| `stream_write_http2` | `server/stream_internal.goose` | `wing_server_internal` | Writes one HTTP/2 DATA chunk under window |
| `stream_write_http3` | `server/stream_internal.goose` | `wing_server_internal` | Writes one HTTP/3 DATA chunk under credit |
| `inspect_h1_wire_header_end` | `server/h1_codec_internal.goose` | `wing_server_internal` | Scans wire prefix for `\r\n\r\n` and enforces HTTP/1.1 header limits |
| `parse_http1_request_headers_at` | `server/h1_codec_internal.goose` | `wing_server_internal` | Parses HTTP/1.1 request line and headers from a pre-scanned offset |
| `copy_items_span` | `server/reactor_conn_internal.goose` | `wing_server_internal` | Copies a byte span inside a pooled reactor buffer slice |
| `try_fast_server_req_turn` | `server/server_fast_l0_internal.goose` | `wing_server_internal` | Runs one zero-HeaderMap HTTP/1.1 fast-path request/response turn |
| `try_serialize_fast_200_hdr_block` | `server/h1_serialize_internal.goose` | `wing_server_internal` | Packs a 200 OK header block into a single 112-byte tail append |
| `async_reactor_listen_tls` | `server/async_reactor.goose` | `wing_server` | Opens a TLS listener managed by `AsyncServerReactor` |
| `reactor_dispatch_plaintext_h1` | `server/reactor_dispatch.goose` | `wing_server_internal` | Internal helper reactor_dispatch_plaintext_h1 |
| `reactor_finish_h1_dispatch` | `server/reactor_dispatch.goose` | `wing_server_internal` | Internal helper reactor_finish_h1_dispatch |
| `reactor_handle_probe_prebody_expect` | `server/reactor_dispatch.goose` | `wing_server_internal` | Internal helper reactor_handle_probe_prebody_expect |
| `reactor_handle_ws_frames` | `server/reactor_dispatch.goose` | `wing_server_internal` | Internal helper reactor_handle_ws_frames |
| `reactor_try_upgrade_h1_slot` | `server/reactor_dispatch.goose` | `wing_server_internal` | Internal helper reactor_try_upgrade_h1_slot |
| `classify_ktls_recv_turn` | `server/reactor_events.goose` | `wing_server_internal` | Classifies a single kTLS `smartnic_recv_record` outcome into `(app_bytes, any_recvd, should_close)`. |
| `reactor_step_async_tls_sni_wait` | `server/reactor_events.goose` | `wing_server_internal` | Internal helper reactor_step_async_tls_sni_wait |
| `reactor_ensure_slot_proxy_verified` | `server/reactor_io_internal.goose` | `wing_server_internal` | Verifies peer trust and strips the mandatory PROXY protocol v1/v2 header once per connection. |
| `reactor_handle_h2_ingress` | `server/reactor_io_internal.goose` | `wing_server_internal` | Internal helper reactor_handle_h2_ingress |
| `reactor_read_slot_turns` | `server/reactor_io_internal.goose` | `wing_server_internal` | Internal helper reactor_read_slot_turns |
| `reactor_save_leftover` | `server/reactor_io_internal.goose` | `wing_server_internal` | Leases exact byte length from `slice_pool<u8>` to carry unconsumed wire bytes across turns. |
| `reactor_select_slot_peer_ip` | `server/reactor_io_internal.goose` | `wing_server_internal` | Internal helper reactor_select_slot_peer_ip |
| `reactor_send_slot_raw_wire` | `server/reactor_io_internal.goose` | `wing_server_internal` | Internal helper reactor_send_slot_raw_wire |
| `reactor_slot_is_tls` | `server/reactor_io_internal.goose` | `wing_server_internal` | Internal helper reactor_slot_is_tls |
| `shift_chunk_prefix` | `server/reactor_io_internal.goose` | `wing_server_internal` | Internal helper shift_chunk_prefix |
| `reactor_feed_tls_hs_staged` | `server/reactor_plaintext.goose` | `wing_server_internal` | Internal helper reactor_feed_tls_hs_staged |
| `reactor_handle_nonblocking_tls_ingress` | `server/reactor_plaintext.goose` | `wing_server_internal` | Internal helper reactor_handle_nonblocking_tls_ingress |
| `reactor_alloc_server_tls_hs` | `server/reactor_tls.goose` | `wing_server_internal` | Internal helper reactor_alloc_server_tls_hs |
| `reactor_append_chunk_bytes` | `server/reactor_tls.goose` | `wing_server_internal` | Internal helper reactor_append_chunk_bytes |
| `reactor_drain_tls_ep_tx` | `server/reactor_tls.goose` | `wing_server_internal` | Internal helper reactor_drain_tls_ep_tx |
| `reactor_open_sni_tls_hs_slot` | `server/reactor_tls.goose` | `wing_server_internal` | Internal helper reactor_open_sni_tls_hs_slot |
| `reactor_reassemble_client_hello` | `server/reactor_tls.goose` | `wing_server_internal` | Reassembles fragmented TLS ClientHello handshake records without mutating `ct` (RFC 8446 Section 5.1). |
| `reactor_slot_tls_ct_view` | `server/reactor_tls.goose` | `wing_server_internal` | Internal helper reactor_slot_tls_ct_view |
| `reactor_step_async_tls_handshake` | `server/reactor_tls.goose` | `wing_server_internal` | Internal helper reactor_step_async_tls_handshake |
| `reactor_step_tls_proxy_preface` | `server/reactor_tls.goose` | `wing_server_internal` | Internal helper reactor_step_tls_proxy_preface |
| `reactor_unseal_completed_tls_rx` | `server/reactor_tls.goose` | `wing_server_internal` | Internal helper reactor_unseal_completed_tls_rx |

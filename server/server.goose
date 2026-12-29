// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone zero-allocation HTTP server engine, wire protocol serializer, and connection coordinator.
// Conforms to RFC 9110 (HTTP Semantics), RFC 9112 (HTTP/1.1 Framing), and RFC 9113 (HTTP/2 Preface Detection).
// ============================================================================
// Core HttpServer Engine & Wire Coordinator (server/server.goose)
// ----------------------------------------------------------------------------
//   HttpServer (routes, WS pub/sub, TLS/SNI, limits, timeouts, run state)
//     -> serve / serve_tls / handle_connection_wire / handle_connection_pipe
//     -> static mmap transfer | H1 readiness probes | proxy-protocol checks
//
// Usage:
//   var srv = server::new_http_server("127.0.0.1", 8080);
//   server::add_static_get_route(srv, "/healthz", "text/plain", "ok");
//   let lfd = server::listen_http_server(srv);
// ============================================================================
namespace wing_server;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .router;
import .pool;
import .pipeline;
import .h2_mux_types_internal;
import .h2_mux_frames_internal;
import .h2_mux_streams_internal;
import .soa_timer;
import realtime.topic_tree;
import http.compression_dict;
import http.multipart;
import http.cache.validators;
import .h1_codec;
import .cork;
import .stream_consumer;
import .sni;
import net.accel;
import net.transport;
import tls.backend;
import .server_h1_internal;
import .server_fast_l0_internal;
import .server_transport_internal;
import .h1_codec_internal;
import .pipeline_internal;
import .router_internal;
import .reactor;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace wire = wing_wire;

struct WsRouteEntry {
    path:     u8[..128]            = [],
    behavior: realtime::WsBehavior = realtime::WsBehavior { .. },
    in_use:   bool                 = false,
}

// Thread-local lazy pools keep `HttpServer` compact without cutting pub/sub or WS deflate features.
// Slots belong to `*_owner` (`current_pool_thread_tag()`); cross-thread copies fail closed or re-allocate.
// Freed slots recycle via `core::NestFreeState` and `destroy_http_server` / `trim_server_thread_pools`.
var g_server_topic_trees:    core::NestSlot<realtime::TopicTree>[>..]          = [];
var g_server_topic_trees_fs: core::NestFreeState                               = core::NestFreeState { .. };
var g_server_ws_compressors: core::NestSlot<realtime::SharedWsCompressor>[>..] = [];
var g_server_ws_comp_fs:     core::NestFreeState                               = core::NestFreeState { .. };

inline fn reset_ws_compressor_in_place(comp: realtime::SharedWsCompressor&) {
    comp.compress_buf.clear();
    comp.decompress_buf.clear();
    comp.total_compressed = 0;
    comp.total_uncompressed = 0;
    comp.total_decompressed = 0;
    comp.reset_window = true;
}

inline fn server_topic_tree_slot(server: const HttpServer&) -> i64 {
    guard server.topic_tree_owner != 0 &&
        server.topic_tree_owner == server_internal::current_pool_thread_tag() else {
        return -1;
    }
    return core::nest_lookup(
        g_server_topic_trees[..],
        core::NestHandle { slot_idx: server.topic_tree_slot, generation: server.topic_tree_gen },
    );
}

inline fn ensure_server_topic_tree_slot(server: HttpServer&) -> i64 {
    let cur_tag = server_internal::current_pool_thread_tag();
    let live_idx = server_topic_tree_slot(server);
    if live_idx >= 0 {
        return live_idx;
    }
    let h, ok = core::nest_arena_acquire(
        g_server_topic_trees, g_server_topic_trees_fs, 0, realtime::TopicTree { .. },
    );
    guard ok else { return -1; }
    server.topic_tree_slot = h.slot_idx;
    server.topic_tree_gen = h.generation;
    server.topic_tree_owner = cur_tag;
    return h.slot_idx;
}

inline fn server_ws_comp_slot(server: const HttpServer&) -> i64 {
    guard server.ws_comp_owner != 0 &&
        server.ws_comp_owner == server_internal::current_pool_thread_tag() else {
        return -1;
    }
    return core::nest_lookup(
        g_server_ws_compressors[..],
        core::NestHandle { slot_idx: server.ws_comp_slot, generation: server.ws_comp_gen },
    );
}

// Lazily allocates and returns the server's shared WebSocket permessage-deflate compressor.
fn shared_ws_compressor(server: HttpServer&) -> realtime::SharedWsCompressor& {
    let cur_tag = server_internal::current_pool_thread_tag();
    let live_idx = server_ws_comp_slot(server);
    if live_idx >= 0 && live_idx < g_server_ws_compressors.len {
        return g_server_ws_compressors[live_idx].value;
    }
    let h, ok = core::nest_arena_acquire(
        g_server_ws_compressors, g_server_ws_comp_fs, 0, realtime::SharedWsCompressor { .. },
    );
    assert(ok && h.slot_idx >= 0 && h.slot_idx < g_server_ws_compressors.len);
    server.ws_comp_slot = h.slot_idx;
    server.ws_comp_gen = h.generation;
    server.ws_comp_owner = cur_tag;
    return g_server_ws_compressors[h.slot_idx].value;
}

// Idempotently resets and releases thread-local TopicTree and SharedWsCompressor slots owned by `server`.
fn destroy_http_server(server: HttpServer&) {
    server.is_running = false;
    let cur_tag = server_internal::current_pool_thread_tag();
    if server.topic_tree_owner == cur_tag {
        let tree_h = core::NestHandle { slot_idx: server.topic_tree_slot, generation: server.topic_tree_gen };
        let _ = core::nest_release_with(g_server_topic_trees[..], g_server_topic_trees_fs, tree_h) { tree =>
            reset_topic_tree_in_place(tree);
        };
    }
    server.topic_tree_slot = -1;
    server.topic_tree_gen = 0;
    server.topic_tree_owner = 0;

    if server.ws_comp_owner == cur_tag {
        let comp_h = core::NestHandle { slot_idx: server.ws_comp_slot, generation: server.ws_comp_gen };
        let _ = core::nest_release_with(g_server_ws_compressors[..], g_server_ws_comp_fs, comp_h) { comp =>
            reset_ws_compressor_in_place(comp);
        };
    }
    server.ws_comp_slot = -1;
    server.ws_comp_gen = 0;
    server.ws_comp_owner = 0;
}

// Reclaims trailing unused slots in thread-local TopicTree and SharedWsCompressor pools and rebuilds
// their free-index stacks so freed indices cannot dangle past the trimmed length.
fn trim_server_thread_pools() {
    let _ = core::nest_arena_trim(g_server_topic_trees, g_server_topic_trees_fs);
    let _ = core::nest_arena_trim(g_server_ws_compressors, g_server_ws_comp_fs);
}

struct HttpServer {
    pipeline:                     ServerPipelineConfig             = ServerPipelineConfig { .. },
    host:                         u8[..256]                        = "127.0.0.1",
    port:                         u16                              = 8080,
    server_name:                  u8[..64]                         = "goose-wing/1.0",
    timer:                        server_internal::ConnectionTimer = server_internal::ConnectionTimer { .. },
    is_running:                   bool                             = false,
    requests_processed:           u64                              = 0,
    accept_proxy_protocol:        bool                             = false,
    trust_proxy_headers:          bool                             = false,
    proxy_protocol_trusted_cidrs: u8[..64][..8]                    = [],
    topic_tree_slot:              i64                              = -1,
    topic_tree_gen:               u64                              = 0,
    topic_tree_owner:             u64                              = 0,
    ws_routes:                    WsRouteEntry[..16]               = [WsRouteEntry { .. }; 16],
    ws_route_count:               i32                              = 0,
    ws_comp_slot:                 i64                              = -1,
    ws_comp_gen:                  u64                              = 0,
    ws_comp_owner:                u64                              = 0,
    sni_registry:                 SniRegistry                      = SniRegistry { .. },
    cached_date:                  CachedHttpDate                   = CachedHttpDate { .. },
    fast_l0_last_headers:         u8[..256]                        = [],
    fast_l0_last_host:            u8[..128]                        = [],
    fast_l0_last_close:           bool                             = false,
    enable_header_memoization:    bool                             = false,
    turn_in_use:                  bool                             = false,
    handle_os_signals:            bool                             = false,
    honor_shutdown_flag:          bool                             = true,
    shutdown_grace_ns:            u64                              = 2000000000,
    accel_mode:                   net::ReactorAccelMode            = net::ReactorAccelMode.Auto,
    enable_ktls_offload:          bool                             = true,
    tls_backend:                  tls::TlsBackendKind              = tls::TlsBackendKind.Auto,
    tls_min_version:              tls::TlsMinVersion               = tls::TlsMinVersion.Tls13,
    tls_cert_pem_file:            u8[..256]                        = [],
    tls_key_pem_file:             u8[..256]                        = [],
    tls_ca_file:                  u8[..256]                        = [],
    tls_require_client_cert:      bool                             = false,
    tls_client_auth_mode:         tls::TlsClientAuthMode           = tls::TlsClientAuthMode.None,
    tls_alpn_wire:                u8[..64]                         = [],
    tls_keylog_file:              u8[..256]                        = [],
    tls_handshake_timeout_ms:     u32                              = 5000,
    idle_timeout_ms:              u64                              = 30000,
    read_header_timeout_ms:       u32                              = 5000,
    read_body_timeout_ms:         u32                              = 15000,
    max_header_bytes:             i64                              = 16384,
    max_body_bytes:               i64                              = 10485760,
    max_connections:              i32                              = 0,
    max_h2_sessions:              i32                              = 0,
    max_h2_concurrent_streams:    u32                              = 100,
    omit_server_header:           bool                             = false,
    omit_date_header:             bool                             = false,
    so_reuseport:                 bool                             = false,
    listen_backlog:               i32                              = 128,
    tcp_nodelay:                  bool                             = true,
    allow_trace:                  bool                             = false,
    allow_shutdown_route:         bool                             = false,
    tcp_user_timeout_ms:          u32                              = 30000,
    half_close_timeout_ms:        i64                              = 15000,
    zero_window_stall_timeout_ms: i64                              = 10000,
}

// Listening TCP socket tuning options applied by `set_server_socket_options` and `listen_http_server`.
struct ServerSocketOptions {
    listen_backlog: i32  = 128,
    so_reuseport:   bool = false,
    tcp_nodelay:    bool = true,
}

// Enables or disables Keep-Alive HTTP/1.1 header block memoization (`g_h1_parse_cache`,
// `try_match_cached_l0_headers`, and `drain_identical_l0_pipelined_batch`).
// Disabled by default (`false`) so every request executes full SWAR header scanning.
fn set_header_memoization(server: HttpServer&, enabled: bool) {
    server.enable_header_memoization = enabled;
    g_h1_parse_cache.enabled = enabled;
    if !enabled {
        g_h1_parse_cache.rest_headers.clear();
        g_h1_parse_cache.has_valid_host = false;
        server.fast_l0_last_headers.clear();
        server.fast_l0_last_host.clear();
        server.pipeline.has_valid_host = false;
    }
}

inline fn set_bounded_slice<B>(dst: B&, src: const u8[:]) {
    if src.len <= dst.cap {
        let _ = dst.try_set(src);
    } else if dst.cap >= 0 && dst.cap <= src.len {
        let _ = dst.try_set(src[..dst.cap]);
    }
}

fn new_http_server(
    host_str: const u8[:] = "127.0.0.1",
    port_num: u16         = 8080,
) -> HttpServer {
    var server = HttpServer {
        pipeline:           new_default_server_pipeline_config(host_str),
        port:               port_num,
        timer:              server_internal::new_connection_timer(30000000000, 1000000000), // 30s timeout
        is_running:         true,
        requests_processed: 0,
        ..
    };
    set_bounded_slice(server.host, host_str);
    return server;
}

fn reset_topic_tree_in_place(tree: realtime::TopicTree&) {
    for &b in tree.buckets {
        if b.in_use {
            b.topic_pattern.clear();
            b.pattern_hash = 0;
            b.first_seg_hash = 0;
            b.head_sub = -1;
            b.subscriber_count = 0;
            b.has_wildcard = false;
            b.in_use = false;
        }
    }
    for &n in tree.nodes {
        if n.in_use {
            n.sock_fd = -1;
            n.transport = net::Transport.Disconnected;
            n.permessage_deflate = false;
            n.buffered_amount = 0;
            n.next_sub = -1;
            n.num_message_indices = 0;
            n.prev_drainable = -1;
            n.next_drainable = -1;
            n.in_use = false;
        }
    }
    for &p in tree.palette {
        if p.in_use {
            p.wire.clear();
            p.compressed_wire.clear();
            p.has_compressed = false;
            p.in_use = false;
        }
    }
    for &r in tree.retained {
        if r.active {
            r.topic.clear();
            r.payload.clear();
            r.is_binary = false;
            r.active = false;
        }
    }
    for &bp in tree.backpressure_slots {
        if bp.in_use {
            bp.sock_fd = -1;
            bp.pending.clear();
            bp.in_use = false;
        }
    }
    tree.palette_len = 0;
    tree.drainable_head = -1;
    tree.active_buckets = 0;
    tree.active_subscriptions = 0;
    tree.total_publishes = 0;
    tree.total_messages_delivered = 0;
    tree.dropped_messages_count = 0;
}

// Initializes an existing `HttpServer` in place without allocating a multi-megabyte stack temporary.
fn init_http_server_inplace(
    server:   HttpServer&,
    host_str: const u8[:] = "127.0.0.1",
    port_num: u16         = 8080,
) {
    init_server_pipeline_config_inplace(
        server.pipeline,
        host_str,
        security::new_gcra_quota(1000, core::SECOND, 100),
    );
    server.port = port_num;
    server.timer = server_internal::new_connection_timer(30000000000, 1000000000);
    server.is_running = true;
    server.requests_processed = 0;
    let tree_slot = server_topic_tree_slot(server);
    if tree_slot >= 0 && tree_slot < g_server_topic_trees.len {
        reset_topic_tree_in_place(g_server_topic_trees[tree_slot].value);
    } else {
        server.topic_tree_slot = -1;
        server.topic_tree_gen = 0;
        server.topic_tree_owner = 0;
    }
    let comp_slot = server_ws_comp_slot(server);
    if comp_slot >= 0 && comp_slot < g_server_ws_compressors.len {
        reset_ws_compressor_in_place(g_server_ws_compressors[comp_slot].value);
    } else {
        server.ws_comp_slot = -1;
        server.ws_comp_gen = 0;
        server.ws_comp_owner = 0;
    }
    set_bounded_slice(server.host, host_str);
}

fn new_http_server_with_quota<Q>(
    host_str: const u8[:],
    port_num: u16,
    quota:    Q,
) -> HttpServer {
    var server = HttpServer {
        pipeline:           new_server_pipeline_config(host_str, quota),
        port:               port_num,
        timer:              server_internal::new_connection_timer(30000000000, 1000000000), // 30s timeout
        is_running:         true,
        requests_processed: 0,
        ..
    };
    set_bounded_slice(server.host, host_str);
    return server;
}

// Registers routing handlers on the server instance
fn add_get_route(server: HttpServer&, path: const u8[:], handler_id: i32) {
    add_route(server.pipeline.router, "GET", path, handler_id);
}

// Registers a pre-rendered static GET route for zero-copy line-rate delivery
fn add_static_get_route(
    server:       HttpServer&,
    path:         const u8[:],
    content_type: const u8[:],
    body:         const u8[:],
    handler_id:   i32 = 0,
) {
    let _ = add_static_route(server.pipeline.router, "GET", path, content_type, body, handler_id);
}

fn add_post_route(server: HttpServer&, path: const u8[:], handler_id: i32) {
    add_route(server.pipeline.router, "POST", path, handler_id);
}

fn add_put_route(server: HttpServer&, path: const u8[:], handler_id: i32) {
    add_route(server.pipeline.router, "PUT", path, handler_id);
}

fn add_delete_route(server: HttpServer&, path: const u8[:], handler_id: i32) {
    add_route(server.pipeline.router, "DELETE", path, handler_id);
}

// Registers a route on `server` directly from a shared contract spec (`.method` and `.path_template`).
fn add_contract_route<S>(server: HttpServer&, spec: const S&, handler_id: i32) -> bool {
    return add_route(server.pipeline.router, spec.method[..], spec.path_template[..], handler_id);
}

// Registers a declarative WebSocket route on the server instance (uWebSockets app.ws pattern)
// Defense(ws-route-dedup): Updates matching canonical WebSocket route paths in place; removing
// allows duplicate stale route entries.
fn add_ws_route(
    server:   HttpServer&,
    path:     const u8[:],
    behavior: const realtime::WsBehavior& = realtime::WsBehavior { .. },
) -> bool {
    guard path.len > 0 && path.len <= 128 else { return false; }
    var canon_path: u8[..128] = [];
    guard canonicalize_route_path(path, canon_path) else { return false; }
    for &route in server.ws_routes {
        if route.in_use && route.path[..] == canon_path[..] {
            route.behavior = behavior;
            add_get_route(server, canon_path[..], behavior.handler_id);
            return true;
        }
    }
    guard server.ws_route_count < server.ws_routes.len as i32 else { return false; }
    for &route in server.ws_routes {
        if !route.in_use {
            let _ = route.path.try_set(canon_path[..]);
            route.behavior = behavior;
            route.in_use = true;
            server.ws_route_count += 1;
            add_get_route(server, canon_path[..], behavior.handler_id);
            return true;
        }
    }
    return false;
}

fn find_ws_route(server: const HttpServer&, path: const u8[:]) -> i32 {
    var canon_path: u8[..256] = [];
    guard canonicalize_route_path(path, canon_path) else { return -1; }
    for &route, i in server.ws_routes {
        if route.in_use && route.path[..] == canon_path[..] {
            return i as i32;
        }
    }
    return -1;
}

fn publish(server: HttpServer&, topic: const u8[:], message: const u8[:], opcode: u8 = rfc::WS_OPCODE_TEXT) -> i64 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return 0; }
    return g_server_topic_trees[idx].value.publish(topic, message, opcode);
}

fn publish_text(server: HttpServer&, topic: const u8[:], text: const u8[:]) -> i64 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return 0; }
    return g_server_topic_trees[idx].value.publish_text(topic, text);
}

fn publish_binary(server: HttpServer&, topic: const u8[:], data: const u8[:]) -> i64 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return 0; }
    return g_server_topic_trees[idx].value.publish_binary(topic, data);
}

fn subscribe(server: HttpServer&, sock_fd: i64, topic_pattern: const u8[:]) -> bool {
    let idx = ensure_server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return false; }
    return g_server_topic_trees[idx].value.subscribe(sock_fd, topic_pattern);
}

fn unsubscribe(server: HttpServer&, sock_fd: i64, topic_pattern: const u8[:]) -> bool {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return false; }
    return g_server_topic_trees[idx].value.unsubscribe(sock_fd, topic_pattern);
}

fn unsubscribe_all(server: HttpServer&, sock_fd: i64) -> i32 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return 0; }
    return g_server_topic_trees[idx].value.unsubscribe_all(sock_fd);
}

fn find_subscribers(server: const HttpServer&, topic: const u8[:], out_fds: i64[..512]&) -> i64 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else {
        out_fds.clear();
        return 0;
    }
    return g_server_topic_trees[idx].value.find_subscribers(topic, out_fds);
}

fn subscribe_ex(
    server:        HttpServer&,
    sock_fd:       i64,
    topic_pattern: const u8[:],
    out_old:       i32&,
    out_new:       i32&,
) -> bool {
    let idx = ensure_server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else {
        out_old = 0;
        out_new = 0;
        return false;
    }
    let old_cnt, new_cnt, ok = g_server_topic_trees[idx].value.subscribe_ex(sock_fd, topic_pattern);
    out_old = old_cnt;
    out_new = new_cnt;
    return ok;
}

fn unsubscribe_ex(
    server:        HttpServer&,
    sock_fd:       i64,
    topic_pattern: const u8[:],
    out_old:       i32&,
    out_new:       i32&,
) -> bool {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else {
        out_old = 0;
        out_new = 0;
        return false;
    }
    let old_cnt, new_cnt, ok = g_server_topic_trees[idx].value.unsubscribe_ex(sock_fd, topic_pattern);
    out_old = old_cnt;
    out_new = new_cnt;
    return ok;
}

fn subscribe_with_hook<HookFn: fn(const u8[:], i32, i32, i64)>(
    server:        HttpServer&,
    sock_fd:       i64,
    topic_pattern: const u8[:],
) -> bool {
    let idx = ensure_server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return false; }
    return realtime::subscribe_with_hook<HookFn>(g_server_topic_trees[idx].value, sock_fd, topic_pattern);
}

fn unsubscribe_with_hook<HookFn: fn(const u8[:], i32, i32, i64)>(
    server:        HttpServer&,
    sock_fd:       i64,
    topic_pattern: const u8[:],
) -> bool {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return false; }
    return realtime::unsubscribe_with_hook<HookFn>(g_server_topic_trees[idx].value, sock_fd, topic_pattern);
}

fn unsubscribe_all_with_hook<HookFn: fn(const u8[:], i32, i32, i64)>(server: HttpServer&, sock_fd: i64) -> i32 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return 0; }
    return realtime::unsubscribe_all_with_hook<HookFn>(g_server_topic_trees[idx].value, sock_fd);
}

fn get_socket_topic_count(server: const HttpServer&, sock_fd: i64) -> i32 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return 0; }
    return g_server_topic_trees[idx].value.socket_subscription_count(sock_fd);
}

fn get_socket_topics(server: const HttpServer&, sock_fd: i64, out_topics: u8[..64][..32]&) -> i32 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else {
        out_topics.clear();
        return 0;
    }
    return g_server_topic_trees[idx].value.get_socket_topics(sock_fd, out_topics);
}

fn iterate_socket_topics<IterFn: fn(const u8[:])>(server: const HttpServer&, sock_fd: i64) -> i32 {
    let idx = server_topic_tree_slot(server);
    guard idx >= 0 && idx < g_server_topic_trees.len else { return 0; }
    return realtime::iterate_socket_topics<IterFn>(g_server_topic_trees[idx].value, sock_fd);
}

// Asynchronous WebSocket Upgrade helpers (uWebSockets res->onAborted & res->upgrade pattern)
// Defense(ws-ext-cap): Rejects WebSocket extensions exceeding 256 bytes before deferring upgrade;
// removing truncates extension headers.
fn defer_ws_upgrade(
    server:  const HttpServer&,
    req:     const http::Request&,
    sock_fd: i64,
) -> realtime::WsPendingUpgrade, bool {
    guard realtime::is_websocket_upgrade_request(req) else {
        return realtime::WsPendingUpgrade { .. }, false;
    }
    let r_idx = find_ws_route(server, req.url[..]);
    guard r_idx >= 0 else {
        return realtime::WsPendingUpgrade { .. }, false;
    }
    let client_key = req.headers.find_header("Sec-WebSocket-Key");
    guard realtime::is_valid_websocket_key(client_key) else {
        return realtime::WsPendingUpgrade { .. }, false;
    }
    let subprotocol = req.headers.find_header("Sec-WebSocket-Protocol");
    let extensions = req.headers.find_header("Sec-WebSocket-Extensions");
    guard subprotocol.len <= 64 && extensions.len <= 256 else {
        return realtime::WsPendingUpgrade { .. }, false;
    }

    var pending = realtime::new_ws_pending_upgrade(sock_fd, client_key, r_idx, subprotocol, extensions);
    return pending, true;
}

fn complete_ws_upgrade<B>(
    server:   HttpServer&,
    pending:  realtime::WsPendingUpgrade&,
    out_wire: B&,
) -> realtime::WebSocketSession, bool {
    guard pending.in_use && !pending.is_aborted else {
        return realtime::WebSocketSession { .. }, false;
    }

    let routes = server.ws_routes[..];
    let r_idx = pending.route_idx as i64;
    let route_behavior = if r_idx >= 0 && r_idx < routes.len {
        routes[r_idx].behavior
    } else {
        realtime::WsBehavior { .. }
    };

    let has_subproto = route_behavior.subprotocol.len > 0
        && pending.subprotocol.len > 0
        && realtime::has_subprotocol_token(pending.subprotocol[..], route_behavior.subprotocol[..]);
    let subproto = if has_subproto {
        route_behavior.subprotocol[..]
    } else {
        ""
    };

    return server_internal::serialize_and_init_ws_upgrade(route_behavior, pending, subproto, out_wire);
}

fn complete_ws_upgrade<Req, B>(
    server:   HttpServer&,
    req:      const Req&,
    entry:    const WebSocketRoute&,
    wire_out: B&,
) -> realtime::WebSocketSession, bool {
    let subproto = entry.behavior.subprotocol[..];
    var ws_res = http::Response { .. };
    var sess, ok_upg = realtime::ws_upgrade_request(req, ws_res, subproto);
    guard ok_upg else { return realtime::WebSocketSession { .. }, false; }

    server_internal::apply_ws_behavior_limits(sess, entry.behavior);
    server_internal::negotiate_ws_route_compression(req, ws_res, sess, entry.behavior.compression);
    guard server_internal::try_serialize_http1_response(
        ws_res, server.server_name[..], wire_out, 0, server_internal::resolve_server_header_policy(server),
    ) else {
        return realtime::WebSocketSession { .. }, false;
    }
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    return sess, true;
}

// Returns true if `peer_ip` matches at least one configured `proxy_protocol_trusted_cidrs`
// entry (fail-closed when empty).
fn is_trusted_proxy_protocol_peer(server: const HttpServer&, peer_ip: const u8[:]) -> bool {
    return server_internal::is_ip_in_cidr_list(peer_ip, server.proxy_protocol_trusted_cidrs);
}

// Processes an incoming raw connection payload, performing protocol detection (H1 vs H2 preface),
// executing the server pipeline with `<Stage>`, and serializing the wire response.
fn handle_connection_wire<Stage, B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    wire_in:   const u8[:],
    now_ns:    u64,
    wire_out:  B&,
    stage:     Stage&,
) -> PipelineOutcome, bool {
    wire_out.clear();

    var effective_ip: u8[..64] = [];
    set_bounded_slice(effective_ip, client_ip);
    var raw_stream = wire_in;

    if server.accept_proxy_protocol {
        guard is_trusted_proxy_protocol_peer(server, effective_ip[..]) else {
            serialize_bad_request_error(server.server_name[..], wire_out);
            return PipelineOutcome.Handled, false;
        }
        let stripped, ok_proxy = server_internal::strip_required_proxy_preface(server, wire_in, effective_ip, wire_out);
        guard ok_proxy else {
            return PipelineOutcome.Handled, false;
        }
        raw_stream = stripped;
    }

    if is_h2_client_preface(raw_stream) {
        if server.trust_proxy_headers {
            server.pipeline.trust_proxy_headers = true;
        }
        let now_ms = div_euclid(now_ns, 1000000);
        var sess = server_internal::new_h2_server_session(server.server_name[..], now_ms);
        defer server_internal::cleanup_h2_server_session(sess, server.pipeline);
        let pref_len, pref_ok = server_internal::prepare_h2_server_preface(sess, server, raw_stream, wire_out);
        guard pref_ok && pref_len >= 0 && pref_len <= raw_stream.len else {
            return PipelineOutcome.Handled, false;
        }
        let _, ok_h2 = server_internal::handle_h2_server_ingress(
            sess, server.pipeline, server.timer, effective_ip[..], raw_stream[pref_len..], now_ms, wire_out, stage,
        );
        if ok_h2 {
            server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
            return PipelineOutcome.Handled, true;
        }
        return PipelineOutcome.Handled, false;
    }

    var req = http::new_request("GET", "");
    var res = http::Response { .. };
    let is_fast = server_internal::try_prepare_single_h1_wire_turn(server, raw_stream, req);
    if !is_fast {
        return server_internal::execute_single_h1_wire_turn(
            server, effective_ip[..], raw_stream, now_ns, req, res, wire_out, stage,
        );
    }
    return server_internal::finish_single_h1_wire_turn(
        server, effective_ip[..], now_ns, req, res, wire_out, stage,
    );
}

// Processes an incoming raw connection payload, performing protocol detection (H1 vs H2 preface),
// executing the server pipeline, and serializing the wire response.
fn handle_connection_wire<B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    wire_in:   const u8[:],
    now_ns:    u64,
    wire_out:  B&,
) -> PipelineOutcome, bool {
    var noop = wire::NoOpStage {};
    return handle_connection_wire(server, client_ip, wire_in, now_ns, wire_out, noop);
}

inline fn reset_server_request_fast(req: http::Request&) {
    req.method.clear();
    req.url.clear();
    req.presence_mask = 0;
    req.headers.reset_for_keep_alive();
    req.trailers.clear();
    req.query_params.clear();
    req.body.clear();
    req.is_http10 = false;
    req.is_https = false;
}

// Extended server request context holding long header token arena (RFC 9112 Section 2.1).
struct ServerRequest {
    raw_header_arena: u8[..8192]    = [],
    req:              http::Request = http::Request { .. },
}

inline fn reset_server_request(sreq: ServerRequest&) {
    reset_server_request_fast(sreq.req);
    sreq.raw_header_arena.clear();
}

inline fn prepare_turn_request_and_response<Stage, B>(
    server:    HttpServer&,
    stream_in: const u8[:],
    req:       http::Request&,
    res:       http::Response&,
    wire_out:  B&,
    stage:     Stage&,
    meta:      const server_internal::StreamTurnMeta&,
    turn:      server_internal::StreamTurnState&,
) -> bool {
    var has_fast_req = false;
    let is_fast = !meta.already_sent_100 && server_internal::try_prepare_single_pipeline_turn(
        server, stream_in, req, wire_out, turn.total_consumed, has_fast_req,
    );
    var local_ip: u8[..64] = [];
    set_bounded_slice(local_ip, meta.client_ip);
    let local_meta = server_internal::StreamTurnMeta {
        client_ip:        local_ip[..],
        wire_in_len:      meta.wire_in_len,
        saved_consumed:   meta.saved_consumed,
        now_ns:           meta.now_ns,
        tls_sni:          meta.tls_sni,
        already_sent_100: meta.already_sent_100,
        transport:        meta.transport,
    };
    if !is_fast {
        return server_internal::drain_pipelined_stream_turns(
            server, stream_in, req, res, wire_out, stage, local_meta, turn,
        );
    }
    if has_fast_req {
        req.is_https = local_meta.transport == server_internal::H1TransportSecurity.Tls;
        return server_internal::finish_single_pipeline_turn(
            server, req, res, wire_out, stage, local_meta, turn,
        );
    }
    return true;
}

fn handle_wire_pipelined_stream_reused<Stage, B>(
    server:           HttpServer&,
    client_ip:        const u8[:],
    raw_in:           const u8[:],
    now_ns:           u64,
    req:              http::Request&,
    res:              http::Response&,
    wire_out:         B&,
    stage:            Stage&,
    tls_sni:          const u8[:]                          = "",
    already_sent_100: bool                                 = false,
    transport:        server_internal::H1TransportSecurity = server_internal::H1TransportSecurity.Plaintext,
    first_hdr_end:    i64                                  = -1,
    skip_fast_l0:     bool                                 = false,
) -> i64, i64, bool, bool, server_internal::H1WsUpgradeHandoff {
    let wire_in_len = raw_in.len;
    var total_handled:    i64  = 0;
    var total_consumed:   i64  = 0;
    var conn_wants_close: bool = false;
    var ws_handoff = server_internal::H1WsUpgradeHandoff { .. };

    if !skip_fast_l0 && tls_sni.len == 0 && transport == server_internal::H1TransportSecurity.Plaintext &&
        server_internal::can_try_fast_l0_static(server, stage) {
        let _, fast_done = server_internal::drain_fast_l0_static_stream(
            server, raw_in, now_ns, wire_out, total_handled, total_consumed, conn_wants_close, first_hdr_end,
        );
        if fast_done {
            return total_handled, total_consumed, true, conn_wants_close, ws_handoff;
        }
    }
    if tls_sni.len == 0 && !already_sent_100 &&
        transport == server_internal::H1TransportSecurity.Plaintext &&
        server_internal::try_fast_server_req_enabled(server, stage) {
        let eff_hdr_hint = if total_consumed == 0 { first_hdr_end } else { -1 };
        let dyn_off = min(max(total_consumed, 0), raw_in.len);
        let _, fast_dyn_done, fast_dyn_ovf = server_internal::drain_fast_server_req_stream(
            server, raw_in[dyn_off..], now_ns, wire_out, stage,
            total_handled, total_consumed, conn_wants_close, eff_hdr_hint,
        );
        if fast_dyn_ovf {
            return total_handled, total_consumed, false, true, ws_handoff;
        }
        if fast_dyn_done {
            return total_handled, total_consumed, true, conn_wants_close, ws_handoff;
        }
    }

    let rem_off = min(max(total_consumed, 0), raw_in.len);
    let saved_consumed = total_consumed;
    http::reset_request(req);
    req.is_https = transport == server_internal::H1TransportSecurity.Tls;
    http::reset_response(res);
    let meta = server_internal::StreamTurnMeta {
        client_ip:        client_ip,
        wire_in_len:      wire_in_len,
        saved_consumed:   saved_consumed,
        now_ns:           now_ns,
        tls_sni:          tls_sni,
        already_sent_100: already_sent_100,
        transport:        transport,
    };
    var turn = server_internal::StreamTurnState {
        total_handled:    total_handled,
        total_consumed:   total_consumed,
        conn_wants_close: conn_wants_close,
        ws_handoff:       ws_handoff,
    };
    let ok_turn = prepare_turn_request_and_response(
        server, raw_in[rem_off..], req, res, wire_out, stage, meta, turn,
    );
    return turn.total_handled, turn.total_consumed, ok_turn, turn.conn_wants_close, turn.ws_handoff;
}

fn handle_wire_pipelined_stream_inner<Stage, B>(
    server:           HttpServer&,
    client_ip:        const u8[:],
    raw_in:           const u8[:],
    now_ns:           u64,
    wire_out:         B&,
    stage:            Stage&,
    tls_sni:          const u8[:]                          = "",
    already_sent_100: bool                                 = false,
    transport:        server_internal::H1TransportSecurity = server_internal::H1TransportSecurity.Plaintext,
    first_hdr_end:    i64                                  = -1,
) -> i64, i64, bool, bool, server_internal::H1WsUpgradeHandoff {
    let wire_in_len = raw_in.len;
    var total_handled:    i64  = 0;
    var total_consumed:   i64  = 0;
    var conn_wants_close: bool = false;
    var ws_handoff = server_internal::H1WsUpgradeHandoff { .. };

    if tls_sni.len == 0 && transport == server_internal::H1TransportSecurity.Plaintext &&
        server_internal::can_try_fast_l0_static(server, stage) {
        let _, fast_done = server_internal::drain_fast_l0_static_stream(
            server, raw_in, now_ns, wire_out, total_handled, total_consumed, conn_wants_close, first_hdr_end,
        );
        if fast_done {
            return total_handled, total_consumed, true, conn_wants_close, ws_handoff;
        }
    }
    if tls_sni.len == 0 && !already_sent_100 &&
        transport == server_internal::H1TransportSecurity.Plaintext &&
        server_internal::try_fast_server_req_enabled(server, stage) {
        let eff_hdr_hint = if total_consumed == 0 { first_hdr_end } else { -1 };
        let dyn_off = min(max(total_consumed, 0), raw_in.len);
        let _, fast_dyn_done, fast_dyn_ovf = server_internal::drain_fast_server_req_stream(
            server, raw_in[dyn_off..], now_ns, wire_out, stage,
            total_handled, total_consumed, conn_wants_close, eff_hdr_hint,
        );
        if fast_dyn_ovf {
            return total_handled, total_consumed, false, true, ws_handoff;
        }
        if fast_dyn_done {
            return total_handled, total_consumed, true, conn_wants_close, ws_handoff;
        }
    }

    let rem_off = min(max(total_consumed, 0), raw_in.len);
    let saved_consumed = total_consumed;
    var req = http::new_request("GET", "");
    req.is_https = transport == server_internal::H1TransportSecurity.Tls;
    var res = http::Response { .. };
    let meta = server_internal::StreamTurnMeta {
        client_ip:        client_ip,
        wire_in_len:      wire_in_len,
        saved_consumed:   saved_consumed,
        now_ns:           now_ns,
        tls_sni:          tls_sni,
        already_sent_100: already_sent_100,
        transport:        transport,
    };
    var turn = server_internal::StreamTurnState {
        total_handled:    total_handled,
        total_consumed:   total_consumed,
        conn_wants_close: conn_wants_close,
        ws_handoff:       ws_handoff,
    };
    let ok_turn = prepare_turn_request_and_response(
        server, raw_in[rem_off..], req, res, wire_out, stage, meta, turn,
    );
    return turn.total_handled, turn.total_consumed, ok_turn, turn.conn_wants_close, turn.ws_handoff;
}

// Processes an incoming connection stream that may contain multiple pipelined HTTP requests with `<Stage>`,
// appending serialized responses to `wire_out` without clearing it first.
// Returns (total_requests_processed, total_bytes_consumed, ok, wants_close).
fn handle_connection_wire_pipelined_stream_append<Stage, B>(
    server:           HttpServer&,
    client_ip:        const u8[:],
    wire_in:          const u8[:],
    now_ns:           u64,
    wire_out:         B&,
    stage:            Stage&,
    tls_sni:          const u8[:] = "",
    already_sent_100: bool        = false,
) -> i64, i64, bool, bool {
    if server.trust_proxy_headers { server.pipeline.trust_proxy_headers = true; }

    var eff_ip: u8[..64] = [];
    set_bounded_slice(eff_ip, client_ip);
    var raw_in = wire_in;
    var proxy_prefix_len: i64 = 0;

    if server.accept_proxy_protocol {
        guard is_trusted_proxy_protocol_peer(server, eff_ip[..]) else {
            serialize_bad_request_error(server.server_name[..], wire_out);
            return 0, 0, false, true;
        }
        let stripped, ok_proxy = server_internal::strip_required_proxy_preface(
            server, wire_in, eff_ip, wire_out,
        );
        guard ok_proxy else {
            return 0, 0, false, true;
        }
        proxy_prefix_len = goose_core::sub_sat_i64(wire_in.len, stripped.len);
        raw_in = stripped;
    }

    let handled, consumed, ok, wants_close, _ = handle_wire_pipelined_stream_inner(
        server, eff_ip[..], raw_in, now_ns, wire_out, stage, tls_sni, already_sent_100,
    );
    return handled, goose_core::add_sat_i64(proxy_prefix_len, consumed), ok, wants_close;
}

// Processes an incoming connection stream that may contain multiple pipelined HTTP requests with `<Stage>`.
// Returns (total_requests_processed, total_bytes_consumed, ok, wants_close).
fn handle_connection_wire_pipelined_stream<Stage, B>(
    server:           HttpServer&,
    client_ip:        const u8[:],
    wire_in:          const u8[:],
    now_ns:           u64,
    wire_out:         B&,
    stage:            Stage&,
    tls_sni:          const u8[:] = "",
    already_sent_100: bool        = false,
) -> i64, i64, bool, bool {
    wire_out.clear();
    return handle_connection_wire_pipelined_stream_append(
        server, client_ip, wire_in, now_ns, wire_out, stage, tls_sni, already_sent_100,
    );
}

// Processes an incoming connection stream that may contain multiple pipelined HTTP requests.
// Returns (total_requests_processed, total_bytes_consumed, ok, wants_close).
fn handle_connection_wire_pipelined_stream<B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    wire_in:   const u8[:],
    now_ns:    u64,
    wire_out:  B&,
) -> i64, i64, bool, bool {
    var noop = wire::NoOpStage {};
    return handle_connection_wire_pipelined_stream(server, client_ip, wire_in, now_ns, wire_out, noop);
}

// Processes an incoming connection stream that may contain multiple pipelined HTTP requests with `<Stage>`.
fn handle_connection_wire_pipelined<Stage, B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    wire_in:   const u8[:],
    now_ns:    u64,
    wire_out:  B&,
    stage:     Stage&,
) -> i64, bool {
    let count, _, ok, _ = handle_connection_wire_pipelined_stream(
        server, client_ip, wire_in, now_ns, wire_out, stage,
    );
    return count, ok;
}

// Processes an incoming connection stream that may contain multiple pipelined HTTP requests (RFC 9112 Section 9.3).
// Concatenates all serialized responses into wire_out and returns (total_requests_processed, ok).
fn handle_connection_wire_pipelined<B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    wire_in:   const u8[:],
    now_ns:    u64,
    wire_out:  B&,
) -> i64, bool {
    let count, _, ok, _ = handle_connection_wire_pipelined_stream(server, client_ip, wire_in, now_ns, wire_out);
    return count, ok;
}

inline fn consume_pipe_proxy_preface<B>(
    server:           const HttpServer&,
    pipe:             core::PipeBuffer&,
    unread_len:       i64&,
    eff_ip:           u8[..64]&,
    proxy_prefix_end: i64&,
    wire_out:         B&,
) -> bool {
    guard is_trusted_proxy_protocol_peer(server, eff_ip[..]) else {
        serialize_bad_request_error(server.server_name[..], wire_out);
        return false;
    }
    let init_slice = pipe.readable_slice();
    let stripped, ok_pp = server_internal::strip_required_proxy_preface(
        server, init_slice, eff_ip, wire_out,
    );
    guard ok_pp else {
        pipe.advance_to(0, unread_len);
        return false;
    }
    let pp_len = goose_core::sub_sat_i64(init_slice.len, stripped.len);
    if pp_len > 0 {
        pipe.advance_to(pp_len, pp_len);
        proxy_prefix_end = pp_len;
    }
    unread_len = pipe.readable_len();
    return true;
}

inline fn drain_pipelined_pipe_http1<Stage, B>(
    server:        HttpServer&,
    eff_ip:        const u8[:],
    pipe:          core::PipeBuffer&,
    now_ns:        u64,
    total_handled: i64&,
    wire_out:      B&,
    stage:         Stage&,
    ws_handoff:    server_internal::H1WsUpgradeHandoff&,
    tls_sni:       const u8[:]                          = "",
    transport:     server_internal::H1TransportSecurity = server_internal::H1TransportSecurity.Plaintext,
) -> bool {
    var req = http::new_request("GET", "");
    var res = http::Response { .. };
    while pipe.readable_len() > 0 {
        let stream = pipe.readable_slice();
        reset_server_request_fast(req);
        req.is_https = transport == server_internal::H1TransportSecurity.Tls;
        let parse_st, consumed = parse_http1_wire_request_with_limits(
            stream, req, server.max_header_bytes, server.max_body_bytes,
        );
        if parse_st != H1WireParseStatus.Ok || consumed <= 0 {
            let fail_st = server_internal::classify_h1_pipe_parse_failure(
                server, parse_st, stream, pipe, wire_out,
            );
            return fail_st != server_internal::PipeStepResult.Error;
        }
        let res_step, ws_h = server_internal::dispatch_parsed_pipe_step(
            server, eff_ip, pipe, consumed, req, res, now_ns, total_handled, wire_out, stage,
            tls_sni, transport,
        );
        if ws_h.upgraded {
            ws_handoff = ws_h;
        }
        if res_step == server_internal::PipeStepResult.Error {
            return false;
        } else if res_step == server_internal::PipeStepResult.Stop {
            break;
        }
    }
    return true;
}

// ProxyPrefaceStatus reports whether a connection's optional PROXY protocol preface
// has been consumed in `resolve_pipe_proxy_preface`.
enum ProxyPrefaceStatus {
    // Preface is disabled, already parsed, or parsed with unread HTTP bytes remaining.
    Ready,
    // Preface bytes are incomplete or no HTTP bytes follow yet; wait for more socket data.
    NeedMore,
    // Malformed or disallowed PROXY protocol preface; caller should reject/close.
    Error,
}

fn resolve_pipe_proxy_preface<B>(
    server:     const HttpServer&,
    pipe:       core::PipeBuffer&,
    h2_sess:    server_internal::H2ServerSession&,
    eff_ip:     u8[..64]&,
    unread_len: i64&,
    wire_out:   B&,
) -> ProxyPrefaceStatus {
    guard server.accept_proxy_protocol else { return ProxyPrefaceStatus.Ready; }
    if h2_sess.proxy_done {
        if h2_sess.proxy_ip.len > 0 {
            set_bounded_slice(eff_ip, h2_sess.proxy_ip[..]);
        }
        return ProxyPrefaceStatus.Ready;
    }
    if server_internal::is_partial_proxy_preface(pipe.readable_slice(), 536) {
        return ProxyPrefaceStatus.NeedMore;
    }
    var pp_end: i64 = 0;
    guard consume_pipe_proxy_preface(server, pipe, unread_len, eff_ip, pp_end, wire_out) else {
        return ProxyPrefaceStatus.Error;
    }
    h2_sess.proxy_done = true;
    h2_sess.proxy_prefix_end = pipe.consumed;
    let _ = h2_sess.proxy_ip.try_set(eff_ip[..]);
    return if unread_len > 0 { ProxyPrefaceStatus.Ready } else { ProxyPrefaceStatus.NeedMore };
}

// Incremental Sans-IO pipeline handler using PipeBuffer and `<Stage>`.
fn handle_connection_pipe<Stage, B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    pipe:      core::PipeBuffer&,
    now_ns:    u64,
    wire_out:  B&,
    h2_sess:   server_internal::H2ServerSession&,
    stage:     Stage&,
) -> i64, bool {
    if server.trust_proxy_headers {
        server.pipeline.trust_proxy_headers = true;
    }
    var unread_len = pipe.readable_len();
    guard unread_len > 0 else { return 0, true; }

    var eff_ip: u8[..64] = [];
    set_bounded_slice(eff_ip, client_ip);
    let p_status = resolve_pipe_proxy_preface(server, pipe, h2_sess, eff_ip, unread_len, wire_out);
    guard p_status == ProxyPrefaceStatus.Ready else {
        return 0, p_status == ProxyPrefaceStatus.NeedMore;
    }
    let proxy_prefix_end = if server.accept_proxy_protocol { h2_sess.proxy_prefix_end } else { 0 };

    var total_handled: i64 = 0;

    if h2_sess.preface_handled {
        return server_internal::handle_h2_pipe_ingress(
            server, eff_ip[..], pipe, h2_sess, now_ns, unread_len, wire_out, stage,
        );
    }

    // Sliced H2 preface: only valid before HTTP/1.1 mode has begun on this connection
    if !h2_sess.h1_mode_locked && pipe.consumed <= proxy_prefix_end &&
        is_partial_h2_client_preface(pipe.readable_slice()) {
        return 0, true;
    }

    // Check for HTTP/2 connection preface only at the initial connection boundary
    if !h2_sess.h1_mode_locked && pipe.consumed <= proxy_prefix_end &&
        unread_len >= 24 && is_h2_client_preface(pipe.readable_slice()) {
        return server_internal::handle_h2_pipe_ingress(
            server, eff_ip[..], pipe, h2_sess, now_ns, unread_len, wire_out, stage,
        );
    }

    if !h2_sess.h1_mode_locked && pipe.consumed <= proxy_prefix_end &&
        server_internal::is_invalid_connection_preface(pipe.readable_slice()) {
        return 0, false;
    }

    h2_sess.h1_mode_locked = true;

    h2_sess.ws_handoff = server_internal::H1WsUpgradeHandoff { .. };
    let h1_sec = if h2_sess.is_tls_conn {
        server_internal::H1TransportSecurity.Tls
    } else {
        server_internal::H1TransportSecurity.Plaintext
    };
    let ok_pipe = drain_pipelined_pipe_http1(
        server, eff_ip[..], pipe, now_ns, total_handled, wire_out, stage, h2_sess.ws_handoff,
        h2_sess.tls_sni[..], h1_sec,
    );
    return total_handled, ok_pipe;
}

// Incremental Sans-IO pipeline handler using PipeBuffer (RFC 9112 & System.IO.Pipelines model).
// Reads from the pipe buffer, processes all complete pipelined requests, and updates
// pipe cursors (consumed, examined) with strict monotonicity.
// Returns (total_requests_processed, ok).
fn handle_connection_pipe<B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    pipe:      core::PipeBuffer&,
    now_ns:    u64,
    wire_out:  B&,
    h2_sess:   server_internal::H2ServerSession&,
) -> i64, bool {
    var noop = wire::NoOpStage {};
    return handle_connection_pipe(server, client_ip, pipe, now_ns, wire_out, h2_sess, noop);
}

inline fn alloc_temp_h2_session(
    state:       server_internal::ReactorState&,
    pipeline:    ServerPipelineConfig&,
    server_name: const u8[:],
    now_ns:      u64,
    max_streams: u32 = 0,
) -> i64 {
    return alloc_worker_h2_session(state, pipeline, server_name, div_euclid(now_ns, 1000000), max_streams);
}

fn handle_connection_pipe_with_stage<Stage, B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    pipe:      core::PipeBuffer&,
    now_ns:    u64,
    wire_out:  B&,
    stage:     Stage&,
) -> i64, bool {
    let now_ms = div_euclid(now_ns, 1000000);
    var h2_sess = server_internal::new_h2_server_session(server.server_name[..], now_ms);
    defer server_internal::cleanup_h2_server_session(h2_sess, server.pipeline);
    let max_streams = if server.max_h2_concurrent_streams > 0 { server.max_h2_concurrent_streams } else { 100 };
    h2_sess.conn.max_concurrent_streams = min(max_streams, h2_sess.stream_slots.cap as u32);
    return handle_connection_pipe(
        server, client_ip, pipe, now_ns, wire_out, h2_sess, stage,
    );
}

fn handle_connection_pipe<B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    pipe:      core::PipeBuffer&,
    now_ns:    u64,
    wire_out:  B&,
) -> i64, bool {
    var noop = wire::NoOpStage {};
    return handle_connection_pipe_with_stage(server, client_ip, pipe, now_ns, wire_out, noop);
}

// Dispatches an HTTP `Request` through `server.pipeline` with a compile-time `<UserStage>` hook.
fn dispatch_server_request_with_stage<UserStage>(
    server:     HttpServer&,
    client_ip:  const u8[:],
    req:        const http::Request&,
    now_ns:     u64,
    res:        http::Response&,
    user_stage: UserStage&,
) -> PipelineOutcome {
    if !server.allow_trace && req.method[..] == "TRACE" {
        res.status_code = rfc::STATUS_METHOD_NOT_ALLOWED;
        http::set_header(res, "Connection", "close");
        server.requests_processed++;
        return PipelineOutcome.MethodNotAllowed;
    }
    if server.trust_proxy_headers {
        server.pipeline.trust_proxy_headers = true;
    }
    var future = server_internal::new_inline_handler_future(0);
    let outcome = execute_server_pipeline_with_stage(
        server.pipeline, server.timer, client_ip, req, now_ns, res, future, user_stage,
    );
    server.requests_processed++;
    return outcome;
}

// Probes a buffered RFC 9112 Section 7.1 chunked body slice; returns true when complete or malformed.
// Defense(h1-chunked-ready-and-hdr-cap): Walks chunk lengths and validates trailers via
// parse_chunked_trailers; removing misfires on embedded 0\r\n\r\n sequences inside chunk
// payloads.
fn is_chunked_body_ready(chunk_slice: const u8[:]) -> bool {
    var cur: i64 = 0;
    loop {
        let csize, err = http::read_chunk_size_line(chunk_slice, cur);
        if err == http::ChunkedDecodeError.UnexpectedEof { return false; }
        guard err == http::ChunkedDecodeError.None && csize <= (MAX_SERVER_BODY_LIMIT as u64) else { return true; }
        if csize == 0 {
            let tr_err = http::parse_chunked_trailers(chunk_slice, cur);
            return tr_err != http::ChunkedDecodeError.UnexpectedEof;
        }
        let sz_i = csize as i64;
        let end_data = cur + sz_i;
        let lf_pos = end_data + 1;
        let next_cur = end_data + 2;
        guard cur >= 0 && end_data >= 0 && end_data < chunk_slice.len &&
            lf_pos >= 0 && lf_pos < chunk_slice.len && next_cur <= chunk_slice.len else {
            return false;
        }
        guard chunk_slice[end_data] == '\r' && chunk_slice[lf_pos] == '\n' else { return true; }
        cur = next_cur;
    }
}

// Probes buffered HTTP/1.1 wire bytes after `\r\n\r\n` (`hdr_end`) to check if the full request body has arrived.
// Returns true immediately on header parse errors or smuggling conflicts so the main parser emits 400 Bad Request.
fn is_http1_request_ready(in_buf: const u8[:], hdr_end: i64) -> bool {
    let body_start = goose_core::add_sat_i64(hdr_end, 4);
    let probe_hdr_limit = max(body_start, 16384);
    let probe = server_internal::scan_h1_framing_probe(in_buf, hdr_end, probe_hdr_limit);
    guard probe.ok else { return true; }
    if probe.has_te && probe.has_cl { return true; }
    if probe.has_cl { return in_buf.len >= goose_core::add_sat_i64(probe.body_start, probe.parsed_cl); }
    guard probe.has_te else { return true; }
    let bs = probe.body_start;
    guard bs >= 0 && bs <= in_buf.len else { return false; }
    return is_chunked_body_ready(in_buf[bs..]);
}

// Appends `recvd` bytes from `chunk` into `in_buf` if valid and within 16 MB wire limit.
inline fn try_append_recv_chunk<InBuf, ChunkBuf>(recvd: i32, chunk: const ChunkBuf&, in_buf: InBuf&) -> bool {
    guard recvd > 0 else { return false; }
    let n = recvd as i64;
    guard n <= chunk.len && goose_core::add_sat_i64(in_buf.len, n) <= 16777216 else { return false; }
    return in_buf.try_append(chunk[..n]);
}

// Dispatches a single parsed HTTP/1.1 request through `server` and `stage`, appends the response
// into `out_wire` for pipelined cork batching, and returns true if keep-alive should continue.
inline fn should_stop(server: const HttpServer&) -> bool {
    return !server.is_running || (server.honor_shutdown_flag && net::shutdown_requested());
}

inline fn init_run_state(server: HttpServer&) {
    if server.handle_os_signals {
        let _ = net::install_shutdown_signals();
    }
    server.is_running = true;
}

// Checks whether `in_buf` contains a complete HTTP/1.1 request ready for dispatch (when not an H2 preface).
inline fn has_ready_http1_request(in_buf: const u8[:], hdr_scan_cursor: i64&) -> bool {
    guard !is_partial_h2_client_preface(in_buf) && !is_h2_client_preface(in_buf) else { return false; }
    guard !server_internal::is_invalid_connection_preface(in_buf) else { return false; }
    let hdr_end = server_internal::scan_crlfcrlf_incremental(in_buf, hdr_scan_cursor);
    guard hdr_end >= 0 else { return false; }
    return is_http1_request_ready(in_buf, hdr_end);
}

// Drives an HTTP/1.1, HTTP/2 (`h2c`), or WebSocket connection on `conn_fd` using caller-supplied buffers.
fn serve_http_connection_on_listener_buf<Stage, InBuf, FragBuf, OutBuf>(
    listener_fd:     i64,
    conn_fd:         i64,
    server:          HttpServer&,
    stage:           Stage&,
    in_buf:          InBuf&,
    ws_frag_buf:     FragBuf&,
    out_wire:        OutBuf&,
    recv_timeout_ms: u32 = 500,
) -> bool {
    guard conn_fd > 0 else { return server.is_running; }
    in_buf.clear();
    out_wire.clear();
    var peer_ip:         u8[..64] = [];
    var idle_ticks:      i64      = 0;
    var hdr_scan_cursor: i64      = 0;
    var sent_100:        bool     = false;
    var h1_started:      bool     = false;
    var phase_start_ns = core::monotonic_now().as_nanos();
    var idle_start_ns = core::monotonic_now().as_nanos();
    var proxy_verified, ok_peer = server_internal::init_listener_peer_and_proxy(
        conn_fd, server, peer_ip, out_wire,
    );
    guard ok_peer else { return server.is_running; }
    let poll_ms: u32 = min(max(recv_timeout_ms, 1), 100);

    loop {
        guard server_internal::drive_listener_proxy_preface(
            conn_fd, server, in_buf, peer_ip, out_wire, recv_timeout_ms, proxy_verified, hdr_scan_cursor,
        ) else {
            break;
        }
        if server_internal::is_http1_ingress_ready_or_over_limit(server, in_buf[..], hdr_scan_cursor) {
            h1_started = true;
            idle_ticks = 0;
            if server_internal::process_ready_http1_connection_buf(
                conn_fd, server, peer_ip[..], stage, in_buf, ws_frag_buf, out_wire, sent_100,
            ) {
                hdr_scan_cursor = 0;
                sent_100 = false;
                let now_done = core::monotonic_now().as_nanos();
                phase_start_ns = now_done;
                idle_start_ns = now_done;
                continue;
            }
            server_internal::flush_http1_cork_buf(conn_fd, out_wire);
            break;
        }
        if !server_internal::try_prebody_100_continue_buf(
            conn_fd, server, in_buf[..], hdr_scan_cursor, out_wire, sent_100,
        ) {
            break;
        }
        server_internal::flush_http1_cork_buf(conn_fd, out_wire);
        if out_wire.len > 0 { break; }
        if server_internal::is_listener_conn_deadline_exceeded(server, in_buf[..], phase_start_ns, idle_start_ns) {
            break;
        }
        let had_bytes = in_buf.len > 0;
        if !server_internal::poll_http_connection_ingress_buf(
            listener_fd, conn_fd, server, stage, in_buf, poll_ms, recv_timeout_ms, idle_ticks, h1_started,
        ) {
            break;
        }
        if !had_bytes && in_buf.len > 0 {
            phase_start_ns = core::monotonic_now().as_nanos();
        }
    }
    server_internal::flush_http1_cork_buf(conn_fd, out_wire);
    return server.is_running;
}

// Accepts and serves HTTP/1.1, HTTP/2 (`h2c`), and WebSocket connections on `listener_fd` using caller buffers.
fn serve_http_listener_buf<Stage, InBuf, FragBuf, OutBuf>(
    listener_fd:     i64,
    server:          HttpServer&,
    stage:           Stage&,
    in_buf:          InBuf&,
    ws_frag_buf:     FragBuf&,
    out_wire:        OutBuf&,
    recv_timeout_ms: u32 = 500,
) {
    guard listener_fd > 0 else { return; }
    init_run_state(server);
    var accepted: i64 = 0;
    let conn_cap: i64 = max(server.max_connections, 0);
    while !should_stop(server) && (conn_cap == 0 || accepted < conn_cap) {
        let conn = net::tcp_accept(listener_fd, 200);
        if conn <= 0 {
            continue;
        }
        server_internal::configure_accepted_tcp_conn(conn, server);
        let _ = serve_http_connection_on_listener_buf(
            listener_fd, conn, server, stage, in_buf, ws_frag_buf, out_wire, recv_timeout_ms,
        );
        net::tcp_close(conn);
        accepted += 1;
    }
    server.is_running = false;
}

// Accepts and serves HTTP/1.1, HTTP/2 (`h2c`), and WebSocket connections with caller buffers and `wire::NoOpStage`.
fn serve_http_listener_buf<InBuf, FragBuf, OutBuf>(
    listener_fd:     i64,
    server:          HttpServer&,
    in_buf:          InBuf&,
    ws_frag_buf:     FragBuf&,
    out_wire:        OutBuf&,
    recv_timeout_ms: u32 = 500,
) {
    var stage = wire::NoOpStage {};
    serve_http_listener_buf(listener_fd, server, stage, in_buf, ws_frag_buf, out_wire, recv_timeout_ms);
}

// Accepts and serves HTTP/1.1, HTTP/2 (`h2c`), and WebSocket connections with 64 KB stack buffers and `<Stage>`.
fn serve_http_listener<Stage>(
    listener_fd:     i64,
    server:          HttpServer&,
    stage:           Stage&,
    recv_timeout_ms: u32 = 500,
) {
    var in_buf:      u8[..65536] = [];
    var ws_frag_buf: u8[..65536] = [];
    var out_wire:    u8[>..]     = [];
    serve_http_listener_buf(listener_fd, server, stage, in_buf, ws_frag_buf, out_wire, recv_timeout_ms);
}

// Accepts and serves HTTP/1.1, HTTP/2 (`h2c`), and WebSocket connections with 64 KB stack buffers.
fn serve_http_listener(
    listener_fd:     i64,
    server:          HttpServer&,
    recv_timeout_ms: u32 = 500,
) {
    var stage = wire::NoOpStage {};
    serve_http_listener(listener_fd, server, stage, recv_timeout_ms);
}

inline fn response_wire_has_connection_close(wire: const u8[:]) -> bool {
    return wire.contains_fold("\r\nconnection: close\r\n");
}

// Binds and listens on a Unix Domain Socket (AF_UNIX) path (uWebSockets app.listen(path) pattern).
// Eliminates network stack TCP overhead for local IPC and sidecar communication.
// Returns listening socket handle, or -1 on error.
fn listen_unix(server: HttpServer&, path: const u8[:], backlog: i32 = 128) -> i64 {
    return net::tcp_listen_unix(path, backlog);
}

// Adopts an externally accepted or inherited socket descriptor into the server environment
// (uWebSockets us_adopt_accepted_socket pattern).
fn adopt_socket(server: HttpServer&, raw_fd: i64) -> i64 {
    return net::adopt_socket(raw_fd);
}

// Executes a live TCP accept and dispatch loop with a custom `<Stage>` hook.
fn serve_with_stage<Stage>(
    server:          HttpServer&,
    listener_fd:     i64,
    stage:           Stage&,
    max_connections: i64 = 0,
) -> i64 {
    guard listener_fd > 0 else { return 0; }
    let eff_max = server_internal::resolve_accept_conn_limit(server, max_connections);

    var ring = core::PageRingBuffer { .. };
    let ok_ring = ring.page_ring_init(65536);
    if ok_ring {
        defer ring.page_ring_close();
        return server_internal::serve_page_ring_loop(server, listener_fd, eff_max, ring, stage);
    }

    return server_internal::serve_pipe_loop(server, listener_fd, eff_max, stage);
}

// Executes a live TCP accept and dispatch loop.
// Transparently uses high-performance hardware page-mirrored ring buffer (PageRingBuffer)
// with seamless fallback to PipeBuffer for restricted environments.
fn serve(server: HttpServer&, listener_fd: i64, max_connections: i64 = 0) -> i64 {
    var noop = wire::NoOpStage {};
    return serve_with_stage(server, listener_fd, noop, max_connections);
}

fn tls_recv_pipe(
    fd:         i64,
    slot_idx:   u16,
    pipe:       core::PipeBuffer&,
    min_span:   i64 = 4096,
    timeout_ms: u32 = 5000,
) -> i32 {
    guard fd > 0 else { return -1; }
    let span, err = pipe.get_write_span(min_span);
    if err != core::IoError.None { return -1; }
    let recvd = tls::transport_recv_slice(fd, slot_idx, span, timeout_ms);
    if recvd > 0 { pipe.commit_write(recvd); }
    return recvd;
}

fn tls_flush_cork(fd: i64, slot_idx: u16, cork: core::CorkBuffer&) -> i32 {
    let slice = cork.cork_as_slice();
    guard slice.len > 0 else { return 0; }
    let sent = tls::transport_send(fd, slot_idx, slice);
    cork.cork_reset();
    return sent;
}

// Configures pluggable TLS backend settings on `srv` without partial mutation on error.
fn configure_server_tls_backend(
    srv:      HttpServer&,
    kind:     tls::TlsBackendKind,
    min_ver:  tls::TlsMinVersion = tls::TlsMinVersion.Tls13,
    cert_pem: const u8[:]        = "",
    key_pem:  const u8[:]        = "",
) -> bool {
    guard cert_pem.len <= srv.tls_cert_pem_file.cap && key_pem.len <= srv.tls_key_pem_file.cap else {
        return false;
    }
    guard (cert_pem.len == 0) == (key_pem.len == 0) else {
        return false;
    }
    var cert_buf: u8[..256] = [];
    var key_buf:  u8[..256] = [];
    guard cert_buf.try_set(cert_pem) && key_buf.try_set(key_pem) else {
        return false;
    }
    srv.tls_backend = kind;
    srv.tls_min_version = min_ver;
    srv.tls_cert_pem_file = cert_buf;
    srv.tls_key_pem_file = key_buf;
    return true;
}

// Configures server-side mutual TLS (mTLS) verification on `srv` transactionally.
// Rejects oversize CA paths or an empty CA path when `require_client_cert` is true.
fn configure_server_mtls(
    srv:                 HttpServer&,
    ca_pem_file:         const u8[:],
    require_client_cert: bool = true,
) -> bool {
    let mode = if require_client_cert { tls::TlsClientAuthMode.Required } else { tls::TlsClientAuthMode.None };
    return configure_server_mtls_mode(srv, ca_pem_file, mode);
}

// Configures server-side mutual TLS (mTLS) verification mode (`None`, `Optional`, or `Required`) on `srv`.
fn configure_server_mtls_mode(
    srv:         HttpServer&,
    ca_pem_file: const u8[:],
    mode:        tls::TlsClientAuthMode,
) -> bool {
    guard ca_pem_file.len <= srv.tls_ca_file.cap else { return false; }
    guard mode == tls::TlsClientAuthMode.None || ca_pem_file.len > 0 else { return false; }
    var ca_buf: u8[..256] = [];
    guard ca_buf.try_set(ca_pem_file) else { return false; }
    srv.tls_ca_file = ca_buf;
    srv.tls_client_auth_mode = mode;
    srv.tls_require_client_cert = mode == tls::TlsClientAuthMode.Required;
    return true;
}

// Configures default RFC 7301 length-prefixed ALPN wire protocol list on `srv` transactionally.
// Pass an empty slice to revert to the default `h2` + `http/1.1` preference list.
fn set_server_tls_alpn(srv: HttpServer&, alpn_wire: const u8[:]) -> bool {
    guard alpn_wire.len <= srv.tls_alpn_wire.cap && server_internal::is_valid_alpn_wire(alpn_wire) else {
        return false;
    }
    var alpn_buf: u8[..64] = [];
    guard alpn_buf.try_set(alpn_wire) else { return false; }
    srv.tls_alpn_wire = alpn_buf;
    return true;
}

// Configures NSS SSLKEYLOGFILE output path for TLS handshakes on `srv` transactionally.
fn set_server_tls_keylog_file(srv: HttpServer&, path: const u8[:]) -> bool {
    guard path.len <= srv.tls_keylog_file.cap else { return false; }
    var log_buf: u8[..256] = [];
    guard log_buf.try_set(path) else { return false; }
    srv.tls_keylog_file = log_buf;
    return true;
}

// Configures idle, header read, body read, and TLS handshake timeouts on `srv`,
// synchronizing `srv.timer` and `srv.pipeline.deadline_ns`.
fn set_server_timeouts(
    srv:            HttpServer&,
    idle_ms:        u64,
    read_header_ms: u32,
    read_body_ms:   u32,
    tls_hs_ms:      u32 = 5000,
) {
    srv.idle_timeout_ms = idle_ms;
    srv.read_header_timeout_ms = read_header_ms;
    srv.read_body_timeout_ms = read_body_ms;
    srv.tls_handshake_timeout_ms = tls_hs_ms;
    let deadline_ns = goose_core::mul_sat_u64(idle_ms, 1000000);
    if deadline_ns > 0 {
        srv.pipeline.deadline_ns = deadline_ns;
        srv.timer.half_deadline_ns = max(deadline_ns >> 1, 1);
    }
}

// Configures ingress DoS ceilings (header block bytes, body bytes, concurrent/accept connection cap,
// and HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS`) on `srv` and its pipeline.
fn set_server_limits(
    srv:              HttpServer&,
    max_header_bytes: i64,
    max_body_bytes:   i64,
    max_connections:  i32,
    max_h2_streams:   u32 = 100,
) {
    let eff_hdr = if max_header_bytes > 0 { max_header_bytes } else { 16384 };
    let eff_body = if max_body_bytes >= 0 { max_body_bytes } else { MAX_SERVER_BODY_LIMIT };
    let eff_conns = max(max_connections, 0);
    let eff_h2 = if max_h2_streams > 0 { max_h2_streams } else { 100 };
    srv.max_header_bytes = eff_hdr;
    srv.max_body_bytes = eff_body;
    srv.max_connections = eff_conns;
    srv.max_h2_concurrent_streams = eff_h2;
    srv.pipeline.max_header_bytes = eff_hdr;
    srv.pipeline.max_body_bytes = eff_body;
    srv.pipeline.max_h2_concurrent_streams = eff_h2;
}

// Configures automatic `Server` and `Date` header visibility on HTTP/1.1 wire responses.
fn set_server_header_visibility(srv: HttpServer&, policy: ServerHeaderPolicy) {
    srv.omit_server_header = server_internal::policy_omits_server_header(policy);
    srv.omit_date_header = server_internal::policy_omits_date_header(policy);
}

// Applies listening TCP socket tuning options (`listen_backlog`, `so_reuseport`, `tcp_nodelay`) on `srv`.
fn set_server_socket_options(srv: HttpServer&, opts: const ServerSocketOptions&) {
    srv.listen_backlog = if opts.listen_backlog > 0 { opts.listen_backlog } else { 128 };
    srv.so_reuseport = opts.so_reuseport;
    srv.tcp_nodelay = opts.tcp_nodelay;
}

// Opens a TCP listening socket bound to `srv.host:srv.port` applying backlog, SO_REUSEPORT, and TCP_NODELAY.
fn listen_http_server(srv: const HttpServer&) -> i64 {
    let backlog = if srv.listen_backlog > 0 { srv.listen_backlog } else { 128 };
    let fd = net::tcp_listen(srv.host[..], srv.port, backlog);
    guard fd > 0 else { return -1; }
    if srv.so_reuseport {
        let _ = net::tcp_set_reuseport(fd, true);
    }
    let _ = net::tcp_set_nodelay(fd, srv.tcp_nodelay);
    return fd;
}

// Performs a server-side TLS handshake over `client_fd` using `srv`'s configured TLS backend.
// Returns `(transport, negotiated_alpn, status)`; caller retains `client_fd` ownership on failure.
fn accept_tls_backend_connection(
    srv:        const HttpServer&,
    client_fd:  i64,
    alpn_wire:  const u8[:] = "",
    timeout_ms: u32         = 0,
) -> net::Transport, u8[..64], tls::TlsBackendStatus {
    var empty_alpn: u8[..64] = [];
    guard client_fd > 0 && alpn_wire.len <= 64 else {
        return net::Transport.Disconnected, empty_alpn, tls::TlsBackendStatus.Error;
    }
    var bcfg = tls::TlsBackendConfig {
        kind:        srv.tls_backend,
        min_version: srv.tls_min_version,
        is_server:   true,
        ..
    };
    let ok_cfg, cfg_err = server_internal::populate_server_tls_backend_config(srv, alpn_wire, bcfg);
    guard ok_cfg else {
        return net::Transport.Disconnected, empty_alpn, cfg_err;
    }
    let eff_timeout = if timeout_ms > 0 {
        timeout_ms
    } else if srv.tls_handshake_timeout_ms > 0 {
        srv.tls_handshake_timeout_ms
    } else {
        5000
    };
    let ep_slot, neg_alpn, st = tls::endpoint_server_handshake_fd(client_fd, bcfg, eff_timeout);
    guard st == tls::TlsBackendStatus.Ok && ep_slot >= 0 else {
        return net::Transport.Disconnected, neg_alpn, st;
    }
    return net::Transport.TlsBackend { fd: client_fd, endpoint_slot: ep_slot }, neg_alpn, tls::TlsBackendStatus.Ok;
}

inline fn serve_single_tls_conn(
    server:     HttpServer&,
    conn:       i64,
    tls_config: const tls::ServerHandshakeConfig&,
    pipe:       core::PipeBuffer&,
    cork:       core::CorkBuffer&,
    peer_ip:    u8[..64]&,
) {
    server_internal::configure_accepted_tcp_conn(conn, server);
    peer_ip.clear();
    if server.accept_proxy_protocol {
        guard server_internal::consume_tls_socket_proxy_protocol(server, conn, peer_ip) else {
            net::tcp_close(conn);
            return;
        }
    }
    var negotiated_sni: u8[..255] = [];
    let slot_idx, ok_hs = server_internal::server_accept_tls_handshake_with_sni(
        server, conn, tls_config, negotiated_sni,
    );
    guard ok_hs else {
        net::tcp_close(conn);
        return;
    }
    defer tls::transport_close(conn, slot_idx);
    pipe.pipe_reset();
    cork.cork_reset();
    if peer_ip.len == 0 {
        net::tcp_get_peer_ip(conn, peer_ip);
    }
    let now_ms = div_euclid(core::monotonic_now().as_nanos(), 1000000);
    var h2_sess = server_internal::new_h2_server_session(server.server_name[..], now_ms);
    defer server_internal::cleanup_h2_server_session(h2_sess, server.pipeline);
    let max_streams = if server.max_h2_concurrent_streams > 0 { server.max_h2_concurrent_streams } else { 100 };
    h2_sess.conn.max_concurrent_streams = min(max_streams, h2_sess.stream_slots.cap as u32);
    let _ = h2_sess.tls_sni.try_set(negotiated_sni[..]);
    h2_sess.is_tls_conn = true;
    h2_sess.sni_registry = server.sni_registry;
    if server.accept_proxy_protocol {
        h2_sess.proxy_done = true;
        let _ = h2_sess.proxy_ip.try_set(peer_ip[..]);
    }
    while !should_stop(server) {
        if !server_internal::step_tls_loop_conn_sess(server, conn, slot_idx, peer_ip[..], pipe, cork, h2_sess) {
            break;
        }
    }
}

// Executes a live TLS 1.3 HTTPS accept and dispatch loop using PipeBuffer and TLS record AEAD.
fn serve_tls(
    server:          HttpServer&,
    listener_fd:     i64,
    tls_config:      const tls::ServerHandshakeConfig&,
    max_connections: i64 = 0,
) -> i64 {
    guard listener_fd > 0 else { return 0; }
    var pipe = core::new_pipe_buffer();
    var cork = core::new_cork_buffer();
    var peer_ip:      u8[..64] = [];
    var total_served: i64      = 0;
    let eff_max = server_internal::resolve_accept_conn_limit(server, max_connections);
    init_run_state(server);

    while !should_stop(server) && (eff_max == 0 || total_served < eff_max) {
        let conn = net::tcp_accept(listener_fd, 200);
        if conn <= 0 { continue; }
        serve_single_tls_conn(server, conn, tls_config, pipe, cork, peer_ip);
        total_served += 1;
    }
    server.is_running = false;
    return total_served;
}

fn dispatch_page_ring_stripped<Stage, B>(
    server:    HttpServer&,
    eff_ip:    const u8[:],
    ring:      core::PageRingBuffer&,
    eff_slice: const u8[:],
    now_ns:    u64,
    wire_out:  B&,
    h2_sess:   server_internal::H2ServerSession&,
    stage:     Stage&,
) -> i64, bool {
    h2_sess.ws_handoff = server_internal::H1WsUpgradeHandoff { .. };
    if h2_sess.preface_handled ||
        (!h2_sess.h1_mode_locked && (is_partial_h2_client_preface(eff_slice) || is_h2_client_preface(eff_slice))) {
        var h2_done = false;
        var h2_ok = true;
        let h2_cnt = server_internal::handle_page_ring_h2_preface(
            server, eff_ip, ring, eff_slice, now_ns, wire_out, h2_sess, h2_done, h2_ok, stage,
        );
        return h2_cnt, h2_ok;
    }
    h2_sess.h1_mode_locked = true;

    let h1_sec = if h2_sess.is_tls_conn {
        server_internal::H1TransportSecurity.Tls
    } else {
        server_internal::H1TransportSecurity.Plaintext
    };
    let total_handled, total_consumed, ok_pipe, wants_close, ws_handoff = handle_wire_pipelined_stream_inner(
        server, eff_ip, eff_slice, now_ns, wire_out, stage, h2_sess.tls_sni[..], false, h1_sec,
    );
    h2_sess.ws_handoff = ws_handoff;
    if !ok_pipe {
        ring.page_ring_clear();
        return total_handled, false;
    }
    if total_consumed > 0 {
        ring.page_ring_discard(total_consumed);
    }
    if wants_close && !ws_handoff.upgraded {
        ring.page_ring_clear();
    }
    return total_handled, true;
}

fn resolve_page_ring_proxy_preface<B>(
    server:    const HttpServer&,
    ring:      core::PageRingBuffer&,
    h2_sess:   server_internal::H2ServerSession&,
    eff_ip:    u8[..64]&,
    eff_slice: const u8[:],
    wire_out:  B&,
) -> const u8[:], ProxyPrefaceStatus {
    guard server.accept_proxy_protocol else { return eff_slice, ProxyPrefaceStatus.Ready; }
    if h2_sess.proxy_done {
        if h2_sess.proxy_ip.len > 0 {
            set_bounded_slice(eff_ip, h2_sess.proxy_ip[..]);
        }
        return eff_slice, ProxyPrefaceStatus.Ready;
    }
    guard is_trusted_proxy_protocol_peer(server, eff_ip[..]) else {
        serialize_bad_request_error(server.server_name[..], wire_out);
        ring.page_ring_clear();
        return eff_slice, ProxyPrefaceStatus.Error;
    }
    if server_internal::is_partial_proxy_preface(eff_slice, 536) {
        return eff_slice, ProxyPrefaceStatus.NeedMore;
    }
    let stripped, ok_pp = server_internal::strip_required_proxy_preface(server, eff_slice, eff_ip, wire_out);
    guard ok_pp else {
        ring.page_ring_clear();
        return eff_slice, ProxyPrefaceStatus.Error;
    }
    let pp_len = goose_core::sub_sat_i64(eff_slice.len, stripped.len);
    if pp_len > 0 {
        ring.page_ring_discard(pp_len);
    }
    h2_sess.proxy_done = true;
    let _ = h2_sess.proxy_ip.try_set(eff_ip[..]);
    let st = if stripped.len > 0 { ProxyPrefaceStatus.Ready } else { ProxyPrefaceStatus.NeedMore };
    return stripped, st;
}

fn handle_connection_page_ring_scratch_h2<Stage, B>(
    server:     HttpServer&,
    client_ip:  const u8[:],
    ring:       core::PageRingBuffer&,
    now_ns:     u64,
    wire_out:   B&,
    peek_chunk: server_internal::ReactorIngressBuf&,
    h2_sess:    server_internal::H2ServerSession&,
    stage:      Stage&,
) -> i64, bool {
    if server.trust_proxy_headers {
        server.pipeline.trust_proxy_headers = true;
    }
    guard ring.count > 0 else { return 0, true; }

    server_internal::ensure_reactor_ingress_buf(peek_chunk);
    peek_chunk.len = 0;
    let peek_n = ring.page_ring_peek(peek_chunk.bytes[..]);
    guard peek_n > 0 && peek_n <= peek_chunk.bytes.len else { return 0, true; }
    var eff_ip: u8[..64] = [];
    set_bounded_slice(eff_ip, client_ip);

    let eff_slice, p_status = resolve_page_ring_proxy_preface(
        server, ring, h2_sess, eff_ip, peek_chunk.bytes[..peek_n], wire_out,
    );
    guard p_status == ProxyPrefaceStatus.Ready else {
        return 0, p_status == ProxyPrefaceStatus.NeedMore;
    }

    return dispatch_page_ring_stripped(
        server, eff_ip[..], ring, eff_slice, now_ns, wire_out, h2_sess, stage,
    );
}

fn handle_connection_page_ring_scratch<Stage, B>(
    server:     HttpServer&,
    client_ip:  const u8[:],
    ring:       core::PageRingBuffer&,
    now_ns:     u64,
    wire_out:   B&,
    peek_chunk: server_internal::ReactorIngressBuf&,
    stage:      Stage&,
) -> i64, bool {
    var tmp_h2 = server_internal::new_h2_server_session(server.server_name[..], div_euclid(now_ns, 1000000));
    // Defense(page-ring-h2-cleanup): Releases partial H2 streams and pipeline slabs before return.
    defer server_internal::cleanup_h2_server_session(tmp_h2, server.pipeline);
    return handle_connection_page_ring_scratch_h2(
        server, client_ip, ring, now_ns, wire_out, peek_chunk, tmp_h2, stage,
    );
}

fn handle_connection_page_ring<Stage, B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    ring:      core::PageRingBuffer&,
    now_ns:    u64,
    wire_out:  B&,
    stage:     Stage&,
) -> i64, bool {
    var peek_chunk = server_internal::ReactorIngressBuf { .. };
    return handle_connection_page_ring_scratch(
        server, client_ip, ring, now_ns, wire_out, peek_chunk, stage,
    );
}

fn handle_connection_page_ring<B>(
    server:    HttpServer&,
    client_ip: const u8[:],
    ring:      core::PageRingBuffer&,
    now_ns:    u64,
    wire_out:  B&,
) -> i64, bool {
    var noop = wire::NoOpStage {};
    return handle_connection_page_ring(server, client_ip, ring, now_ns, wire_out, noop);
}

// Executes a live TCP accept and dispatch loop explicitly using PageRingBuffer.
fn serve_page_ring(server: HttpServer&, listener_fd: i64, max_connections: i64 = 0) -> i64 {
    guard listener_fd > 0 else { return 0; }
    let eff_max = server_internal::resolve_accept_conn_limit(server, max_connections);
    var ring = core::PageRingBuffer { .. };
    let ok = ring.page_ring_init(65536);
    guard ok else { return 0; }
    defer ring.page_ring_close();
    return server_internal::serve_page_ring_loop(server, listener_fd, eff_max, ring);
}

inline fn build_mmap_ok_headers(content_type: const u8[:], size: u64, hdr_buf: u8[..512]&) {
    hdr_buf.append("HTTP/1.1 200 OK\r\nContent-Type: ");
    hdr_buf.append(content_type);
    hdr_buf.append("\r\nContent-Length: ");
    size.format_u64_dec(hdr_buf);
    hdr_buf.append("\r\nConnection: keep-alive\r\n\r\n");
}

inline fn is_safe_trusted_static_path(path: const u8[:]) -> bool {
    guard path.len > 0 && !path.contains_byte(0) else { return false; }
    var rem = path;
    while rem.len > 0 {
        let seg_s, tail_s, has_s = rem.split_once_byte('/');
        let seg_b, tail_b, has_b = rem.split_once_byte('\\');
        let use_b = has_b && (!has_s || seg_b.len < seg_s.len);
        let seg = if use_b { seg_b } else { seg_s };
        if seg == ".." || seg.eq_ascii_fold("%2e%2e") {
            return false;
        }
        rem = if use_b { tail_b } else if has_s { tail_s } else { "" };
    }
    return true;
}

// Decodes a relative static URL path inside a jailed root, rejecting NUL bytes, backslashes, and `..` traversal.
//
// Example:
//   req_path = "/assets/app.js?v=1", out_rel = []
//   returns: ok = true, out_rel = "assets/app.js"
fn decode_static_rel_path<B>(req_path: const u8[:], out_rel: B&) -> bool {
    out_rel.clear();
    let no_q, _, _ = req_path.partition_byte('?');
    let clean_raw, _, _ = no_q.partition_byte('#');
    guard clean_raw.len > 0 && !clean_raw.contains_byte(0) &&
        !clean_raw.contains_byte('\\') && !clean_raw.contains_byte(':') else {
        return false;
    }
    var dec: u8[..1024] = [];
    let raw_n = clean_raw.len;
    var i: i64 = 0;
    while i < raw_n {
        let b = clean_raw[i];
        if b == '%' {
            guard i + 2 < clean_raw.len else { return false; }
            let hi = goose_core::hex_digit_to_val(clean_raw[i + 1]);
            let lo = goose_core::hex_digit_to_val(clean_raw[i + 2]);
            guard hi >= 0 && lo >= 0 else { return false; }
            let db = ((hi << 4) | lo) as u8;
            guard db != 0 && db != '\\' && db != ':' else { return false; }
            guard dec.try_push(db) else { return false; }
            i += 3;
            continue;
        }
        guard dec.try_push(b) else { return false; }
        i += 1;
    }
    var rem = dec[..].trim_start_byte('/');
    while rem.len > 0 {
        let seg, tail, has_slash = rem.split_once_byte('/');
        rem = if has_slash { tail.trim_start_byte('/') } else { "" };
        if seg.len == 0 || seg == "." { continue; }
        guard seg != ".." else {
            out_rel.clear();
            return false;
        }
        if out_rel.len > 0 && !out_rel.try_push('/') {
            out_rel.clear();
            return false;
        }
        guard out_rel.try_append(seg) else {
            out_rel.clear();
            return false;
        }
    }
    return out_rel.len > 0;
}

fn open_jailed_static_mmap(
    root_dir: const u8[:],
    req_path: const u8[:],
) -> core::MmapFile, i32 {
    let clean_root = root_dir.trim_end_bytes("/\\");
    guard clean_root.len > 0 && clean_root.len < 1024 && !clean_root.contains_byte(0) else {
        return core::MmapFile {}, -2;
    }
    var rel: u8[..1024] = [];
    guard decode_static_rel_path(req_path, rel) else {
        return core::MmapFile {}, -2;
    }
    return core::mmap_file_open_jailed(clean_root, rel[..]);
}

fn compute_static_file_etag(mf: core::MmapFile&, out_etag: u8[..64]&) -> bool {
    out_etag.clear();
    guard mf.size <= 0x7FFFFFFFFFFFFFFE else { return false; }
    var h = 14695981039346656037 as u64;
    h = (h ^ mf.size) * 1099511628211;
    var buf: u8[4096] = [0; 4096];
    let total = mf.size as i64;
    var off: i64 = 0;
    while off < total {
        let ask = min(total - off, buf.len);
        guard ask > 0 && ask <= buf.len else { break; }
        let n, ok_r = mf.mmap_file_read(off as u64, buf[..ask]);
        guard ok_r && n > 0 && n <= buf.len else { return false; }
        for b in buf[..n] {
            h = (h ^ b) * 1099511628211;
        }
        off += n;
    }
    guard off == total else { return false; }
    guard out_etag.try_push('"') else { return false; }
    mf.size.format_u64_hex(out_etag, false);
    guard out_etag.try_push('-') else { return false; }
    h.format_u64_hex(out_etag, false);
    return out_etag.try_push('"');
}

// StaticRangeEmitKind selects the HTTP status line and body emission mode used by
// `emit_static_wire_range` when serving memory-mapped static files.
enum StaticRangeEmitKind {
    // Emit `200 OK` with the full file contents.
    FullGet,
    // Emit `206 Partial Content` with a `Content-Range` header and inclusive byte range
    // `[start_off..end_inc + 1]` (`(end_inc - start_off) + 1` bytes when non-empty;
    // e.g. `start_off = 0, end_inc = 0` emits 1 byte).
    PartialGet,
    // Emit `200 OK` with `Content-Length` and headers only (no body bytes written).
    FullHead,
}

fn emit_static_wire_range<B>(
    mf:           core::MmapFile&,
    content_type: const u8[:],
    etag:         const u8[:],
    start_off:    i64,
    end_inc:      i64,
    mode:         StaticRangeEmitKind,
    wire_out:     B&,
) -> bool {
    let is_partial = mode == StaticRangeEmitKind.PartialGet;
    let is_head = mode == StaticRangeEmitKind.FullHead;
    let body_len = if mf.size == 0 { 0 } else { (end_inc - start_off) + 1 };
    guard body_len >= 0 && (mf.size == 0 || (start_off >= 0 && end_inc < (mf.size as i64))) else {
        return false;
    }
    var hdr_buf: u8[..768] = [];
    let status_line = if is_partial { "HTTP/1.1 206 Partial Content\r\n" } else { "HTTP/1.1 200 OK\r\n" };
    guard hdr_buf.try_append(status_line) &&
        hdr_buf.try_append("Content-Type: ") && hdr_buf.try_append(content_type) &&
        hdr_buf.try_append("\r\nAccept-Ranges: bytes\r\nETag: ") && hdr_buf.try_append(etag) &&
        hdr_buf.try_append("\r\n") else {
        return false;
    }
    if is_partial {
        guard hdr_buf.try_append("Content-Range: bytes ") else { return false; }
        (start_off as u64).format_u64_dec(hdr_buf);
        guard hdr_buf.try_push('-') else { return false; }
        (end_inc as u64).format_u64_dec(hdr_buf);
        guard hdr_buf.try_push('/') else { return false; }
        mf.size.format_u64_dec(hdr_buf);
        guard hdr_buf.try_append("\r\n") else { return false; }
    }
    guard hdr_buf.try_append("Content-Length: ") else { return false; }
    (body_len as u64).format_u64_dec(hdr_buf);
    guard hdr_buf.try_append("\r\nConnection: keep-alive\r\n\r\n") else { return false; }

    let prev_len = wire_out.len;
    var committed = false;
    defer if !committed { wire_out.resize(prev_len); };
    guard wire_out.try_append(hdr_buf[..]) else { return false; }
    if is_head || body_len == 0 {
        committed = true;
        return true;
    }
    var chunk_buf: u8[4096] = [0; 4096];
    var cur = start_off;
    let limit = start_off + body_len;
    while cur < limit {
        let ask = min(limit - cur, chunk_buf.len);
        guard ask > 0 && ask <= chunk_buf.len else { break; }
        let n, r_ok = mf.mmap_file_read(cur as u64, chunk_buf[..ask]);
        guard r_ok && n > 0 && n <= chunk_buf.len else { return false; }
        guard wire_out.try_append(chunk_buf[..n]) else { return false; }
        cur += n;
    }
    committed = cur == limit;
    return committed;
}

// Serves a static file strictly jailed inside `root_dir` with ETag/304 and Range/206/416 support (RFC 9110 §14).
fn serve_static_jailed<B>(
    root_dir:     const u8[:],
    req:          const http::Request&,
    content_type: const u8[:],
    wire_out:     B&,
) -> bool {
    guard content_type.len <= 384 else { return false; }
    var mf, rc = open_jailed_static_mmap(root_dir, req.url[..]);
    guard rc == 0 else {
        let err_status = if rc == -2 { rfc::STATUS_FORBIDDEN } else { rfc::STATUS_NOT_FOUND };
        var err_res = http::Response { status_code: err_status, .. };
        serialize_http1_response(err_res, "goose-wing", wire_out);
        return false;
    }
    defer mf.mmap_file_close();
    guard mf.size <= 0x7FFFFFFFFFFFFFFE else { return false; }

    var etag: u8[..64] = [];
    guard compute_static_file_etag(mf, etag) else { return false; }
    let is_head = req.method[..] == rfc::METHOD_HEAD;
    let inm = http::header(req, "if-none-match");
    if inm.len > 0 && (req.method[..] == rfc::METHOD_GET || is_head) {
        let parsed_tag = http::parse_etag(etag[..]);
        if http::match_if_none_match(inm, parsed_tag) {
            var r304 = http::Response { status_code: rfc::STATUS_NOT_MODIFIED, .. };
            http::set_header(r304, "ETag", etag[..]);
            http::set_header(r304, "Accept-Ranges", "bytes");
            serialize_http1_response(r304, "goose-wing", wire_out);
            return true;
        }
    }

    let range_hdr = http::header(req, "range");
    if range_hdr.len > 0 && req.method[..] == rfc::METHOD_GET {
        let if_range = http::header(req, "if-range");
        let range_allowed = if_range.len == 0 || http::evaluate_if_range(if_range, etag[..], 0);
        if range_allowed {
            let rset, rerr = http::parse_range_header(range_hdr, mf.size as i64, true, 8);
            if rerr != http::RangeError.None || !rset.is_satisfiable || rset.ranges.len == 0 {
                var cr: u8[..64] = [];
                let _ = cr.try_append("bytes */");
                mf.size.format_u64_dec(cr);
                var r416 = http::Response { status_code: rfc::STATUS_RANGE_NOT_SATISFIABLE, .. };
                http::set_header(r416, "Content-Range", cr[..]);
                serialize_http1_response(r416, "goose-wing", wire_out);
                return true;
            }
            let r0 = rset.ranges[0];
            return emit_static_wire_range(
                mf, content_type, etag[..], r0.start, r0.end_pos, StaticRangeEmitKind.PartialGet, wire_out,
            );
        }
    }

    let end_inc = if mf.size == 0 { 0 } else { (mf.size as i64) - 1 };
    let mode = if is_head { StaticRangeEmitKind.FullHead } else { StaticRangeEmitKind.FullGet };
    return emit_static_wire_range(mf, content_type, etag[..], 0, end_inc, mode, wire_out);
}

// Defense(mmap-wire-rollback): Resizes wire_out back to prev_len unless
// verify_mmap_transfer_complete succeeds; removing leaves partial static headers in wire_out.
fn write_static_mmap_wire_opened<B>(
    mf:           core::MmapFile&,
    content_type: const u8[:],
    wire_out:     B&,
) -> bool {
    guard mf.size <= 0x7FFFFFFFFFFFFFFE else { return false; }

    var hdr_buf: u8[..512] = [];
    build_mmap_ok_headers(content_type, mf.size, hdr_buf);

    let prev_len = wire_out.len;
    var committed = false;
    defer if !committed { wire_out.resize(prev_len); };
    guard wire_out.try_append(hdr_buf[..]) else { return false; }

    var chunk_buf: u8[4096] = [0; 4096];
    let total = mf.size as i64;
    var offset: i64 = 0;
    while offset < total {
        let ask = min(total - offset, chunk_buf.len);
        guard ask > 0 && ask <= chunk_buf.len else { break; }
        let n, r_ok = mf.mmap_file_read(offset as u64, chunk_buf[..ask]);
        guard r_ok && n > 0 && n <= chunk_buf.len else { break; }
        guard wire_out.try_append(chunk_buf[..n]) else { return false; }
        offset += n;
    }
    committed = server_internal::verify_mmap_transfer_complete(
        offset as u64, mf.size, prev_len, hdr_buf.len, wire_out.len,
    );
    return committed;
}

fn write_static_mmap_wire_from_path<B>(
    fs_path:      const u8[:],
    content_type: const u8[:],
    wire_out:     B&,
) -> bool {
    guard content_type.len <= 384 else { return false; }
    var mf, ok = core::mmap_file_open(fs_path);
    guard ok else { return false; }
    defer mf.mmap_file_close();
    return write_static_mmap_wire_opened(mf, content_type, wire_out);
}

fn send_static_mmap_fd_opened(
    sock_fd:      i64,
    mf:           core::MmapFile&,
    content_type: const u8[:],
) -> bool {
    guard sock_fd > 0 && mf.size <= 0x7FFFFFFF else { return false; }

    var hdr_buf: u8[..512] = [];
    build_mmap_ok_headers(content_type, mf.size, hdr_buf);

    let sent_hdr = net_internal::native_tcp_send(sock_fd, hdr_buf[..]);
    guard sent_hdr == (hdr_buf.len as i32) else { return false; }

    guard mf.size > 0 else { return true; }
    let sent_body, body_ok = mf.mmap_file_send(0, mf.size as u32, sock_fd);
    return body_ok && (sent_body as u64) == mf.size;
}

fn send_static_mmap_fd_from_path(
    sock_fd:      i64,
    fs_path:      const u8[:],
    content_type: const u8[:],
) -> bool {
    guard sock_fd > 0 && content_type.len <= 384 else { return false; }
    var mf, ok = core::mmap_file_open(fs_path);
    guard ok else { return false; }
    defer mf.mmap_file_close();
    return send_static_mmap_fd_opened(sock_fd, mf, content_type);
}

// Serves a relative static file jailed inside `root_dir` into `wire_out`.
fn serve_static_mmap_file_jailed<B>(
    root_dir:     const u8[:],
    rel_path:     const u8[:],
    content_type: const u8[:],
    wire_out:     B&,
) -> bool {
    guard content_type.len <= 384 else { return false; }
    var mf, rc = open_jailed_static_mmap(root_dir, rel_path);
    guard rc == 0 else { return false; }
    defer mf.mmap_file_close();
    return write_static_mmap_wire_opened(mf, content_type, wire_out);
}

// Serves a static file using memory-mapped pages directly to the wire response buffer.
fn serve_static_mmap_file<B>(
    path:         const u8[:],
    content_type: const u8[:],
    wire_out:     B&,
) -> bool {
    guard is_safe_trusted_static_path(path) else { return false; }
    return write_static_mmap_wire_from_path(path, content_type, wire_out);
}

// Sends a static file strictly jailed inside `root_dir` from kernel memory-mapped pages to `sock_fd`.
fn send_static_mmap_file_jailed(
    sock_fd:      i64,
    root_dir:     const u8[:],
    rel_path:     const u8[:],
    content_type: const u8[:],
) -> bool {
    guard sock_fd > 0 && content_type.len <= 384 else { return false; }
    var mf, rc = open_jailed_static_mmap(root_dir, rel_path);
    guard rc == 0 else { return false; }
    defer mf.mmap_file_close();
    return send_static_mmap_fd_opened(sock_fd, mf, content_type);
}

// Sends a static file directly from kernel memory-mapped pages to a socket with zero user-space copying.
fn send_static_mmap_file(
    sock_fd:      i64,
    path:         const u8[:],
    content_type: const u8[:],
) -> bool {
    guard is_safe_trusted_static_path(path) else { return false; }
    return send_static_mmap_fd_from_path(sock_fd, path, content_type);
}

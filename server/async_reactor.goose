// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Inversion-of-control async HTTP/1.1 & HTTP/2 server reactor built over `core::host_*` push links.
// Coexists with external protocol drivers (DB pools, timers, custom sockets) on one `NetHost` loop,
// suspending async route handlers via `WakeToken` and resuming HTTP egress on `LinkEventKind.Wake`.
// ============================================================================
// Async Server Reactor over core::host_* Push Links (server/async_reactor.goose)
// ----------------------------------------------------------------------------
//   NetHost push events -> AsyncServerReactor -> StageDriverBridge<Stage, Driver>
//     -> suspend route handler -> WakeToken -> LinkEventKind.Wake -> resume egress
//
// Usage:
//   let ok = server::async_reactor_listen_http(host, reactor, addr);
//   let n = server::async_reactor_step(host, srv, reactor, app, 10, now_ns);
// ============================================================================
namespace wing_server;

import std;
import core;
import net.driver;
import net.io_host;
import tls;
import realtime.websocket;
import .router;
import .pool;
import .pipeline;
import .h1_codec;
import .h2_mux_types_internal;
import .h2_mux_frames_internal;
import .h2_mux_streams_internal;
import .server;
import .reactor_async_internal;
import .reactor_conn_internal;
import .reactor_io_internal;
import .reactor_accel_internal;
import .server_h1_internal;
import .server_fast_l0_internal;
import .server_transport_internal;
import .pipeline_internal;
import .h1_codec_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace realtime = wing_realtime;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace wire = wing_wire;

const ASYNC_LISTENER_TAG_HTTP: u64 = 0;

const ASYNC_LISTENER_TAG_TLS: u64 = 1;

const ASYNC_REACTOR_MAX_CONNS: i64 = 1048576;

const ASYNC_REACTOR_MAX_H2: i64 = 4096;

const ASYNC_REACTOR_MAX_PARKED: i64 = 65536;

root struct AsyncServerReactor {
    listener_link:         core::IoLink                            = core::IoLink { .. },
    tls_listener_link:     core::IoLink                            = core::IoLink { .. },
    tls_cfg:               tls::TlsBackendConfig                   = tls::TlsBackendConfig { .. },
    cur_now_ns:            u64                                     = 0,
    cur_date_sec:          i64                                     = 0,
    next_conn_seq:         u32                                     = 1,
    buf_items:             u8[>..]                                 = [],
    buf_free:              server_internal::PooledBufSpan[>..<]    = [],
    link_to_conn:          i32[>..]                                = [],
    conns:                 server_internal::AsyncHttpConn[>..]     = [],
    free_conns:            i32[>..<]                               = [],
    h2_sessions:           server_internal::H2ServerSession[>..]   = [],
    h2_in_use:             bool[>..]                               = [],
    h2_free:               i32[>..<]                               = [],
    ws_sessions:           realtime::WebSocketSession[>..]         = [],
    ws_in_use:             bool[>..]                               = [],
    free_ws:               i32[>..<]                               = [],
    tls_sessions:          tls::TlsEndpoint[>..]                   = [],
    tls_in_use:            bool[>..]                               = [],
    free_tls:              i32[>..<]                               = [],
    tls_plain_scratch:     u8[16384]                               = [0; 16384],
    tls_wire_scratch:      u8[16384]                               = [0; 16384],
    ws_pending_conns:      i32[>..]                                = [],
    http_pending_conns:    i32[>..]                                = [],
    parked:                server_internal::ParkedHttpRequest[>..] = [],
    free_parked:           i32[>..<]                               = [],
    tx_scratch:            u8[..65536]                             = [],
    tx_wire_buf:           u8[>..]                                 = [],
    req_scratch:           http::Request                           = http::Request { .. },
    res_scratch:           http::Response                          = http::Response { .. },
    total_served:          i64                                     = 0,
    total_wakes_delivered: i64                                     = 0,
    total_stale_wakes:     i64                                     = 0,
    last_sweep_ns:         u64                                     = 0,
    pending_tx_conns:      i64                                     = 0,
}

// Adapter combining an HTTP `<Stage>` with an external `<Driver>` for `serve_reactor_with_io`.
struct StageDriverBridge<Stage, Driver> {
    stage:  Stage,
    driver: Driver,
}

inline fn on_server_stage<Stage, Driver>(
    bridge: StageDriverBridge<Stage, Driver>&,
    phase:  wire::ServerHookPhase,
    cfg:    ServerPipelineConfig&,
    req:    const http::Request&,
    ctx:    ServerStageCtx&,
    res:    http::Response&,
) -> wire::StageVerdict {
    return on_server_stage(bridge.stage, phase, cfg, req, ctx, res);
}

inline fn wing_core::on_link_event<Stage, Driver, H>(
    bridge: server::StageDriverBridge<Stage, Driver>&,
    host:   H&,
    ev:     const core::LinkEvent&,
) {
    core::on_link_event(bridge.driver, host, ev);
}

// Registers a pre-established HTTP client `IoLink` (e.g. a virtual pair endpoint) on `reactor`.
fn async_reactor_register_client_link(reactor: AsyncServerReactor&, link: core::IoLink) -> i64 {
    guard core::io_link_is_valid(link) else { return -1; }
    let lslot = core::io_link_slot(link);
    guard lslot >= 0 && lslot < net_internal::NET_HOST_MAX_LINKS else { return -1; }

    var idx: i64 = -1;
    if reactor.free_conns.len > 0 {
        idx = reactor.free_conns.pop();
    } else {
        guard reactor.conns.len < ASYNC_REACTOR_MAX_CONNS else { return -1; }
        idx = reactor.conns.len;
        reactor.conns.push(server_internal::AsyncHttpConn { .. });
    }
    guard idx >= 0 && idx < reactor.conns.len else { return -1; }
    if lslot >= reactor.link_to_conn.len {
        push_n(reactor.link_to_conn, -1 as i32, lslot + 1 - reactor.link_to_conn.len);
    }
    guard lslot < reactor.link_to_conn.len else { return -1; }

    reactor.next_conn_seq = server_internal::next_non_zero_seq_u32(reactor.next_conn_seq);
    reactor.conns[idx] = server_internal::AsyncHttpConn {
        link:           link,
        req_seq:        reactor.next_conn_seq,
        last_active_ns: reactor.cur_now_ns,
        in_use:         true,
        ..
    };
    reactor.link_to_conn[lslot] = idx as i32;
    return idx;
}

inline fn dispatch_host_ctx_event<App>(
    reactor: AsyncServerReactor&,
    host:    net::Host&,
    server:  HttpServer&,
    app:     App&,
    ev:      const core::LinkEvent&,
) {
    server_internal::handle_async_reactor_event(host, server, reactor, app, ev);
}

// Opens an HTTP listener (TCP or Unix domain) managed by `reactor` on `host`.
fn async_reactor_listen_http(
    host:    net::Host&,
    reactor: AsyncServerReactor&,
    addr:    core::ConnectAddr,
    backlog: i32 = 128,
) -> bool {
    let lnk, err = core::host_listen(
        host, addr, core::IO_OWNER_HTTP_SERVER, ASYNC_LISTENER_TAG_HTTP, backlog,
    );
    guard err == core::IoError.None && core::io_link_is_valid(lnk) else { return false; }
    reactor.listener_link = lnk;
    return true;
}

// Opens a TLS/HTTPS listener managed by `reactor` on `host` using `server`'s TLS config.
fn async_reactor_listen_tls(
    host:      net::Host&,
    server:    const HttpServer&,
    reactor:   AsyncServerReactor&,
    addr:      core::ConnectAddr,
    alpn_wire: const u8[:] = "",
    backlog:   i32         = 128,
) -> bool {
    var cfg = tls::TlsBackendConfig {
        kind:                server.tls_backend,
        min_version:         server.tls_min_version,
        is_server:           true,
        require_client_cert: server.tls_require_client_cert,
        client_auth_mode:    server.tls_client_auth_mode,
        ..
    };
    guard cfg.cert_pem_file.try_set(server.tls_cert_pem_file[..]) &&
        cfg.key_pem_file.try_set(server.tls_key_pem_file[..]) &&
        cfg.ca_file.try_set(server.tls_ca_file[..]) &&
        cfg.alpn_wire.try_set(alpn_wire) else {
        return false;
    }
    let lnk, err = core::host_listen(
        host, addr, core::IO_OWNER_HTTP_SERVER, ASYNC_LISTENER_TAG_TLS, backlog,
    );
    guard err == core::IoError.None && core::io_link_is_valid(lnk) else { return false; }
    reactor.tls_cfg = cfg;
    reactor.tls_listener_link = lnk;
    return true;
}

// Runs one non-blocking event-loop pass across HTTP connections and external `<App>` drivers.
fn async_reactor_step<App>(
    host:       net::Host&,
    server:     HttpServer&,
    reactor:    AsyncServerReactor&,
    app:        App&,
    timeout_ms: i64,
    now_ns:     u64,
) -> i32 {
    server.pipeline.trust_proxy_headers = server.pipeline.trust_proxy_headers || server.trust_proxy_headers;
    reactor.cur_now_ns = now_ns;
    reactor.cur_date_sec = server_internal::nanos_to_http_date_sec(now_ns);
    server_internal::sweep_async_reactor_timeouts(host, server, reactor, now_ns);
    server_internal::drain_async_ws_continuations(host, server, reactor, app);
    server_internal::drain_async_http_continuations(host, server, reactor, app);
    server_internal::emit_app_pump(host, app);
    let has_cont = reactor.ws_pending_conns.len > 0 || reactor.http_pending_conns.len > 0;
    let eff_tmo = if has_cont {
        0
    } else {
        server_internal::calc_async_tx_stall_wait_ms(reactor, now_ns, timeout_ms)
    };
    return net::link_poll_dispatch_ctx(host, reactor, server, app, eff_tmo, now_ns);
}

// Runs an integrated event loop serving HTTP on `addr` using a mutable `<App>`
// implementing both `on_server_stage` and `on_link_event` with zero copying.
fn serve_reactor_with_app<App>(
    host:            net::Host&,
    server:          HttpServer&,
    reactor:         AsyncServerReactor&,
    addr:            core::ConnectAddr,
    app:             App&,
    backlog:         i32 = 128,
    max_iters:       i64 = 0,
    poll_timeout_ms: i64 = 10,
) -> bool {
    guard async_reactor_listen_http(host, reactor, addr, backlog) else { return false; }
    server.is_running = true;
    var iter: i64 = 0;
    while server.is_running && (max_iters <= 0 || iter < max_iters) {
        if max_iters > 0 { iter += 1; }
        let _ = async_reactor_step(host, server, reactor, app, poll_timeout_ms, core::monotonic_now().as_nanos());
    }
    if core::io_link_is_valid(reactor.listener_link) {
        let _ = core::host_close(host, reactor.listener_link);
        reactor.listener_link = core::IoLink { .. };
    }
    return true;
}

// Runs an integrated event loop serving HTTP on `addr` while driving `<Stage>` and `<Driver>` together.
fn serve_reactor_with_io<Stage, Driver>(
    host:            net::Host&,
    server:          HttpServer&,
    reactor:         AsyncServerReactor&,
    addr:            core::ConnectAddr,
    stage:           Stage,
    driver:          Driver,
    backlog:         i32 = 128,
    max_iters:       i64 = 0,
    poll_timeout_ms: i64 = 10,
) -> bool {
    var bridge = StageDriverBridge<Stage, Driver> { stage: stage, driver: driver };
    return serve_reactor_with_app(host, server, reactor, addr, bridge, backlog, max_iters, poll_timeout_ms);
}

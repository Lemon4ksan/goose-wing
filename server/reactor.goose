// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Share-nothing non-blocking epoll/IOCP/kqueue reactor, TLS 1.3 slot multiplexer,
// and HTTP/3 UDP datagram server engine.
// Encapsulates worker-local SoAConnTable, slice_pool<u8> leftover preservation,
// and lazily materialized HTTP/2 session slots behind zero-cost UFCS methods.
// ============================================================================
// Non-Blocking Reactor, TLS Multiplexer & HTTP/3 UDP (server/reactor.goose)
// ----------------------------------------------------------------------------
//   HttpServer + listener -> SoAConnTable + worker H2 session pool
//     -> serve_reactor / serve_reactor_tls / serve_h3 / serve_h3_l2
//
// Usage:
//   let lfd = server::reactor_listen_accelerated(srv);
//   let _ = server::serve_reactor(srv, lfd);
// ============================================================================
namespace wing_server;

import std;
import slice_pool;
import core;
import .router;
import .pool;
import .pipeline;
import .h2_mux_types_internal;
import .h2_mux_frames_internal;
import .h2_mux_streams_internal;
import .soa_timer;
import .server;
import net.accel;
import .reactor_async_internal;
import .reactor_conn_internal;
import .reactor_io_internal;
import .reactor_accel_internal;
import .server_h1_internal;
import .server_fast_l0_internal;
import .server_transport_internal;
import .h1_codec;
import .h1_codec_internal;
import .internal;
import .cork;
import quic.server_endpoint;
import http3.server_session;

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace wire = wing_wire;

// Default per-worker H2 session ceiling (retained as 128 for external API/test compatibility).
const REACTOR_MAX_H2_SESSIONS: i64 = 128;

// Upper bound matching `ASYNC_REACTOR_MAX_H2` when `HttpServer.max_h2_sessions` opts in.
const REACTOR_MAX_H2_SESSIONS_CEIL: i64 = 4096;

// Legacy single-threaded reactor state retained for `alloc_reactor_h2_session`,
// `ensure_h2_session`, `drive_page_ring_conn`, and `tools/tls/server.goose`.
// Multi-connection `serve_reactor_loop` workers use stack-local `wk.state` instead.
var g_default_reactor: server_internal::ReactorState = server_internal::ReactorState { .. };

var g_reactor_chunk: server_internal::ReactorIngressBuf = server_internal::ReactorIngressBuf { .. };

var g_reactor_cork_bufs: u8[..65536][>..] = [];

var g_reactor_tls_plain_bufs: u8[..32768][>..] = [];

var g_reactor_tls_seal_bufs: u8[..65536][>..] = [];

var g_reactor_tls_rx_bufs: u8[16648][>..] = [];

var g_reactor_tls_hs_bufs: u8[65536][>..] = [];

var g_reactor_conn_pool: server_internal::ReactorConnectionPool = server_internal::ReactorConnectionPool { .. };

// Releases per-thread legacy reactor scratch buffers when no slices into them are held.
fn trim_reactor_thread_bufs() {
    g_reactor_cork_bufs.clear();
    g_reactor_tls_plain_bufs.clear();
    g_reactor_tls_seal_bufs.clear();
    g_reactor_tls_rx_bufs.clear();
    g_reactor_tls_hs_bufs.clear();
    server_internal::g_reactor_wire_cork.clear();
}

// Opens a listening TCP socket configured for OS completion accelerators when supported.
fn reactor_listen_accelerated(server: const HttpServer&, backlog: i32 = 0) -> i64 {
    let eff_backlog = if backlog > 0 {
        backlog
    } else if server.listen_backlog > 0 {
        server.listen_backlog
    } else {
        128
    };
    let fd = net::listen_accelerated_tcp(server.host[..], server.port, server.accel_mode, eff_backlog);
    guard fd > 0 else { return -1; }
    // server.so_reuseport: set pre-bind (shim/tcp.c:837); Windows exclusive (shim/rio.c:1224).
    let _ = net::tcp_set_nodelay(fd, server.tcp_nodelay);
    if server.tcp_user_timeout_ms > 0 {
        let _ = net::tcp_set_user_timeout(fd, server.tcp_user_timeout_ms);
    }
    return fd;
}

inline fn resolve_worker_h2_cap(state: const server_internal::ReactorState&) -> i64 {
    let raw = if state.max_h2_sessions > 0 { state.max_h2_sessions } else { REACTOR_MAX_H2_SESSIONS };
    return min(max(raw, 1), REACTOR_MAX_H2_SESSIONS_CEIL);
}

inline fn pop_worker_h2_slot(state: server_internal::ReactorState&, eff_max: i64) -> i64 {
    while state.h2_free_len > 0 {
        let top = (state.h2_free_len - 1) as i64;
        state.h2_free_len = top as i32;
        guard top >= 0 && top < state.h2_free.len else { break; }
        let cand = state.h2_free[top] as i64;
        if cand >= 0 && cand < eff_max && !state.h2_in_use[cand] {
            return cand;
        }
    }
    if state.h2_high < eff_max {
        let idx: i64 = state.h2_high;
        state.h2_high += 1;
        return idx;
    }
    return -1;
}

fn alloc_worker_h2_session(
    state:       server_internal::ReactorState&,
    pipeline:    ServerPipelineConfig&,
    server_name: const u8[:],
    now_ms:      u64,
    max_streams: u32 = 0,
) -> i32 {
    let eff_streams = min(
        if max_streams > 0 {
            max_streams
        } else if pipeline.max_h2_concurrent_streams > 0 {
            pipeline.max_h2_concurrent_streams
        } else {
            100
        },
        128,
    );
    let eff_hdr_list = if pipeline.max_header_bytes > 0 {
        min(pipeline.max_header_bytes, 0x7FFFFFFF) as u32
    } else {
        16384
    };
    let eff_max = resolve_worker_h2_cap(state);
    let slot_idx = pop_worker_h2_slot(state, eff_max);
    guard slot_idx >= 0 && slot_idx < eff_max else { return -1; }
    for _ in state.h2_sessions.len..(slot_idx + 1) {
        state.h2_sessions.push(server_internal::H2ServerSession { .. });
    }
    guard slot_idx < state.h2_sessions.len else { return -1; }
    let sess .= state.h2_sessions[slot_idx];
    server_internal::cleanup_h2_server_session(sess, pipeline);
    state.h2_in_use[slot_idx] = true;
    server_internal::reset_h2_server_session_inplace(sess, server_name, now_ms);
    sess.conn.max_concurrent_streams = eff_streams;
    sess.conn.max_header_list_size = eff_hdr_list;
    return slot_idx as i32;
}

// Defense(reactor-h2-slab-reclaim): Calls cleanup_h2_server_session on slot teardown; removing
// leaks 64 KiB SpillSlabs.
fn free_worker_h2_session(
    state:    server_internal::ReactorState&,
    h2_idx:   i32,
    pipeline: ServerPipelineConfig&,
) {
    let eff_max = resolve_worker_h2_cap(state);
    let idx = h2_idx as i64;
    guard idx >= 0 && idx < state.h2_sessions.len &&
        idx < eff_max && idx < state.h2_in_use.len && state.h2_in_use[idx] else {
        return;
    }
    server_internal::cleanup_h2_server_session(state.h2_sessions[idx], pipeline);
    state.h2_in_use[idx] = false;
    let free_top = state.h2_free_len as i64;
    if free_top >= 0 && free_top < state.h2_free.len {
        state.h2_free[free_top] = idx as i32;
        state.h2_free_len = (free_top + 1) as i32;
    }
}

fn ensure_worker_h2_session(
    state:       server_internal::ReactorState&,
    table:       SoAConnTable&,
    slot:        i64,
    pipeline:    ServerPipelineConfig&,
    server_name: const u8[:],
    now_ms:      u64,
    max_streams: u32 = 0,
) -> i64 {
    guard slot >= 0 && slot < table.fds.len
        && slot < table.h2_slot_map.len && slot < table.is_h2.len else { return -1; }
    let eff_max = resolve_worker_h2_cap(state);
    var h2_idx = table.h2_slot_map[slot];
    if !table.is_h2[slot] || h2_idx < 0 || h2_idx >= eff_max {
        h2_idx = alloc_worker_h2_session(state, pipeline, server_name, now_ms, max_streams);
        guard h2_idx >= 0 && slot < table.h2_slot_map.len && slot < table.is_h2.len else {
            return -1;
        }
        table.h2_slot_map[slot] = h2_idx;
        table.is_h2[slot] = true;
    }
    return h2_idx;
}

fn release_worker_h2_session(
    state:    server_internal::ReactorState&,
    table:    SoAConnTable&,
    slot:     i64,
    pipeline: ServerPipelineConfig&,
) {
    guard slot >= 0 && slot < table.fds.len
        && slot < table.h2_slot_map.len && slot < table.is_h2.len else { return; }
    let h2_idx = table.h2_slot_map[slot];
    if h2_idx >= 0 {
        table.h2_slot_map[slot] = -1;
        table.is_h2[slot] = false;
        free_worker_h2_session(state, h2_idx, pipeline);
    }
}

fn alloc_reactor_h2_session(
    pipeline:    ServerPipelineConfig&,
    server_name: const u8[:],
    now_ms:      u64,
    max_streams: u32 = 0,
) -> i16 {
    let idx = alloc_worker_h2_session(g_default_reactor, pipeline, server_name, now_ms, max_streams);
    guard idx >= 0 && idx <= 32767 else { return -1; }
    return idx as i16;
}

fn free_reactor_h2_session(h2_idx: i16, pipeline: ServerPipelineConfig&) {
    free_worker_h2_session(g_default_reactor, h2_idx, pipeline);
}

// Encapsulated UFCS method on SoAConnTable: acquires or returns the persistent H2ServerSession index for `slot`.
fn ensure_h2_session(
    table:       SoAConnTable&,
    slot:        i64,
    pipeline:    ServerPipelineConfig&,
    server_name: const u8[:],
    now_ms:      u64,
) -> i64 {
    return ensure_worker_h2_session(g_default_reactor, table, slot, pipeline, server_name, now_ms);
}

// Encapsulated UFCS method on SoAConnTable: detaches and cleans up any H2ServerSession bound to `slot`.
fn release_h2_session(table: SoAConnTable&, slot: i64, pipeline: ServerPipelineConfig&) {
    release_worker_h2_session(g_default_reactor, table, slot, pipeline);
}

// Encapsulated UFCS method on SoAConnTable: construct a polymorphic net::Transport for `slot`.
// Unifies plain TCP and TLS 1.3 record channels under Liskov Substitution (LSP).
fn slot_transport(table: const SoAConnTable&, slot: i64) -> net::Transport {
    guard slot >= 0 && slot < table.fds.len && table.fds[slot] > 0
        && slot < table.has_tls.len && slot < table.tls_slots.len else {
        return net::Transport.Disconnected;
    }
    let fd = table.fds[slot];
    if table.has_tls[slot] && table.tls_slots[slot] != 0xFFFF {
        return net::Transport.Tls {
            fd:            fd,
            record_seq_rx: 0,
            record_seq_tx: 0,
            cipher_slot:   table.tls_slots[slot],
            cipher_gen:    tls::cipher_slot_generation(table.tls_slots[slot]),
        };
    }
    return net::Transport.Tcp { fd: fd };
}

inline fn resolve_accel_wait_ms(
    accel:   const net::ReactorAccelRuntime&,
    n_ready: i32,
    wait_ms: i32,
) -> i32 {
    guard n_ready <= 0 else { return 0; }
    if accel.epfd_registered_count > 0 && !accel.uring_epoll_armed {
        return min(wait_ms, 1);
    }
    return wait_ms;
}

inline fn step_reactor_turn<Stage>(
    wk:            server_internal::ReactorWorkerContext&,
    server:        HttpServer&,
    table:         SoAConnTable&,
    leftover_pool: slice_pool<u8>&,
    slot_pool:     server_internal::ReactorSlotPool&,
    tls_config:    const tls::ServerHandshakeConfig&,
    ready_udata:   u64[4096]&,
    turn:          server_internal::ReactorTurnMeta&,
    stage:         Stage&,
) {
    let epfd = wk.accel.epfd;
    turn.epfd = epfd;
    let ws_now_ns = if turn.cached_now_ns > 0 { turn.cached_now_ns } else { core::monotonic_now().as_nanos() };
    server_internal::reactor_drain_pending_ws_slots(
        wk, server, epfd, table, leftover_pool, slot_pool, ws_now_ns, wk.chunk, wk.wire_cork,
        turn.total_served, stage,
    );
    let wait_ms: i32 = if wk.ws_pending_slots.len > 0 { 0 } else if turn.is_tls { 10 } else { 200 };
    let n_ready = net::reactor_wait_readiness_events(wk.accel, ready_udata[..], wait_ms);
    turn.turn_counter = (turn.turn_counter + 1) & 511;
    let poll_hint: i32 = if n_ready > 0 || turn.prev_had_work { 1 } else { 0 };
    server_internal::reactor_poll_sweep(
        wk, server, epfd, table, leftover_pool, slot_pool, server.pipeline, turn.timer_wheel, poll_hint,
        turn.turn_counter, turn.last_sweep_sec, turn.total_served, turn.cached_now_ns, turn.cached_now_sec,
        server.pipeline.enable_slowloris_timer,
    );
    if n_ready > 0 {
        let n_cap = min(n_ready as i64, ready_udata.len);
        server_internal::reactor_dispatch_events(
            wk, server, table, leftover_pool, slot_pool, tls_config, ready_udata[..n_cap], turn, stage,
        );
    }
    turn.wait_ms = resolve_accel_wait_ms(wk.accel, n_ready, wait_ms);
    let n_rio = server_internal::reactor_step_rio_completions(
        wk, server, table, leftover_pool, slot_pool, tls_config, turn, stage,
    );
    let n_uring = server_internal::reactor_step_uring_completions(
        wk, server, table, leftover_pool, slot_pool, tls_config, turn, stage,
    );
    turn.prev_had_work = n_ready > 0 || n_rio > 0 || n_uring > 0;
}

fn serve_reactor_loop<Stage>(
    server:          HttpServer&,
    listener_fd:     i64,
    tls_config:      const tls::ServerHandshakeConfig&,
    is_tls:          bool,
    stage:           Stage&,
    max_connections: i64,
) -> i64 {
    var wk = server_internal::ReactorWorkerContext { .. };
    if server.max_h2_sessions > 0 {
        wk.state.max_h2_sessions = min(max(server.max_h2_sessions as i64, 1), REACTOR_MAX_H2_SESSIONS_CEIL);
    }
    guard listener_fd > 0 && server_internal::reactor_prepare_loop(wk, server, listener_fd) else { return 0; }
    defer net::reactor_close_accel(wk.accel);

    let slot_cap = server_internal::resolve_reactor_slot_cap(server);
    var table = SoAConnTable { max_slots: slot_cap, .. };
    var slot_pool = server_internal::ReactorSlotPool { max_slots: slot_cap, .. };
    var leftover_pool = slice_pool<u8> {};
    var ready_udata: u64[4096] = [0; 4096];
    var turn = server_internal::ReactorTurnMeta {
        listener_fd: listener_fd,
        is_tls:      is_tls,
        timer_wheel: core::TickTimerWheel { idle_timeout_sec: server_internal::resolve_reactor_idle_sec(server), .. },
        ..
    };

    while max_connections == 0 || turn.total_served < max_connections {
        let epfd = wk.accel.epfd;
        if server_internal::reactor_step_drain_gate(
            wk, server, epfd, listener_fd, table, wk.wire_cork, turn.draining, turn.drain_deadline_ns,
        ) { break; }
        step_reactor_turn(
            wk, server, table, leftover_pool, slot_pool, tls_config, ready_udata, turn, stage,
        );
    }
    let _ = net::reactor_flush_uring_sqes(wk.accel);
    server_internal::reactor_cleanup_all(
        wk, wk.accel.epfd, table, leftover_pool, slot_pool, server.pipeline,
    );
    server_internal::reactor_sync_leftover_telemetry(wk, server);
    server_internal::trim_h2_srv_stream_pools();
    trim_reactor_thread_bufs();
    return turn.total_served;
}

// Executes a share-nothing reactor loop with OS completion/readiness acceleration and a `<Stage>` hook.
fn serve_reactor_with_stage<Stage>(
    server:          HttpServer&,
    listener_fd:     i64,
    stage:           Stage&,
    max_connections: i64 = 0,
) -> i64 {
    let dummy_tls_cfg = tls::ServerHandshakeConfig { .. };
    return serve_reactor_loop(server, listener_fd, dummy_tls_cfg, false, stage, max_connections);
}

// Executes a share-nothing reactor loop with automatic OS accelerator selection.
fn serve_reactor(server: HttpServer&, listener_fd: i64, max_connections: i64 = 0) -> i64 {
    var noop = wire::NoOpStage {};
    return serve_reactor_with_stage(server, listener_fd, noop, max_connections);
}

// Executes a TLS 1.3 reactor loop with opportunistic kTLS, completion rings, and a `<Stage>` hook.
fn serve_reactor_tls_with_stage<Stage>(
    server:          HttpServer&,
    listener_fd:     i64,
    tls_config:      const tls::ServerHandshakeConfig&,
    stage:           Stage&,
    max_connections: i64 = 0,
) -> i64 {
    return serve_reactor_loop(server, listener_fd, tls_config, true, stage, max_connections);
}

// Executes a TLS 1.3 reactor loop with opportunistic kTLS and completion-ring cipher slots.
fn serve_reactor_tls(
    server:          HttpServer&,
    listener_fd:     i64,
    tls_config:      const tls::ServerHandshakeConfig&,
    max_connections: i64 = 0,
) -> i64 {
    var noop = wire::NoOpStage {};
    return serve_reactor_tls_with_stage(server, listener_fd, tls_config, noop, max_connections);
}

inline fn h3_build_legacy_request(
    h3_conn:   const http3::Connection&,
    stream_id: u64,
    st:        const http3::StreamEntry&,
) -> http::Request {
    var req = http::new_request(
        if st.req_method.len > 0 { st.req_method[..] } else { "GET" },
        if st.req_path.len > 0 { st.req_path[..] } else { "/" },
    );
    if st.req_authority.len > 0 {
        let _ = http::append_header(req.headers, "host", st.req_authority[..]);
        req.presence_mask |= http::HDR_PRESENCE_HOST;
    }
    let _ = http3::copy_stream_headers(h3_conn, stream_id, req.headers);
    for &e in req.headers.entries {
        let known_id = http::identify_known_header(http::entry_name(req.headers, e));
        req.presence_mask |= http::header_id_to_bit(known_id);
    }
    return req;
}

// Processes an incoming HTTP/3 request stream payload through `H3Connection` and `server.pipeline` (RFC 9114).
// Defense(h3-header-name-cap): Bounds lname to 256 B and guards hdr_name.len <= lname.cap before
// lowercasing; removing aborts on header names > 64 B.
fn handle_h3_server_datagram<B>(
    server:    HttpServer&,
    h3_conn:   http3::Connection&,
    stream_id: u64,
    client_ip: const u8[:],
    rx_wire:   const u8[:],
    now_ns:    u64,
    tx_wire:   B&,
    tls_sni:   const u8[:] = "",
) -> bool {
    tx_wire.clear();
    if server.trust_proxy_headers { server.pipeline.trust_proxy_headers = true; }
    let h_err = http3::handle_stream_data(h3_conn, stream_id, true, rx_wire, true);
    guard h_err == rfc::H3_ERR_NO_ERROR else { return false; }

    let s_idx, found = http3::find_stream_idx(h3_conn, stream_id);
    guard found && s_idx >= 0 && s_idx < h3_conn.streams.len else { return false; }
    let st .= h3_conn.streams[s_idx];
    guard st.headers_received else { return false; }

    var req = h3_build_legacy_request(h3_conn, stream_id, st);
    let conflict_sni = if tls_sni.len > 0 {
        server_internal::h2_stream_conflicts_with_sni(tls_sni, st.req_authority[..], req.headers)
    } else if sni_registry_count(server.sni_registry) > 0 {
        let raw_h = if st.req_authority.len > 0 { st.req_authority[..] } else { http::header(req, "host") };
        let norm_h = server_internal::strip_authority_port_and_dot(raw_h);
        let _, has_vhost = resolve_sni_credentials(server, norm_h);
        has_vhost
    } else {
        false
    };
    if conflict_sni {
        let empty = http::HeaderMap { .. };
        return http3::send_response_headers_body_and_trailers(
            h3_conn, stream_id, rfc::STATUS_MISDIRECTED_REQUEST, empty, "", empty, tx_wire,
        );
    }
    let _ = http3::copy_stream_trailers(h3_conn, stream_id, req.trailers);
    if st.received_body.len > 0 { req.body.append(st.received_body[..]); }

    var res = http::Response { .. };
    var future = server_internal::new_inline_handler_future(0);
    execute_pipeline(server.pipeline, server.timer, client_ip, req, now_ns, res, future);
    server.requests_processed++;

    var extra_map = http::HeaderMap { .. };
    for &e in res.headers.entries {
        let hdr_name = http::entry_name(res.headers, e);
        var lname: u8[..256] = [];
        guard hdr_name.len <= lname.cap else { continue; }
        hdr_name.to_lower_ascii(lname);
        let _ = extra_map.append_header(lname[..], http::entry_value(res.headers, e));
    }
    return http3::send_response_headers_body_and_trailers(
        h3_conn, stream_id, res.status_code, extra_map, res.body[..], res.trailers, tx_wire,
    );
}

inline fn h3_load_server_pem_pair(
    server:   const HttpServer&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
    cert_buf: u8[..16384]&,
    key_buf:  u8[..16384]&,
) {
    if cert_pem.len > 0 && key_pem.len > 0 {
        let cert_take = min(cert_pem.len, cert_buf.cap);
        if cert_take > 0 && cert_take <= cert_pem.len {
            let _ = cert_buf.try_set(cert_pem[..cert_take]);
        }
        let key_take = min(key_pem.len, key_buf.cap);
        if key_take > 0 && key_take <= key_pem.len {
            let _ = key_buf.try_set(key_pem[..key_take]);
        }
    } else if server.tls_cert_pem_file.len > 0 && server.tls_key_pem_file.len > 0 {
        let _ = server_internal::h3_read_pem_file_into(server.tls_cert_pem_file[..], cert_buf);
        let _ = server_internal::h3_read_pem_file_into(server.tls_key_pem_file[..], key_buf);
    }
}

inline fn h3_wait_udp_step(epfd: i64, has_poll: bool, poll_fds: i64[:], poll_udata: u64[:]) {
    if has_poll {
        let _ = net_internal::epoll_wait_direct(epfd, poll_fds, poll_udata, 10);
    } else {
        sleep_ms(2);
    }
}

inline fn h3_step_udp_timer_and_tx(
    server:        HttpServer&,
    udp_fd:        i64,
    qep:           quic::QuicServerEndpoint&,
    state:         server_internal::H3EdgeServerState&,
    cert_pem:      const u8[:],
    key_pem:       const u8[:],
    now_ns:        u64,
    got_any:       bool,
    last_timer_ns: u64&,
    served:        i64&,
) {
    let timer_due = !got_any || last_timer_ns == 0 || core::sub_sat_u64(now_ns, last_timer_ns) >= 10000000;
    guard timer_due else { return; }
    last_timer_ns = now_ns;
    quic::quic_server_on_timeout(qep, now_ns);
    server_internal::h3_step_quic_events(server, qep, state, cert_pem, key_pem, "", now_ns, served);
    server_internal::h3_flush_quic_udp_tx(qep, udp_fd, now_ns);
}

// Serves encrypted HTTP/3 over UDP (RFC 9000 + RFC 9001 + RFC 9114) using TLS 1.3 QUIC
// (`quic::QuicServerEndpoint` + `http3::H3EdgeSession`) and explicit PEM credentials.
fn serve_h3_with_certs(
    server:       HttpServer&,
    udp_fd:       i64,
    cert_pem:     const u8[:],
    key_pem:      const u8[:],
    max_requests: i64 = 1,
) -> i64 {
    let eff_auth = tls::effective_client_auth_mode(
        server.tls_client_auth_mode,
        server.tls_require_client_cert,
    );
    guard udp_fd > 0 && eff_auth == tls::TlsClientAuthMode.None else { return 0; }
    guard net::tcp_set_nonblocking(udp_fd, true) else { return 0; }
    var cert_buf: u8[..16384] = [];
    var key_buf:  u8[..16384] = [];
    // Defense(h3-key-zeroize): Wipes loaded PEM private key buffer before returning.
    defer core::secure_zeroize_slice(key_buf[..]);
    h3_load_server_pem_pair(server, cert_pem, key_pem, cert_buf, key_buf);

    let idle_ms = if server.idle_timeout_ms > 0 { server.idle_timeout_ms } else { 30000 };
    var qep = quic::quic_server_open("\x02h3", 64, idle_ms);
    defer quic::quic_server_close(qep);
    var state = server_internal::H3EdgeServerState { .. };
    defer server_internal::h3_cleanup_edge_state(state);

    let epfd = net::epoll_create();
    let has_poll = epfd >= 0 && net::epoll_add(epfd, udp_fd, net::EPOLL_READ, 1);
    defer if epfd >= 0 { net::epoll_close(epfd); };
    var poll_fds:   i64[4]   = [0; 4];
    var poll_udata: u64[4]   = [0; 4];
    var rx_buf:     u8[2048] = [0; 2048];
    var rip:        u8[64]   = [0; 64];
    var ripl:       i32      = 0;
    var rp:         u16      = 0;
    var served:     i64      = 0;
    var idle_spins: u32      = 0;
    var last_timer_ns = 0 as u64;
    init_run_state(server);

    while !should_stop(server) && (max_requests == 0 || served < max_requests) {
        let now_ns = core::monotonic_now().as_nanos();
        var got_any = false;
        for _ in 32 {
            let nr = net::udp_recvfrom_dual(udp_fd, rx_buf[..], rip[..], ripl, rp);
            if nr <= 0 || nr > rx_buf.len { break; }
            got_any = true;
            let p_ip = if ripl > 0 && ripl <= rip.len { rip[..ripl] } else { "0.0.0.0" };
            let _ = quic::quic_server_feed_datagram(qep, rx_buf[..nr], p_ip, rp, now_ns);
            server_internal::h3_step_quic_events(server, qep, state, cert_buf[..], key_buf[..], p_ip, now_ns, served);
            if max_requests > 0 && served >= max_requests { break; }
        }
        server_internal::h3_flush_quic_udp_tx(qep, udp_fd, now_ns);
        if max_requests > 0 && served >= max_requests { break; }
        h3_step_udp_timer_and_tx(
            server, udp_fd, qep, state, cert_buf[..], key_buf[..], now_ns, got_any, last_timer_ns, served,
        );
        if max_requests > 0 && served >= max_requests { break; }
        if got_any { idle_spins = 0; continue; }
        guard max_requests == 0 || idle_spins < 50 else { break; }
        idle_spins += 1;
        h3_wait_udp_step(epfd, has_poll, poll_fds[..], poll_udata[..]);
    }
    return served;
}

// Serves encrypted HTTP/3 over UDP (RFC 9000 + RFC 9001 + RFC 9114) using server TLS/SNI credentials.
fn serve_h3(server: HttpServer&, udp_fd: i64, max_datagrams: i64 = 1) -> i64 {
    return serve_h3_with_certs(server, udp_fd, "", "", max_datagrams);
}

// Public HTTP/3 and QUIC server endpoint state (RFC 9000, RFC 9114, RFC 9204).
// Encapsulates TLS 1.3 encrypted `QuicServerEndpoint`, `H3EdgeSession` state, and credentials.
struct H3ServerEndpoint {
    conn:               http3::Connection                 = http3::Connection { .. },
    quic_ep:            quic::QuicServerEndpoint          = quic::QuicServerEndpoint { .. },
    allow_plaintext_h3: bool                              = false,
    tls_sni:            u8[..255]                         = [],
    cert_pem:           u8[..8192]                        = [],
    key_pem:            u8[..4096]                        = [],
    edge_state:         server_internal::H3EdgeSmallState = server_internal::H3EdgeSmallState { .. },
}

fn new_h3_server_endpoint(
    settings: rfc::H3Settings = rfc::H3Settings { .. },
) -> H3ServerEndpoint {
    var ep = H3ServerEndpoint {
        conn: http3::new_server_connection(settings),
    };
    ep.conn.qpack_table.capacity_bytes = 0;
    return ep;
}

fn set_h3_endpoint_credentials_pem(
    ep:       H3ServerEndpoint&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    return ep.cert_pem.try_set(cert_pem) && ep.key_pem.try_set(key_pem);
}

fn close_h3_server_endpoint(ep: H3ServerEndpoint&) {
    core::secure_zeroize_slice(ep.key_pem[..]);
    ep.key_pem.clear();
    server_internal::h3_cleanup_small_state(ep.edge_state);
    if ep.quic_ep.slot_idx >= 0 {
        quic::quic_server_close(ep.quic_ep);
        ep.quic_ep = quic::QuicServerEndpoint { .. };
    }
}

// Processes an incoming encrypted QUIC / HTTP/3 UDP datagram through `QuicServerEndpoint` and `H3EdgeSession`
// (RFC 9000 Section 17.2, RFC 9001, RFC 9114), returning the destination `(out_dst_ip, out_dst_port)` emitted by QUIC.
fn handle_h3_quic_datagram_peer<B>(
    server:       HttpServer&,
    ep:           H3ServerEndpoint&,
    client_ip:    const u8[:],
    client_port:  u16,
    datagram:     const u8[:],
    now_ns:       u64,
    out_wire:     B&,
    out_dst_ip:   u8[..64]&,
    out_dst_port: u16&,
) -> bool {
    out_dst_ip.clear();
    out_dst_port = 0;
    let eff_auth = tls::effective_client_auth_mode(
        server.tls_client_auth_mode,
        server.tls_require_client_cert,
    );
    guard datagram.len > 0 && eff_auth == tls::TlsClientAuthMode.None else { return false; }
    out_wire.clear();

    if (datagram[0] & 0x80) != 0 {
        let quic_hdr, ok_qhdr = quic::parse_header(datagram);
        guard ok_qhdr else { return false; }
        if quic_hdr.version != rfc::QUIC_VERSION_1 && quic_hdr.version != rfc::QUIC_VERSION_NEGOTIATION {
            // RFC 9000 Section 6.1: Version Negotiation - Only respond to packets >= 1200 bytes.
            guard datagram.len >= (rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN as i64) else {
                return false;
            }
            server_internal::encode_quic_version_negotiation(quic_hdr, out_wire);
            let _ = out_dst_ip.try_set(client_ip);
            out_dst_port = client_port;
            return out_wire.len > 0;
        }
    }

    if ep.quic_ep.slot_idx < 0 {
        ep.quic_ep = quic::quic_server_open("\x02h3", 64, 30000);
        guard ep.quic_ep.slot_idx >= 0 else { return false; }
    }
    if ep.cert_pem.len == 0 && server.tls_cert_pem_file.len > 0 && server.tls_key_pem_file.len > 0 {
        var cert_stage: u8[..8192] = [];
        var key_stage:  u8[..4096] = [];
        if server_internal::h3_read_pem_file_into(server.tls_cert_pem_file[..], cert_stage) &&
            server_internal::h3_read_pem_file_into(server.tls_key_pem_file[..], key_stage) {
            let _ = ep.cert_pem.try_set(cert_stage[..]);
            let _ = ep.key_pem.try_set(key_stage[..]);
        }
        core::secure_zeroize_slice(key_stage[..]);
    }

    let _ = quic::quic_server_feed_datagram(ep.quic_ep, datagram, client_ip, client_port, now_ns);
    server_internal::h3_step_small_quic_events(
        server, ep.quic_ep, ep.edge_state, ep.cert_pem[..], ep.key_pem[..], client_ip, now_ns,
    );
    var out_pkt: u8[..1500] = [];
    if quic::quic_server_poll_transmit(ep.quic_ep, now_ns, out_pkt, out_dst_ip, out_dst_port) {
        let _ = out_wire.try_append(out_pkt[..]);
        return out_wire.len > 0;
    }
    return false;
}

// Processes an incoming encrypted QUIC / HTTP/3 UDP datagram through `QuicServerEndpoint` and `H3EdgeSession`
// (RFC 9000 Section 17.2, RFC 9001, RFC 9114). Emits QUIC Version Negotiation for unknown versions (>= 1200 bytes)
// or the next encrypted QUIC reply packet into `out_wire`.
fn handle_h3_quic_datagram<B>(
    server:    HttpServer&,
    ep:        H3ServerEndpoint&,
    client_ip: const u8[:],
    datagram:  const u8[:],
    now_ns:    u64,
    out_wire:  B&,
) -> bool {
    var dst_ip:   u8[..64] = [];
    var dst_port: u16      = 0;
    return handle_h3_quic_datagram_peer(
        server, ep, client_ip, 443, datagram, now_ns, out_wire, dst_ip, dst_port,
    );
}

// Kernel-bypass L2 datapath backend selection for `serve_h3_l2`.
enum H3L2Backend {
    UdpFallback,
    AfXdp,
    Dpdk,
}

// L2/L3/L4 binding parameters for `serve_h3_l2` over `AF_XDP`, `DPDK`, or `UdpFallback`.
struct H3L2Config {
    backend:       H3L2Backend                 = H3L2Backend.UdpFallback,
    local_ep:      net_internal::L2UdpEndpoint = net_internal::L2UdpEndpoint { .. },
    udp_fd:        i64                         = -1,
    dpdk_port_id:  u16                         = 0,
    dpdk_queue_id: u16                         = 0,
}

// Serves encrypted HTTP/3 and QUIC packets over L2 `AF_XDP`, `DPDK`,
// or `UdpFallback` (`serve_h3_with_certs`).
fn serve_h3_l2(
    server:      HttpServer&,
    ep:          H3ServerEndpoint&,
    cfg:         const H3L2Config&,
    xsk:         net_internal::AfXdpSocket&,
    max_packets: i64 = 64,
) -> i64 {
    match cfg.backend {
        UdpFallback => {
            return serve_h3_with_certs(server, cfg.udp_fd, ep.cert_pem[..], ep.key_pem[..], max_packets);
        },
        AfXdp => {
            return server_internal::serve_h3_af_xdp(server, ep, cfg, xsk, max_packets);
        },
        Dpdk => {
            return server_internal::serve_h3_dpdk(server, ep, cfg, max_packets);
        },
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal live network hop orchestration (DNS, H3 racing, pool, H2/H1 dispatch) and offline MockExchange.
// ============================================================================
// Hop Dispatch & Mock Router (client/session/hop_dispatch_internal.goose)
// ----------------------------------------------------------------------------
//   execute_mock_or_echo_hop (MockExchange routes, offline DNS/racing checks)
//   execute_live_network_hop -> validate_live_hop_target
//     -> build_live_hop_pool_key -> acquire_primary_pooled_connection
//     -> race H3/TCP or dispatch pooled H2/H1 hop
//
// Usage:
//   let h = client_internal::hash_socket_auth_binding(session, headers);
// ============================================================================
namespace wing_client_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import http.response;
import http.headers;
import http.altsvc;
import realtime.websocket;
import net.pool;
import net.isolation;
import net.proxy;
import net.happy_eyeballs;
import net.tcp;
import net.transport;
import tls.x509;
import wire.pipeline;
import client.redirect;
import client.client;
import client.internal;
import .mock;
import .tls_hop_internal;
import .dns_dial_internal;
import .hop_context_internal;
import .stage_bricks_internal;
import .h3_internal;
import .h3_quic_internal;
import .h1_h2_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

fn validate_mock_route_dns(
    route:        const client::MockExchange&,
    guard_config: const url::SsrfPolicy&,
) -> client::RedirectError {
    if route.resolved_ips.len == 0 {
        return client::RedirectError.None;
    }
    var ips_slice: const u8[:][..4] = [];
    for &rip in route.resolved_ips {
        guard ips_slice.try_push(rip[..]) else { break; }
    }
    return validate_resolved_ips_against_ssrf(ips_slice[..], guard_config);
}

fn build_mock_response(
    route:        const client::MockExchange&,
    current_url:  const url::Url&,
    sent_headers: const http::HeaderMap&,
) -> http::Response {
    var resp = http::Response {
        status_code:   route.status_code,
        effective_url: copy(current_url.href),
        ..
    };
    if route.protocol.len > 0 {
        let _ = resp.protocol.try_set(route.protocol[..]);
    }
    http::copy_headers(route.headers, resp.headers);
    for &e in resp.headers.entries {
        http::update_response_presence(resp, http::entry_name(resp.headers, e));
    }
    resp.body.append(route.body[..]);
    http::copy_headers(sent_headers, resp.sent_headers);
    return resp;
}

fn resolve_mock_protocol_racing(
    session:    client::Session&,
    route:      const client::MockExchange&,
    is_https:   bool,
    origin_buf: const u8[:],
    has_h3:     bool,
    now_sec:    i64,
    resp:       http::Response&,
) {
    if !has_h3 {
        if route.protocol.len > 0 {
            let _ = resp.protocol.try_set(route.protocol[..]);
        }
        return;
    }

    let race_eligible = net::should_create_dns_alpn_h3_job(net::H3JobOptions {
        is_https:                   is_https,
        quic_enabled:               session.enable_protocol_racing,
        uses_proxy:                 session.proxy_url.len > 0,
        has_available_quic_session: false,
    });
    if race_eligible || session.enable_altsvc {
        if route.simulate_quic_blocked {
            http::record_failure(session.altsvc, origin_buf, now_sec);
            let proto = if route.protocol.len > 0 { route.protocol[..] } else { "HTTP/1.1" };
            let _ = resp.protocol.try_set(proto);
        } else {
            http::record_success(session.altsvc, origin_buf);
            let _ = resp.protocol.try_set("h3");
        }
    }
}

fn try_match_mock_route(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    has_h3:      bool,
    origin_buf:  const u8[:],
    curr_path:   const u8[:],
    now_sec:     i64,
    out_dns_err: client::RedirectError&,
    out_resp:    http::Response&,
) -> bool {
    let curr_href = current_url.href[..];
    let curr_method = ctx.current_method[..];
    let is_https = current_url.is_secure_scheme();

    var matched_idx: i64 = -1;
    for &route, i in session.mock_routes {
        let method_match = route.method.len == 0 || route.method[..].eq_ascii_fold(curr_method);
        let url_match = route.pattern_url[..] == curr_href || goose_core::starts_with(curr_href, route.pattern_url[..]);
        if method_match && url_match {
            matched_idx = i;
            break;
        }
    }
    guard matched_idx >= 0 && matched_idx < session.mock_routes.len else { return false; }

    let route .= session.mock_routes[matched_idx];
    let dns_err = validate_mock_route_dns(route, session.ssrf_guard);
    if dns_err != client::RedirectError.None {
        out_dns_err = dns_err;
        out_resp = http::Response {
            status_code:   rfc::STATUS_FORBIDDEN,
            effective_url: copy(current_url.href),
            ..
        };
        return true;
    }

    let mock_resp = build_mock_response(route, current_url, ctx.headers);
    out_resp = copy(mock_resp);
    if route.status_code == rfc::STATUS_SWITCHING_PROTOCOLS {
        let sent_key = http::find_header(ctx.headers, "sec-websocket-key");
        if sent_key.len > 0 && out_resp.header("sec-websocket-accept").len == 0 {
            var accept_buf: u8[..64] = [];
            realtime::compute_websocket_accept(sent_key, accept_buf);
            out_resp.set_header("Sec-WebSocket-Accept", accept_buf[..]);
        }
    }

    resolve_mock_protocol_racing(session, route, is_https, origin_buf, has_h3, now_sec, out_resp);
    return true;
}

fn try_race_live_h3_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    origin_buf:  const u8[:],
    h3_ep:       const http::AltSvcEndpoint&,
    now_sec:     i64,
    resp:        http::Response&,
) -> bool {
    let saved_t = ctx.timeout_ms;
    if session.read_timeout_ms > 0 {
        ctx.timeout_ms = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, saved_t);
    }
    let ok_h3 = execute_live_h3_hop(session, ctx, current_url, origin_buf, h3_ep, now_sec, resp);
    ctx.timeout_ms = saved_t;
    if ok_h3 {
        session.altsvc.record_success(origin_buf);
        return true;
    }
    session.altsvc.record_failure(origin_buf, now_sec);
    return false;
}

fn hash_tls_policy_for_pool(session: const client::Session&, eff_insecure_skip: bool) -> u64 {
    let min_v: u64 = match session.tls_min_version {
        Tls12 => 12,
        Tls13 => 13,
    };
    let bk: u64 = match session.tls_backend {
        PureGoose => 1,
        SystemOpenSsl => 2,
        SystemSchannel => 3,
        SystemSecureTransport => 4,
        Auto => 5,
        SystemOnly => 6,
    };
    let h0: u64 = if !eff_insecure_skip { 1 } else { 0 };
    let h1 = core::hash_combine_u64(h0, if session.tls_use_system_roots { 1 } else { 0 });
    let h2 = core::hash_combine_u64(h1, if session.tls_enable_pq_hybrid { 1 } else { 0 });
    let h3 = core::hash_combine_u64(h2, if session.tls_require_ocsp_stapling { 1 } else { 0 });
    let h4 = core::hash_combine_u64(h3, if session.enable_ech { 1 } else { 0 });
    let h5 = core::hash_combine_u64(h4, session.tls_expired_leaf_grace_sec as! u64);
    let h6 = core::hash_combine_u64(h5, min_v);
    let h7 = core::hash_combine_u64(h6, bk);
    let h8 = core::hash_combine_u64(h7, core::wyhash64(session.tls_client_cert_file[..], 0));
    let h9 = core::hash_combine_u64(h8, core::wyhash64(session.tls_client_key_file[..], 0));
    let h10 = core::hash_combine_u64(h9, core::wyhash64(session.tls_ca_file[..], 0));
    let h11 = core::hash_combine_u64(h10, core::wyhash64(session.tls_crl_file[..], 0));
    let h12 = core::hash_combine_u64(h11, core::wyhash64(session.tls_alpn[..], 0));
    return core::hash_combine_u64(h12, tls::trust_store_policy_hash(session.trust_store));
}

fn hash_socket_auth_binding(session: const client::Session&, headers: const http::HeaderMap&) -> u64 {
    let h0: u64 = if session.creds.has_credentials {
        core::hash_combine_u64(
            core::hash_combine_u64(0, core::wyhash64(session.creds.username[..], 1)),
            core::wyhash64(session.creds.password[..], 2),
        )
    } else {
        0
    };
    let auth_hdr = http::get_header(headers, "authorization");
    let h1 = if auth_hdr.len > 0 { core::hash_combine_u64(h0, core::wyhash64(auth_hdr, 3)) } else { h0 };
    let pauth_hdr = http::get_header(headers, "proxy-authorization");
    return if pauth_hdr.len > 0 { core::hash_combine_u64(h1, core::wyhash64(pauth_hdr, 4)) } else { h1 };
}

fn hash_tenant_id(ctx: const RequestExecutionContext&) -> u64 {
    let h0: u64 = if ctx.has_initiator && ctx.initiator.host.len > 0 {
        core::hash_combine_u64(0, core::wyhash64(ctx.initiator.host[..], ctx.initiator.port as u64))
    } else {
        0
    };
    if ctx.top_frame_origin.host.len > 0 {
        return core::hash_combine_u64(
            h0,
            core::wyhash64(ctx.top_frame_origin.host[..], ctx.top_frame_origin.port as u64),
        );
    }
    return h0;
}

fn build_live_hop_pool_key(
    session:     const client::Session&,
    ctx:         const RequestExecutionContext&,
    host_str:    const u8[:],
    port_num:    u16,
    is_https:    bool,
    proxy_chain: const net::ProxyChain&,
    now_sec:     i64 = 0,
) -> net::PoolKey {
    let site_site = if ctx.top_frame_origin.host.len > 0 {
        ctx.top_frame_origin.host[..]
    } else if !ctx.site_for_cookies.is_null && ctx.site_for_cookies.registrable_domain.len > 0 {
        ctx.site_for_cookies.registrable_domain[..]
    } else {
        host_str
    };
    let pool_scheme = if is_https { net::PoolScheme.Https } else { net::PoolScheme.Http };
    let nik = net::new_network_isolation_key(site_site, site_site);
    let has_mtls_or_ca = session.tls_client_cert_file.len > 0
        || session.tls_client_key_file.len > 0
        || session.tls_ca_file.len > 0
        || tls::trust_store_len(session.trust_store) > 0
        || !session.tls_use_system_roots;
    let host_is_hsts = is_https && session.enable_hsts && session.hsts.is_hsts_host(host_str, now_sec);
    let eff_insecure_skip = is_https && session.insecure_skip_verify && !host_is_hsts;
    let proxy_creds_h = if proxy_chain.servers.len > 0 { proxy_chain.servers[0].proxy_creds_hash } else { 0 };
    let policy = net::TlsAndDnsPolicy {
        tls_policy_hash:       if is_https { hash_tls_policy_for_pool(session, eff_insecure_skip) } else { 0 },
        tenant_id_hash:        hash_tenant_id(ctx),
        socket_auth_binding:   hash_socket_auth_binding(session, ctx.headers),
        proxy_creds_hash:      proxy_creds_h,
        has_mtls_or_custom_ca: is_https && has_mtls_or_ca,
        cert_valid:            !eff_insecure_skip,
        ..
    };
    return net::new_pool_key(
        pool_scheme,
        host_str,
        port_num,
        proxy_chain,
        net::nik_to_anonymization_key(nik, ctx.had_cross_site_hop),
        policy,
    );
}

inline fn make_pooled_exchange_error(resp: const http::Response&, fallback_msg: const u8[:]) -> http::Error {
    if resp.body_limit_exceeded {
        return http::make_error(
            rfc::STATUS_CONTENT_TOO_LARGE,
            "protocol",
            "ERR_RESPONSE_BODY_TOO_LARGE: response body exceeds max_response_body_bytes",
        );
    }
    return http::make_error(rfc::STATUS_BAD_GATEWAY, "transport", fallback_msg);
}

fn dispatch_acquired_pooled_hop(
    session:     client::Session&,
    conn_id:     i32,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    is_https:    bool,
    origin_buf:  const u8[:],
    now_sec:     i64,
    now_ns:      i64,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
) -> http::Error {
    let curr_path = current_url.pathname();
    let c_idx = session.pool.find_connection_index(conn_id);
    let is_h2 = c_idx >= 0 && c_idx < session.pool.conns.len &&
        session.pool.conns[c_idx].protocol == net::NegotiatedProtocol.Http2;
    if is_h2 {
        let h2_target = PooledH2HopTarget {
            method:   ctx.current_method[..],
            is_https: is_https,
            now_sec:  now_sec,
            now_ns:   now_ns,
        };
        let ok_h2 = dispatch_pooled_h2_hop(session, conn_id, h2_target, ctx, current_url, resp, out_arena);
        guard ok_h2 else {
            return make_pooled_exchange_error(resp, "HTTP/2 exchange failed");
        }
        return http::Error { .. };
    }

    let saved_h1_t = ctx.timeout_ms;
    if session.read_timeout_ms > 0 {
        ctx.timeout_ms = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, saved_h1_t);
    }
    let ok_hop = dispatch_pooled_h1_hop(
        session, conn_id, ctx.current_method[..], ctx, current_url, is_https,
        origin_buf, curr_path, now_sec, now_ns, resp, out_arena,
    );
    ctx.timeout_ms = saved_h1_t;
    guard ok_hop else {
        return make_pooled_exchange_error(resp, "HTTP/1.1 exchange failed");
    }
    return http::Error { .. };
}

fn resolve_http_hop_port(url_val: const url::Url&) -> u16, bool {
    let eff_port = url_val.effective_port();
    guard url_val.is_http_or_https() && eff_port > 0 && eff_port <= 65535 else {
        return 0, false;
    }
    return eff_port as u16, true;
}

fn validate_live_hop_target(
    session:     const client::Session&,
    current_url: const url::Url&,
    host_str:    const u8[:],
) -> u16, http::Error {
    guard !is_ssrf_blocked_ip(session.ssrf_guard, host_str) else {
        return 0, http::make_error(rfc::STATUS_FORBIDDEN, "ssrf_guard", "SSRF: private IP blocked");
    }
    let port_num, ok_port = resolve_http_hop_port(current_url);
    guard ok_port else {
        return 0, http::make_error(rfc::STATUS_BAD_REQUEST, "url_parse", "unsupported request URL scheme or port");
    }
    return port_num, http::Error { .. };
}

fn acquire_primary_pooled_connection(
    session:        client::Session&,
    pool_key:       const net::PoolKey&,
    dns_candidates: const net::DnsCandidate[:],
    now_ns:         i64,
) -> i32, bool {
    if dns_candidates.len == 0 {
        return session.pool.acquire_pooled_connection(pool_key, "", now_ns);
    }
    for &cand in dns_candidates {
        let cid, ok = session.pool.acquire_pooled_connection(pool_key, cand.ip[..], now_ns);
        if ok {
            return cid, true;
        }
    }
    return -1, false;
}

fn poll_tcp_race_events(
    session:    client::Session&,
    race_ep:    i64,
    tcp_fd:     i64,
    cand_ip:    const u8[:],
    active_tcp: bool&,
    win_ip:     u8[..64]&,
    wait_ms:    i32 = 50,
) -> i64 {
    var fds:  i64[..4] = [];
    var tags: u64[..4] = [];
    let n = net::epoll_wait(race_ep, fds, tags, max(wait_ms, 1));
    guard n > 0 else { return -1; }
    let limit = min(n as i64, tags.len);
    var t_idx: i64 = 0;
    for &t in tags {
        if t_idx >= limit { break; }
        t_idx += 1;
        guard t == 2 && active_tcp else { continue; }
        if net::tcp_connect_status(tcp_fd) == 0 {
            let _ = net::tcp_set_nonblocking(tcp_fd, false);
            apply_session_tcp_opts(session, tcp_fd, cand_ip.contains_byte(':'));
            let _ = win_ip.try_set(cand_ip);
            return tcp_fd;
        }
        net::fd_close(tcp_fd);
        active_tcp = false;
    }
    return -1;
}

fn race_h3_and_tcp_until_winner(
    session:        client::Session&,
    h3_slot:        i64,
    dns_candidates: const net::DnsCandidate[:],
    eff_tmo_ms:     u32,
) -> bool, i64, u8[..64] {
    var win_ip: u8[..64] = [];
    guard dns_candidates.len > 0 else {
        let dl = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(eff_tmo_ms, 1000000));
        let est, _ = h3_ep_drive_handshake_until(h3_slot, dl);
        return est, -1, win_ip;
    }
    let cand = dns_candidates[0];
    let opts = build_session_tcp_opts(session, cand.ip[..], cand.port, eff_tmo_ms);
    var tcp_st:  i32 = -1;
    var tcp_err: i32 = 0;
    let tcp_fd = net::tcp_connect_with_options(opts, tcp_st, tcp_err);
    if tcp_st == 0 && tcp_fd > 0 {
        let _ = net::tcp_set_nonblocking(tcp_fd, false);
        apply_session_tcp_opts(session, tcp_fd, cand.ip[..].contains_byte(':'));
        let _ = win_ip.try_set(cand.ip[..]);
        return false, tcp_fd, win_ip;
    }
    let race_ep = net::epoll_create();
    guard race_ep >= 0 else {
        if tcp_fd > 0 { net::fd_close(tcp_fd); }
        return false, -1, win_ip;
    }
    defer net::epoll_close(race_ep);
    guard h3_slot >= 0 && h3_slot < g_h3_ep_pool.len &&
        g_h3_ep_pool[h3_slot].molt.phase == core::MoltPhase.Live else {
        if tcp_fd > 0 { net::fd_close(tcp_fd); }
        return false, -1, win_ip;
    }
    let _ = net::epoll_add(race_ep, g_h3_ep_pool[h3_slot].value.fd, net::EPOLL_READ, 1);
    if tcp_st == 1 && tcp_fd > 0 {
        let _ = net::epoll_add(race_ep, tcp_fd, net::EPOLL_WRITE, 2);
    }
    let deadline_ns = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(eff_tmo_ms, 1000000));
    var active_tcp = tcp_st == 1 && tcp_fd > 0;
    loop {
        let now_ns = core::sim_now_ns();
        guard now_ns < deadline_ns else { break; }
        let slice_dl = if now_ns <= goose_core::I64_MAX - 50000000 { now_ns + 50000000 } else { goose_core::I64_MAX };
        let step_dl = min(deadline_ns, slice_dl);
        let h3_est, h3_fail = h3_ep_drive_handshake_until(h3_slot, step_dl);
        if h3_est {
            if active_tcp && tcp_fd > 0 { net::fd_close(tcp_fd); }
            return true, -1, win_ip;
        }
        guard !h3_fail || active_tcp else { break; }
        guard active_tcp else { continue; }
        let cur_ns = core::sim_now_ns();
        let rem_ns = if deadline_ns > cur_ns { deadline_ns - cur_ns } else { 0 };
        guard rem_ns > 0 else { break; }
        let poll_ms = min(max(div_euclid(rem_ns, 1000000), 1), 50) as i32;
        let won_fd = poll_tcp_race_events(session, race_ep, tcp_fd, cand.ip[..], active_tcp, win_ip, poll_ms);
        if won_fd > 0 {
            if core::sim_now_ns() <= deadline_ns { return false, won_fd, win_ip; }
            net::fd_close(won_fd);
            active_tcp = false;
            break;
        }
    }
    if active_tcp && tcp_fd > 0 { net::fd_close(tcp_fd); }
    return false, -1, win_ip;
}

fn try_staggered_h3_race_hop(
    session:        client::Session&,
    ctx:            RequestExecutionContext&,
    current_url:    const url::Url&,
    origin_buf:     const u8[:],
    h3_ep:          const http::AltSvcEndpoint&,
    dns_candidates: const net::DnsCandidate[:],
    dial_spec:      const PooledDialSpec&,
    now_sec:        i64,
    resp:           http::Response&,
    out_tcp_fd:     i64&,
    out_tcp_ip:     u8[..64]&,
) -> bool {
    out_tcp_fd = -1;
    out_tcp_ip.clear();
    let iso_hash = h3_hash_isolation(session, ctx, current_url.hostname());
    if has_pooled_h3_endpoint(session, origin_buf, now_sec, iso_hash) {
        return try_race_live_h3_hop(session, ctx, current_url, origin_buf, h3_ep, now_sec, resp);
    }
    let delay_ms = max(session.quic_race_delay_ms, 0);
    let race_dl = if delay_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(delay_ms, 1000000))
    } else {
        core::sim_now_ns()
    };
    let h3_slot, st = h3_begin_pooled_or_race(
        session, current_url, origin_buf, h3_ep, now_sec, dial_spec.tls_timeout_ms, race_dl, iso_hash,
    );
    if st < 0 {
        session.altsvc.record_failure(origin_buf, now_sec);
        return false;
    }
    var h3_ready = st == 1;
    if st == 0 {
        let h3_won, win_fd, win_ip = race_h3_and_tcp_until_winner(
            session, h3_slot, dns_candidates, dial_spec.connect_timeout_ms,
        );
        if win_fd > 0 {
            h3_ep_close_slot(h3_slot);
            session.altsvc.record_failure(origin_buf, now_sec);
            out_tcp_fd = win_fd;
            out_tcp_ip = win_ip;
            return false;
        }
        h3_ready = h3_won;
    }
    if h3_ready {
        let eff_tmo = calc_effective_timeout_ms(session.timeout_ms, ctx.timeout_ms);
        let req_dl = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(eff_tmo, 1000000));
        if h3_ep_exchange_on_slot(session, h3_slot, ctx, current_url, req_dl, resp) {
            session.altsvc.record_success(origin_buf);
            return true;
        }
    }
    h3_ep_close_slot(h3_slot);
    session.altsvc.record_failure(origin_buf, now_sec);
    return false;
}

fn execute_live_network_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    is_https:    bool,
    origin_buf:  const u8[:],
    has_h3:      bool,
    h3_ep:       const http::AltSvcEndpoint&,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
) -> http::Error {
    let now_us = client::effective_clock_us(session);
    let now_ns = goose_core::mul_sat_i64(now_us, 1000);
    let now_sec = div_euclid(now_us, 1000000);
    let now_ms = div_euclid(now_us, 1000);
    let host_str = current_url.hostname();
    sync_session_pool_knobs(session);
    let port_num, target_err = validate_live_hop_target(session, current_url, host_str);
    guard http::ok(target_err) else { return target_err; }
    var eff_proxy_url: u8[..256] = [];
    let proxy_chain, ok_proxy = resolve_effective_hop_proxy(session, host_str, is_https, eff_proxy_url);
    guard ok_proxy else {
        return http::make_error(rfc::STATUS_BAD_REQUEST, "proxy", "invalid proxy configuration");
    }
    var dns_candidates: net::DnsCandidate[..32] = [];
    var ech_list:       u8[..512]               = [];
    let needs_local_dns = proxy_chain.is_direct ||
        (proxy_chain.servers.len > 0 && proxy_chain.servers[0].scheme == net::ProxyScheme.Socks5);
    if needs_local_dns {
        let dns_err = resolve_and_validate_live_host(session, host_str, port_num, now_sec, dns_candidates, ech_list);
        guard http::ok(dns_err) else { return dns_err; }
    } else if is_https {
        let ech_err = resolve_live_host_ech_only(session, host_str, now_sec, ech_list);
        guard http::ok(ech_err) else { return ech_err; }
    }
    if !proxy_chain.is_direct {
        net::sanitize_tunnel_headers_for_origin(ctx.headers);
    }
    let allow_h3_race = !(is_https && (session.enable_ech || ech_list.len > 0));
    if session.http3_only {
        guard proxy_chain.is_direct && is_https && allow_h3_race else {
            return http::make_error(
                rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 unavailable under current proxy or ECH settings",
            );
        }
        let target_h3 = if has_h3 {
            h3_ep
        } else {
            http::AltSvcEndpoint { port: port_num, .. }
        };
        guard try_race_live_h3_hop(session, ctx, current_url, origin_buf, target_h3, now_sec, resp) else {
            return http::make_error(rfc::STATUS_BAD_GATEWAY, "http3", "HTTP/3 request failed");
        }
        return http::Error { .. };
    }

    let pool_key = build_live_hop_pool_key(session, ctx, host_str, port_num, is_https, proxy_chain, now_sec);
    let dial_spec = PooledDialSpec {
        proxy_url:          eff_proxy_url[..],
        host_str:           host_str,
        ech_list:           ech_list[..],
        port_num:           port_num,
        is_https:           is_https,
        connect_timeout_ms: calc_phase_timeout_ms(session.connect_timeout_ms, session.timeout_ms, ctx.timeout_ms),
        tls_timeout_ms:     calc_phase_timeout_ms(session.tls_handshake_timeout_ms, session.timeout_ms, ctx.timeout_ms),
        now_sec:            now_sec,
        now_ms:             now_ms,
        now_ns:             now_ns,
    };
    var conn_id: i32 = -1;
    var has_pooled = false;
    conn_id, has_pooled = acquire_primary_pooled_connection(
        session, pool_key, dns_candidates[..], now_ns,
    );
    var raced_tcp_fd: i64      = -1;
    var raced_tcp_ip: u8[..64] = [];
    if !has_pooled && has_h3 && allow_h3_race && proxy_chain.is_direct && session.enable_protocol_racing {
        if try_staggered_h3_race_hop(
            session, ctx, current_url, origin_buf, h3_ep, dns_candidates[..],
            dial_spec, now_sec, resp, raced_tcp_fd, raced_tcp_ip,
        ) {
            return http::Error { .. };
        }
    }
    if !has_pooled && raced_tcp_fd > 0 {
        let r_id, r_err = register_dialed_socket_to_pool(
            session, pool_key, proxy_chain, raced_tcp_fd, raced_tcp_ip[..], dial_spec,
        );
        guard http::ok(r_err) else { return r_err; }
        conn_id = r_id;
    } else if !has_pooled {
        let new_id, conn_err = establish_pooled_connection(
            session, pool_key, proxy_chain, dns_candidates[..], dial_spec,
        );
        guard http::ok(conn_err) else { return conn_err; }
        conn_id = new_id;
    }
    let hop_err = dispatch_acquired_pooled_hop(
        session, conn_id, ctx, current_url, is_https, origin_buf, now_sec, now_ns, resp, out_arena,
    );
    if has_pooled && http::ok(hop_err) && resp.status_code == rfc::STATUS_MISDIRECTED_REQUEST {
        // RFC 9113 Section 9.1.1: Connection Reuse - Retry once on a fresh dedicated uncoalesced socket with exact target SNI.
        http::reset_response(resp);
        http::reset_overflow_arena(out_arena);
        let ded_id, ded_err = establish_pooled_connection(
            session, pool_key, proxy_chain, dns_candidates[..], dial_spec,
        );
        guard http::ok(ded_err) else { return ded_err; }
        return dispatch_acquired_pooled_hop(
            session, ded_id, ctx, current_url, is_https, origin_buf, now_sec, now_ns, resp, out_arena,
        );
    }
    return hop_err;
}

fn execute_mock_or_echo_hop(
    session:     client::Session&,
    ctx:         RequestExecutionContext&,
    current_url: const url::Url&,
    out_arena:   http::OverflowArena&,
) -> http::Response, http::Error {
    var origin_buf: u8[..280] = [];
    guard format_url_origin(current_url, origin_buf) else {
        return http::Response { .. }, http::make_error(rfc::STATUS_BAD_REQUEST, "url_parse", "origin exceeds capacity");
    }
    let now_sec = div_euclid(client::effective_clock_us(session), 1000000);
    let is_https = current_url.is_secure_scheme();

    var candidate_h3_ep = http::AltSvcEndpoint { .. };
    var has_h3 = false;
    if session.enable_altsvc {
        has_h3 = http::lookup_h3(session.altsvc, origin_buf[..], now_sec, candidate_h3_ep);
    }
    let race_dns_h3 = !has_h3 && is_https && session.enable_protocol_racing
        && !http::is_broken(session.altsvc, origin_buf[..], now_sec);
    if race_dns_h3 {
        let port_num, ok_port = resolve_http_hop_port(current_url);
        guard ok_port else {
            return http::Response { .. }, http::make_error(
                rfc::STATUS_BAD_REQUEST, "url_parse", "unsupported request URL scheme or port",
            );
        }
        let dns_ep, ok_dns_h3 = lookup_dns_https_h3_endpoint(
            session.dns_cache, current_url.hostname(), port_num, now_sec,
        );
        if ok_dns_h3 && !is_ssrf_blocked_port(session.ssrf_guard, dns_ep.port) {
            candidate_h3_ep = dns_ep;
            has_h3 = true;
        }
    }

    let curr_path = current_url.pathname();
    if wire::is_ingress_stage_enabled(session.wire_pipeline, wire::STAGE_ID_CLI_IN_DICT_NEGOTIATE) {
        let _ = stage_client_dict_negotiate(
            ctx.headers, session.dict_cache, session.enable_compression_dict,
            origin_buf[..], curr_path, is_https, now_sec,
        );
    } else {
        http::remove_header_by_name(ctx.headers, "Available-Dictionary");
        http::remove_header_by_name(ctx.headers, "Dictionary-ID");
    }

    var resp = http::Response { .. };
    var dns_rebinding_err = client::RedirectError.None;
    let matched = try_match_mock_route(
        session, ctx, current_url, has_h3, origin_buf[..], curr_path, now_sec, dns_rebinding_err, resp,
    );
    if matched {
        if dns_rebinding_err != client::RedirectError.None {
            return resp, http::make_error(
                rfc::STATUS_FORBIDDEN, "ssrf_guard", redirect_error_to_string(dns_rebinding_err),
            );
        }
        return resp, http::Error { .. };
    }

    if session.mock_routes.len == 0 {
        let live_err = execute_live_network_hop(
            session, ctx, current_url, is_https, origin_buf[..], has_h3, candidate_h3_ep, resp, out_arena,
        );
        return resp, live_err;
    }

    return resp, http::make_error(rfc::STATUS_BAD_GATEWAY, "mock", "no matching mock route for request");
}

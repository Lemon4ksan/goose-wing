// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live WebSocket (`dial_ws`) and streaming SSE (`dial_sse`) client connections over `client::Session`.
// Reuses `Session` proxy (`socks5`/`socks5h`/`http`/`https`), `trust_store`, and timeout settings.
// ============================================================================
// Live WebSocket & SSE Client (client/live_realtime.goose, RFC 6455)
// ----------------------------------------------------------------------------
//   dial_live_transport (direct | HTTP CONNECT | SOCKS5 + ECH/TLS upgrade)
//     -> dial_ws -> build_ws_client_upgrade_wire -> validate 101 head
//     -> dial_sse -> chunked SSE decode -> sse_recv_event / sse_close
//
// Usage:
//   let conn, ok = client::dial_ws(session, "wss://example.com/socket");
// ============================================================================
namespace wing_client;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import http.response;
import http.headers.chunked;
import http.hsts;
import net.tcp;
import net.happy_eyeballs;
import net.socks5;
import net.http_connect;
import net.transport;
import tls.types;
import tls.session;
import tls.client_handshake;
import realtime.ws_handshake;
import realtime.websocket;
import realtime.ws_live;
import realtime.sse;
import .redirect;
import .client;
import .stream_facade_internal;
import .session.ssrf;
import .session.tls_hop_internal;
import .session.dns_dial_internal;

namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace tls = wing_tls;

const LIVE_DEFAULT_TIMEOUT_MS: u32 = 10000;
const LIVE_MAX_TIMEOUT_MS:     i64 = 600000;
const SSE_MAX_CHUNK_BYTES:     u64 = 65536;
const SSE_MAX_CHUNK_BUF_BYTES: i64 = 131072;

// Facade struct alias exposing `realtime::WsConn` directly under `client::WsConn`.
type WsConn = realtime::WsConn;

fn has_live_header_ctl(s: const u8[:]) -> bool {
    return goose_core::swar_find_ctl(s) < s.len || s.contains_byte(0x7F);
}

inline fn is_valid_live_request_target(target: const u8[:]) -> bool {
    guard target.len > 0 && target[0] == '/' else { return false; }
    for b in target {
        guard goose_core::is_ascii_vchar(b) else { return false; }
    }
    return true;
}

inline fn is_valid_live_host(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    for b in host {
        guard goose_core::is_ascii_vchar(b) && b != '/' && b != '\\' && b != '?' && b != '#' && b != '@' else {
            return false;
        }
    }
    return true;
}

inline fn is_valid_live_ws_key(key: const u8[:]) -> bool {
    guard key.len > 0 else { return false; }
    for b in key {
        guard goose_core::is_ascii_vchar(b) else { return false; }
    }
    return true;
}

fn resolve_live_connect_timeout_ms(sess: const Session&) -> u32 {
    if sess.connect_timeout_ms > 0 {
        return min(max(sess.connect_timeout_ms, 1), LIVE_MAX_TIMEOUT_MS) as u32;
    }
    if sess.timeout_ms > 0 {
        return min(max(sess.timeout_ms, 1), LIVE_MAX_TIMEOUT_MS) as u32;
    }
    return LIVE_DEFAULT_TIMEOUT_MS;
}

fn resolve_live_read_timeout_ms(sess: const Session&) -> u32 {
    if sess.read_timeout_ms > 0 {
        return min(max(sess.read_timeout_ms, 1), LIVE_MAX_TIMEOUT_MS) as u32;
    }
    if sess.timeout_ms > 0 {
        return min(max(sess.timeout_ms, 1), LIVE_MAX_TIMEOUT_MS) as u32;
    }
    return LIVE_DEFAULT_TIMEOUT_MS;
}

fn build_live_request_target(u: const url::Url&, out: u8[..1024]&) -> bool {
    out.clear();
    let path = u.pathname();
    if path.len > 0 {
        guard out.try_append(path) else { return false; }
    } else {
        guard out.try_push('/') else { return false; }
    }
    let q = u.search();
    if q.len > 0 {
        if q[0] != '?' { guard out.try_push('?') else { return false; } }
        guard out.try_append(q) else { return false; }
    }
    return true;
}

fn format_live_basic_auth(user: const u8[:], pass: const u8[:], out: u8[..512]&) -> bool {
    out.clear();
    var raw: u8[..384] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard raw.try_append(user) && raw.try_push(':') && raw.try_append(pass) else { return false; }
    guard out.try_append("Basic ") else { return false; }
    var b64: u8[..512] = [];
    defer core::secure_zeroize_slice(b64[..]);
    core::base64_encode(raw[..], b64);
    return out.try_append(b64[..]);
}

fn resolve_live_ech_for_tls(
    sess:    Session&,
    sni:     const u8[:],
    now_sec: i64,
) -> u8[..512], bool {
    guard sess.enable_ech || sess.auto_ech_discovery else {
        return [], true;
    }
    let cached_ech, ok_cached = client_internal::lookup_cached_ech_config(sess.dns_cache, sni, now_sec);
    if ok_cached && cached_ech.len > 0 {
        guard sess.tls_backend != tls::TlsBackendKind.SystemOnly else { return [], false; }
        return cached_ech, true;
    }
    let svcb_mandates = sess.auto_ech_discovery &&
        client_internal::has_fresh_cached_https_ech_flag(sess.dns_cache, sni, now_sec);
    guard sess.enable_ech || svcb_mandates else {
        return [], true;
    }
    guard sess.tls_backend != tls::TlsBackendKind.SystemOnly else { return [], false; }
    if sess.enable_doh && sess.auto_ech_discovery {
        let disc_ech, ok_disc = client_internal::discover_ech_config_readonly(sess, sni);
        if ok_disc && disc_ech.len > 0 {
            return disc_ech, true;
        }
    }
    return [], false;
}

fn upgrade_live_tls_fd(
    fd:         i64,
    sni:        const u8[:],
    sess:       Session&,
    timeout_ms: u32,
    ech_list:   const u8[:] = "",
    port:       u16         = 0,
) -> net::Transport, bool {
    let now_sec = div_euclid(effective_clock_us(sess), 1000000);
    var eff_ech: u8[..512] = [];
    if ech_list.len > 0 {
        guard eff_ech.try_set(ech_list) else { return net::Transport.Disconnected, false; }
    } else {
        let resolved_ech, ok_ech = resolve_live_ech_for_tls(sess, sni, now_sec);
        guard ok_ech else { return net::Transport.Disconnected, false; }
        eff_ech = resolved_ech;
    }
    let tr, _, err = client_internal::establish_https_transport(
        sess, fd, sni, eff_ech[..], timeout_ms, now_sec, "http/1.1", port,
    );
    return tr, http::ok(err);
}

fn dial_live_http_connect_proxy(
    sess:        const Session&,
    pfd:         i64,
    proxy_host:  const u8[:],
    use_https:   bool,
    target_host: const u8[:],
    target_port: u16,
    pauth:       const u8[:],
    timeout_ms:  u32,
    proxy_port:  u16 = 0,
) -> i64, bool {
    if !use_https {
        let cerr = net::http_connect_client_handshake(
            pfd, target_host, target_port, pauth, "goose-wing/0.1", timeout_ms,
        );
        guard cerr == net::ConnectTunnelError.None else { net::tcp_close(pfd); return -1, false; }
        return pfd, true;
    }
    let now_sec = div_euclid(effective_clock_us(sess), 1000000);
    var outer_tr, err_ot = client_internal::establish_https_proxy_transport(
        sess, pfd, proxy_host, timeout_ms, now_sec, proxy_port,
    );
    guard http::ok(err_ot) else { net::tcp_close(pfd); return -1, false; }
    let cerr = net::http_connect_transport_handshake(
        outer_tr, target_host, target_port, pauth, "goose-wing/0.1", timeout_ms,
    );
    guard cerr == net::ConnectTunnelError.None else { outer_tr.close(); return -1, false; }
    let tfd, ok_tfd = net::alloc_tunnel_fd(outer_tr);
    guard ok_tfd else { outer_tr.close(); return -1, false; }
    return tfd, true;
}

// Percent-decodes optional proxy username and password fields from `purl`.
//
// Example:
//   purl = "socks5h://u%3A1:p%40ss@127.0.0.1:1080" -> returns true, out_user = "u:1", out_pass = "p@ss"
fn decode_proxy_credentials(
    purl:     const url::Url&,
    out_user: u8[..128]&,
    out_pass: u8[..256]&,
) -> bool {
    if purl.username().len > 0 && !url::percent_decode(purl.username(), out_user) {
        return false;
    }
    if purl.password().len > 0 && !url::percent_decode(purl.password(), out_pass) {
        return false;
    }
    return true;
}

fn resolve_proxy_default_port(pscheme: const u8[:], explicit_port: i32) -> u16 {
    if explicit_port > 0 && explicit_port <= 65535 { return explicit_port as u16; }
    if pscheme == "https" { return 443; }
    if pscheme == "http" { return 80; }
    return 1080;
}

fn dial_live_socks5_proxy(
    pfd:         i64,
    is_socks5h:  bool,
    target_host: const u8[:],
    target_port: u16,
    puser:       const u8[:],
    ppass:       const u8[:],
    timeout_ms:  u32,
) -> i64, bool {
    if !is_socks5h {
        // Defense(socks5-ssrf): Refuse unvalidated hostnames on local-DNS socks5:// so
        // net::socks5_client_handshake never falls back to raw system DNS.
        let _, ok4 = url::parse_ipv4_octets(target_host);
        let _, ok6 = url::parse_ipv6_octets(target_host);
        guard ok4 || ok6 else { net::tcp_close(pfd); return -1, false; }
    }
    let sk = if is_socks5h { net::ProxyScheme.Socks5h } else { net::ProxyScheme.Socks5 };
    let serr = net::socks5_client_handshake(pfd, sk, target_host, target_port, puser, ppass, timeout_ms);
    guard serr == net::Socks5Error.None else { net::tcp_close(pfd); return -1, false; }
    return pfd, true;
}

fn dial_live_via_proxy(
    sess:        Session&,
    proxy_url:   const u8[:],
    target_host: const u8[:],
    target_port: u16,
    timeout_ms:  u32,
) -> i64, bool {
    let purl, _ = url::parse(proxy_url);
    let pscheme = purl.scheme();
    let is_socks = pscheme == "socks5" || pscheme == "socks5h";
    let is_http = pscheme == "http" || pscheme == "https";
    guard purl.valid && purl.hostname().len > 0 && (is_socks || is_http) else { return -1, false; }

    var socks_ip_buf: u8[..128] = [];
    var socks_port:   u16       = target_port;
    if is_socks && pscheme == "socks5" {
        // Defense(socks5-ssrf): Resolve and enforce SsrfGuardPolicy, resolve_overrides,
        // DoH/DoT, and ip_family before dialing the SOCKS5 proxy.
        let now_sec = div_euclid(effective_clock_us(sess), 1000000);
        var candidates: net::DnsCandidate[..32] = [];
        let dns_err = client_internal::resolve_live_host_candidates_no_ech(
            sess, target_host, target_port, now_sec, candidates,
        );
        guard http::ok(dns_err) else { return -1, false; }
        for &c in candidates {
            guard socks_ip_buf.try_set(c.ip[..]) else { return -1, false; }
            if c.port > 0 { socks_port = c.port; }
            break;
        }
        guard socks_ip_buf.len > 0 else { return -1, false; }
    }

    let pport = resolve_proxy_default_port(pscheme, purl.port);
    let pfd = net::tcp_connect(purl.hostname(), pport, timeout_ms);
    guard pfd > 0 else { return -1, false; }

    var puser: u8[..128] = [];
    var ppass: u8[..256] = [];
    defer core::secure_zeroize_slice(ppass[..]);
    guard decode_proxy_credentials(purl, puser, ppass) else { net::tcp_close(pfd); return -1, false; }

    if is_socks {
        let socks_target = if pscheme == "socks5h" { target_host } else { socks_ip_buf[..] };
        return dial_live_socks5_proxy(
            pfd, pscheme == "socks5h", socks_target, socks_port, puser[..], ppass[..], timeout_ms,
        );
    }

    var pauth: u8[..512] = [];
    defer core::secure_zeroize_slice(pauth[..]);
    if (puser.len > 0 || ppass.len > 0) && !format_live_basic_auth(puser[..], ppass[..], pauth) {
        net::tcp_close(pfd);
        return -1, false;
    }
    return dial_live_http_connect_proxy(
        sess, pfd, purl.hostname(), pscheme == "https", target_host, target_port, pauth[..], timeout_ms, pport,
    );
}

fn dial_live_direct_fd(
    sess:        Session&,
    target_host: const u8[:],
    target_port: u16,
    timeout_ms:  u32,
) -> i64 {
    let deadline_ns = goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(timeout_ms, 1000000));
    let now_us = effective_clock_us(sess);
    let now_sec = div_euclid(now_us, 1000000);
    let now_ms = div_euclid(now_us, 1000);
    var candidates: net::DnsCandidate[..32] = [];
    let dns_err = client_internal::resolve_live_host_candidates_no_ech(
        sess, target_host, target_port, now_sec, candidates,
    );
    if http::ok(dns_err) && candidates.len > 0 {
        var d_res = client_internal::DialResult { .. };
        let won, attempted = client_internal::race_ssrf_candidates_happy_eyeballs(
            sess, candidates[..], timeout_ms, now_ms, d_res,
        );
        if won { return d_res.sock; }
        if attempted { return -1; }
    }
    guard !sess.ssrf_guard.enabled && !sess.enable_dot && !sess.enable_doh &&
        sess.ip_family == net::IpFamily.Auto && sess.resolve_overrides.len == 0 &&
        sess.local_bind_addr.len == 0 else {
        return -1;
    }
    let rem_ns = goose_core::sub_sat_i64(deadline_ns, core::sim_now_ns());
    guard rem_ns > 0 else { return -1; }
    let rem_ms = min(max(div_euclid(rem_ns, 1000000), 1), timeout_ms) as u32;
    var win_ip: u8[..64] = [];
    let he_fd = net::tcp_connect_happy_eyeballs(target_host, target_port, win_ip, rem_ms);
    guard he_fd > 0 else { return -1; }
    let _ = net::tcp_set_nonblocking(he_fd, false);
    client_internal::apply_session_tcp_opts(sess, he_fd, win_ip[..].contains_byte(':'));
    return he_fd;
}

fn dial_live_hop_fd(
    sess:        Session&,
    target_host: const u8[:],
    target_port: u16,
    use_tls:     bool,
    timeout_ms:  u32,
) -> i64 {
    var eff_proxy: u8[..256] = [];
    let _, ok_proxy = client_internal::resolve_effective_hop_proxy(sess, target_host, use_tls, eff_proxy);
    guard ok_proxy else { return -1; }
    if eff_proxy.len > 0 {
        let pfd, ok_p = dial_live_via_proxy(sess, eff_proxy[..], target_host, target_port, timeout_ms);
        return if ok_p { pfd } else { -1 };
    }
    return dial_live_direct_fd(sess, target_host, target_port, timeout_ms);
}

fn dial_live_transport(
    sess:         Session&,
    target_host:  const u8[:],
    target_port:  u16,
    use_tls:      bool,
    sni_override: const u8[:] = "",
) -> net::Transport, bool {
    guard use_tls || !sess.https_only else { return net::Transport.Disconnected, false; }
    let now_sec = div_euclid(effective_clock_us(sess), 1000000);
    guard use_tls || !sess.enable_hsts || !sess.hsts.is_hsts_host(target_host, now_sec) else {
        return net::Transport.Disconnected, false;
    }
    if sess.ssrf_guard.enabled {
        guard !url::is_cloud_metadata_domain(target_host) else {
            return net::Transport.Disconnected, false;
        }
        if sess.ssrf_guard.deny_local_network {
            guard !url::is_forbidden_internal_host(target_host) else {
                return net::Transport.Disconnected, false;
            }
        }
    }
    let sni = if sni_override.len > 0 { sni_override } else { target_host };
    var ech_list: u8[..512] = [];
    if use_tls {
        let resolved_ech, ok_ech = resolve_live_ech_for_tls(sess, sni, now_sec);
        guard ok_ech else { return net::Transport.Disconnected, false; }
        ech_list = resolved_ech;
    }
    let timeout_ms = resolve_live_connect_timeout_ms(sess);
    let conn_dl_ns = if sess.tls_handshake_timeout_ms <= 0 && sess.connect_timeout_ms > 0 {
        goose_core::add_sat_i64(core::sim_now_ns(), goose_core::mul_sat_i64(timeout_ms, 1000000))
    } else {
        0
    };
    let fd = dial_live_hop_fd(sess, target_host, target_port, use_tls, timeout_ms);
    guard fd > 0 else { return net::Transport.Disconnected, false; }
    if !use_tls {
        return net::Transport.Tcp { fd: fd }, true;
    }
    var tls_tmo_ms = timeout_ms;
    if conn_dl_ns > 0 {
        let rem_ns = goose_core::sub_sat_i64(conn_dl_ns, core::sim_now_ns());
        guard rem_ns > 0 else { net::fd_close(fd); return net::Transport.Disconnected, false; }
        tls_tmo_ms = min(max(div_euclid(rem_ns, 1000000), 1), timeout_ms) as u32;
    }
    let tr, ok_t = upgrade_live_tls_fd(fd, sni, sess, tls_tmo_ms, ech_list[..], target_port);
    guard ok_t else { net::fd_close(fd); return net::Transport.Disconnected, false; }
    return tr, true;
}

fn is_reserved_ws_upgrade_hdr(name: const u8[:]) -> bool {
    return name.eq_ascii_fold("host") ||
        name.eq_ascii_fold("upgrade") ||
        name.eq_ascii_fold("connection") ||
        name.eq_ascii_fold("sec-websocket-version") ||
        name.eq_ascii_fold("sec-websocket-key") ||
        name.eq_ascii_fold("sec-websocket-protocol") ||
        name.eq_ascii_fold("authorization");
}

fn append_valid_ws_extra_line<B>(line: const u8[:], out: B&) -> bool {
    let k, v, ok_col = line.split_once_byte(':');
    guard ok_col && k.len > 0 else { return false; }
    for b in k { guard goose_core::is_tchar(b) else { return false; } }
    guard !is_reserved_ws_upgrade_hdr(k) && !has_live_header_ctl(v) else { return false; }
    return out.try_append("\r\n") && out.try_append(k) && out.try_push(':') && out.try_append(v);
}

fn append_valid_ws_extra_headers<B>(extra_headers: const u8[:], out: B&) -> bool {
    guard extra_headers.len > 0 else { return true; }
    var pos: i64 = 0;
    loop {
        guard pos >= 0 && pos < extra_headers.len else { break; }
        let rel = goose_core::find_crlf(extra_headers[pos..]);
        let end = if rel >= 0 { pos + rel } else { extra_headers.len };
        guard end >= pos && end <= extra_headers.len else { return false; }
        guard append_valid_ws_extra_line(extra_headers[pos..end], out) else { return false; }
        pos = if rel >= 0 { end + 2 } else { extra_headers.len };
    }
    return true;
}

fn append_ws_optional_headers<B>(
    subprotocol:   const u8[:],
    auth_header:   const u8[:],
    extra_headers: const u8[:],
    out:           B&,
) -> bool {
    if subprotocol.len > 0 {
        guard out.try_append("\r\nSec-WebSocket-Protocol: ") && out.try_append(subprotocol) else {
            return false;
        }
    }
    if auth_header.len > 0 {
        guard out.try_append("\r\nAuthorization: ") && out.try_append(auth_header) else {
            return false;
        }
    }
    return append_valid_ws_extra_headers(extra_headers, out);
}

fn build_ws_client_upgrade_wire<B>(
    host:          const u8[:],
    target:        const u8[:],
    client_key:    const u8[:],
    auth_header:   const u8[:],
    subprotocol:   const u8[:],
    out:           B&,
    extra_headers: const u8[:] = "",
) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { core::secure_zeroize_slice(out[..]); out.clear(); };
    guard is_valid_live_host(host) && is_valid_live_request_target(target) &&
        is_valid_live_ws_key(client_key) && !has_live_header_ctl(auth_header) &&
        !has_live_header_ctl(subprotocol) else {
        return false;
    }
    guard out.try_append("GET ") && out.try_append(target) &&
        out.try_append(" HTTP/1.1\r\nHost: ") && out.try_append(host) &&
        out.try_append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n") &&
        out.try_append("Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ") &&
        out.try_append(client_key) else {
        return false;
    }
    guard append_ws_optional_headers(subprotocol, auth_header, extra_headers, out) &&
        out.try_append("\r\n\r\n") else {
        return false;
    }
    committed = true;
    return true;
}

fn validate_ws_client_upgrade_head(
    head:        const u8[:],
    client_key:  const u8[:],
    subprotocol: const u8[:],
    out_proto:   u8[..64]&,
) -> bool {
    out_proto.clear();
    let status, ok_st = realtime::parse_http1_status_code(head);
    let acc, acc_cnt = realtime::find_http1_header_counted(head, "Sec-WebSocket-Accept");
    let _, ext_cnt = realtime::find_http1_header_counted(head, "Sec-WebSocket-Extensions");
    guard ok_st && status == 101 && ext_cnt == 0 && acc_cnt == 1 else { return false; }
    guard realtime::http1_head_has_token(head, "Upgrade", "websocket") &&
        realtime::http1_head_has_token(head, "Connection", "upgrade") &&
        realtime::validate_websocket_accept(client_key, acc) else {
        return false;
    }
    let proto_val, proto_cnt = realtime::find_http1_header_counted(head, "Sec-WebSocket-Protocol");
    guard proto_cnt <= 1 else { return false; }
    if proto_cnt == 1 {
        guard subprotocol.len > 0 && realtime::has_subprotocol_token(subprotocol, proto_val) &&
            out_proto.try_set(proto_val) else {
            out_proto.clear();
            return false;
        }
    }
    return true;
}

fn finalize_client_ws_conn(
    out_conn:  realtime::WsConn&,
    tr:        net::Transport,
    neg_proto: const u8[:],
    leftover:  const u8[:],
) {
    out_conn.tr = tr;
    out_conn.ws = realtime::new_websocket_session(true);
    if neg_proto.len > 0 {
        let _ = out_conn.negotiated_subprotocol.try_set(neg_proto);
        let _ = out_conn.ws.subprotocol.try_set(neg_proto);
    }
    if leftover.len > 0 { out_conn.rx_buf.append(leftover); }
    out_conn.open = true;
}

// Dials the underlying TCP or TLS transport for a `ws://` or `wss://` endpoint without sending the
// HTTP Upgrade request yet. Callers can inspect the connected `Transport.Tls.cipher_slot` (e.g.
// for RFC 5705 keying material export) before completing the handshake via `complete_ws_upgrade_on_transport`.
fn dial_ws_transport(
    sess:         Session&,
    url:          const u8[:],
    out_url:      url::Url&,
    out_target:   u8[..1024]&,
    sni_override: const u8[:] = "",
) -> net::Transport, bool {
    let u, _ = url::parse(url);
    out_url = u;
    let use_tls = u.scheme() == "wss";
    let eff_port = u.effective_port();
    guard u.valid && u.hostname().len > 0 && (use_tls || u.scheme() == "ws") &&
        eff_port > 0 && eff_port <= 65535 else {
        return net::Transport.Disconnected, false;
    }
    guard validate_url_against_ssrf(u, sess.ssrf_guard) == RedirectError.None else {
        return net::Transport.Disconnected, false;
    }
    guard build_live_request_target(u, out_target) else {
        return net::Transport.Disconnected, false;
    }
    return dial_live_transport(sess, u.hostname(), eff_port as u16, use_tls, sni_override);
}

// Completes a client RFC 6455 §4.1 WebSocket Upgrade handshake over an already-connected `net::Transport`
// (`Tcp`, `Tls`, or `Virtual`), transferring `tr` into `out_conn` on `true`.
fn complete_ws_upgrade_on_transport(
    tr:            net::Transport,
    host:          const u8[:],
    target:        const u8[:],
    timeout_ms:    u32,
    out_conn:      realtime::WsConn&,
    auth_header:   const u8[:] = "",
    subprotocol:   const u8[:] = "",
    extra_headers: const u8[:] = "",
) -> bool {
    realtime::ws_close(out_conn);
    var t = tr;
    var committed = false;
    defer if !committed { t.close(); };

    var nonce: u8[16] = [0; 16];
    defer core::secure_zeroize_16(nonce);
    let got_rng = if core::sim_rng_is_active() {
        core::sim_rng_fill(nonce[..])
    } else {
        core::csprng_fill(nonce[..])
    };
    guard got_rng else { return false; }

    var client_key: u8[..64] = [];
    realtime::generate_websocket_key(nonce, client_key);
    var req_wire: u8[..8192] = [];
    defer core::secure_zeroize_slice(req_wire[..]);
    guard build_ws_client_upgrade_wire(
        host, target, client_key[..], auth_header, subprotocol, req_wire, extra_headers,
    ) else {
        return false;
    }

    var head:      u8[..8192] = [];
    var leftover:  u8[>..]    = [];
    var neg_proto: u8[..64]   = [];
    guard realtime::send_all_transport(t, req_wire[..]) &&
        realtime::read_http1_head(t, head, leftover, timeout_ms) &&
        validate_ws_client_upgrade_head(head[..], client_key[..], subprotocol, neg_proto) else {
        return false;
    }
    finalize_client_ws_conn(out_conn, t, neg_proto[..], leftover[..]);
    committed = true;
    return true;
}

// Dials a live `ws://` or `wss://` WebSocket endpoint reusing `sess` proxy, TLS trust store,
// and timeout configuration (RFC 6455 Section 4.1).
//
// Example:
//   var conn = client::WsConn { .. };
//   let ok = client::dial_ws(sess, "wss://example.com/ws", conn, "Bearer tok", "binary");
fn dial_ws(
    sess:          Session&,
    url:           const u8[:],
    out_conn:      realtime::WsConn&,
    auth_header:   const u8[:] = "",
    subprotocol:   const u8[:] = "",
    sni_override:  const u8[:] = "",
    extra_headers: const u8[:] = "",
) -> bool {
    realtime::ws_close(out_conn);
    var parsed_u = url::Url { .. };
    var target: u8[..1024] = [];
    let tr, ok_tr = dial_ws_transport(sess, url, parsed_u, target, sni_override);
    guard ok_tr else { return false; }
    return complete_ws_upgrade_on_transport(
        tr,
        parsed_u.host(),
        target[..],
        resolve_live_read_timeout_ms(sess),
        out_conn,
        auth_header,
        subprotocol,
        extra_headers,
    );
}

// ---- Streaming Server-Sent Events (`SseConn` / `dial_sse`) -----------------

// Live W3C EventSource (SSE) connection streaming incremental events without buffering to EOF.
root struct SseConn {
    tr:           net::Transport          = net::Transport.Disconnected,
    parser:       realtime::SseParser     = realtime::SseParser { .. },
    pending:      realtime::SseEvent[>..] = [],
    pending_head: i64                     = 0,
    is_chunked:   bool                    = false,
    open:         bool                    = false,
    failed:       bool                    = false,
    chunk_buf:    u8[>..]                 = [],
}

// Closes the underlying SSE transport and resets all buffered parser/chunk state.
fn sse_close(conn: SseConn&) {
    if conn.open || net::is_connected(conn.tr) {
        conn.tr.close();
    }
    conn.tr = net::Transport.Disconnected;
    conn.parser = realtime::SseParser { .. };
    conn.pending.clear();
    conn.pending_head = 0;
    conn.is_chunked = false;
    conn.open = false;
    conn.failed = false;
    conn.chunk_buf.clear();
}

fn sse_feed_into_queue(conn: SseConn&, data: const u8[:]) {
    var batch: realtime::SseEvent[..8] = [];
    var off:   i64                     = 0;
    loop {
        guard off >= 0 && off < data.len else { break; }
        let end = off + min(32, data.len - off);
        guard end >= off && end <= data.len else { break; }
        batch.clear();
        realtime::sse_feed(conn.parser, data[off..end], batch);
        for &ev in batch {
            conn.pending.push(ev);
        }
        off = end;
    }
}

// Consumes one RFC 9112 chunk from `conn.chunk_buf`.
// Returns: `1` = chunk decoded, `0` = need more bytes, `2` = terminating 0-chunk, `-1` = malformed.
fn consume_one_sse_chunk(conn: SseConn&) -> i32 {
    let crlf = goose_core::find_crlf(conn.chunk_buf[..]);
    if crlf < 0 || crlf > conn.chunk_buf.len {
        if conn.chunk_buf[..].contains_byte('\n') {
            conn.failed = true;
            conn.open = false;
            return -1;
        }
        return 0;
    }
    // RFC 9112 Section 7.1: Forbid leading LWS before chunk-size and validate chunk extensions.
    let sz_u64, sz_err = http::parse_chunk_size_hex(conn.chunk_buf[..crlf]);
    guard sz_err == http::ChunkedDecodeError.None && sz_u64 <= SSE_MAX_CHUNK_BYTES else {
        conn.failed = true;
        conn.open = false;
        return -1;
    }
    if sz_u64 == 0 {
        var tr_cur = crlf + 2;
        let tr_err = http::parse_chunked_trailers(conn.chunk_buf[..], tr_cur);
        if tr_err == http::ChunkedDecodeError.UnexpectedEof {
            return 0;
        }
        guard tr_err == http::ChunkedDecodeError.None else {
            conn.failed = true;
            conn.open = false;
            return -1;
        }
        conn.chunk_buf.compact_wire_buffer(tr_cur);
        conn.open = false;
        return 2;
    }
    let chunk = conn.chunk_buf[..];
    let body_off = crlf + 2;
    let body_end = body_off + (sz_u64 as i64);
    let cr_next = body_end + 1;
    let need = body_end + 2;
    guard body_off >= 0 && body_end >= body_off && body_end >= 0 && cr_next >= 0 && cr_next < need else {
        conn.failed = true;
        conn.open = false;
        return -1;
    }
    guard need <= chunk.len && body_end < chunk.len && cr_next < chunk.len else { return 0; }
    guard chunk[body_end] == '\r' && chunk[cr_next] == '\n' else {
        conn.failed = true;
        conn.open = false;
        return -1;
    }
    sse_feed_into_queue(conn, chunk[body_off..body_end]);
    conn.chunk_buf.compact_wire_buffer(need);
    return 1;
}

fn sse_feed_decoded_bytes(conn: SseConn&, raw: const u8[:]) -> bool {
    if !conn.is_chunked {
        sse_feed_into_queue(conn, raw);
        return true;
    }
    if raw.len > 0 {
        guard goose_core::add_sat_i64(conn.chunk_buf.len, raw.len) <= SSE_MAX_CHUNK_BUF_BYTES else {
            conn.failed = true;
            conn.open = false;
            return false;
        }
        conn.chunk_buf.append(raw);
    }
    loop {
        let step = consume_one_sse_chunk(conn);
        if step == 1 { continue; }
        return step >= 0;
    }
}

fn build_sse_request_wire(
    host:          const u8[:],
    target:        const u8[:],
    bearer_token:  const u8[:],
    last_event_id: const u8[:],
    out:           u8[..8192]&,
    extra_headers: const u8[:] = "",
) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { core::secure_zeroize_slice(out[..]); out.clear(); };
    guard is_valid_live_host(host) && is_valid_live_request_target(target) &&
        !has_live_header_ctl(bearer_token) && !has_live_header_ctl(last_event_id) else {
        return false;
    }
    guard out.try_append("GET ") && out.try_append(target) &&
        out.try_append(" HTTP/1.1\r\nHost: ") && out.try_append(host) &&
        out.try_append("\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close") else {
        return false;
    }
    if bearer_token.len > 0 {
        guard out.try_append("\r\nAuthorization: Bearer ") && out.try_append(bearer_token) else { return false; }
    }
    if last_event_id.len > 0 {
        guard out.try_append("\r\nLast-Event-ID: ") && out.try_append(last_event_id) else { return false; }
    }
    guard append_valid_ws_extra_headers(extra_headers, out) && out.try_append("\r\n\r\n") else {
        return false;
    }
    committed = true;
    return true;
}

fn validate_sse_te_header_value(val: const u8[:], saw_chunked: bool&) -> bool {
    var tok = goose_core::make_byte_tokenizer(val, ',');
    var any_tok = false;
    loop {
        let raw_part, ok_p = goose_core::token_next(tok);
        guard ok_p else { break; }
        let clean = raw_part.trim_lws();
        guard clean.len > 0 else { return false; }
        any_tok = true;
        guard !saw_chunked else { return false; }
        if clean.eq_ascii_fold("chunked") {
            saw_chunked = true;
        } else {
            guard clean.eq_ascii_fold("identity") else { return false; }
        }
    }
    return any_tok;
}

fn validate_sse_transfer_encoding(head: const u8[:]) -> bool, bool {
    let head_len = head.len;
    var pos: i64 = 0;
    let first_nl = goose_core::find_crlf(head);
    if first_nl >= 0 && first_nl <= head_len - 2 {
        pos = first_nl + 2;
    }
    var has_te = false;
    var saw_chunked = false;
    while pos < head_len {
        guard pos >= 0 && pos < head.len else { break; }
        let rel = goose_core::find_crlf(head[pos..]);
        let end = if rel >= 0 && rel <= head_len - pos { pos + rel } else { head_len };
        guard pos <= end && end <= head.len else { break; }
        let k, v, ok_col = head[pos..end].split_once_byte(':');
        if ok_col && k.eq_ascii_fold("Transfer-Encoding") {
            has_te = true;
            guard !saw_chunked && validate_sse_te_header_value(v, saw_chunked) else {
                return true, false;
            }
        }
        if rel < 0 || end > head_len - 2 { break; }
        pos = end + 2;
    }
    if !has_te {
        return false, true;
    }
    return true, saw_chunked;
}

fn validate_sse_response_head(head: const u8[:]) -> bool, bool {
    let status, ok_st = realtime::parse_http1_status_code(head, true);
    let ctype, ct_cnt = realtime::find_http1_header_counted(head, "Content-Type");
    guard ok_st && status == 200 && ct_cnt >= 1 && ctype.starts_with_fold("text/event-stream") else {
        return false, false;
    }
    guard ctype.len >= 17 else { return false, false; }
    if ctype.len > 17 {
        let sep_idx: i64 = 17;
        guard sep_idx >= 0 && sep_idx < ctype.len else { return false, false; }
        let delim = ctype[sep_idx];
        guard delim == ';' || goose_core::is_lws(delim) else { return false, false; }
    }
    // RFC 9112 Section 6.3: Reject TE + CL conflict, HTTP/1.0 TE, and non-final chunked coding.
    let has_te, te_ok = validate_sse_transfer_encoding(head);
    guard !has_te || te_ok else { return false, false; }
    let _, cl_cnt = realtime::find_http1_header_counted(head, "Content-Length");
    guard !(has_te && cl_cnt > 0) else { return false, false; }
    guard !(has_te && head.starts_with("HTTP/1.0 ")) else { return false, false; }
    return true, has_te;
}

// Dials a streaming HTTP/1.1 Server-Sent Events endpoint (`http://` or `https://`),
// reusing `sess` proxy, TLS trust store, and timeouts. Supports `Transfer-Encoding: chunked`
// and `Last-Event-ID` resumption.
//
// Example:
//   var conn = client::SseConn { .. };
//   let ok = client::dial_sse(sess, "http://127.0.0.1:8090/v1/events", conn, "tok", "42");
fn dial_sse(
    sess:          Session&,
    url:           const u8[:],
    out_conn:      SseConn&,
    bearer_token:  const u8[:] = "",
    last_event_id: const u8[:] = "",
    extra_headers: const u8[:] = "",
) -> bool {
    sse_close(out_conn);
    let u, _ = url::parse(url);
    let use_tls = u.scheme() == "https";
    let eff_port = u.effective_port();
    guard u.valid && u.hostname().len > 0 && (use_tls || u.scheme() == "http") &&
        eff_port > 0 && eff_port <= 65535 else {
        return false;
    }
    guard validate_url_against_ssrf(u, sess.ssrf_guard) == RedirectError.None else {
        return false;
    }

    var target: u8[..1024] = [];
    var req:    u8[..8192] = [];
    defer core::secure_zeroize_slice(req[..]);
    guard build_live_request_target(u, target) &&
        build_sse_request_wire(u.host(), target[..], bearer_token, last_event_id, req, extra_headers) else {
        return false;
    }

    var tr, ok_d = dial_live_transport(sess, u.hostname(), eff_port as u16, use_tls);
    guard ok_d else { return false; }
    var committed = false;
    defer if !committed {
        out_conn.tr = net::Transport.Disconnected;
        out_conn.open = false;
        sse_close(out_conn);
        tr.close();
    };

    var head:     u8[..8192] = [];
    var leftover: u8[>..]    = [];
    guard realtime::send_all_transport(tr, req[..]) &&
        realtime::read_http1_head(tr, head, leftover, resolve_live_read_timeout_ms(sess)) else {
        return false;
    }

    let ok_head, is_chunked = validate_sse_response_head(head[..]);
    guard ok_head else { return false; }
    if last_event_id.len > 0 && !out_conn.parser.last_event_id.try_set(last_event_id) {
        return false;
    }
    out_conn.is_chunked = is_chunked;
    out_conn.tr = tr;
    out_conn.open = true;
    if leftover.len > 0 && !sse_feed_decoded_bytes(out_conn, leftover[..]) {
        return false;
    }
    committed = true;
    return true;
}

fn pop_pending_sse_event(conn: SseConn&, out_ev: realtime::SseEvent&) -> bool {
    let head = conn.pending_head;
    guard head >= 0 && head < conn.pending.len else { return false; }
    out_ev = conn.pending[head];
    conn.pending_head = head + 1;
    if conn.pending_head >= conn.pending.len {
        conn.pending.clear();
        conn.pending_head = 0;
    }
    return true;
}

fn read_sse_wire_chunk(conn: SseConn&, chunk: u8[2048]&, timeout_ms: u32) -> i32 {
    let n = conn.tr.recv_slice(chunk[..], timeout_ms);
    if n > 0 && n <= chunk.len {
        return if sse_feed_decoded_bytes(conn, chunk[..n]) { 1 } else { -1 };
    }
    if n == -2 { return -2; }
    if n == 0 {
        if conn.is_chunked {
            conn.failed = true;
            conn.open = false;
            return -1;
        }
        realtime::sse_flush(conn.parser);
    }
    conn.open = false;
    return if n == 0 { 0 } else { -1 };
}

// Reads the next decoded `realtime::SseEvent` from `conn`.
// Returns: `1` = event ready, `0` = EOF, `-2` = timeout, `-1` = protocol or transport error.
fn sse_recv_event(conn: SseConn&, out_ev: realtime::SseEvent&, timeout_ms: u32 = 10000) -> i32 {
    var chunk: u8[2048] = [0; 2048];
    let start_ns = core::monotonic_now().as_nanos();
    let budget_ms = timeout_ms as u64;
    loop {
        if pop_pending_sse_event(conn, out_ev) { return 1; }
        if conn.failed { return -1; }
        guard conn.open else { return 0; }
        var rem_ms: u32 = 0;
        if budget_ms > 0 {
            let now_ns = core::monotonic_now().as_nanos();
            let elapsed_ms = if now_ns > start_ns { (now_ns - start_ns) / 1000000 } else { 0 };
            guard elapsed_ms < budget_ms else { return -2; }
            rem_ms = (budget_ms - elapsed_ms) as u32;
        }
        let rd = read_sse_wire_chunk(conn, chunk, rem_ms);
        if rd != 1 { return rd; }
    }
}

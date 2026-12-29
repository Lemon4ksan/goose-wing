// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9110 §9.3.6 HTTP CONNECT tunnel codec and header sanitizer.
// ============================================================================
// HTTP CONNECT Tunnel Codec (net/http_connect.goose, RFC 9110 §9.3.6)
// ----------------------------------------------------------------------------
//   authority + proxy_auth -> build_http_connect_request -> send
//     -> verify_connect_tunnel_response (rejects trailing smuggled bytes)
//
// Usage:
//   let err = net::http_connect_client_handshake(fd, "example.com", 443, "", "", 5000);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .tcp;
import .internal;
import .tunnel_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net_internal = wing_net_internal;

// Outcome of an HTTP CONNECT tunnel handshake or response check (RFC 9110
// Section 9.3.6). Returned by verify_connect_tunnel_response,
// http_connect_client_handshake, and http_connect_transport_handshake.
// Any variant other than None requires closing the underlying socket (see
// should_close_connection_on_connect_error, CVE-2026-56866 defense).
enum ConnectTunnelError {
    // Proxy returned a 2xx response with no trailing bytes before TLS/data.
    None,
    // Response status line could not be parsed (from parse_connect_response_block).
    InvalidStatusLine,
    // Proxy returned 407 Proxy Authentication Required. Close socket and retry
    // only on a fresh connection with credentials.
    ProxyAuthRequired,
    // Invalid target/request, transport send failure, non-2xx/non-407 status
    // code, or exceeding the 5-block response budget (5 blocks total including
    // the final response: 4x 100 + 200 succeeds; 5x 100 + 200 fails). Receive
    // failures pass the buffered bytes to the verifier, so an empty or partial
    // reply yields InvalidStatusLine or MalformedHeaders instead.
    ConnectFailed,
    // Trailing bytes appeared after the 2xx CRLFCRLF header block (or
    // sink_buffered_bytes > 0), or response exceeded the 4096-byte buffer.
    // Fails closed against pre-TLS prefix smuggling.
    TunnelBufferedTooManyBytes,
    // Malformed HTTP headers, or an interim 1xx block ended with no follow-up
    // response bytes.
    MalformedHeaders,
}

// Builds an isolated HTTP CONNECT request for tunneling through proxy.
fn build_http_connect_request<B>(
    target_host: const u8[:],
    target_port: u16,
    proxy_auth:  const u8[:],
    user_agent:  const u8[:],
    out:         B&,
) -> bool {
    guard net_internal::is_valid_connect_host(target_host) else { return false; }
    var tmp: u8[..2048] = [];
    defer core::secure_zeroize_slice(tmp[..]);
    guard net_internal::append_connect_line(tmp, target_host, target_port) &&
        net_internal::append_sanitized_header(tmp, "Proxy-Authorization: ", proxy_auth) &&
        net_internal::append_sanitized_header(tmp, "User-Agent: ", user_agent) &&
        tmp.try_append("Proxy-Connection: Keep-Alive\r\n\r\n") else {
        return false;
    }
    return out.try_set(tmp[..]);
}

inline fn is_tunnel_hop_by_hop_header(headers: const http::HeaderMap&, h_name: const u8[:]) -> bool {
    let is_dyn_hop = http::is_token_in_connection_header_map(headers, h_name)
        && !http::is_protected_end_to_end_header(h_name);
    return http::is_hop_by_hop_header_name(h_name) || is_dyn_hop;
}

// Strips Proxy-Authorization, Proxy-Connection, and standard hop-by-hop headers
// so credentials never leak to origin (RFC 9110 §7.6.1).
//
// Example:
//   headers contains [("Proxy-Authorization", "Basic ..."), ("Host", "example.com")]
//   after: headers contains only [("Host", "example.com")]
// Defense(connect-header-snapshot): Checks Connection nominations against an immutable copy and
// zeroizes scratch/raw_buf on compaction; in-place writes corrupt Connection values and leak
// Proxy-Authorization.
fn sanitize_tunnel_headers_for_origin(headers: http::HeaderMap&) {
    var has_hop_by_hop = false;
    for read_i in headers.entries.len {
        let h_name = http::entry_name(headers, headers.entries[read_i]);
        if is_tunnel_hop_by_hop_header(headers, h_name) {
            has_hop_by_hop = true;
            break;
        }
    }
    guard has_hop_by_hop else { return; }

    var orig_headers = copy(headers);
    defer core::secure_zeroize_slice(orig_headers.raw_buf[..]);
    var write_entry_i: i64        = 0;
    var new_raw:       u8[..8192] = [];
    defer core::secure_zeroize_slice(new_raw[..]);
    for read_i in orig_headers.entries.len {
        guard read_i < orig_headers.entries.len else { break; }
        let h_name = http::entry_name(orig_headers, orig_headers.entries[read_i]);
        if !is_tunnel_hop_by_hop_header(orig_headers, h_name) {
            http::compact_kept_entry_into(headers, read_i, write_entry_i, new_raw);
        }
    }
    http::finish_compaction(headers, write_entry_i, new_raw);
}

// Inspects HTTP CONNECT response and defends against data injection before TLS handshake.
// OkHttp RealConnection parity: "TLS tunnel buffered too many bytes".
// Defense(connect-prefix-smuggle): Fails closed with TunnelBufferedTooManyBytes on trailing bytes
// after CONNECT 200 CRLFCRLF and rejects non-200 replies.
fn verify_connect_tunnel_response(
    raw_response:        const u8[:],
    sink_buffered_bytes: i64 = 0,
) -> ConnectTunnelError {
    var cur = raw_response;
    var code:      i32 = 0;
    var block_end: i64 = 0;
    for _ in 5 {
        let st, end_pos, err = net_internal::parse_connect_response_block(cur);
        guard err == ConnectTunnelError.None else { return err; }
        code = st;
        block_end = end_pos;
        // RFC 9110 Section 15.2: Informational 1xx - skip interim 1xx (excluding 101) before final status
        if code >= 100 && code < 200 && code != 101 {
            let cut = block_end;
            guard cut >= 0 && cut <= cur.len else { return ConnectTunnelError.MalformedHeaders; }
            cur = cur[cut..];
            guard cur.len > 0 else { return ConnectTunnelError.MalformedHeaders; }
            continue;
        }
        break;
    }
    guard !(code >= 100 && code < 200) else { return ConnectTunnelError.ConnectFailed; }

    if code == 407 {
        return ConnectTunnelError.ProxyAuthRequired;
    }
    // RFC 9110 Section 9.3.6: CONNECT - any 2xx (Successful) response switches to tunnel mode
    if code < 200 || code >= 300 {
        return ConnectTunnelError.ConnectFailed;
    }

    if cur.len > block_end || sink_buffered_bytes > 0 {
        return ConnectTunnelError.TunnelBufferedTooManyBytes;
    }

    return ConnectTunnelError.None;
}

// CVE-2026-56866 defense: Whether a failed or rejected CONNECT response requires
// the underlying transport connection to be closed immediately rather than returned to pool.
// Defense(connect-err-poison): Marks failed or 407 CONNECT sockets for closure so untrusted proxy
// state cannot return to pool.
fn should_close_connection_on_connect_error(err: ConnectTunnelError) -> bool {
    return err != ConnectTunnelError.None;
}

inline fn tcp_send_all_connect(
    sock_fd:     i64,
    raw:         const u8[:],
    deadline_ns: i64,
    timeout_ms:  u32,
) -> bool {
    var sent_off: i64 = 0;
    for _ in 128 {
        guard sent_off >= 0 && sent_off < raw.len else { break; }
        if timeout_ms > 0 && clock_ns() >= deadline_ns {
            return false;
        }
        let n = tcp_send(sock_fd, raw[sent_off..]);
        if n > 0 {
            let step = min(n as i64, raw.len - sent_off);
            sent_off += step;
            continue;
        }
        guard n == -2 else { return false; }
    }
    return sent_off == raw.len;
}

// Executes a live HTTP CONNECT client tunnel handshake over an open TCP socket (RFC 9110 Section 9.3.6).
fn http_connect_client_handshake(
    sock_fd:     i64,
    target_host: const u8[:],
    target_port: u16,
    proxy_auth:  const u8[:],
    user_agent:  const u8[:],
    timeout_ms:  u32 = 5000,
) -> ConnectTunnelError {
    guard sock_fd > 0 else { return ConnectTunnelError.ConnectFailed; }
    var req_buf: u8[..2048] = [];
    defer core::secure_zeroize_slice(req_buf[..]);
    guard build_http_connect_request(target_host, target_port, proxy_auth, user_agent, req_buf) else {
        return ConnectTunnelError.ConnectFailed;
    }
    let deadline_ns = goose_core::add_sat_i64(clock_ns(), goose_core::mul_sat_i64(timeout_ms, 1000000));
    guard req_buf.len > 0 && tcp_send_all_connect(sock_fd, req_buf[..], deadline_ns, timeout_ms) else {
        return ConnectTunnelError.ConnectFailed;
    }

    var resp_buf: u8[..4096] = [];
    var chunk:    u8[1024]   = [0; 1024];
    for _ in 128 {
        let rem_ms, has_time = net_internal::remaining_connect_timeout_ms(deadline_ns, timeout_ms);
        guard has_time else { break; }
        let n = tcp_recv_slice(sock_fd, chunk[..], rem_ms);
        if n == -2 { continue; }
        guard n > 0 && n <= chunk.len else { break; }
        guard resp_buf.try_append(chunk[..n]) else { return ConnectTunnelError.TunnelBufferedTooManyBytes; }
        if net_internal::has_final_connect_header_terminator(resp_buf[..]) {
            break;
        }
    }
    return verify_connect_tunnel_response(resp_buf[..], 0);
}

// ---- Authority Host:Port & Basic Proxy-Auth Decoders ---------------------

// Controls whether parse_authority_host_port and parse_authority_host_port_slice
// accept an authority string without an explicit `:port` suffix.
enum PortRequirement {
    // Bare host or `[ipv6]` is accepted when default_port > 0, returning
    // default_port.
    Optional,
    // An explicit `:port` in 1..65535 is mandatory; bare hosts are rejected.
    Required,
}

// Parses host:port, [ipv6]:port, or bare host/[ipv6] into a fixed u8[..256]
// buffer, using default_port when port_rule is Optional. Prefer
// parse_authority_host_port_slice when a zero-copy slice into raw suffices.
//
// Example:
//   raw = "[2001:db8::1]:8443", default_port = 443, port_rule = PortRequirement.Required
//   returns: "2001:db8::1", 8443, true
fn parse_authority_host_port(
    raw:          const u8[:],
    default_port: u16,
    port_rule:    PortRequirement,
) -> u8[..256], u16, bool {
    var host_out: u8[..256] = [];
    let trimmed = raw.trim_lws();
    guard trimmed.len > 0 && !net_internal::has_ctrl_or_space_bytes(trimmed) else { return host_out, 0, false; }

    if trimmed[0] == '[' {
        return net_internal::parse_bracketed_authority(trimmed, default_port, port_rule);
    }

    let col = trimmed.index_of_byte(':');
    if col < 0 {
        guard port_rule == PortRequirement.Optional && default_port > 0 else {
            return host_out, 0, false;
        }
        guard net_internal::is_valid_unbracketed_host(trimmed) && host_out.try_set(trimmed) else {
            return host_out, 0, false;
        }
        return host_out, default_port, true;
    }
    guard col >= 0 && col < trimmed.len else { return host_out, 0, false; }
    let p_start = col + 1;
    let h_part = trimmed[..col];
    let p_part = trimmed[p_start..];
    guard net_internal::is_valid_unbracketed_host(h_part) && !p_part.contains_byte(':') else {
        return host_out, 0, false;
    }
    let port, ok_p = net_internal::parse_strict_port_u16(p_part);
    guard ok_p && host_out.try_set(h_part) else { return host_out, 0, false; }
    return host_out, port, true;
}

// Parses `host:port`, `[ipv6]:port`, or bare `host`/`[ipv6]` into a zero-copy host slice
// without copying into a fixed buffer (RFC 9110 Section 7.1, RFC 3986 Section 3.2).
//
// Example:
//   target = "[2001:db8::1]:8443", default_port = 443, req = PortRequirement.Required
//   returns: "2001:db8::1", 8443, true
fn parse_authority_host_port_slice(
    target:       const u8[:],
    default_port: u16,
    req:          PortRequirement,
) -> const u8[:], u16, bool {
    let trimmed = target.trim_lws();
    guard trimmed.len > 0 && !net_internal::has_ctrl_or_space_bytes(trimmed) else {
        return "", 0, false;
    }
    if trimmed[0] == '[' {
        let close_i = trimmed.index_of_byte(']');
        guard close_i > 1 && close_i < trimmed.len else { return "", 0, false; }
        let inner = trimmed[1..close_i];
        let _, ok_v6 = url::parse_ipv6_addr(inner);
        guard ok_v6 else { return "", 0, false; }
        let after_bracket = close_i + 1;
        if after_bracket == trimmed.len {
            guard req == PortRequirement.Optional && default_port > 0 else { return "", 0, false; }
            return inner, default_port, true;
        }
        let port_start = close_i + 2;
        guard after_bracket < trimmed.len && port_start < trimmed.len && trimmed[after_bracket] == ':' else {
            return "", 0, false;
        }
        let port, ok_p = net_internal::parse_strict_port_u16(trimmed[port_start..]);
        guard ok_p else { return "", 0, false; }
        return inner, port, true;
    }

    let col = trimmed.index_of_byte(':');
    if col < 0 {
        guard req == PortRequirement.Optional && default_port > 0 else { return "", 0, false; }
        guard net_internal::is_valid_unbracketed_host(trimmed) else { return "", 0, false; }
        return trimmed, default_port, true;
    }
    guard col > 0 && col < trimmed.len else { return "", 0, false; }
    let h_part = trimmed[..col];
    let p_part = trimmed[col + 1..];
    guard net_internal::is_valid_unbracketed_host(h_part) && !p_part.contains_byte(':') else {
        return "", 0, false;
    }
    let port, ok_p = net_internal::parse_strict_port_u16(p_part);
    guard ok_p else { return "", 0, false; }
    return h_part, port, true;
}

// Decodes an HTTP `Proxy-Authorization: Basic <base64(login:password)>` credential header.
// Wipes intermediate buffers and resets outputs on any malformed input.
//
// Example:
//   header_val = "Basic dXNlcjpwYXNz"
//   returns: true, out_login = "user", out_pwd = "pass"
fn decode_basic_proxy_auth(
    header_val: const u8[:],
    out_login:  u8[..128]&,
    out_pwd:    u8[..256]&,
) -> bool {
    out_login.clear();
    if out_pwd.len > 0 {
        core::secure_zeroize_slice(out_pwd[..]);
        out_pwd.clear();
    }

    let b64_raw, has_basic = header_val.trim_lws().strip_prefix_fold("Basic ");
    guard has_basic else { return false; }
    let b64 = b64_raw.trim_lws();
    guard b64.len >= 4 && b64.len <= 1024 else { return false; }

    var decoded_buf: u8[..1024] = [];
    defer core::secure_zeroize_slice(decoded_buf[..]);
    guard core::base64_decode(b64, decoded_buf) else { return false; }

    let user, pwd, has_col = decoded_buf[..].split_once_byte(':');
    guard has_col && user.len > 0 else { return false; }
    guard out_login.try_set(user) else { return false; }
    guard out_pwd.try_set(pwd) else {
        out_login.clear();
        return false;
    }
    return true;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 1928 & RFC 1929 SOCKS5/5h wire codecs and client handshake.
// ============================================================================
// SOCKS4/5 Wire Codecs & Handshake (net/socks5.goose, RFC 1928/1929)
// ----------------------------------------------------------------------------
//   client: greeting -> optional user/pass auth -> CONNECT -> reply parse
//   server: parse greeting/auth/request + encode reply + UDP header codec
//
// Usage:
//   let err = net::socks5_client_handshake(fd, scheme, host, port, "", "", 5000);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .proxy;
import .tcp;
import .internal;
import .tunnel_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;

// Result code for client-side SOCKS5/5h handshake and frame codecs (RFC 1928
// and RFC 1929). Package-local enum: socks5_rep_to_error maps wire REP bytes
// 0x00..0x08 to matching variants, and maps unassigned REP values (0x09..0xFF)
// to InvalidReplyHeader.
enum Socks5Error {
    // Success (RFC 1928 REP 0x00 / RFC 1929 status 0x00).
    None,
    // First byte of greeting or connect reply was not SOCKS5_VER (0x05).
    InvalidVersion,
    // Server returned 0xFF (no acceptable auth method), offered an unsupported
    // method, or credentials did not match the selected method.
    NoAcceptableAuth,
    // RFC 1929 username/password length out of 1..255, send failure, or server
    // returned non-zero authentication status.
    AuthFailed,
    // First byte of RFC 1929 auth reply was not SOCKS5_RFC1929_VER (0x01).
    InvalidAuthResponse,
    // Greeting/auth reply was not exactly 2 bytes, or connect reply had
    // non-zero RSV, unassigned REP (0x09..0xFF), or trailing bytes beyond the
    // frame boundary.
    InvalidReplyHeader,
    // General SOCKS server failure (REP 0x01), invalid fd, or TCP send failure.
    ServerFailure,
    // Connection not allowed by ruleset (REP 0x02).
    ConnectionNotAllowed,
    // Network unreachable (REP 0x03).
    NetworkUnreachable,
    // Host unreachable (REP 0x04), or client-side DNS resolution failed for
    // ProxyScheme.Socks5.
    HostUnreachable,
    // Connection refused by destination (REP 0x05).
    ConnectionRefused,
    // TTL expired (REP 0x06).
    TtlExpired,
    // Command not supported by SOCKS5 server (REP 0x07).
    CommandNotSupported,
    // Address type not supported (REP 0x08 or invalid/empty reply ATYP), missing
    // resolved IP for Socks5, or domain length outside 1..255 for Socks5h.
    AddressTypeNotSupported,
    // Input ended before the required header or reply bytes were available.
    BufferTruncated,
}

// Options for SOCKS5 greeting negotiation.
struct Socks5GreetingOptions {
    has_credentials: bool = false,
    enable_gssapi:   bool = false,
}

// Builds Phase 1 Greeting frame [VER, NAUTH, AUTH...].
fn build_socks5_greeting(
    opts: Socks5GreetingOptions,
    out:  u8[..16]&,
) {
    out.clear();
    out.push(rfc::SOCKS5_VER);
    out.push(0); // NAUTH placeholder
    if opts.has_credentials {
        out.push(rfc::SOCKS5_AUTH_USERPASS);
    } else {
        out.push(rfc::SOCKS5_AUTH_NONE);
    }
    if opts.enable_gssapi {
        out.push(rfc::SOCKS5_AUTH_GSSAPI);
    }
    guard out.len >= 2 else { return; }
    out[1] = (out.len - 2) as u8;
}

// Parses Phase 1 Server Greeting Reply [VER, METHOD] (RFC 1928 Section 3).
//
// Example:
//   buf = [0x05, 0x00]
//   returns: 0x00, Socks5Error.None
fn parse_socks5_greeting_reply(buf: const u8[:]) -> u8, Socks5Error {
    guard buf.len >= 2 else { return 0xFF, Socks5Error.BufferTruncated; }
    // RFC 1928 Section 3: Procedure for TCP-based clients - server selection message is 2 octets
    guard buf.len == 2 else { return 0xFF, Socks5Error.InvalidReplyHeader; }
    guard buf[0] == rfc::SOCKS5_VER else { return 0xFF, Socks5Error.InvalidVersion; }
    let selected_method = buf[1];
    if selected_method == rfc::SOCKS5_AUTH_NO_ACCEPTABLE {
        return 0xFF, Socks5Error.NoAcceptableAuth;
    }
    return selected_method, Socks5Error.None;
}

// Builds Phase 2 RFC 1929 Username/Password Subnegotiation [0x01, ULEN, UNAME, PLEN, PASSWD].
// Invariant: First byte MUST be 0x01, NOT 0x05!
fn build_socks5_rfc1929_auth(
    username: const u8[:],
    password: const u8[:],
    out:      u8[..520]&,
) -> Socks5Error {
    guard username.len >= 1 && username.len <= 255 else { return Socks5Error.AuthFailed; }
    guard password.len >= 1 && password.len <= 255 else { return Socks5Error.AuthFailed; }

    out.clear();
    out.push(rfc::SOCKS5_RFC1929_VER);
    out.push(username.len as u8);
    out.append(username);
    out.push(password.len as u8);
    out.append(password);

    return Socks5Error.None;
}

// Parses Phase 2 RFC 1929 Reply [0x01, STATUS] (RFC 1929 Section 2).
//
// Example:
//   buf = [0x01, 0x00]
//   returns: Socks5Error.None
fn parse_socks5_rfc1929_reply(buf: const u8[:]) -> Socks5Error {
    guard buf.len >= 2 else { return Socks5Error.BufferTruncated; }
    // RFC 1929 Section 2: Initial negotiation - authentication reply frame is exactly 2 octets
    guard buf.len == 2 else { return Socks5Error.InvalidReplyHeader; }
    guard buf[0] == rfc::SOCKS5_RFC1929_VER else { return Socks5Error.InvalidAuthResponse; }
    if buf[1] != 0x00 {
        return Socks5Error.AuthFailed;
    }
    return Socks5Error.None;
}

inline fn build_socks5_connect_frame(
    scheme:   ProxyScheme,
    host_str: const u8[:],
    atyp:     u8,
    ip_bytes: const u8[:],
    has_ip:   bool,
    port:     u16,
    out:      u8[..300]&,
) -> Socks5Error {
    let is_domain = scheme == ProxyScheme.Socks5h;
    if is_domain {
        guard host_str.len >= 1 && host_str.len <= 255 else { return Socks5Error.AddressTypeNotSupported; }
    } else {
        guard has_ip else { return Socks5Error.AddressTypeNotSupported; }
    }

    out.clear();
    out.push(rfc::SOCKS5_VER);
    out.push(rfc::SOCKS5_CMD_CONNECT);
    out.push(0x00);

    if is_domain {
        out.push(rfc::SOCKS5_ATYP_DOMAIN);
        out.push(host_str.len as u8);
        out.append(host_str);
    } else {
        out.push(atyp);
        out.append(ip_bytes);
    }

    out.append_u16_be(port);
    return Socks5Error.None;
}

// Builds Phase 3 Connect Request [VER=0x05, CMD=0x01, RSV=0x00, ATYP, DST.ADDR, DST.PORT].
// Enforces socks5:// (local DNS ATYP=0x01/0x04) vs socks5h:// (proxy DNS ATYP=0x03) distinction.
fn build_socks5_connect_request(
    scheme:        ProxyScheme,
    host_str:      const u8[:],
    resolved_ipv4: const u8[4]&,
    has_ipv4:      bool,
    port:          u16,
    out:           u8[..300]&,
) -> Socks5Error {
    return build_socks5_connect_frame(scheme, host_str, rfc::SOCKS5_ATYP_IPV4, resolved_ipv4[..], has_ipv4, port, out);
}

// Builds a binary SOCKS5 CONNECT request with IPv6 or domain destination (RFC 1928 §4).
//
// Example:
//   scheme = Socks5, resolved_ipv6 = [0; 16], port = 80
//   returns: Socks5Error.None, out populated with SOCKS5 connect frame
fn build_socks5_connect_request_v6(
    scheme:        ProxyScheme,
    host_str:      const u8[:],
    resolved_ipv6: const u8[16]&,
    has_ipv6:      bool,
    port:          u16,
    out:           u8[..300]&,
) -> Socks5Error {
    return build_socks5_connect_frame(scheme, host_str, rfc::SOCKS5_ATYP_IPV6, resolved_ipv6[..], has_ipv6, port, out);
}

struct Socks5Reply {
    reply_code:     u8  = 0,
    atyp:           u8  = 0,
    bound_port:     u16 = 0,
    bytes_consumed: i64 = 0,
}

// Parses Phase 4 Server Connect Reply [VER=0x05, REP, RSV=0x00, ATYP, BND.ADDR, BND.PORT].
// Completely consumes bound address and port to ensure no leftover protocol bytes.
//
// Example:
//   buf = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90]
//   returns: Socks5Reply { reply_code: 0, bound_port: 8080 }, Socks5Error.None
fn parse_socks5_connect_reply(buf: const u8[:]) -> Socks5Reply, Socks5Error {
    guard buf.len >= 4 else { return Socks5Reply { .. }, Socks5Error.BufferTruncated; }
    guard buf[0] == rfc::SOCKS5_VER else { return Socks5Reply { .. }, Socks5Error.InvalidVersion; }

    let rep = buf[1];
    let atyp = buf[3];
    let needed_len, err = net_internal::socks5_needed_length(buf, atyp);
    guard err == Socks5Error.None else { return Socks5Reply { .. }, err; }
    guard buf.len >= needed_len else { return Socks5Reply { .. }, Socks5Error.BufferTruncated; }
    // RFC 1928 Section 6: Replies - reject trailing bytes beyond the reply frame boundary
    guard needed_len >= 4 && buf.len == needed_len else { return Socks5Reply { .. }, Socks5Error.InvalidReplyHeader; }

    let bnd_port = goose_core::read_be_u16(buf, needed_len - 2);

    let res = Socks5Reply {
        reply_code:     rep,
        atyp:           atyp,
        bound_port:     bnd_port,
        bytes_consumed: needed_len,
    };

    return res, net_internal::socks5_rep_to_error(rep);
}

// Executes a live SOCKS5/SOCKS5h client handshake over an open TCP socket (RFC 1928 & RFC 1929).
inline fn socks5_auth_userpass_step(
    sock_fd:    i64,
    username:   const u8[:],
    password:   const u8[:],
    timeout_ms: u32,
) -> Socks5Error {
    var auth_buf: u8[..520] = [];
    let a_err = build_socks5_rfc1929_auth(username, password, auth_buf);
    defer core::secure_zeroize_slice(auth_buf[..]);
    guard a_err == Socks5Error.None else { return a_err; }
    guard tcp_send(sock_fd, auth_buf[..]) == (auth_buf.len as i32) else { return Socks5Error.AuthFailed; }
    var reply_raw: u8[2] = [0; 2];
    guard net_internal::recv_exact_socks5_bytes(sock_fd, reply_raw[..], timeout_ms) else {
        return Socks5Error.BufferTruncated;
    }
    return parse_socks5_rfc1929_reply(reply_raw[..]);
}

inline fn socks5_resolve_host_ip(
    target_host: const u8[:],
    ip4:         u8[4]&,
    has_ip4:     bool&,
    ip6:         u8[16]&,
    has_ip6:     bool&,
) -> bool {
    var resolved: u8[..64][..16] = [];
    guard resolve_host_ips(target_host, resolved, IpFamily.Auto) else { return false; }
    for &cand in resolved {
        let c4, ok4 = url::parse_ipv4_octets(cand[..]);
        if ok4 {
            ip4 = c4;
            has_ip4 = true;
            return true;
        }
        let c6, ok6 = url::parse_ipv6_octets(cand[..]);
        if ok6 {
            ip6 = c6;
            has_ip6 = true;
            return true;
        }
    }
    return false;
}

inline fn socks5_build_resolved_connect_req(
    scheme:      ProxyScheme,
    target_host: const u8[:],
    target_port: u16,
    req_buf:     u8[..300]&,
) -> Socks5Error {
    var ip4, has_ip4 = url::parse_ipv4_octets(target_host);
    var ip6, has_ip6 = url::parse_ipv6_octets(target_host);
    if scheme == ProxyScheme.Socks5 && !has_ip4 && !has_ip6 {
        guard socks5_resolve_host_ip(target_host, ip4, has_ip4, ip6, has_ip6) else {
            return Socks5Error.HostUnreachable;
        }
    }
    if scheme == ProxyScheme.Socks5 && has_ip6 {
        return build_socks5_connect_request_v6(scheme, target_host, ip6, true, target_port, req_buf);
    }
    return build_socks5_connect_request(scheme, target_host, ip4, has_ip4, target_port, req_buf);
}

fn socks5_client_handshake(
    sock_fd:     i64,
    scheme:      ProxyScheme,
    target_host: const u8[:],
    target_port: u16,
    username:    const u8[:],
    password:    const u8[:],
    timeout_ms:  u32 = 5000,
) -> Socks5Error {
    guard sock_fd > 0 else { return Socks5Error.ServerFailure; }
    let has_creds = username.len > 0 || password.len > 0;
    var greet: u8[..16] = [];
    build_socks5_greeting(Socks5GreetingOptions { has_credentials: has_creds, .. }, greet);
    guard tcp_send(sock_fd, greet[..]) == (greet.len as i32) else { return Socks5Error.ServerFailure; }

    var reply_raw: u8[2] = [0; 2];
    guard net_internal::recv_exact_socks5_bytes(sock_fd, reply_raw[..], timeout_ms) else {
        return Socks5Error.BufferTruncated;
    }
    let method, g_err = parse_socks5_greeting_reply(reply_raw[..]);
    guard g_err == Socks5Error.None else { return g_err; }

    if method == rfc::SOCKS5_AUTH_USERPASS {
        guard has_creds else { return Socks5Error.NoAcceptableAuth; }
        let auth_res = socks5_auth_userpass_step(sock_fd, username, password, timeout_ms);
        guard auth_res == Socks5Error.None else { return auth_res; }
    } else if method != rfc::SOCKS5_AUTH_NONE || has_creds {
        return Socks5Error.NoAcceptableAuth;
    }

    var req_buf: u8[..300] = [];
    let req_err = socks5_build_resolved_connect_req(scheme, target_host, target_port, req_buf);
    guard req_err == Socks5Error.None else { return req_err; }
    guard tcp_send(sock_fd, req_buf[..]) == (req_buf.len as i32) else { return Socks5Error.ServerFailure; }

    var conn_reply_raw: u8[300] = [0; 300];
    let exact_len, r_err = net_internal::recv_socks5_connect_reply_wire(sock_fd, conn_reply_raw, timeout_ms);
    guard r_err == Socks5Error.None && exact_len >= 0 && exact_len <= conn_reply_raw.len else {
        return if r_err != Socks5Error.None { r_err } else { Socks5Error.InvalidReplyHeader };
    }
    let _, c_err = parse_socks5_connect_reply(conn_reply_raw[..exact_len]);
    return c_err;
}

// ---- Server-side SOCKS5, UDP ASSOCIATE, and SOCKS4/4a codecs --------------

const SOCKS4_VER:          u8 = 0x04;
const SOCKS4_REP_GRANTED:  u8 = 0x5A;
const SOCKS4_REP_REJECTED: u8 = 0x5B;

// Streaming parse status for server-side SOCKS5, UDP ASSOCIATE, and
// SOCKS4/4a frame decoders. Distinct from Socks5Error (client handshake errors).
enum SocksParseStatus {
    // More bytes are needed before finishing frame checks (some decoders check
    // minimum length before version bytes, e.g. `[0x04]` returns NeedMore).
    NeedMore,
    // Frame parsed completely; inspect output struct and consumed byte count.
    Ok,
    // Malformed version, reserved byte, zero length/port, overflowed field,
    // or invalid address/host encoding. Close the client connection.
    Invalid,
    // Unsupported command (anything other than CONNECT/UDP ASSOCIATE on SOCKS5,
    // or CONNECT on SOCKS4) or a fragmented SOCKS5 UDP datagram (FRAG != 0).
    // Returned before address/port validation (e.g. `[0x05, 0x02, 0x00, 0x01]`).
    Unsupported,
}

struct Socks5ClientGreeting {
    has_no_auth:  bool = false,
    has_userpass: bool = false,
    consumed:     i64  = 0,
}

struct Socks5UserPassCreds {
    username: u8[..256] = [],
    password: u8[..256] = [],
    consumed: i64       = 0,
}

struct SocksTarget {
    host:          u8[..256]   = [],
    port:          u16         = 0,
    is_ip_literal: bool        = false,
    ip:            url::IpAddr = url::IpAddr { .. },
    cmd:           u8          = rfc::SOCKS5_CMD_CONNECT,
    consumed:      i64         = 0,
}

struct Socks5UdpHeader {
    frag:       u8          = 0,
    target:     SocksTarget = SocksTarget { .. },
    header_len: i64         = 0,
}

fn zeroize_socks5_creds(creds: Socks5UserPassCreds&) {
    if creds.password.len > 0 {
        core::secure_zeroize_slice(creds.password[..]);
        creds.password.clear();
    }
}

// Parses a SOCKS5 client greeting frame (`VER NMETHODS METHODS...`, RFC 1928 Section 3).
//
// Example:
//   buf = [0x05, 0x02, 0x00, 0x02]
//   returns: Socks5ClientGreeting { has_no_auth: true, has_userpass: true, consumed: 4 }, SocksParseStatus.Ok
fn parse_socks5_client_greeting(buf: const u8[:]) -> Socks5ClientGreeting, SocksParseStatus {
    var out = Socks5ClientGreeting { .. };
    guard buf.len >= 2 else { return out, SocksParseStatus.NeedMore; }
    guard buf[0] == rfc::SOCKS5_VER else { return out, SocksParseStatus.Invalid; }

    let nmethods = buf[1] as i64;
    guard nmethods >= 1 else { return out, SocksParseStatus.Invalid; }
    let total = 2 + nmethods;
    guard buf.len >= total else { return out, SocksParseStatus.NeedMore; }

    for i in nmethods {
        let m = buf[2 + i];
        if m == rfc::SOCKS5_AUTH_NONE { out.has_no_auth = true; }
        if m == rfc::SOCKS5_AUTH_USERPASS { out.has_userpass = true; }
    }
    out.consumed = total;
    return out, SocksParseStatus.Ok;
}

fn encode_socks5_method_selection(method: u8) -> u8[2] {
    return [rfc::SOCKS5_VER, method];
}

// Parses an RFC 1929 username/password packet into zero-copy slices pointing
// into buf (no stack copy). Call parse_socks5_userpass_request instead if you
// need an owned Socks5UserPassCreds struct (remember to call
// zeroize_socks5_creds when done).
//
// Example:
//   buf = [0x01, 0x04, 'u', 's', 'e', 'r', 0x04, 'p', 'a', 's', 's']
//   returns: "user", "pass", 11, SocksParseStatus.Ok
checkfree fn parse_socks5_userpass_slices(
    buf: const u8[:],
) -> const u8[:], const u8[:], i64, SocksParseStatus {
    guard buf.len >= 2 else { return "", "", 0, SocksParseStatus.NeedMore; }
    guard buf[0] == rfc::SOCKS5_RFC1929_VER else { return "", "", 0, SocksParseStatus.Invalid; }

    let ulen = buf[1] as i64;
    guard ulen >= 1 else { return "", "", 0, SocksParseStatus.Invalid; }
    let p_len_off = 2 + ulen;
    let min_hdr = p_len_off + 1;
    guard buf.len >= min_hdr else { return "", "", 0, SocksParseStatus.NeedMore; }

    let plen = buf[p_len_off] as i64;
    guard plen >= 1 else { return "", "", 0, SocksParseStatus.Invalid; }
    let p_start = p_len_off + 1;
    let total = p_start + plen;
    guard buf.len >= total else { return "", "", 0, SocksParseStatus.NeedMore; }

    return buf[2..p_len_off], buf[p_start..total], total, SocksParseStatus.Ok;
}

// Parses an RFC 1929 username/password packet into an owned
// Socks5UserPassCreds struct (zeroizing partial state on copy failure). Prefer
// parse_socks5_userpass_slices to avoid copying password bytes onto the stack.
//
// Example:
//   buf = [0x01, 0x04, 'u', 's', 'e', 'r', 0x04, 'p', 'a', 's', 's']
//   returns: Socks5UserPassCreds { username: "user", password: "pass", consumed: 11 }, SocksParseStatus.Ok
fn parse_socks5_userpass_request(buf: const u8[:]) -> Socks5UserPassCreds, SocksParseStatus {
    var out = Socks5UserPassCreds { .. };
    let user, pass, total, st = parse_socks5_userpass_slices(buf);
    guard st == SocksParseStatus.Ok else { return out, st; }
    guard out.username.try_set(user) else {
        zeroize_socks5_creds(out);
        return out, SocksParseStatus.Invalid;
    }
    guard out.password.try_set(pass) else {
        zeroize_socks5_creds(out);
        return out, SocksParseStatus.Invalid;
    }
    out.consumed = total;
    return out, SocksParseStatus.Ok;
}

fn encode_socks5_userpass_reply(ok: bool) -> u8[2] {
    let status: u8 = if ok { 0x00 } else { 0x01 };
    return [rfc::SOCKS5_RFC1929_VER, status];
}

// Parses a SOCKS5 client command request (`VER CMD RSV ATYP DST.ADDR DST.PORT`, RFC 1928 Section 4).
// Supports CONNECT (0x01) and UDP ASSOCIATE (0x03).
//
// Example:
//   buf = [0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB]
//   returns: SocksTarget { host: "93.184.216.34", port: 443, cmd: 1, consumed: 10 }, SocksParseStatus.Ok
fn parse_socks5_client_request(buf: const u8[:]) -> SocksTarget, SocksParseStatus {
    var out = SocksTarget { .. };
    guard buf.len >= 4 else { return out, SocksParseStatus.NeedMore; }
    guard buf[0] == rfc::SOCKS5_VER && buf[2] == 0x00 else { return out, SocksParseStatus.Invalid; }

    let cmd = buf[1];
    out.cmd = cmd;
    guard cmd == rfc::SOCKS5_CMD_CONNECT || cmd == rfc::SOCKS5_CMD_UDP_ASSOCIATE else {
        return out, SocksParseStatus.Unsupported;
    }
    let st = net_internal::decode_socks5_atyp_target(buf, 3, out);
    guard st == SocksParseStatus.Ok else { return out, st; }
    if cmd == rfc::SOCKS5_CMD_CONNECT && out.port == 0 {
        return SocksTarget { .. }, SocksParseStatus.Invalid;
    }
    return out, st;
}

fn encode_socks5_server_reply(
    rep_code:  u8,
    bind_ip:   const url::IpAddr&,
    bind_port: u16,
    out:       u8[..32]&,
) -> bool {
    out.clear();
    let needed: i64 = if bind_ip.family == url::IpFamily.V6 { 22 } else { 10 };
    guard out.cap >= needed &&
          out.try_push(rfc::SOCKS5_VER) &&
          out.try_push(rep_code) &&
          out.try_push(0x00) else {
        out.clear();
        return false;
    }
    return net_internal::append_socks5_addr_and_port(bind_ip, bind_port, out);
}

// Parses a SOCKS5 UDP relay header (`RSV RSV FRAG ATYP DST.ADDR DST.PORT`, RFC 1928 Section 7).
// Rejects fragmented datagrams (`FRAG != 0`) as Unsupported per RFC 1928 Section 7.
//
// Example:
//   pkt = [0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8, 0x00, 0x35, 'h', 'i']
//   returns: Socks5UdpHeader { frag: 0, header_len: 10, .. }, SocksParseStatus.Ok
fn parse_socks5_udp_header(pkt: const u8[:]) -> Socks5UdpHeader, SocksParseStatus {
    var out = Socks5UdpHeader { .. };
    guard pkt.len >= 4 else { return out, SocksParseStatus.NeedMore; }
    guard pkt[0] == 0x00 && pkt[1] == 0x00 else { return out, SocksParseStatus.Invalid; }
    out.frag = pkt[2];
    guard out.frag == 0 else { return out, SocksParseStatus.Unsupported; }
    out.target.cmd = rfc::SOCKS5_CMD_UDP_ASSOCIATE;
    let st = net_internal::decode_socks5_atyp_target(pkt, 3, out.target);
    guard st == SocksParseStatus.Ok && out.target.port != 0 else {
        return Socks5UdpHeader { .. }, if st != SocksParseStatus.Ok { st } else { SocksParseStatus.Invalid };
    }
    out.header_len = out.target.consumed;
    return out, SocksParseStatus.Ok;
}

fn encode_socks5_udp_header(src_ip: const url::IpAddr&, src_port: u16, out: u8[..32]&) -> bool {
    out.clear();
    let needed: i64 = if src_ip.family == url::IpFamily.V6 { 22 } else { 10 };
    guard out.cap >= needed &&
          out.try_push(0x00) &&
          out.try_push(0x00) &&
          out.try_push(0x00) else {
        out.clear();
        return false;
    }
    return net_internal::append_socks5_addr_and_port(src_ip, src_port, out);
}

// Parses a SOCKS4 or SOCKS4a client request (`VN CD DSTPORT DSTIP USERID\0 [HOST\0]`).
// Returns `(target, is_socks4a, status)`.
//
// Example:
//   buf = [0x04, 0x01, 0x00, 0x50, 93, 184, 216, 34, 'u', 0x00]
//   returns: SocksTarget { host: "93.184.216.34", port: 80, consumed: 10 }, false, SocksParseStatus.Ok
fn parse_socks4_client_request(buf: const u8[:]) -> SocksTarget, bool, SocksParseStatus {
    var out = SocksTarget { .. };
    guard buf.len >= 8 else { return out, false, SocksParseStatus.NeedMore; }
    guard buf[0] == SOCKS4_VER else { return out, false, SocksParseStatus.Invalid; }

    out.cmd = buf[1];
    guard buf[1] == rfc::SOCKS5_CMD_CONNECT else { return out, false, SocksParseStatus.Unsupported; }
    out.port = goose_core::read_be_u16(buf, 2);
    guard out.port > 0 else { return out, false, SocksParseStatus.Invalid; }

    let uid_null = net_internal::find_null_byte_bounded(buf, 8, 256);
    if uid_null < 0 {
        if buf.len >= goose_core::add_sat_i64(8, 256) { return out, false, SocksParseStatus.Invalid; }
        return out, false, SocksParseStatus.NeedMore;
    }

    let is_4a = buf[4] == 0 && buf[5] == 0 && buf[6] == 0 && buf[7] != 0;
    if is_4a {
        let st = net_internal::read_socks4a_domain_target(buf, goose_core::add_sat_i64(uid_null, 1), out);
        return out, true, st;
    }
    guard !(buf[4] == 0 && buf[5] == 0 && buf[6] == 0 && buf[7] == 0) else {
        return out, false, SocksParseStatus.Invalid;
    }

    out.ip = url::IpAddr {
        family: url::IpFamily.V4,
        bytes:  [buf[4], buf[5], buf[6], buf[7], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    out.is_ip_literal = true;
    out.consumed = goose_core::add_sat_i64(uid_null, 1);
    guard url::format_ip_addr(out.ip, out.host) else { return out, false, SocksParseStatus.Invalid; }
    return out, false, SocksParseStatus.Ok;
}

fn encode_socks4_server_reply(granted: bool) -> u8[8] {
    let cd: u8 = if granted { SOCKS4_REP_GRANTED } else { SOCKS4_REP_REJECTED };
    return [0x00, cd, 0, 0, 0, 0, 0, 0];
}

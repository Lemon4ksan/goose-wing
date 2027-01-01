// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for Slowloris defense, HTTP CONNECT, SOCKS4/5, and MASQUE tunnels.
// ============================================================================
// Proxy, Slowloris & MASQUE Internals (net/tunnel_internal.goose)
// ----------------------------------------------------------------------------
//   Slowloris deadlines + HTTP CONNECT host/response validators
//   SOCKS4/5 target/reply helpers + MASQUE URI, CIDR, IP, and route decoders
//
// Usage:
//   let code, end, err = net_internal::parse_connect_response_block(buf);
//   let ok = net_internal::decode_connect_udp_target_host(raw_host, out_host);
// ============================================================================
namespace wing_net_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import .slowloris;
import .proxy;
import .http_connect;
import .socks5;
import .tcp;
import .masque;
import .internal;

namespace core = wing_core;
namespace net = wing_net;
namespace rfc = wing_rfc;

// ---- Slowloris Helpers -----------------------------------------------------

fn check_slowloris_deadlines(reader: net::HeaderReader&, elapsed_ns: i64) -> net::SlowlorisViolation {
    if elapsed_ns >= reader.config.response_header_timeout_ns {
        reader.poison_connection = true;
        return net::SlowlorisViolation.HeaderTimeoutExpired;
    }
    return net::SlowlorisViolation.None;
}

inline fn detect_header_end_across_chunks(reader: net::HeaderReader&, chunk: const u8[:]) -> bool {
    if goose_core::find(chunk, "\r\n\r\n") >= 0 {
        return true;
    }
    var window: u8[..6] = [];
    window.append(reader.tail_bytes[..]);
    let take_head = min(chunk.len, 3);
    if take_head > 0 {
        window.append(chunk[..take_head]);
    }
    if goose_core::find(window[..], "\r\n\r\n") >= 0 {
        return true;
    }
    var combined: u8[..6] = [];
    combined.append(reader.tail_bytes[..]);
    if chunk.len >= 3 {
        let _ = combined.try_set(chunk[^3..]);
    } else if chunk.len > 0 {
        combined.append(chunk);
    }
    let keep = min(combined.len, 3);
    let keep_start = combined.len - keep;
    if keep > 0 && keep_start >= 0 && keep_start <= combined.len {
        let _ = reader.tail_bytes.try_set(combined[keep_start..]);
    } else {
        reader.tail_bytes.clear();
    }
    return false;
}

// ---- HTTP CONNECT Helpers --------------------------------------------------

inline fn has_invalid_header_value_byte(s: const u8[:]) -> bool {
    for b in s {
        if (b < 0x20 && b != '\t') || b == 0x7F {
            return true;
        }
    }
    return false;
}

inline fn is_valid_unbracketed_host(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    for b in host {
        if b <= 0x20 || b >= 0x7F ||
           b == '@' || b == '/' || b == '?' || b == '#' ||
           b == '\\' || b == '[' || b == ']' || b == ':' {
            return false;
        }
    }
    return true;
}

inline fn is_valid_connect_host(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    if host[0] == '[' {
        guard host.len >= 4 && host[host.len - 1] == ']' else { return false; }
        let _, ok_v6 = url::parse_ipv6_addr(host[1..^1]);
        return ok_v6;
    }
    if host.contains_byte(':') {
        let _, ok_v6 = url::parse_ipv6_addr(host);
        return ok_v6;
    }
    return is_valid_unbracketed_host(host);
}

fn append_connect_authority<B>(out: B&, host: const u8[:], port: u16) -> bool {
    let bare_ipv6 = if host.len > 0 && host.contains_byte(':') { host[0] != '[' } else { false };
    if bare_ipv6 {
        guard out.try_push('[') && out.try_append(host) && out.try_push(']') else { return false; }
    } else {
        guard out.try_append(host) else { return false; }
    }
    guard out.try_push(':') else { return false; }
    var port_buf: u8[..16] = [];
    let port_u64: u64 = port;
    port_u64.format_u64_dec(port_buf);
    return out.try_append(port_buf[..]);
}

fn append_connect_line<B>(out: B&, host: const u8[:], port: u16) -> bool {
    guard is_valid_connect_host(host) else { return false; }
    return out.try_append("CONNECT ") &&
        append_connect_authority(out, host, port) &&
        out.try_append(" HTTP/1.1\r\nHost: ") &&
        append_connect_authority(out, host, port) &&
        out.try_append("\r\n");
}

fn append_sanitized_header<B>(out: B&, prefix: const u8[:], val: const u8[:]) -> bool {
    if val.len == 0 {
        return true;
    }
    guard !has_invalid_header_value_byte(val) else { return false; }
    return out.try_append(prefix) && out.try_append(val) && out.try_append("\r\n");
}

inline fn is_valid_connect_reason_phrase(reason: const u8[:]) -> bool {
    for b in reason {
        let valid = (b >= 0x20 || b == '\t') && b != 0x7F;
        guard valid else { return false; }
    }
    return true;
}

inline fn is_valid_connect_header_name(name: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    for b in name {
        guard goose_core::is_tchar(b) else { return false; }
    }
    return true;
}

// Validates all HTTP/1.x header lines in a CONNECT response block (RFC 9110 Section 9.3.6).
// Rejects bare CR/LF, embedded NUL/C0 controls, malformed field lines, and framing headers on 1xx/2xx.
fn validate_connect_response_headers(hdr_block: const u8[:], disallow_body_framing: bool) -> bool {
    let block_len = hdr_block.len;
    var pos: i64 = 0;
    while pos >= 0 && pos < block_len {
        guard pos < hdr_block.len else { break; }
        let rel_crlf = goose_core::find(hdr_block[pos..], "\r\n");
        let end = pos + rel_crlf;
        guard rel_crlf > 0 && end >= pos && end <= hdr_block.len else { return false; }
        let line = hdr_block[pos..end];
        let name, val, has_col = line.split_once_byte(':');
        guard has_col && is_valid_connect_header_name(name) && !has_invalid_header_value_byte(val) else {
            return false;
        }
        if disallow_body_framing {
            guard !name.eq_ascii_fold("content-length") && !name.eq_ascii_fold("transfer-encoding") else {
                return false;
            }
        }
        pos += rel_crlf + 2;
    }
    return true;
}

// Parses a single HTTP/1.x status-line + header block from `buf` for CONNECT (RFC 9112 Section 4).
//
// Example:
//   buf = "HTTP/1.1 200 OK\r\n\r\n"
//   returns: status_code = 200, block_end = 19, err = net::ConnectTunnelError.None
fn parse_connect_response_block(buf: const u8[:]) -> i32, i64, net::ConnectTunnelError {
    guard buf.len >= 12 else { return 0, 0, net::ConnectTunnelError.InvalidStatusLine; }
    guard buf.starts_with("HTTP/1.") else { return 0, 0, net::ConnectTunnelError.InvalidStatusLine; }

    let delim_idx = goose_core::find(buf, "\r\n\r\n");
    guard delim_idx >= 0 && delim_idx <= buf.len - 4 else { return 0, 0, net::ConnectTunnelError.MalformedHeaders; }
    let header_end_pos = delim_idx + 4;
    guard header_end_pos >= 4 && header_end_pos <= buf.len else {
        return 0, 0, net::ConnectTunnelError.MalformedHeaders;
    }

    let first_crlf = goose_core::find(buf[..header_end_pos], "\r\n");
    guard first_crlf >= 12 && first_crlf <= buf.len else { return 0, 0, net::ConnectTunnelError.MalformedHeaders; }

    let minor_ver = buf[7];
    guard (minor_ver == '0' || minor_ver == '1') && buf[8] == ' ' else {
        return 0, 0, net::ConnectTunnelError.InvalidStatusLine;
    }

    let d0 = buf[9];
    let d1 = buf[10];
    let d2 = buf[11];
    guard goose_core::is_ascii_digit(d0) && goose_core::is_ascii_digit(d1) && goose_core::is_ascii_digit(d2) else {
        return 0, 0, net::ConnectTunnelError.InvalidStatusLine;
    }
    // RFC 9112 Section 4: Status Line - 3-digit status-code MUST be followed by a single SP
    guard first_crlf >= 13 && buf[12] == ' ' && is_valid_connect_reason_phrase(buf[13..first_crlf]) else {
        return 0, 0, net::ConnectTunnelError.InvalidStatusLine;
    }

    let code, ok_code = buf[9..12].parse_i32_dec();
    guard ok_code else { return 0, 0, net::ConnectTunnelError.InvalidStatusLine; }

    if first_crlf < delim_idx {
        let hdr_start = first_crlf + 2;
        let hdr_end = delim_idx + 2;
        guard hdr_start >= 0 && hdr_start <= hdr_end && hdr_end <= buf.len else {
            return 0, 0, net::ConnectTunnelError.MalformedHeaders;
        }
        let disallow_framing = code >= 100 && code < 300;
        guard validate_connect_response_headers(buf[hdr_start..hdr_end], disallow_framing) else {
            return 0, 0, net::ConnectTunnelError.MalformedHeaders;
        }
    }
    return code, header_end_pos, net::ConnectTunnelError.None;
}

fn has_final_connect_header_terminator(buf: const u8[:]) -> bool {
    var cur = buf;
    for _ in 5 {
        let delim = goose_core::find(cur, "\r\n\r\n");
        guard delim >= 0 && delim <= cur.len - 4 else { return false; }
        let block_end = delim + 4;
        guard block_end >= 0 && block_end <= cur.len else { return true; }
        if cur.len >= 13 && cur.starts_with("HTTP/1.") && cur[9] == '1' && !(cur[10] == '0' && cur[11] == '1') {
            cur = cur[block_end..];
            continue;
        }
        return true;
    }
    return true;
}

// ---- SOCKS5 Helpers --------------------------------------------------------

// Branchless expected frame length calculation for SOCKS5 request/reply frames.
// Returns 0 if version is not 0x05 or ATYP is unrecognized, otherwise returns expected wire length.
fn socks5_expected_frame_len_ct(buf: const u8[:]) -> u32 {
    if buf.len < 5 {
        return 0;
    }
    let ver = buf[0] as u32;
    let atyp = buf[3] as u32;
    let domain_len = buf[4] as u32;

    let is_v5_mask = goose_core::ct_mask_u32(goose_core::ct_eq_u32(ver, 0x05));
    let m_ipv4 = goose_core::ct_mask_u32(goose_core::ct_eq_u32(atyp, 0x01));
    let m_domain = goose_core::ct_mask_u32(goose_core::ct_eq_u32(atyp, 0x03));
    let m_ipv6 = goose_core::ct_mask_u32(goose_core::ct_eq_u32(atyp, 0x04));

    // Domain name must contain 1..255 characters
    let valid_domain_mask = m_domain & (~goose_core::ct_mask_u32(goose_core::ct_is_zero_u32(domain_len)));

    let len_ipv4:   u32 = 10;             // 4 header + 4 IPv4 + 2 port
    let len_domain: u32 = 7 + domain_len; // 4 header + 1 len + domain + 2 port
    let len_ipv6:   u32 = 22;             // 4 header + 16 IPv6 + 2 port

    let selected_len = (m_ipv4 & len_ipv4) |
        (valid_domain_mask & len_domain) |
        (m_ipv6 & len_ipv6);

    return selected_len & is_v5_mask;
}

// Defense(socks5-rsv-nonzero): Rejects non-zero RSV bytes (buf[2] != 0) per RFC 1928 Section 6;
// ignoring RSV accepts malformed or desynced proxy replies.
fn socks5_needed_length(buf: const u8[:], atyp: u8) -> i64, net::Socks5Error {
    guard buf.len >= 4 else { return 0, net::Socks5Error.BufferTruncated; }
    if buf[2] != 0 {
        return 0, net::Socks5Error.InvalidReplyHeader;
    }
    if atyp != rfc::SOCKS5_ATYP_IPV4 && atyp != rfc::SOCKS5_ATYP_IPV6 && atyp != rfc::SOCKS5_ATYP_DOMAIN {
        return 0, net::Socks5Error.AddressTypeNotSupported;
    }
    if atyp == rfc::SOCKS5_ATYP_DOMAIN && buf.len < 5 {
        return 0, net::Socks5Error.BufferTruncated;
    }
    if buf.len >= 5 {
        let expected_len = socks5_expected_frame_len_ct(buf);
        if expected_len > 0 {
            return expected_len, net::Socks5Error.None;
        }
    }
    if atyp == rfc::SOCKS5_ATYP_IPV4 { return 10, net::Socks5Error.None; }
    if atyp == rfc::SOCKS5_ATYP_IPV6 { return 22, net::Socks5Error.None; }
    return 0, net::Socks5Error.AddressTypeNotSupported;
}

fn socks5_rep_to_error(rep: u8) -> net::Socks5Error {
    return match rep {
        rfc::SOCKS5_REP_SUCCEEDED => net::Socks5Error.None,
        rfc::SOCKS5_REP_GENERAL_FAILURE => net::Socks5Error.ServerFailure,
        rfc::SOCKS5_REP_NOT_ALLOWED => net::Socks5Error.ConnectionNotAllowed,
        rfc::SOCKS5_REP_NET_UNREACHABLE => net::Socks5Error.NetworkUnreachable,
        rfc::SOCKS5_REP_HOST_UNREACHABLE => net::Socks5Error.HostUnreachable,
        rfc::SOCKS5_REP_CONN_REFUSED => net::Socks5Error.ConnectionRefused,
        rfc::SOCKS5_REP_TTL_EXPIRED => net::Socks5Error.TtlExpired,
        rfc::SOCKS5_REP_CMD_NOT_SUPPORTED => net::Socks5Error.CommandNotSupported,
        rfc::SOCKS5_REP_ATYP_NOT_SUPPORTED => net::Socks5Error.AddressTypeNotSupported,
        _ => net::Socks5Error.InvalidReplyHeader,
    };
}

fn recv_exact_socks5_bytes(sock_fd: i64, dst: u8[:], timeout_ms: u32) -> bool {
    let dst_len = dst.len;
    var off: i64 = 0;
    while off >= 0 && off < dst_len {
        guard off < dst.len else { break; }
        let n = net::tcp_recv_slice(sock_fd, dst[off..], timeout_ms);
        guard n > 0 else { return false; }
        let step = min(n as i64, dst_len - off);
        off += step;
    }
    return true;
}

fn recv_socks5_connect_reply_wire(
    sock_fd:    i64,
    buf:        u8[300]&,
    timeout_ms: u32,
) -> i64, net::Socks5Error {
    // RFC 1928 Section 6: Replies - read 4-octet header, then exact BND.ADDR + BND.PORT without over-reading tunnel
    guard recv_exact_socks5_bytes(sock_fd, buf[..4], timeout_ms) else {
        return 0, net::Socks5Error.BufferTruncated;
    }
    var have: i64 = 4;
    if buf[3] == rfc::SOCKS5_ATYP_DOMAIN {
        guard recv_exact_socks5_bytes(sock_fd, buf[4..5], timeout_ms) else {
            return 0, net::Socks5Error.BufferTruncated;
        }
        have = 5;
    }
    let needed_len, len_err = socks5_needed_length(buf[..have], buf[3]);
    guard len_err == net::Socks5Error.None else { return 0, len_err; }
    guard needed_len >= have && needed_len <= 300 else {
        return 0, net::Socks5Error.InvalidReplyHeader;
    }
    if needed_len > have {
        guard recv_exact_socks5_bytes(sock_fd, buf[have..needed_len], timeout_ms) else {
            return 0, net::Socks5Error.BufferTruncated;
        }
    }
    return needed_len, net::Socks5Error.None;
}

inline fn has_ctrl_or_space_bytes(s: const u8[:]) -> bool {
    guard s.len > 0 else { return true; }
    for b in s {
        if b <= 0x20 || b >= 0x7F { return true; }
    }
    return false;
}

// Parses a strictly decimal TCP/UDP port string in 1..65535.
//
// Example:
//   port_slice = "8443"
//   returns: 8443, true
fn parse_strict_port_u16(port_slice: const u8[:]) -> u16, bool {
    guard port_slice.len > 0 && port_slice.len <= 5 else { return 0, false; }
    for b in port_slice {
        guard b >= '0' && b <= '9' else { return 0, false; }
    }
    let p_val, ok_p = port_slice.parse_u32_dec();
    guard ok_p && p_val >= 1 && p_val <= 65535 else { return 0, false; }
    return p_val as u16, true;
}

// Parses a bracketed IPv6 authority ("[::1]:443" or "[::1]" when port is optional).
//
// Example:
//   trimmed = "[2001:db8::1]:8443", default_port = 443, port_rule = net::PortRequirement.Required
//   returns: "2001:db8::1", 8443, true
fn parse_bracketed_authority(
    trimmed:      const u8[:],
    default_port: u16,
    port_rule:    net::PortRequirement,
) -> u8[..256], u16, bool {
    var host_out: u8[..256] = [];
    let close_i = trimmed.index_of_byte(']');
    guard close_i > 1 && close_i < trimmed.len else { return host_out, 0, false; }
    let inner = trimmed[1..close_i];
    var comp_buf: u8[..64] = [];
    guard url::parse_and_compress_ipv6(inner, comp_buf) && host_out.try_set(inner) else {
        return host_out, 0, false;
    }
    let after_bracket = close_i + 1;
    if after_bracket == trimmed.len {
        guard port_rule == net::PortRequirement.Optional && default_port > 0 else {
            return host_out, 0, false;
        }
        return host_out, default_port, true;
    }
    let port_start = close_i + 2;
    guard after_bracket < trimmed.len && port_start < trimmed.len && trimmed[after_bracket] == ':' else {
        return host_out, 0, false;
    }
    let port, ok_p = parse_strict_port_u16(trimmed[port_start..]);
    guard ok_p else { return host_out, 0, false; }
    return host_out, port, true;
}

fn is_valid_socks_domain(dom: const u8[:]) -> bool {
    guard dom.len >= 1 && dom.len <= 255 else { return false; }
    for b in dom {
        if b <= 0x20 || b >= 0x7F || b == '%' || b == '/' || b == '\\' ||
           b == '?' || b == '#' || b == '@' {
            return false;
        }
    }
    return true;
}

inline fn classify_and_assign_socks_domain(dom: const u8[:], out: net::SocksTarget&) -> bool {
    guard is_valid_socks_domain(dom) else { return false; }
    let lit_ip, is_lit = url::parse_ip_addr(dom);
    if is_lit {
        out.is_ip_literal = true;
        out.ip = lit_ip;
        return out.host.try_set(dom);
    }
    // Reject non-canonical IPv4 (octal/hex/short/integer), scoped IPv6 (%zone), or malformed colon/bracket forms.
    guard !dom.contains_byte(':') && !dom.contains_byte('[') && !dom.contains_byte(']') &&
          !url::is_ip_address_literal(dom) else {
        return false;
    }
    out.is_ip_literal = false;
    out.ip = url::IpAddr { .. };
    return out.host.try_set(dom);
}

// Decodes a 4-byte IPv4 address + 2-byte port starting at `addr_off`.
//
// Example:
//   buf = [0x01, 127, 0, 0, 1, 0x00, 0x50], addr_off = 1
//   returns: net::SocksParseStatus.Ok, out.host = "127.0.0.1", out.port = 80
inline fn decode_socks5_atyp_ipv4(buf: const u8[:], addr_off: i64, out: net::SocksTarget&) -> net::SocksParseStatus {
    guard addr_off >= 0 else { return net::SocksParseStatus.Invalid; }
    let total = addr_off + 6;
    guard total >= addr_off && buf.len >= total else { return net::SocksParseStatus.NeedMore; }
    let o0 = buf[addr_off];
    let o1 = buf[addr_off + 1];
    let o2 = buf[addr_off + 2];
    let o3 = buf[addr_off + 3];
    out.ip = url::IpAddr {
        family: url::IpFamily.V4,
        bytes:  [o0, o1, o2, o3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    };
    out.is_ip_literal = true;
    out.port = goose_core::read_be_u16(buf, addr_off + 4);
    out.consumed = total;
    guard url::format_ip_addr(out.ip, out.host) else { return net::SocksParseStatus.Invalid; }
    return net::SocksParseStatus.Ok;
}

// Decodes a 16-byte IPv6 address + 2-byte port starting at `addr_off`.
//
// Example:
//   buf = [0x04, ...16 bytes..., 0x01, 0xBB], addr_off = 1
//   returns: net::SocksParseStatus.Ok, out.port = 443
inline fn decode_socks5_atyp_ipv6(buf: const u8[:], addr_off: i64, out: net::SocksTarget&) -> net::SocksParseStatus {
    guard addr_off >= 0 else { return net::SocksParseStatus.Invalid; }
    let total = addr_off + 18;
    guard total >= addr_off && buf.len >= total else { return net::SocksParseStatus.NeedMore; }
    var ip = url::IpAddr { family: url::IpFamily.V6, .. };
    for i in 16 {
        ip.bytes[i] = buf[addr_off + i];
    }
    out.ip = ip;
    out.is_ip_literal = true;
    out.port = goose_core::read_be_u16(buf, addr_off + 16);
    out.consumed = total;
    guard url::format_ip_addr(out.ip, out.host) else { return net::SocksParseStatus.Invalid; }
    return net::SocksParseStatus.Ok;
}

// Decodes a length-prefixed domain name + 2-byte port starting at `addr_off`.
//
// Example:
//   buf = [0x03, 0x03, 'a', '.', 'b', 0x00, 0x50], addr_off = 1
//   returns: net::SocksParseStatus.Ok, out.host = "a.b", out.port = 80
inline fn decode_socks5_atyp_domain(buf: const u8[:], addr_off: i64, out: net::SocksTarget&) -> net::SocksParseStatus {
    guard addr_off >= 0 && buf.len > addr_off else { return net::SocksParseStatus.NeedMore; }
    let dlen = buf[addr_off] as i64;
    guard dlen >= 1 && dlen <= 255 else { return net::SocksParseStatus.Invalid; }
    let d_start = addr_off + 1;
    let p_off = d_start + dlen;
    let total = p_off + 2;
    guard d_start >= 0 && d_start <= p_off && total <= buf.len else { return net::SocksParseStatus.NeedMore; }

    let dom = buf[d_start..p_off];
    guard classify_and_assign_socks_domain(dom, out) else { return net::SocksParseStatus.Invalid; }
    out.port = goose_core::read_be_u16(buf, p_off);
    out.consumed = total;
    return net::SocksParseStatus.Ok;
}

// Decodes a SOCKS5 [ATYP DST.ADDR DST.PORT] body starting at `atyp_off`.
//
// Example:
//   buf = [0x01, 93, 184, 216, 34, 0x01, 0xBB], atyp_off = 0
//   returns: out populated with 93.184.216.34:443, consumed = 7, net::SocksParseStatus.Ok
fn decode_socks5_atyp_target(buf: const u8[:], atyp_off: i64, out: net::SocksTarget&) -> net::SocksParseStatus {
    guard atyp_off >= 0 && atyp_off < buf.len else { return net::SocksParseStatus.NeedMore; }
    let atyp = buf[atyp_off];
    let addr_off = goose_core::add_sat_i64(atyp_off, 1);

    if atyp == rfc::SOCKS5_ATYP_IPV4 {
        return decode_socks5_atyp_ipv4(buf, addr_off, out);
    }
    if atyp == rfc::SOCKS5_ATYP_IPV6 {
        return decode_socks5_atyp_ipv6(buf, addr_off, out);
    }
    if atyp == rfc::SOCKS5_ATYP_DOMAIN {
        return decode_socks5_atyp_domain(buf, addr_off, out);
    }
    return net::SocksParseStatus.Unsupported;
}

inline fn append_socks5_addr_and_port(ip: const url::IpAddr&, port: u16, out: u8[..32]&) -> bool {
    if ip.family == url::IpFamily.V6 {
        let _ = out.try_push(rfc::SOCKS5_ATYP_IPV6);
        let _ = out.try_append(ip.bytes[..]);
    } else if ip.family == url::IpFamily.V4 {
        let _ = out.try_push(rfc::SOCKS5_ATYP_IPV4);
        let _ = out.try_append(ip.bytes[..4]);
    } else {
        let _ = out.try_push(rfc::SOCKS5_ATYP_IPV4);
        let z4: u8[4] = [0, 0, 0, 0];
        let _ = out.try_append(z4[..]);
    }
    let port_be: u8[2] = [((port >> 8) & 0xFF) as u8, (port & 0xFF) as u8];
    return out.try_append(port_be[..]);
}

fn find_null_byte_bounded(buf: const u8[:], start: i64, max_len: i64) -> i64 {
    guard start >= 0 && max_len >= 0 else { return -1; }
    let limit = min(buf.len, goose_core::add_sat_i64(start, max_len));
    var pos = start;
    while pos >= 0 && pos < limit {
        if buf[pos] == 0 { return pos; }
        pos += 1;
    }
    return -1;
}

inline fn read_socks4a_domain_target(
    buf:       const u8[:],
    dom_start: i64,
    out:       net::SocksTarget&,
) -> net::SocksParseStatus {
    let dom_null = find_null_byte_bounded(buf, dom_start, 256);
    if dom_null < 0 {
        if buf.len >= goose_core::add_sat_i64(dom_start, 256) { return net::SocksParseStatus.Invalid; }
        return net::SocksParseStatus.NeedMore;
    }
    guard dom_start >= 0 && dom_start <= dom_null && dom_null < buf.len else {
        return net::SocksParseStatus.Invalid;
    }
    let dom = buf[dom_start..dom_null];
    guard classify_and_assign_socks_domain(dom, out) else {
        return net::SocksParseStatus.Invalid;
    }
    out.consumed = goose_core::add_sat_i64(dom_null, 1);
    return net::SocksParseStatus.Ok;
}

// ---- MASQUE Helpers --------------------------------------------------------

inline fn is_forbidden_connect_udp_host_byte(b: u8) -> bool {
    return b <= 0x20 || b == 0x7F || b == '%' || b == '/' || b == '\\' ||
           b == '?' || b == '#' || b == '@' || b == '[' || b == ']';
}

// Decodes a `%XX` percent-encoded byte from `host_part` at `idx` into `out_host`.
// Advances `idx` by 3 on success; leaves `idx` unchanged on failure.
//
// Example:
//   host_part = "%3A1", idx = 0
//   returns: true, idx = 3, out_host appends ':'
inline fn decode_connect_udp_pct_octet(
    host_part: const u8[:],
    idx:       i64&,
    out_host:  u8[..256]&,
) -> bool {
    let cur = idx;
    guard cur >= 0 && cur <= host_part.len - 3 else { return false; }
    let p1 = cur + 1;
    let p2 = cur + 2;
    let p3 = cur + 3;
    guard p1 >= 0 && p1 < host_part.len &&
          p2 >= 0 && p2 < host_part.len &&
          p1 <= p3 && p3 <= host_part.len else {
        return false;
    }
    guard goose_core::is_ascii_hexdigit(host_part[p1]) &&
          goose_core::is_ascii_hexdigit(host_part[p2]) else {
        return false;
    }
    let decoded, ok_hex = host_part[p1..p3].parse_u8_hex();
    guard ok_hex && !is_forbidden_connect_udp_host_byte(decoded) && out_host.try_push(decoded) else {
        return false;
    }
    idx = p3;
    return true;
}

// Decodes and validates a MASQUE CONNECT-UDP target_host path segment (RFC 9298 Section 3).
// Rolls back `out_host` on failure.
//
// Example:
//   host_part = "2001%3Adb8%3A%3A1"
//   returns: true, out_host = "2001:db8::1"
// Defense(masque-uri-zone-and-range): Rejects raw ':' and decoded '%' (blocking zone IDs like
// %253A) per RFC 9298 Section 3; omitting breaks URI target parsing.
fn decode_connect_udp_target_host(host_part: const u8[:], out_host: u8[..256]&) -> bool {
    let saved_len = out_host.len;
    var committed = false;
    defer if !committed { out_host.resize(saved_len); };
    let host_len = host_part.len;
    var idx: i64 = 0;
    while idx < host_len {
        guard idx >= 0 && idx < host_part.len else { break; }
        let b = host_part[idx];
        // RFC 9298 Section 3: Tunneling UDP over HTTP - literal colons in IPv6 MUST be percent-encoded
        guard b != ':' else { return false; }
        if b == '%' {
            guard decode_connect_udp_pct_octet(host_part, idx, out_host) else { return false; }
        } else {
            guard !is_forbidden_connect_udp_host_byte(b) && out_host.try_push(b) else { return false; }
            idx += 1;
        }
    }
    guard saved_len >= 0 && out_host.len > saved_len else { return false; }
    let decoded_host = out_host[saved_len..];
    if decoded_host.contains_byte(':') {
        let _, ok_v6 = url::parse_ipv6_addr(decoded_host);
        guard ok_v6 else { return false; }
    }
    committed = true;
    return true;
}

fn host_mask_for_rem_bits(rem: i64) -> u8 {
    return match rem {
        0 => 0xFF,
        1 => 0x7F,
        2 => 0x3F,
        3 => 0x1F,
        4 => 0x0F,
        5 => 0x07,
        6 => 0x03,
        7 => 0x01,
        _ => 0x00,
    };
}

// RFC 9484 §4.7.1 & §4.7.2: Lower bits of IP Address not covered by prefix length MUST be 0.
fn has_zero_host_bits(ip: const u8[:], prefix_len: u8) -> bool {
    var rem: i64 = prefix_len;
    for b in ip {
        let mask = host_mask_for_rem_bits(rem);
        guard (b & mask) == 0 else { return false; }
        rem = if rem > 8 { rem - 8 } else { 0 };
    }
    return true;
}

// Decodes a single IP Address Request entry and advances `cur` (RFC 9484 §4.7.2).
// Leaves `cur` unchanged on failure.
//
// Example:
//   payload = [0x01, 4, 10, 0, 0, 1, 32], cur = 0
//   returns: true, cur = 7
fn decode_address_request_entry(payload: const u8[:], cur: i64&, out_req: net::IpAddressRequest&) -> bool {
    guard cur >= 0 else { return false; }
    let req_id, off, ok = rfc::decode_varint(payload, cur as u64);
    let ver_idx = off as i64;
    guard ok && req_id != 0 && ver_idx >= 0 && ver_idx < payload.len else { return false; }
    let ip_ver = payload[ver_idx];
    let ip_start = ver_idx + 1;
    let ip_len: i64 = if ip_ver == 4 { 4 } else if ip_ver == 6 { 16 } else { 0 };
    guard ip_len > 0 else { return false; }
    let max_prefix: u8 = if ip_ver == 4 { 32 } else { 128 };
    let ip_end = ip_start + ip_len;
    let entry_end = ip_end + 1;
    guard ip_start <= ip_end && ip_end < payload.len && entry_end <= payload.len else { return false; }
    let ip_slice = payload[ip_start..ip_end];
    let p_len = payload[ip_end];
    guard p_len <= max_prefix && has_zero_host_bits(ip_slice, p_len) else { return false; }
    guard out_req.requested_ip.try_set(ip_slice) else { return false; }
    out_req.request_id = req_id;
    out_req.ip_version = ip_ver;
    out_req.prefix_len = p_len;
    cur = entry_end;
    return true;
}

// Decodes a single IP Address Assign entry and advances `cur` (RFC 9484 §4.7.1).
// Leaves `cur` unchanged on failure.
//
// Example:
//   payload = [0x01, 4, 10, 0, 0, 2, 32], cur = 0
//   returns: true, cur = 7
fn decode_address_assign_entry(payload: const u8[:], cur: i64&, out_assign: net::IpAddressAssign&) -> bool {
    guard cur >= 0 else { return false; }
    let req_id, off, ok = rfc::decode_varint(payload, cur as u64);
    let ver_idx = off as i64;
    guard ok && ver_idx >= 0 && ver_idx < payload.len else { return false; }
    let ip_ver = payload[ver_idx];
    let ip_start = ver_idx + 1;
    let ip_len: i64 = if ip_ver == 4 { 4 } else if ip_ver == 6 { 16 } else { 0 };
    guard ip_len > 0 else { return false; }
    let max_prefix: u8 = if ip_ver == 4 { 32 } else { 128 };
    let ip_end = ip_start + ip_len;
    let entry_end = ip_end + 1;
    guard ip_start <= ip_end && ip_end < payload.len && entry_end <= payload.len else { return false; }
    let ip_slice = payload[ip_start..ip_end];
    let p_len = payload[ip_end];
    guard p_len <= max_prefix && has_zero_host_bits(ip_slice, p_len) else { return false; }
    guard out_assign.assigned_ip.try_set(ip_slice) else { return false; }
    out_assign.request_id = req_id;
    out_assign.ip_version = ip_ver;
    out_assign.prefix_len = p_len;
    cur = entry_end;
    return true;
}

// Defense(masque-uri-zone-and-range): Enforces start_ip <= end_ip for ROUTE_ADVERTISEMENT
// entries; removing installs inverted RFC 9484 Section 4.7.3 ranges.
fn is_valid_ip_range(start_ip: const u8[:], end_ip: const u8[:]) -> bool {
    guard start_ip.len > 0 && start_ip.len == end_ip.len else { return false; }
    for i in start_ip.len {
        if start_ip[i] < end_ip[i] { return true; }
        if start_ip[i] > end_ip[i] { return false; }
    }
    return true;
}

// Decodes a single Route Advertisement entry and advances `cur` (RFC 9484 §4.7.3).
// Leaves `cur` unchanged on failure.
//
// Example:
//   payload = [4, 10, 0, 0, 0, 10, 0, 0, 255, 6], cur = 0
//   returns: true, cur = 10
fn decode_route_entry(payload: const u8[:], cur: i64&, out_route: net::RouteAdvertisement&) -> bool {
    let pos = cur;
    guard pos >= 0 && pos < payload.len else { return false; }
    let ip_ver = payload[pos];
    let ip_len: i64 = if ip_ver == 4 { 4 } else if ip_ver == 6 { 16 } else { 0 };
    guard ip_len > 0 else { return false; }
    guard pos <= payload.len - 1 - ip_len - ip_len - 1 else { return false; }
    let start_beg = pos + 1;
    let start_end = start_beg + ip_len;
    let end_end = start_end + ip_len;
    let entry_end = end_end + 1;
    guard start_beg >= 0 && start_beg <= start_end && start_end <= payload.len &&
          start_end >= 0 && start_end <= end_end && end_end >= 0 &&
          end_end < payload.len && entry_end <= payload.len else {
        return false;
    }
    let start_slice = payload[start_beg..start_end];
    let end_slice = payload[start_end..end_end];
    guard is_valid_ip_range(start_slice, end_slice) else { return false; }
    guard out_route.start_ip.try_set(start_slice) && out_route.end_ip.try_set(end_slice) else {
        out_route.start_ip.clear();
        out_route.end_ip.clear();
        return false;
    }
    out_route.ip_version = ip_ver;
    out_route.ip_protocol = payload[end_end];
    cur = entry_end;
    return true;
}

inline fn is_all_zero_ip_bytes(ip: const u8[:]) -> bool {
    for b in ip {
        if b != 0 {
            return false;
        }
    }
    return true;
}

inline fn is_address_assign_rejection(a: const net::IpAddressAssign&) -> bool {
    let expected_prefix: u8 = if a.ip_version == 4 { 32 } else { 128 };
    return (a.ip_version == 4 || a.ip_version == 6) &&
        a.prefix_len == expected_prefix &&
        is_all_zero_ip_bytes(a.assigned_ip[..]);
}

// RFC 9484 Section 4.7.1: ADDRESS_ASSIGN Capsule - empty payload removes all assigned addresses
fn apply_assigned_ip(tunnel: net::MasqueTunnelSession&, payload: const u8[:]) -> bool {
    if payload.len == 0 {
        tunnel.assigned_ip.clear();
        tunnel.assigned_prefix_len = 0;
        tunnel.assigned_ipv4.clear();
        tunnel.assigned_ipv4_prefix = 0;
        tunnel.assigned_ipv6.clear();
        tunnel.assigned_ipv6_prefix = 0;
        return true;
    }
    var entries: net::IpAddressAssign[..8] = [];
    guard net::decode_address_assign_entries(payload, entries) && entries.len > 0 else { return false; }
    var first_accepted_idx: i64 = -1;
    for &a, idx in entries {
        guard a.assigned_ip.len > 0 else { return false; }
        if is_all_zero_ip_bytes(a.assigned_ip[..]) {
            guard is_address_assign_rejection(a) else { return false; }
            continue;
        }
        if first_accepted_idx < 0 {
            first_accepted_idx = idx;
        }
    }
    guard first_accepted_idx >= 0 && first_accepted_idx < entries.len else { return false; }
    let first .= entries[first_accepted_idx];
    let first_ip = first.assigned_ip[..];
    guard tunnel.assigned_ip.try_set(first_ip) else { return false; }
    tunnel.assigned_prefix_len = first.prefix_len;
    for &a in entries {
        if is_all_zero_ip_bytes(a.assigned_ip[..]) { continue; }
        if a.ip_version == 4 {
            guard tunnel.assigned_ipv4.try_set(a.assigned_ip[..]) else { return false; }
            tunnel.assigned_ipv4_prefix = a.prefix_len;
        } else if a.ip_version == 6 {
            guard tunnel.assigned_ipv6.try_set(a.assigned_ip[..]) else { return false; }
            tunnel.assigned_ipv6_prefix = a.prefix_len;
        }
    }
    return true;
}

// RFC 9484 Section 4.7.3: ROUTE_ADVERTISEMENT Capsule - empty payload withdraws all advertised routes.
fn apply_route_advertisements(tunnel: net::MasqueTunnelSession&, payload: const u8[:]) -> bool {
    if payload.len == 0 {
        tunnel.routes.clear();
        return true;
    }
    var decoded: net::RouteAdvertisement[..16] = [];
    guard net::decode_route_advertisement_entries(payload, decoded) else { return false; }
    return tunnel.routes.try_set(decoded[..]);
}

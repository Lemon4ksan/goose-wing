// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic zero-allocation HAProxy PROXY Protocol v1 (text) and v2 (binary) parser & serializer.
// Conforms to the official HAProxy PROXY Protocol specification (Versions 1 and 2),
// supporting IPv4, IPv6, UNIX domain, and Type-Length-Value (TLV) metadata (ALPN, SNI, Unique ID, SSL/TLS).
// ============================================================================
// HAProxy PROXY Protocol v1/v2 Codec (net/proxy_protocol.goose)
// ----------------------------------------------------------------------------
//   wire bytes -> detect_proxy_protocol -> parse_proxy_{v1,v2,header}
//   ProxyHeader -> format_proxy_{v1,v2} / append_proxy_v2_crc32c
//
// Usage:
//   var hdr = net::ProxyHeader { .. };
//   let payload, has_proxy = net::detect_and_strip_proxy_header(wire, hdr);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .internal;
import .proxy_protocol_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;

// ---- Data Structures -----------------------------------------------------

// Detected HAProxy PROXY Protocol wire format version. Returned by
// detect_proxy_protocol and stored in ProxyHeader.version. Default value is
// None (no PROXY prefix matched).
enum ProxyProtocolVersion {
    // No PROXY v1 or v2 preamble matched; payload is not a PROXY header.
    None,
    // Text PROXY Protocol v1 header starting with "PROXY ".
    V1,
    // Binary PROXY Protocol v2 header starting with the 12-byte v2 signature.
    V2,
}

// Command nibble from a PROXY Protocol header (v2 byte 12 low nibble, or
// inferred for v1 UNKNOWN). Maps to PP2_CMD_LOCAL (0x00) and PP2_CMD_PROXY
// (0x01). Default on ProxyHeader.command is Proxy.
enum ProxyCommand {
    // Connection originated by the proxy itself (health check / v1 UNKNOWN);
    // address fields should be ignored.
    Local,
    // Proxied client connection carrying the original source/destination info.
    Proxy,
}

// Address family carried by a PROXY Protocol header (v2 byte 13 high nibble,
// or inferred from v1 TCP4/TCP6/UNKNOWN). Default on ProxyHeader is Unspec.
// Note: v1 parsing and formatting only support Unspec, Inet4, and Inet6; Unix
// is v2-only.
enum ProxyAddressFamily {
    // Unspecified family (PP2_FAM_UNSPEC = 0x00, or v1 UNKNOWN).
    Unspec,
    // IPv4 address pair (PP2_FAM_INET4 = 0x01, 12-byte v2 block, or v1 TCP4).
    Inet4,
    // IPv6 address pair (PP2_FAM_INET6 = 0x02, 36-byte v2 block, or v1 TCP6).
    Inet6,
    // Unix domain socket paths (PP2_FAM_UNIX = 0x03, 216-byte v2 block only).
    Unix,
}

// Transport protocol carried by a PROXY Protocol header (v2 byte 13 low nibble,
// or inferred from v1 TCP4/TCP6/UNKNOWN). Default on ProxyHeader is Stream.
// On v2 encode, encode_proxy_v2_fam_trans forces Unspec whenever family is
// Unspec. On v2 decode, only exact pairs 0x00, 0x11, 0x12, 0x21, 0x22, 0x31,
// and 0x32 are accepted.
enum ProxyTransportProtocol {
    // Unspecified transport (PP2_TRANS_UNSPEC = 0x00, or v1 UNKNOWN).
    Unspec,
    // Byte-stream transport such as TCP or AF_UNIX SOCK_STREAM (0x01).
    Stream,
    // Datagram transport such as UDP or AF_UNIX SOCK_DGRAM (0x02).
    Datagram,
}

struct ProxySslInfo {
    has_ssl:       bool      = false,
    client_flags:  u8        = 0,
    verify_result: u32       = 0,
    version:       u8[..16]  = [],
    cipher:        u8[..64]  = [],
    client_cn:     u8[..128] = [],
    sig_alg:       u8[..32]  = [],
    key_alg:       u8[..32]  = [],
}

// Streaming parse status returned by parse_proxy_v2_ip.
// Only Ok populates out and sets consumed > 0; NeedMore and Invalid leave out
// zeroed and consumed == 0.
enum ProxyProtoStatus {
    // Full PROXY v2 header parsed. Runs light TLV/CRC32C validation for PROXY
    // commands; for LOCAL commands, skips TLV/CRC32C validation once the
    // declared payload_len bytes arrive.
    Ok,
    // Input prefix is valid so far, but fewer bytes than the 16-byte header
    // or declared payload_len arrived. Wait for more data and retry.
    NeedMore,
    // Signature, version/command, family/transport, payload length, or TLV
    // framing/CRC32C check failed. Reject the connection.
    Invalid,
}

struct ProxyHeaderIp {
    is_local: bool        = false,
    src_ip:   url::IpAddr = url::IpAddr { .. },
    dst_ip:   url::IpAddr = url::IpAddr { .. },
    src_port: u16         = 0,
    dst_port: u16         = 0,
}

struct ProxyHeader {
    version:    ProxyProtocolVersion   = ProxyProtocolVersion.None,
    command:    ProxyCommand           = ProxyCommand.Proxy,
    family:     ProxyAddressFamily     = ProxyAddressFamily.Unspec,
    transport:  ProxyTransportProtocol = ProxyTransportProtocol.Stream,
    src_ip_str: u8[..64]               = [],
    dst_ip_str: u8[..64]               = [],
    src_ipv4:   u8[4]                  = [0; 4],
    dst_ipv4:   u8[4]                  = [0; 4],
    src_ipv6:   u8[16]                 = [0; 16],
    dst_ipv6:   u8[16]                 = [0; 16],
    src_unix:   u8[..108]              = [],
    dst_unix:   u8[..108]              = [],
    src_port:   u16                    = 0,
    dst_port:   u16                    = 0,
    alpn:       u8[..32]               = [],
    authority:  u8[..256]              = [],
    unique_id:  u8[..128]              = [],
    netns:      u8[..64]               = [],
    ssl:        ProxySslInfo           = ProxySslInfo { .. },
}

// ---- PROXY Protocol v1 Parser & Serializer (Text) ------------------------

// Parses an incoming PROXY v1 line:
// PROXY <INET_PROTOCOL> <SRC_IP> <DST_IP> <SRC_PORT> <DST_PORT>\r\n
//
// Example:
//   wire = "PROXY TCP4 1.2.3.4 5.6.7.8 443 80\r\n"
//   returns: hdr.family = Inet4, consumed = 33, ok = true
fn parse_proxy_v1(wire: const u8[:]) -> ProxyHeader, i64, bool {
    var hdr = ProxyHeader { version: ProxyProtocolVersion.V1, .. };
    guard wire.len >= 8 && wire[..6] == net_internal::PROXY_V1_PREFIX[..] else { return hdr, 0, false; }

    // Locate CRLF terminator within maximum allowed length (107 bytes including \r\n)
    let body_end = min(wire.len, net_internal::PROXY_V1_MAX_LEN);
    guard body_end >= 6 else { return hdr, 0, false; }
    let body_window = wire[6..body_end];
    let rel_crlf = goose_core::find(body_window, "\r\n");
    guard rel_crlf >= 0 && rel_crlf <= body_window.len else { return hdr, 0, false; }
    let line = body_window[..rel_crlf];
    let consumed = rel_crlf + 8;
    guard goose_core::swar_find_ctl(line) == line.len && !line.contains_byte(0x7F) else {
        return hdr, 0, false;
    }

    // Check for "UNKNOWN" protocol (must be "UNKNOWN" or followed by space)
    if line == "UNKNOWN" || line.starts_with("UNKNOWN ") {
        hdr.command = ProxyCommand.Local;
        hdr.family = ProxyAddressFamily.Unspec;
        hdr.transport = ProxyTransportProtocol.Unspec;
        return hdr, consumed, true;
    }

    // Tokenize space-separated tokens: PROTO SRC_IP DST_IP SRC_PORT DST_PORT
    var tokens: net_internal::ProxyTokenSpan[..8] = [];
    guard net_internal::tokenize_proxy_v1_spans(line, tokens) else { return hdr, 0, false; }
    guard tokens.len == 5 else { return hdr, 0, false; }

    let proto_str = net_internal::proxy_span_slice(line, tokens[0]);
    let src_ip_str = net_internal::proxy_span_slice(line, tokens[1]);
    let dst_ip_str = net_internal::proxy_span_slice(line, tokens[2]);
    let src_port_str = net_internal::proxy_span_slice(line, tokens[3]);
    let dst_port_str = net_internal::proxy_span_slice(line, tokens[4]);

    if proto_str == "TCP4" {
        hdr.family = ProxyAddressFamily.Inet4;
        hdr.transport = ProxyTransportProtocol.Stream;
        let sip, ok_s = net_internal::parse_ipv4_literal(src_ip_str);
        let dip, ok_d = net_internal::parse_ipv4_literal(dst_ip_str);
        guard ok_s && ok_d else { return hdr, 0, false; }
        hdr.src_ipv4 = sip;
        hdr.dst_ipv4 = dip;
    } else if proto_str == "TCP6" {
        hdr.family = ProxyAddressFamily.Inet6;
        hdr.transport = ProxyTransportProtocol.Stream;
        let sip6, ok_s6 = net_internal::parse_ipv6_hex(src_ip_str);
        let dip6, ok_d6 = net_internal::parse_ipv6_hex(dst_ip_str);
        guard ok_s6 && ok_d6 else { return hdr, 0, false; }
        hdr.src_ipv6 = sip6;
        hdr.dst_ipv6 = dip6;
    } else {
        return hdr, 0, false;
    }

    guard hdr.src_ip_str.try_set(src_ip_str) && hdr.dst_ip_str.try_set(dst_ip_str) else { return hdr, 0, false; }

    let sport, ok_sp = net_internal::parse_port_decimal(src_port_str);
    let dport, ok_dp = net_internal::parse_port_decimal(dst_port_str);
    guard ok_sp && ok_dp else { return hdr, 0, false; }
    hdr.src_port = sport;
    hdr.dst_port = dport;

    return hdr, consumed, true;
}

inline fn is_valid_proxy_v1_ip_str(s: const u8[:]) -> bool {
    guard s.len > 0 && s.len <= 46 else { return false; }
    for b in s {
        if b <= 0x20 || b >= 0x7F { return false; }
    }
    return true;
}

// Formats a PROXY protocol v1 text header (<= 107 bytes per HAProxy §2.1).
fn format_proxy_v1<B>(hdr: const ProxyHeader&, out: B&) -> bool {
    let is_local_or_unspec = hdr.command == ProxyCommand.Local || hdr.family == ProxyAddressFamily.Unspec;
    guard is_local_or_unspec || hdr.family == ProxyAddressFamily.Inet4 || hdr.family == ProxyAddressFamily.Inet6 else {
        return false;
    }

    var scratch: u8[..128] = [];
    guard scratch.try_append("PROXY ") else { return false; }

    if is_local_or_unspec {
        guard scratch.try_append("UNKNOWN\r\n") && scratch.len <= net_internal::PROXY_V1_MAX_LEN else {
            return false;
        }
        return out.try_append(scratch[..]);
    }

    if hdr.src_ip_str.len > 0 {
        guard is_valid_proxy_v1_ip_str(hdr.src_ip_str[..]) else { return false; }
    }
    if hdr.dst_ip_str.len > 0 {
        guard is_valid_proxy_v1_ip_str(hdr.dst_ip_str[..]) else { return false; }
    }

    let proto = if hdr.family == ProxyAddressFamily.Inet4 { "TCP4 " } else { "TCP6 " };
    guard scratch.try_append(proto) else { return false; }
    if hdr.src_ip_str.len > 0 {
        guard scratch.try_append(hdr.src_ip_str[..]) else { return false; }
    } else if hdr.family == ProxyAddressFamily.Inet4 {
        net_internal::format_ipv4(hdr.src_ipv4, scratch);
    } else {
        net_internal::format_ipv6(hdr.src_ipv6, scratch);
    }
    guard scratch.try_push(' ') else { return false; }
    if hdr.dst_ip_str.len > 0 {
        guard scratch.try_append(hdr.dst_ip_str[..]) else { return false; }
    } else if hdr.family == ProxyAddressFamily.Inet4 {
        net_internal::format_ipv4(hdr.dst_ipv4, scratch);
    } else {
        net_internal::format_ipv6(hdr.dst_ipv6, scratch);
    }
    guard scratch.try_push(' ') else { return false; }
    (hdr.src_port as u64).format_u64_dec(scratch);
    guard scratch.try_push(' ') else { return false; }
    (hdr.dst_port as u64).format_u64_dec(scratch);
    guard scratch.try_append("\r\n") && scratch.len <= net_internal::PROXY_V1_MAX_LEN else {
        return false;
    }
    return out.try_append(scratch[..]);
}

// ---- PROXY Protocol v2 Parser & Serializer (Binary) ----------------------

// Parses SSL TLV and its sub-TLVs (HAProxy §2.2).
// Always resets output from a clean `ProxySslInfo` and commits only on full success.
//
// Example:
//   val = "\x01\x00\x00\x00\x00\x21\x00\x07TLSv1.3"
//   returns: ok = true, ssl.has_ssl = true, ssl.version = "TLSv1.3"
fn parse_proxy_v2_ssl_tlv(val: const u8[:], ssl: ProxySslInfo&) -> bool {
    guard val.len >= 5 else { return false; }
    var parsed = ProxySslInfo {
        has_ssl:       true,
        client_flags:  val[0],
        verify_result: goose_core::read_be_u32(val, 1),
        ..
    };

    let val_len = val.len;
    var sub_offset: i64 = 5;
    while sub_offset >= 0 && sub_offset <= val_len - 3 {
        guard sub_offset >= 0 && sub_offset <= val.len - 3 else { break; }
        let sub_type = val[sub_offset];
        let sub_len = goose_core::read_be_u16(val, sub_offset + 1) as i64;
        let sub_start = sub_offset + 3;
        guard sub_len >= 0 && sub_start >= 0 && sub_start <= val.len && sub_len <= val.len - sub_start else {
            return false;
        }
        let sub_end = sub_start + sub_len;
        guard sub_start <= sub_end && sub_end <= val.len else { return false; }

        let sub_val = val[sub_start..sub_end];
        if sub_type == net_internal::PP2_SUBTYPE_SSL_VERSION {
            guard parsed.version.try_set(sub_val) else { return false; }
        } else if sub_type == net_internal::PP2_SUBTYPE_SSL_CN {
            guard parsed.client_cn.try_set(sub_val) else { return false; }
        } else if sub_type == net_internal::PP2_SUBTYPE_SSL_CIPHER {
            guard parsed.cipher.try_set(sub_val) else { return false; }
        } else if sub_type == net_internal::PP2_SUBTYPE_SSL_SIG_ALG {
            guard parsed.sig_alg.try_set(sub_val) else { return false; }
        } else if sub_type == net_internal::PP2_SUBTYPE_SSL_KEY_ALG {
            guard parsed.key_alg.try_set(sub_val) else { return false; }
        }
        sub_offset = sub_end;
    }
    guard sub_offset == val.len else { return false; }
    ssl = parsed;
    return true;
}

// Parses an incoming PROXY v2 binary header (HAProxy §2.2).
//
// Example:
//   wire = "\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a\x21\x11\x00\x0c..."
//   returns: hdr.version = V2, consumed = 28, ok = true
fn parse_proxy_v2(wire: const u8[:]) -> ProxyHeader, i64, bool {
    var hdr = ProxyHeader { version: ProxyProtocolVersion.V2, .. };
    guard wire.len >= 16 && net_internal::validate_proxy_v2_preamble(wire) else { return hdr, 0, false; }
    let cmd, ok_cmd = net_internal::parse_proxy_v2_command(wire[12]);
    guard ok_cmd else { return hdr, 0, false; }
    hdr.command = cmd;
    let fam, trans, ok_ft = net_internal::parse_proxy_v2_family_transport(wire[13]);
    guard ok_ft else { return hdr, 0, false; }
    hdr.family = fam;
    hdr.transport = trans;

    let payload_len_u16 = goose_core::read_be_u16(wire, 14);
    let payload_len = payload_len_u16 as i64;
    let total_required = goose_core::add_sat_i64(16, payload_len);
    guard wire.len >= total_required else { return hdr, 0, false; }

    let addr_len, ok_addr = net_internal::parse_proxy_v2_addresses(wire, payload_len, hdr.family, hdr);
    guard ok_addr else { return hdr, 0, false; }

    var tlv_offset = goose_core::add_sat_i64(16, addr_len);
    let tlv_limit = total_required;

    guard net_internal::parse_proxy_v2_tlvs(wire, tlv_offset, tlv_limit, hdr) else {
        return hdr, 0, false;
    }

    return hdr, total_required, true;
}

abortfree fn validate_pp2_ssl_tlv_framing(val: const u8[:]) -> bool {
    guard val.len >= 5 else { return false; }
    var off: i64 = 5;
    while off >= 0 && off <= val.len - 3 {
        let sub_len = goose_core::read_be_u16(val, off + 1) as i64;
        let sub_start = off + 3;
        guard sub_len >= 0 && sub_start <= val.len && sub_len <= val.len - sub_start else {
            return false;
        }
        off = sub_start + sub_len;
    }
    return off == val.len;
}

fn validate_pp2_tlvs_light(wire: const u8[:], tlv_start: i64, tlv_limit: i64) -> bool {
    guard tlv_start >= 0 && tlv_limit >= tlv_start && tlv_limit <= wire.len else { return false; }
    var seen_ssl = false;
    var off = tlv_start;
    while off >= 0 && off <= tlv_limit - 3 {
        let tlv_type = wire[off];
        let tlv_len = goose_core::read_be_u16(wire, off + 1) as i64;
        let val_start = off + 3;
        guard tlv_len >= 0 && val_start <= tlv_limit && tlv_len <= tlv_limit - val_start else {
            return false;
        }
        let val_end = val_start + tlv_len;
        if tlv_type == net_internal::PP2_TYPE_CRC32C {
            guard tlv_len == 4 else { return false; }
            let expected = goose_core::read_be_u32(wire, val_start);
            let actual = net_internal::compute_proxy_v2_crc32c(wire, tlv_limit, val_start);
            guard actual == expected else { return false; }
        } else if tlv_type == net_internal::PP2_TYPE_SSL {
            guard !seen_ssl && validate_pp2_ssl_tlv_framing(wire[val_start..val_end]) else {
                return false;
            }
            seen_ssl = true;
        }
        off = val_end;
    }
    return off == tlv_limit;
}

abortfree inline fn populate_pp2_ip_addrs(
    wire: const u8[:],
    fam:  ProxyAddressFamily,
    out:  ProxyHeaderIp&,
) {
    if fam == ProxyAddressFamily.Inet4 {
        guard wire.len >= 28 else { return; }
        out.src_ip = url::IpAddr {
            family: url::IpFamily.V4,
            bytes:  [wire[16], wire[17], wire[18], wire[19], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        out.dst_ip = url::IpAddr {
            family: url::IpFamily.V4,
            bytes:  [wire[20], wire[21], wire[22], wire[23], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        out.src_port = goose_core::read_be_u16(wire, 24);
        out.dst_port = goose_core::read_be_u16(wire, 26);
    } else if fam == ProxyAddressFamily.Inet6 {
        guard wire.len >= 52 else { return; }
        var src6 = url::IpAddr { family: url::IpFamily.V6, .. };
        var dst6 = url::IpAddr { family: url::IpFamily.V6, .. };
        for i in 16 {
            src6.bytes[i] = wire[16 + i];
            dst6.bytes[i] = wire[32 + i];
        }
        out.src_ip = src6;
        out.dst_ip = dst6;
        out.src_port = goose_core::read_be_u16(wire, 48);
        out.dst_port = goose_core::read_be_u16(wire, 50);
    }
}

// Streaming PROXY Protocol v2 parser extracting binary IP endpoints without copying TLVs or
// ASCII addresses (HAProxy §2.2). Distinguishes truncated input (`NeedMore`) from malformed
// input (`Invalid`); always leaves `out` reset and `consumed = 0` on non-`Ok` status.
//
// Example:
//   wire = "\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a\x21\x11\x00\x0c..."
//   returns: ProxyProtoStatus.Ok, consumed = 28, out.src_ip = 198.51.100.7
fn parse_proxy_v2_ip(
    wire:     const u8[:],
    out:      ProxyHeaderIp&,
    consumed: i64&,
) -> ProxyProtoStatus {
    out = ProxyHeaderIp { .. };
    consumed = 0;
    let pre_n = min(wire.len, 12);
    for i in pre_n {
        if wire[i] != net_internal::PROXY_V2_PREAMBLE[i] {
            return ProxyProtoStatus.Invalid;
        }
    }
    if wire.len >= 13 {
        let _, ok_c = net_internal::parse_proxy_v2_command(wire[12]);
        guard ok_c else { return ProxyProtoStatus.Invalid; }
    }
    if wire.len >= 14 {
        let _, _, ok_ft = net_internal::parse_proxy_v2_family_transport(wire[13]);
        guard ok_ft else { return ProxyProtoStatus.Invalid; }
    }
    guard wire.len >= 16 else { return ProxyProtoStatus.NeedMore; }

    let cmd, _ = net_internal::parse_proxy_v2_command(wire[12]);
    let fam, _, _ = net_internal::parse_proxy_v2_family_transport(wire[13]);
    let payload_len = goose_core::read_be_u16(wire, 14) as i64;
    let total = goose_core::add_sat_i64(16, payload_len);
    if cmd == ProxyCommand.Local {
        guard wire.len >= total else { return ProxyProtoStatus.NeedMore; }
        out.is_local = true;
        consumed = total;
        return ProxyProtoStatus.Ok;
    }
    let addr_len: i64 = match fam {
        Inet4 => 12,
        Inet6 => 36,
        Unix => 216,
        _ => 0,
    };
    guard payload_len >= addr_len else { return ProxyProtoStatus.Invalid; }
    guard wire.len >= total else { return ProxyProtoStatus.NeedMore; }

    let tlv_start = goose_core::add_sat_i64(16, addr_len);
    if validate_pp2_tlvs_light(wire, tlv_start, total) {
        out.is_local = false;
        populate_pp2_ip_addrs(wire, fam, out);
        consumed = total;
        return ProxyProtoStatus.Ok;
    }
    return ProxyProtoStatus.Invalid;
}

// Defense(pp2-unspec-transport): Forces PP2_TRANS_UNSPEC (0x00) whenever family is Unspec;
// emitting 0x01 fails strict parse_proxy_v2_family_transport validation and breaks LOCAL/Unspec
// round-trips.
inline fn encode_proxy_v2_fam_trans(hdr: const ProxyHeader&) -> u8 {
    let fam_nibble: u8 = match hdr.family {
        Inet4 => net_internal::PP2_FAM_INET4,
        Inet6 => net_internal::PP2_FAM_INET6,
        Unix => net_internal::PP2_FAM_UNIX,
        _ => net_internal::PP2_FAM_UNSPEC,
    };
    let trans_nibble: u8 = if hdr.family == ProxyAddressFamily.Unspec {
        net_internal::PP2_TRANS_UNSPEC
    } else if hdr.transport == ProxyTransportProtocol.Stream {
        net_internal::PP2_TRANS_STREAM
    } else if hdr.transport == ProxyTransportProtocol.Datagram {
        net_internal::PP2_TRANS_DGRAM
    } else {
        net_internal::PP2_TRANS_UNSPEC
    };
    return (fam_nibble << 4) | trans_nibble;
}

// Formats a PROXY protocol v2 binary header
fn format_proxy_v2<B>(hdr: const ProxyHeader&, out: B&) -> bool {
    var payload_buf: u8[..1024] = [];
    guard net_internal::format_proxy_v2_addresses(hdr, payload_buf) else { return false; }
    guard net_internal::format_proxy_v2_tlvs(hdr, payload_buf) else { return false; }

    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard payload_buf.len <= 65535 else { return false; }
    let total_needed = goose_core::add_sat_i64(16, payload_buf.len);
    guard goose_core::add_sat_i64(out.len, total_needed) <= out.cap else { return false; }

    guard out.try_append(net_internal::PROXY_V2_PREAMBLE[..]) else { return false; }

    let cmd_nibble: u8 = if hdr.command == ProxyCommand.Local {
        net_internal::PP2_CMD_LOCAL
    } else {
        net_internal::PP2_CMD_PROXY
    };
    guard out.try_push(0x20 | cmd_nibble) else { return false; }
    guard out.try_push(encode_proxy_v2_fam_trans(hdr)) else { return false; }
    guard net_internal::pp2_write_u16_be(out, payload_buf.len as u16) else { return false; }
    guard out.try_append(payload_buf[..]) else { return false; }

    committed = true;
    return true;
}

// Appends a 7-byte `PP2_TYPE_CRC32C` (`0x03`) TLV to an already-formatted PROXYv2 header in `out`
// and updates the 16-bit payload length at `out[14..16]` (HAProxy §2.2.7).
fn append_proxy_v2_crc32c<B>(out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.len >= 16 && goose_core::add_sat_u64(out.len as u64, 7) <= (out.cap as u64) else {
        return false;
    }
    let old_payload = goose_core::read_be_u16(out[..], 14) as u64;
    let expected_len = goose_core::add_sat_u64(old_payload, 16);
    let next_payload_u64 = goose_core::add_sat_u64(old_payload, 7);
    guard expected_len == (out.len as u64) && next_payload_u64 <= 65535 else {
        return false;
    }
    let new_payload = next_payload_u64 as u16;
    out[14] = ((new_payload >> 8) & 0xFF) as u8;
    out[15] = (new_payload & 0xFF) as u8;
    guard out.try_push(net_internal::PP2_TYPE_CRC32C) &&
          out.try_push(0x00) &&
          out.try_push(0x04) else { return false; }
    let crc_offset = out.len;
    guard out.try_push(0) && out.try_push(0) && out.try_push(0) && out.try_push(0) else {
        return false;
    }
    let crc = net_internal::compute_proxy_v2_crc32c(out[..], out.len, crc_offset);
    out.resize(crc_offset);
    guard net_internal::pp2_write_u32_be(out, crc) else { return false; }
    committed = true;
    return true;
}

// ---- Auto-Detection and Stream Stripping ----------------------------------

// Detects whether an incoming wire buffer starts with a PROXY protocol header
fn detect_proxy_protocol(wire: const u8[:]) -> ProxyProtocolVersion {
    if wire.len >= 12 && wire[..12] == net_internal::PROXY_V2_PREAMBLE[..] {
        return ProxyProtocolVersion.V2;
    }

    if wire.len >= 6 && wire[..6] == net_internal::PROXY_V1_PREFIX[..] {
        return ProxyProtocolVersion.V1;
    }

    return ProxyProtocolVersion.None;
}

// Parses an incoming wire stream, automatically determining if it is PROXY v1 or v2.
// Returns (ProxyHeader, bytes_consumed, success)
//
// Example:
//   wire = "PROXY TCP4 1.2.3.4 5.6.7.8 443 80\r\n"
//   returns: hdr.family = Inet4, consumed = 33, ok = true
fn parse_proxy_header(wire: const u8[:]) -> ProxyHeader, i64, bool {
    let ver = detect_proxy_protocol(wire);
    if ver == ProxyProtocolVersion.V2 {
        return parse_proxy_v2(wire);
    } else if ver == ProxyProtocolVersion.V1 {
        return parse_proxy_v1(wire);
    }
    var none_hdr = ProxyHeader { .. };
    return none_hdr, 0, false;
}

// Transparently strips a PROXY protocol header if present, returning the rest of the stream.
// If no PROXY header is detected, returns (original_wire, false).
fn detect_and_strip_proxy_header(wire: const u8[:], out_hdr: ProxyHeader&) -> const u8[:], bool {
    let hdr, consumed, ok = parse_proxy_header(wire);
    if ok && consumed > 0 && consumed <= wire.len {
        out_hdr = hdr;
        return wire[consumed..], true;
    }
    return wire, false;
}

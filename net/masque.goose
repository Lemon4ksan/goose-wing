// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP Datagrams and Capsules (RFC 9297), MASQUE CONNECT-UDP (RFC 9298), & MASQUE CONNECT-IP (RFC 9484).
// Zero-heap protocol codec for modern privacy proxies and UDP/IP tunneling over HTTP/2 and HTTP/3.
// ============================================================================
// HTTP Capsules & MASQUE Tunnels (net/masque.goose, RFC 9297/9298/9484)
// ----------------------------------------------------------------------------
//   [type varint][len varint][payload] -> parse/encode_http_capsule
//   connect-udp / connect-ip -> request headers, datagrams, IP/route capsules
//
// Usage:
//   var tun = net::new_connect_udp_tunnel("https://proxy.example:443", "1.1.1.1", 53);
//   let ok = net::send_packet(tun, pkt, wire_out);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .internal;
import .tunnel_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net_internal = wing_net_internal;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

// ---- Capsule Types & Constants (RFC 9297 Section 3, RFC 9484 Section 4) ---

const DEFAULT_MAX_HTTP_CAPSULE_LEN: u64 = 65536;

// Status code returned by HTTP Capsule header/stream parsers
// (parse_http_capsule_header, skip_http_capsule, masque_stream_feed_capsule).
// Distinct from parse_http_capsule, which returns bool and requires the whole
// capsule in src without enforcing max_capsule_len.
enum CapsuleParseStatus {
    // Header (and full capsule payload for skip/feed) parsed and accepted.
    Ok,
    // More wire bytes are required before the varint header or payload ends.
    // Callers should keep buffering without discarding rx_buf.
    Incomplete,
    // Declared payload_len exceeded max_capsule_len (or rx_buf + incoming
    // exceeded DEFAULT_MAX_HTTP_CAPSULE_LEN + 16). masque_stream_feed_capsule
    // clears rx_buf on this status.
    TooLarge,
    // Invalid varint, invalid idx bounds, non-Established tunnel state, or
    // receive_capsule rejected the completed capsule. masque_stream_feed_capsule
    // leaves rx_buf unchanged if the tunnel is not Established, clears rx_buf on
    // header errors, and compacts only the rejected capsule after receive_capsule.
    Malformed,
}

struct HttpCapsuleHeader {
    capsule_type: u64 = 0,
    payload_len:  u64 = 0,
    header_len:   u64 = 0,
}

struct HttpCapsule {
    capsule_type: u64         = 0,
    payload:      const u8[:] = [],
    header_len:   u64         = 0,
}

// ---- Capsule Codec (RFC 9297 Section 3.1) -------------------------------

inline fn varint_wire_len(first_byte: u8) -> u64 {
    return (1 as u64) << (first_byte >> 6);
}

// Parses only the RFC 9297 §3.2 capsule header (Type || Length) without
// buffering the payload. Enforces max_capsule_len and returns
// CapsuleParseStatus. Unlike parse_http_capsule (which returns bool and checks
// neither max_capsule_len nor Incomplete vs Malformed), use this for streaming.
//
// Example:
//   src = "\x00\x05hello", max_capsule_len = 65536
//   returns: HttpCapsuleHeader { capsule_type: 0, payload_len: 5, header_len: 2 }, CapsuleParseStatus.Ok
fn parse_http_capsule_header(
    src:             const u8[:],
    max_capsule_len: u64 = DEFAULT_MAX_HTTP_CAPSULE_LEN,
) -> HttpCapsuleHeader, CapsuleParseStatus {
    var hdr = HttpCapsuleHeader { .. };
    guard src.len > 0 else { return hdr, CapsuleParseStatus.Incomplete; }

    let t_need = varint_wire_len(src[0]);
    guard (src.len as u64) >= t_need else { return hdr, CapsuleParseStatus.Incomplete; }
    let ctype, off1, ok1 = rfc::decode_varint(src, 0);
    guard ok1 else { return hdr, CapsuleParseStatus.Malformed; }

    let o1 = off1 as i64;
    guard o1 >= 0 && o1 < src.len else { return hdr, CapsuleParseStatus.Incomplete; }
    let l_need = varint_wire_len(src[o1]);
    guard goose_core::add_sat_u64(off1, l_need) <= (src.len as u64) else {
        return hdr, CapsuleParseStatus.Incomplete;
    }
    let clen, off2, ok2 = rfc::decode_varint(src, off1);
    guard ok2 else { return hdr, CapsuleParseStatus.Malformed; }
    guard clen <= max_capsule_len else { return hdr, CapsuleParseStatus.TooLarge; }

    hdr.capsule_type = ctype;
    hdr.payload_len = clen;
    hdr.header_len = off2;
    return hdr, CapsuleParseStatus.Ok;
}

// Advances `idx` past an entire capsule (typically unknown capsule type) without buffering its payload
// (RFC 9297 §3.2). Restores `idx` on incomplete, oversized, or malformed input.
//
// Example:
//   src = "\x10\x03abcrest", idx = 0, max_capsule_len = 65536
//   returns: HttpCapsuleHeader { capsule_type: 0x10, payload_len: 3, header_len: 2 }, Ok, idx = 5
fn skip_http_capsule(
    src:             const u8[:],
    idx:             i64&,
    max_capsule_len: u64 = DEFAULT_MAX_HTTP_CAPSULE_LEN,
) -> HttpCapsuleHeader, CapsuleParseStatus {
    let start = idx;
    guard start >= 0 && start <= src.len else { return HttpCapsuleHeader { .. }, CapsuleParseStatus.Malformed; }
    let hdr, st = parse_http_capsule_header(src[start..], max_capsule_len);
    guard st == CapsuleParseStatus.Ok else { return hdr, st; }
    let total = goose_core::add_sat_u64(hdr.header_len, hdr.payload_len);
    guard total >= hdr.header_len && total <= ((src.len - start) as u64) else {
        return hdr, CapsuleParseStatus.Incomplete;
    }
    idx = goose_core::add_sat_i64(start, total as i64);
    return hdr, CapsuleParseStatus.Ok;
}

// Parses an HTTP Capsule header and value from wire stream (RFC 9297 §3.1).
// Capsule format: Type (VarInt) || Length (VarInt) || Value (bytes)
// Returns bool without distinguishing Incomplete/TooLarge/Malformed and does
// not apply DEFAULT_MAX_HTTP_CAPSULE_LEN; use parse_http_capsule_header for
// bounded streaming.
//
// Example:
//   src = "\x00\x05hello"
//   returns: capsule_type = 0, payload = "hello", ok = true
fn parse_http_capsule(src: const u8[:]) -> HttpCapsule, bool {
    var c = HttpCapsule { payload: src[..0], .. };
    guard src.len > 0 else { return c, false; }

    let ctype, off1, ok1 = rfc::decode_varint(src, 0);
    guard ok1 else { return c, false; }

    let clen, off2, ok2 = rfc::decode_varint(src, off1);
    guard ok2 else { return c, false; }

    let total_len = goose_core::add_sat_u64(off2, clen);
    guard clen <= (src.len as u64) && total_len <= (src.len as u64) else { return c, false; }

    let start_idx = off2 as i64;
    let end_idx = total_len as i64;
    guard start_idx >= 0 && start_idx <= end_idx && end_idx <= src.len else { return c, false; }
    c.capsule_type = ctype;
    c.payload = src[start_idx..end_idx];
    c.header_len = off2;
    return c, true;
}

// Encodes an HTTP Capsule into buffer: Type (VarInt) || Length (VarInt) || Value
fn encode_http_capsule<B>(out: B&, capsule_type: u64, payload: const u8[:]) -> bool {
    var hdr: u8[..16] = [];
    guard rfc::encode_varint(capsule_type, hdr) else { return false; }
    guard rfc::encode_varint(payload.len as u64, hdr) else { return false; }
    let needed = goose_core::add_sat_i64(goose_core::add_sat_i64(out.len, hdr.len), payload.len);
    guard needed <= out.cap else { return false; }
    out.append(hdr[..]);
    out.append(payload);
    return true;
}

// Checks if Capsule-Protocol header value matches boolean `?1` (RFC 9297 Section 3.4 / RFC 8941)
fn is_capsule_protocol_negotiated(header_val: const u8[:]) -> bool {
    let trimmed = header_val.trim_lws();
    if trimmed == "?1" {
        return true;
    }
    return trimmed.starts_with("?1;") && !trimmed.contains_byte(',');
}

// Checks if Capsule-Protocol header is negotiated in a HeaderMap
fn has_capsule_protocol(headers: const http::HeaderMap&) -> bool {
    let val = headers.get_header("capsule-protocol");
    return is_capsule_protocol_negotiated(val);
}

// ---- HTTP Datagrams (RFC 9297 Section 2) --------------------------------

// Encodes an HTTP Datagram payload for QUIC DATAGRAM frame (RFC 9297 Section 2.1):
// Format: Quarter Stream ID (VarInt) || Context ID (VarInt) || HTTP Datagram Payload
fn encode_http_datagram<B>(out: B&, quarter_stream_id: u64, context_id: u64, payload: const u8[:]) -> bool {
    var hdr: u8[..16] = [];
    guard quarter_stream_id <= 0x0FFFFFFFFFFFFFFF &&
          rfc::encode_varint(quarter_stream_id, hdr) else { return false; }
    guard rfc::encode_varint(context_id, hdr) else { return false; }
    let needed = goose_core::add_sat_i64(goose_core::add_sat_i64(out.len, hdr.len), payload.len);
    guard needed <= out.cap else { return false; }
    out.append(hdr[..]);
    out.append(payload);
    return true;
}

// Decodes an HTTP Datagram payload from QUIC DATAGRAM frame (RFC 9297 §2.1).
// Returns (Quarter Stream ID, Context ID, Payload, Ok)
//
// Example:
//   wire = "\x00\x00data"
//   returns: quarter_stream_id = 0, context_id = 0, payload = "data", ok = true
fn decode_http_datagram(wire: const u8[:]) -> u64, u64, const u8[:], bool {
    guard wire.len > 0 else { return 0, 0, wire[..0], false; }
    let q_id, off1, ok1 = rfc::decode_varint(wire, 0);
    guard ok1 && q_id <= 0x0FFFFFFFFFFFFFFF else { return 0, 0, wire[..0], false; }
    let ctx_id, off2, ok2 = rfc::decode_varint(wire, off1);
    guard ok2 else { return 0, 0, wire[..0], false; }
    let start_idx = off2 as i64;
    guard start_idx >= 0 && start_idx <= wire.len else { return 0, 0, wire[..0], false; }
    let payload = wire[start_idx..];
    return q_id, ctx_id, payload, true;
}

// ---- MASQUE CONNECT-UDP (RFC 9298) --------------------------------------

inline fn append_connect_udp_encoded_ipv6<B>(out: B&, ipv6_raw: const u8[:]) -> bool {
    for b in ipv6_raw {
        let ok_b = if b == ':' { out.try_append("%3A") } else { out.try_push(b) };
        guard ok_b else { return false; }
    }
    return true;
}

inline fn append_validated_connect_udp_host<B>(out: B&, target_host: const u8[:]) -> bool {
    guard target_host.len > 0 else { return false; }
    if target_host.contains_byte(':') {
        guard !target_host.contains_byte('%') else { return false; }
        let _, ok_v6 = url::parse_ipv6_addr(target_host);
        guard ok_v6 else { return false; }
        return append_connect_udp_encoded_ipv6(out, target_host);
    }
    if target_host.contains_byte('%') {
        var decoded: u8[..256] = [];
        guard net_internal::decode_connect_udp_target_host(target_host, decoded) &&
              decoded[..].contains_byte(':') else {
            return false;
        }
        return append_connect_udp_encoded_ipv6(out, decoded[..]);
    }
    for b in target_host {
        guard goose_core::is_uri_unreserved(b) else { return false; }
    }
    return out.try_append(target_host);
}

// Formats a MASQUE URI template path for target host and port (RFC 9298 Section 2).
// Rejects invalid hosts, port 0, or capacity overflow, rolling back `out` on failure.
//
// Example:
//   target_host = "1.1.1.1", target_port = 53
//   returns: true, out = "/.well-known/masque/udp/1.1.1.1/53/"
fn format_connect_udp_path<B>(out: B&, target_host: const u8[:], target_port: u16) -> bool {
    guard target_port > 0 else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append("/.well-known/masque/udp/") &&
          append_validated_connect_udp_host(out, target_host) &&
          out.try_push('/') else {
        return false;
    }
    var port_buf: u8[..16] = [];
    (target_port as u64).format_u64_dec(port_buf);
    guard out.try_append(port_buf[..]) && out.try_push('/') else { return false; }
    committed = true;
    return true;
}

// Parses a MASQUE CONNECT-UDP URI template path into (host, port, ok) (RFC 9298 Section 3).
//
// Example:
//   path = "/.well-known/masque/udp/1.1.1.1/53/"
//   returns: host = "1.1.1.1", port = 53, ok = true
fn parse_connect_udp_path(path: const u8[:]) -> u8[..256], u16, bool {
    var out_host: u8[..256] = [];
    var out_port: u16       = 0;
    let prefix = "/.well-known/masque/udp/";
    guard path.len >= prefix.len && path.starts_with(prefix) else { return out_host, 0, false; }

    let rem = path[prefix.len..];
    let host_part, rem_after_host, host_ok = rem.split_once_byte('/');
    guard host_ok && host_part.len > 0 else { return out_host, 0, false; }
    guard net_internal::decode_connect_udp_target_host(host_part, out_host) else { return out_host, 0, false; }

    var port_part = rem_after_host;
    if port_part.len > 0 && port_part[port_part.len - 1] == '/' {
        port_part = port_part[..port_part.len - 1];
    }
    guard port_part.len > 0 && port_part.index_of_byte('/') < 0 else { return out_host, 0, false; }

    let p_val, parse_ok = port_part.parse_u32_dec();
    // RFC 9298 Section 3: Tunneling UDP over HTTP - target_port MUST be between 1 and 65535
    guard parse_ok && p_val >= 1 && p_val <= 65535 else { return out_host, 0, false; }
    out_port = p_val as u16;
    return out_host, out_port, true;
}

const MAX_CONNECT_UDP_PAYLOAD_LEN: i64 = 65527; // RFC 9298 §5

// Encodes a UDP payload into a DATAGRAM capsule (RFC 9297 / RFC 9298 Section 5):
// Format: Context ID (VarInt = 0) || UDP Payload
fn encode_connect_udp_datagram_capsule<B>(out: B&, context_id: u64, udp_packet: const u8[:]) -> bool {
    guard context_id != 0 || udp_packet.len <= MAX_CONNECT_UDP_PAYLOAD_LEN else { return false; }
    var ctx_buf: u8[..16] = [];
    guard rfc::encode_varint(context_id, ctx_buf) else { return false; }
    let pay_len = goose_core::add_sat_u64(ctx_buf.len as u64, udp_packet.len as u64);
    var hdr: u8[..16] = [];
    guard rfc::encode_varint(rfc::CAPSULE_DATAGRAM, hdr) && rfc::encode_varint(pay_len, hdr) else {
        return false;
    }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append(hdr[..]) && out.try_append(ctx_buf[..]) && out.try_append(udp_packet) else {
        return false;
    }
    committed = true;
    return true;
}

// Parses a DATAGRAM capsule payload into (context_id, udp_packet, ok) (RFC 9298 §5).
//
// Example:
//   capsule_payload = "\x00dns-wire-bytes"
//   returns: context_id = 0, packet = "dns-wire-bytes", ok = true
fn parse_connect_udp_datagram(capsule_payload: const u8[:]) -> u64, const u8[:], bool {
    guard capsule_payload.len > 0 else { return 0, capsule_payload[..0], false; }
    let context_id, off, ok = rfc::decode_varint(capsule_payload, 0);
    guard ok else { return 0, capsule_payload[..0], false; }
    let start_idx = off as i64;
    guard start_idx >= 0 && start_idx <= capsule_payload.len else { return 0, capsule_payload[..0], false; }
    let packet = capsule_payload[start_idx..];
    // RFC 9298 §5: Context ID 0 UDP Proxying Payload longer than 65527 bytes MUST abort stream
    guard context_id != 0 || packet.len <= MAX_CONNECT_UDP_PAYLOAD_LEN else {
        return 0, capsule_payload[..0], false;
    }
    return context_id, packet, true;
}

// ---- MASQUE CONNECT-IP (RFC 9484) ---------------------------------------

struct IpAddressRequest {
    request_id:   u64      = 0,
    ip_version:   u8       = 4,
    prefix_len:   u8       = 32,
    requested_ip: u8[..16] = [],
}

struct IpAddressAssign {
    request_id:  u64      = 0,
    ip_version:  u8       = 4,
    prefix_len:  u8       = 32,
    assigned_ip: u8[..16] = [],
}

struct RouteAdvertisement {
    ip_version:  u8       = 4,
    start_ip:    u8[..16] = [],
    end_ip:      u8[..16] = [],
    ip_protocol: u8       = 0,
}

// Encodes an ADDRESS_REQUEST Capsule (RFC 9484 Section 4.7.2):
// Format: Request ID (VarInt) || IP Version (u8) || IP bytes (4 or 16) || Prefix Len (u8)
fn encode_address_request_capsule<B>(out: B&, req: const IpAddressRequest&) -> bool {
    guard req.request_id != 0 else { return false; }
    var body: u8[..128] = [];
    guard rfc::encode_varint(req.request_id, body) else { return false; }
    body.push(req.ip_version);
    if req.ip_version == 4 {
        guard req.prefix_len <= 32 else { return false; }
        if req.requested_ip.len == 4 {
            guard net_internal::has_zero_host_bits(req.requested_ip[..], req.prefix_len) else { return false; }
            body.append(req.requested_ip[..]);
        } else if req.requested_ip.len == 0 {
            let zeros: u8[4] = [0, 0, 0, 0];
            body.append(zeros[..]);
        } else {
            return false;
        }
    } else if req.ip_version == 6 {
        guard req.prefix_len <= 128 else { return false; }
        if req.requested_ip.len == 16 {
            guard net_internal::has_zero_host_bits(req.requested_ip[..], req.prefix_len) else { return false; }
            body.append(req.requested_ip[..]);
        } else if req.requested_ip.len == 0 {
            let zeros: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            body.append(zeros[..]);
        } else {
            return false;
        }
    } else {
        return false;
    }
    body.push(req.prefix_len);
    return encode_http_capsule(out, rfc::CAPSULE_ADDRESS_REQUEST, body[..]);
}

// Decodes all entries in a multi-entry ADDRESS_REQUEST Capsule payload into `out` (RFC 9484 §4.7.2).
//
// Example:
//   payload = "\x01\x04\x0a\x00\x00\x01\x20", out = []
//   returns: true, out.len = 1
fn decode_address_request_entries(payload: const u8[:], out: IpAddressRequest[..8]&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    out.clear();
    guard payload.len > 0 else { return false; }
    let plen = payload.len;
    var cur: i64 = 0;
    while cur < plen {
        var entry = IpAddressRequest { .. };
        guard net_internal::decode_address_request_entry(payload, cur, entry) && out.try_push(entry) else {
            return false;
        }
    }
    committed = cur == plen && out.len > 0;
    return committed;
}

// Decodes an ADDRESS_REQUEST Capsule payload (RFC 9484 §4.7.2).
//
// Example:
//   payload = "\x01\x04\x0a\x00\x00\x01\x20"
//   returns: req.request_id = 1, req.ip_version = 4, req.requested_ip = [10, 0, 0, 1], req.prefix_len = 32, ok = true
fn decode_address_request_capsule(payload: const u8[:]) -> IpAddressRequest, bool {
    var entries: IpAddressRequest[..8] = [];
    guard decode_address_request_entries(payload, entries) else {
        return IpAddressRequest { .. }, false;
    }
    guard 0 < entries.len else {
        return IpAddressRequest { .. }, false;
    }
    return entries[0], true;
}

inline fn append_address_assign_wire(out: u8[..256]&, assign: const IpAddressAssign&) -> bool {
    guard rfc::encode_varint(assign.request_id, out) && out.try_push(assign.ip_version) else {
        return false;
    }
    if assign.ip_version == 4 {
        guard assign.prefix_len <= 32 && assign.assigned_ip.len == 4 else { return false; }
        guard net_internal::has_zero_host_bits(assign.assigned_ip[..], assign.prefix_len) else { return false; }
    } else if assign.ip_version == 6 {
        guard assign.prefix_len <= 128 && assign.assigned_ip.len == 16 else { return false; }
        guard net_internal::has_zero_host_bits(assign.assigned_ip[..], assign.prefix_len) else { return false; }
    } else {
        return false;
    }
    return out.try_append(assign.assigned_ip[..]) && out.try_push(assign.prefix_len);
}

// Encodes an ADDRESS_ASSIGN Capsule (RFC 9484 Section 4.7.1):
// Format: Request ID (VarInt) || IP Version (u8) || Assigned IP (4 or 16 bytes) || Prefix Len (u8)
fn encode_address_assign_capsule<B>(out: B&, assign: const IpAddressAssign&) -> bool {
    var body: u8[..256] = [];
    guard append_address_assign_wire(body, assign) else { return false; }
    return encode_http_capsule(out, rfc::CAPSULE_ADDRESS_ASSIGN, body[..]);
}

// Encodes a multi-entry ADDRESS_ASSIGN Capsule containing all `assigns` (RFC 9484 Section 4.7.1).
fn encode_address_assign_entries<B>(out: B&, assigns: const IpAddressAssign[:]) -> bool {
    var body: u8[..256] = [];
    for &a in assigns {
        guard append_address_assign_wire(body, a) else { return false; }
    }
    return encode_http_capsule(out, rfc::CAPSULE_ADDRESS_ASSIGN, body[..]);
}

// Decodes all entries of an ADDRESS_ASSIGN Capsule payload into `out` (RFC 9484 §4.7.1).
//
// Example:
//   payload = "\x01\x04\x0a\x00\x00\x01\x20", out = []
//   returns: true, out.len = 1
fn decode_address_assign_entries(payload: const u8[:], out: IpAddressAssign[..8]&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    out.clear();
    if payload.len == 0 {
        committed = true;
        return true;
    }
    let plen = payload.len;
    var cur: i64 = 0;
    while cur < plen {
        var entry = IpAddressAssign { .. };
        guard net_internal::decode_address_assign_entry(payload, cur, entry) && out.try_push(entry) else {
            return false;
        }
    }
    committed = cur == plen && out.len > 0;
    return committed;
}

// RFC 9484 Section 4.7.1: ADDRESS_ASSIGN Capsule - empty capsule withdraws all assigned addresses
//
// Example:
//   payload = "\x01\x04\x0a\x00\x00\x01\x20"
//   returns: assign.request_id = 1, assign.ip_version = 4,
//            assign.assigned_ip = [10, 0, 0, 1], assign.prefix_len = 32, ok = true
fn decode_address_assign_capsule(payload: const u8[:]) -> IpAddressAssign, bool {
    if payload.len == 0 {
        return IpAddressAssign { prefix_len: 0, .. }, true;
    }
    var entries: IpAddressAssign[..8] = [];
    guard decode_address_assign_entries(payload, entries) else {
        return IpAddressAssign { .. }, false;
    }
    guard 0 < entries.len else {
        return IpAddressAssign { .. }, false;
    }
    return entries[0], true;
}

inline fn append_route_advertisement_wire(out: u8[..512]&, route: const RouteAdvertisement&) -> bool {
    guard net_internal::is_valid_ip_range(route.start_ip[..], route.end_ip[..]) else { return false; }
    guard out.try_push(route.ip_version) else { return false; }
    if route.ip_version == 4 {
        guard route.start_ip.len == 4 && route.end_ip.len == 4 else { return false; }
    } else if route.ip_version == 6 {
        guard route.start_ip.len == 16 && route.end_ip.len == 16 else { return false; }
    } else {
        return false;
    }
    return out.try_append(route.start_ip[..])
        && out.try_append(route.end_ip[..])
        && out.try_push(route.ip_protocol);
}

// Encodes a ROUTE_ADVERTISEMENT Capsule (RFC 9484 Section 4.7.3):
// Format: IP Version (u8) || Start IP (4 or 16) || End IP (4 or 16) || IP Protocol (u8)
fn encode_route_advertisement_capsule<B>(out: B&, route: const RouteAdvertisement&) -> bool {
    var body: u8[..512] = [];
    guard append_route_advertisement_wire(body, route) else { return false; }
    return encode_http_capsule(out, rfc::CAPSULE_ROUTE_ADVERTISEMENT, body[..]);
}

// RFC 9484 Section 4.7.3: ROUTE_ADVERTISEMENT Capsule - enforces ascending (ip_version,
// ip_protocol, disjoint start_ip/end_ip) order across consecutive entries to prevent overlaps.
// Defense(masque-route-order): Rejects out-of-order, adjacent-equal, or overlapping ranges in
// both encode and decode; removing accepts malformed multi-entry capsules per RFC 9484 Section 4.7.3.
fn is_valid_route_order(prev: const RouteAdvertisement&, next: const RouteAdvertisement&) -> bool {
    if prev.ip_version != next.ip_version {
        return prev.ip_version < next.ip_version;
    }
    if prev.ip_protocol != next.ip_protocol {
        return prev.ip_protocol < next.ip_protocol;
    }
    guard prev.end_ip.len > 0 && prev.end_ip.len == next.start_ip.len else { return false; }
    for i in prev.end_ip.len {
        if prev.end_ip[i] < next.start_ip[i] { return true; }
        if prev.end_ip[i] > next.start_ip[i] { return false; }
    }
    return false;
}

// Encodes a multi-entry ROUTE_ADVERTISEMENT Capsule containing all `routes` (RFC 9484 Section 4.7.3).
fn encode_route_advertisement_entries<B>(out: B&, routes: const RouteAdvertisement[:]) -> bool {
    var body: u8[..512] = [];
    for &r, i in routes {
        if i > 0 {
            guard is_valid_route_order(routes[i - 1], r) else { return false; }
        }
        guard append_route_advertisement_wire(body, r) else { return false; }
    }
    return encode_http_capsule(out, rfc::CAPSULE_ROUTE_ADVERTISEMENT, body[..]);
}

// Decodes all entries of a ROUTE_ADVERTISEMENT Capsule payload into `out` (RFC 9484 §4.7.3).
//
// Example:
//   payload = "\x04\x0a\x00\x00\x00\x0a\x00\x00\xff\x00", out = []
//   returns: true, out.len = 1
fn decode_route_advertisement_entries(payload: const u8[:], out: RouteAdvertisement[..16]&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    out.clear();
    if payload.len == 0 {
        committed = true;
        return true;
    }
    let plen = payload.len;
    var cur: i64 = 0;
    while cur < plen {
        var entry = RouteAdvertisement { .. };
        guard net_internal::decode_route_entry(payload, cur, entry) else {
            return false;
        }
        if out.len > 0 {
            guard is_valid_route_order(out[out.len - 1], entry) else { return false; }
        }
        guard out.try_push(entry) else { return false; }
    }
    committed = cur == plen && out.len > 0;
    return committed;
}

// RFC 9484 Section 4.7.3: ROUTE_ADVERTISEMENT Capsule - empty capsule withdraws all advertised routes
//
// Example:
//   payload = "\x04\x0a\x00\x00\x00\x0a\x00\x00\xff\x00"
//   returns: route.ip_version = 4, start_ip = 10.0.0.0, end_ip = 10.0.0.255, ip_protocol = 0, ok = true
fn decode_route_advertisement_capsule(payload: const u8[:]) -> RouteAdvertisement, bool {
    if payload.len == 0 {
        return RouteAdvertisement { .. }, true;
    }
    var entries: RouteAdvertisement[..16] = [];
    guard decode_route_advertisement_entries(payload, entries) else {
        return RouteAdvertisement { .. }, false;
    }
    guard 0 < entries.len else {
        return RouteAdvertisement { .. }, false;
    }
    return entries[0], true;
}

// ---- MASQUE Tunnel Session Manager ---------------------------------------

// Lifecycle state of a MasqueTunnelSession (RFC 9298 CONNECT-UDP / RFC 9484
// CONNECT-IP). Default value is Idle. Note: net/masque.goose only sets Idle
// (client constructors), Established (server constructors), and Failed (config
// overflow or rejected server request); Connecting and Closed are defined for
// caller-managed handshake and teardown transitions.
enum MasqueTunnelState {
    // Newly created client session before Extended CONNECT completes.
    // send_packet, receive_capsule, and receive_quic_datagram reject this state.
    Idle,
    // Defined for callers tracking an in-flight Extended CONNECT handshake;
    // not assigned by helpers in net/masque.goose.
    Connecting,
    // Active tunnel permitted to send and receive datagrams and capsules.
    Established,
    // Defined for callers tracking tunnel teardown; not assigned by helpers
    // in net/masque.goose.
    Closed,
    // Terminal error state set on proxy_url/target_host overflow or invalid
    // server CONNECT headers. build_masque_connect_request rejects this state.
    Failed,
}

// Selects which MASQUE Extended CONNECT protocol a MasqueTunnelSession uses.
// Default on MasqueTunnelConfig is ConnectUdp.
enum MasqueProtocolMode {
    // RFC 9298 CONNECT-UDP (`:protocol = connect-udp`, default path
    // `/.well-known/masque/udp/<host>/<port>/`). Rejects IP/route capsules.
    ConnectUdp,
    // RFC 9484 CONNECT-IP (`:protocol = connect-ip`, default path
    // `/.well-known/masque/ip/`). Accepts ADDRESS_ASSIGN and
    // ROUTE_ADVERTISEMENT capsules (final and draft type codes).
    ConnectIp,
}

struct MasqueTunnelConfig {
    proxy_url:          u8[..256]          = [],
    uri_template:       u8[..256]          = [],
    mode:               MasqueProtocolMode = MasqueProtocolMode.ConnectUdp,
    target_host:        u8[..256]          = [],
    target_port:        u16                = 53,
    context_id:         u64                = 0,
    use_quic_datagrams: bool               = true,
    valid:              bool               = true,
}

struct MasqueTunnelSession {
    config:               MasqueTunnelConfig       = MasqueTunnelConfig { .. },
    stream_id:            u64                      = 0,
    quarter_stream_id:    u64                      = 0,
    state:                MasqueTunnelState        = MasqueTunnelState.Idle,
    assigned_ip:          u8[..16]                 = [],
    assigned_prefix_len:  u8                       = 32,
    assigned_ipv4:        u8[..4]                  = [],
    assigned_ipv4_prefix: u8                       = 0,
    assigned_ipv6:        u8[..16]                 = [],
    assigned_ipv6_prefix: u8                       = 0,
    routes:               RouteAdvertisement[..16] = [],
    packets_sent:         u64                      = 0,
    packets_received:     u64                      = 0,
    bytes_sent:           u64                      = 0,
    bytes_received:       u64                      = 0,
}

// Defense(masque-config-bounds): Uses try_append and marks config.valid=false and state=Failed on
// proxy_url or target_host overflow; removing panics on >256B MASQUE URLs or hosts.
fn new_connect_udp_tunnel(
    proxy_url:     const u8[:],
    target_host:   const u8[:],
    target_port:   u16,
    stream_id:     u64  = 0,
    use_datagrams: bool = true,
) -> MasqueTunnelSession {
    var s = MasqueTunnelSession {
        stream_id:         stream_id,
        quarter_stream_id: stream_id >> 2,
        state:             MasqueTunnelState.Idle,
        ..
    };
    s.config.mode = MasqueProtocolMode.ConnectUdp;
    s.config.target_port = target_port;
    s.config.use_quic_datagrams = use_datagrams;
    if !s.config.proxy_url.try_append(proxy_url) || !s.config.target_host.try_append(target_host) {
        s.config.proxy_url.clear();
        s.config.target_host.clear();
        s.config.valid = false;
        s.state = MasqueTunnelState.Failed;
    }
    return s;
}

fn new_connect_ip_tunnel(
    proxy_url:     const u8[:],
    stream_id:     u64  = 0,
    use_datagrams: bool = true,
) -> MasqueTunnelSession {
    var s = MasqueTunnelSession {
        stream_id:         stream_id,
        quarter_stream_id: stream_id >> 2,
        state:             MasqueTunnelState.Idle,
        ..
    };
    s.config.mode = MasqueProtocolMode.ConnectIp;
    s.config.use_quic_datagrams = use_datagrams;
    if !s.config.proxy_url.try_append(proxy_url) {
        s.config.proxy_url.clear();
        s.config.valid = false;
        s.state = MasqueTunnelState.Failed;
    }
    return s;
}

inline fn format_masque_proxy_authority(
    proxy_url:  const u8[:],
    scheme_buf: u8[..16]&,
    auth_buf:   u8[..264]&,
) -> bool {
    let view, _ = url::parse_view(proxy_url);
    let scheme_ok = view.scheme.eq_ascii_fold("https") || view.scheme.eq_ascii_fold("http");
    guard view.valid && scheme_ok && view.host.len > 0 else { return false; }
    guard scheme_buf.try_append(view.scheme) && auth_buf.try_append(view.host) else { return false; }
    if view.port > 0 {
        var port_buf: u8[..16] = [];
        view.port.format_i64_dec(port_buf);
        guard auth_buf.try_push(':') && auth_buf.try_append(port_buf[..]) else { return false; }
    }
    return true;
}

// Expands a MASQUE URI template replacing `{target_host}` and `{target_port}` into `out_path`.
// Rolls back `out_path` on invalid template/host/port or capacity overflow.
fn expand_masque_uri_template<B>(
    tmpl:        const u8[:],
    target_host: const u8[:],
    target_port: u16,
    out_path:    B&,
) -> bool {
    guard tmpl.len > 0 && tmpl[0] == '/' else { return false; }
    let saved_len = out_path.len;
    var committed = false;
    defer if !committed { out_path.resize(saved_len); };
    var rem = tmpl;
    var port_buf: u8[..16] = [];
    (target_port as u64).format_u64_dec(port_buf);
    while rem.len > 0 {
        let idx = rem.index_of_byte('{');
        if idx < 0 {
            guard out_path.try_append(rem) else { return false; }
            break;
        }
        guard idx <= rem.len else { return false; }
        if idx > 0 {
            guard out_path.try_append(rem[..idx]) else { return false; }
        }
        let after = rem[idx..];
        if after.len >= 13 && after.starts_with("{target_host}") {
            guard target_host.len > 0 && append_validated_connect_udp_host(out_path, target_host) else {
                return false;
            }
            rem = after[13..];
        } else if after.len >= 13 && after.starts_with("{target_port}") {
            guard target_port > 0 && out_path.try_append(port_buf[..]) else { return false; }
            rem = after[13..];
        } else {
            return false;
        }
    }
    committed = out_path.len > saved_len;
    return committed;
}

// Builds the HTTP Extended CONNECT request headers and path for MASQUE handshake (RFC 9298 & RFC 9484).
// Clears outputs and returns false on invalid tunnel config, unparseable proxy_url, or buffer overflow.
fn build_masque_connect_request<B>(
    tunnel:      const MasqueTunnelSession&,
    out_headers: http::HeaderMap&,
    out_path:    B&,
) -> bool {
    var committed = false;
    defer if !committed {
        out_headers.clear();
        out_path.clear();
    };
    out_headers.clear();
    out_path.clear();
    guard tunnel.config.valid && tunnel.state != MasqueTunnelState.Failed else { return false; }

    if tunnel.config.uri_template.len > 0 {
        guard expand_masque_uri_template(
            tunnel.config.uri_template[..], tunnel.config.target_host[..], tunnel.config.target_port, out_path,
        ) else {
            return false;
        }
    } else if tunnel.config.mode == MasqueProtocolMode.ConnectUdp {
        guard format_connect_udp_path(out_path, tunnel.config.target_host[..], tunnel.config.target_port) else {
            return false;
        }
    } else {
        guard out_path.try_append("/.well-known/masque/ip/") else { return false; }
    }

    var scheme_buf: u8[..16]  = [];
    var auth_buf:   u8[..264] = [];
    guard format_masque_proxy_authority(tunnel.config.proxy_url[..], scheme_buf, auth_buf) else { return false; }

    let proto_val = if tunnel.config.mode == MasqueProtocolMode.ConnectUdp {
        rfc::MASQUE_PROTOCOL_CONNECT_UDP
    } else {
        rfc::MASQUE_PROTOCOL_CONNECT_IP
    };
    guard http::append_header(out_headers, ":method", "CONNECT") &&
          http::append_header(out_headers, ":protocol", proto_val) &&
          http::append_header(out_headers, ":scheme", scheme_buf[..]) &&
          http::append_header(out_headers, ":authority", auth_buf[..]) &&
          http::append_header(out_headers, ":path", out_path[..]) &&
          http::append_header(out_headers, "capsule-protocol", rfc::MASQUE_CAPSULE_VALUE) else {
        return false;
    }
    committed = true;
    return true;
}

// Sends a packet through the tunnel: either as a QUIC DATAGRAM frame or as an in-stream DATAGRAM capsule.
fn send_packet<B>(tunnel: MasqueTunnelSession&, packet: const u8[:], out_wire: B&) -> bool {
    guard tunnel.state == MasqueTunnelState.Established else { return false; }

    let ctx_id = tunnel.config.context_id;
    var ok = false;
    if tunnel.config.use_quic_datagrams {
        var dgram_body: u8[..16384] = [];
        guard encode_http_datagram(dgram_body, tunnel.quarter_stream_id, ctx_id, packet) else { return false; }
        ok = quic::encode_datagram_frame(dgram_body[..], out_wire, true);
    } else {
        ok = encode_connect_udp_datagram_capsule(out_wire, ctx_id, packet);
    }

    if ok {
        tunnel.packets_sent = goose_core::add_sat_u64(tunnel.packets_sent, 1);
        tunnel.bytes_sent = goose_core::add_sat_u64(tunnel.bytes_sent, packet.len as u64);
    }
    return ok;
}

// Ingests an incoming in-stream Capsule from the tunnel wire stream.
fn receive_capsule<B>(tunnel: MasqueTunnelSession&, capsule_wire: const u8[:], out_packet: B&) -> bool {
    guard tunnel.state == MasqueTunnelState.Established else { return false; }

    let c, ok_c = parse_http_capsule(capsule_wire);
    // RFC 9297 Section 3.2: The Capsule Protocol - capsule buffer must match exact Type+Length+Value size
    guard ok_c && goose_core::add_sat_i64(c.header_len as i64, c.payload.len) == capsule_wire.len else {
        return false;
    }

    if c.capsule_type == rfc::CAPSULE_DATAGRAM {
        let ctx_id, pkt, ok_pkt = parse_connect_udp_datagram(c.payload);
        guard ok_pkt && ctx_id == tunnel.config.context_id else { return false; }
        guard out_packet.try_set(pkt) else { return false; }
        tunnel.packets_received = goose_core::add_sat_u64(tunnel.packets_received, 1);
        tunnel.bytes_received = goose_core::add_sat_u64(tunnel.bytes_received, pkt.len as u64);
        return true;
    }

    if c.capsule_type == rfc::CAPSULE_ADDRESS_ASSIGN || c.capsule_type == rfc::CAPSULE_DRAFT_ADDRESS_ASSIGN {
        guard tunnel.config.mode == MasqueProtocolMode.ConnectIp else { return false; }
        guard net_internal::apply_assigned_ip(tunnel, c.payload) else { return false; }
        out_packet.clear();
        return true;
    }

    if c.capsule_type == rfc::CAPSULE_ROUTE_ADVERTISEMENT || c.capsule_type == rfc::CAPSULE_DRAFT_ROUTE_ADVERTISEMENT {
        guard tunnel.config.mode == MasqueProtocolMode.ConnectIp else { return false; }
        guard net_internal::apply_route_advertisements(tunnel, c.payload) else { return false; }
        out_packet.clear();
        return true;
    }

    // RFC 9297 §3.2: Endpoints which receive a capsule with an unknown capsule type MUST silently ignore that capsule.
    out_packet.clear();
    return true;
}

// Streams partial/coalesced capsule wire chunks through `rx_buf` and processes the next complete capsule.
fn masque_stream_feed_capsule(
    tunnel:     MasqueTunnelSession&,
    rx_buf:     u8[>..]&,
    incoming:   const u8[:],
    out_packet: u8[>..]&,
) -> CapsuleParseStatus {
    out_packet.clear();
    guard tunnel.state == MasqueTunnelState.Established else { return CapsuleParseStatus.Malformed; }
    if incoming.len > 0 {
        guard goose_core::add_sat_u64(rx_buf.len as u64, incoming.len as u64)
            <= goose_core::add_sat_u64(DEFAULT_MAX_HTTP_CAPSULE_LEN, 16) else {
            rx_buf.clear();
            return CapsuleParseStatus.TooLarge;
        }
        rx_buf.append(incoming);
    }
    let hdr, st = parse_http_capsule_header(rx_buf[..], DEFAULT_MAX_HTTP_CAPSULE_LEN);
    guard st == CapsuleParseStatus.Ok else {
        if st != CapsuleParseStatus.Incomplete { rx_buf.clear(); }
        return st;
    }
    let total = goose_core::add_sat_u64(hdr.header_len, hdr.payload_len) as i64;
    guard total >= 0 && total <= rx_buf.len else { return CapsuleParseStatus.Incomplete; }
    let ok_rx = receive_capsule(tunnel, rx_buf[..total], out_packet);
    rx_buf.compact_wire_buffer(total);
    return if ok_rx { CapsuleParseStatus.Ok } else { CapsuleParseStatus.Malformed };
}

// Ingests an incoming QUIC DATAGRAM frame from the tunnel.
fn receive_quic_datagram<B>(
    tunnel:                 MasqueTunnelSession&,
    datagram_frame_payload: const u8[:],
    out_packet:             B&,
) -> bool {
    guard tunnel.state == MasqueTunnelState.Established else { return false; }

    let q_id, ctx_id, pkt, ok = decode_http_datagram(datagram_frame_payload);
    guard ok && q_id == tunnel.quarter_stream_id &&
          ctx_id == tunnel.config.context_id && pkt.len <= MAX_CONNECT_UDP_PAYLOAD_LEN else { return false; }

    guard out_packet.try_set(pkt) else { return false; }
    tunnel.packets_received = goose_core::add_sat_u64(tunnel.packets_received, 1);
    tunnel.bytes_received = goose_core::add_sat_u64(tunnel.bytes_received, pkt.len as u64);
    return true;
}

// ---- Server-Side MASQUE Proxy Tunnel Helpers -----------------------------

// Validates an inbound MASQUE Extended CONNECT request header map and extracts UDP target host/port when applicable.
fn validate_masque_connect_request(
    headers:  const http::HeaderMap&,
    mode:     MasqueProtocolMode,
    out_host: u8[..256]&,
    out_port: u16&,
) -> bool {
    out_host.clear();
    out_port = 0;
    guard headers.get_header(":method") == "CONNECT" && has_capsule_protocol(headers) else { return false; }
    let expected_proto = if mode == MasqueProtocolMode.ConnectUdp {
        rfc::MASQUE_PROTOCOL_CONNECT_UDP
    } else {
        rfc::MASQUE_PROTOCOL_CONNECT_IP
    };
    guard headers.get_header(":protocol").eq_ascii_fold(expected_proto) else { return false; }
    let req_path = headers.get_header(":path");
    guard req_path.len > 0 else { return false; }
    if mode == MasqueProtocolMode.ConnectIp {
        return req_path.starts_with("/.well-known/masque/ip");
    }
    let h, p, ok = parse_connect_udp_path(req_path);
    guard ok && out_host.try_set(h[..]) else { return false; }
    out_port = p;
    return true;
}

// Accepts an incoming server-side MASQUE CONNECT-UDP request into an Established tunnel session.
fn new_server_connect_udp_tunnel(
    headers:       const http::HeaderMap&,
    stream_id:     u64,
    use_datagrams: bool = true,
) -> MasqueTunnelSession, bool {
    var host: u8[..256] = [];
    var port: u16       = 0;
    guard validate_masque_connect_request(headers, MasqueProtocolMode.ConnectUdp, host, port) else {
        return MasqueTunnelSession { state: MasqueTunnelState.Failed, .. }, false;
    }
    var s = MasqueTunnelSession {
        stream_id:         stream_id,
        quarter_stream_id: stream_id >> 2,
        state:             MasqueTunnelState.Established,
        config: MasqueTunnelConfig {
            mode:               MasqueProtocolMode.ConnectUdp,
            target_port:        port,
            use_quic_datagrams: use_datagrams,
            ..
        },
        ..
    };
    guard s.config.target_host.try_set(host[..]) else {
        return MasqueTunnelSession { state: MasqueTunnelState.Failed, .. }, false;
    }
    return s, true;
}

// Accepts an incoming server-side MASQUE CONNECT-IP request into an Established tunnel session.
fn new_server_connect_ip_tunnel(
    headers:       const http::HeaderMap&,
    stream_id:     u64,
    use_datagrams: bool = true,
) -> MasqueTunnelSession, bool {
    var unused_host: u8[..256] = [];
    var unused_port: u16       = 0;
    guard validate_masque_connect_request(headers, MasqueProtocolMode.ConnectIp, unused_host, unused_port) else {
        return MasqueTunnelSession { state: MasqueTunnelState.Failed, .. }, false;
    }
    return MasqueTunnelSession {
        stream_id:         stream_id,
        quarter_stream_id: stream_id >> 2,
        state:             MasqueTunnelState.Established,
        config: MasqueTunnelConfig {
            mode:               MasqueProtocolMode.ConnectIp,
            use_quic_datagrams: use_datagrams,
            ..
        },
        ..
    }, true;
}

// Populates an HTTP response `HeaderMap` for a MASQUE Extended CONNECT tunnel negotiation.
fn build_masque_connect_response(out_headers: http::HeaderMap&, status_code: i32 = 200) -> bool {
    guard status_code >= 200 && status_code <= 599 else { return false; }
    out_headers.clear();
    var committed = false;
    defer if !committed { out_headers.clear(); };
    var sc_buf: u8[..8] = [];
    (status_code as u32).format_u32_dec(sc_buf);
    guard http::append_header(out_headers, ":status", sc_buf[..])
        && http::append_header(out_headers, "capsule-protocol", rfc::MASQUE_CAPSULE_VALUE) else {
        return false;
    }
    committed = true;
    return true;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// DNS over TLS (DoT, RFC 7858) wire framing and generic <Io> stream exchange.
// Uses RFC 1035 Section 4.2.2 2-octet big-endian length prefixes over any <Io> stream
// (e.g. `tls::TlsIoStream<net::TcpIo>`) while keeping `dns` strictly in Layer 2.
// ============================================================================
// DNS over TLS Wire Framing & Stream Exchange (dns/dot.goose, RFC 7858)
// ----------------------------------------------------------------------------
//   [u16 BE len][DNS message] <-> encode_dot_frame / decode_dot_frame
//   dot_exchange_stream<Io>: build_dot_query -> send -> recv frame -> parse
//
// Usage:
//   var frame: u8[..514] = [];
//   let ok = dns::build_dot_query("example.com", rfc::DNS_QTYPE_A, 1, frame);
// ============================================================================
namespace wing_dns;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.dns;
import .wire;
import .internal;

namespace core = wing_core;
namespace dns_internal = wing_dns_internal;
namespace rfc = wing_rfc;

const DOT_STREAM_MAX_FRAME_BYTES: i64 = rfc::DOT_MAX_MESSAGE_OCTETS;

// Configurable DNS-over-TLS (DoT, RFC 7858) resolver endpoint.
struct DotResolver {
    host:       u8[..128] = "1.1.1.1",
    sni:        u8[..128] = "cloudflare-dns.com",
    port:       u16       = rfc::DOT_DEFAULT_PORT,
    timeout_ms: u32       = 5000,
}

// Frames a raw DNS wire message with a 2-octet big-endian length prefix (RFC 7858 Section 3.3).
// Leaves `out` unchanged on failure.
//
// Example:
//   dns_msg = [12..65535 bytes], out = []
//   returns: true, out = [len_hi, len_lo, dns_msg...]
fn encode_dot_frame<B>(dns_msg: const u8[:], out: B&) -> bool {
    guard dns_msg.len >= rfc::DNS_HEADER_LEN && dns_msg.len <= rfc::DOT_MAX_MESSAGE_OCTETS else {
        return false;
    }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    let msg_len = dns_msg.len as u16;
    var len_be: u8[2] = [((msg_len >> 8) & 0xFF) as u8, (msg_len & 0xFF) as u8];
    guard out.try_append(len_be[..]) && out.try_append(dns_msg) else {
        return false;
    }
    committed = true;
    return true;
}

// Decodes a 2-octet length-prefixed DoT frame from `wire` (RFC 7858 Section 3.3).
// Returns `(dns_payload, consumed_bytes, ok)` where `consumed_bytes = 2 + payload.len`.
//
// Example:
//   wire = "\x00\x0C<12B dns header>"
//   returns: dns_payload = wire[2..14], consumed = 14, ok = true
fn decode_dot_frame(wire: const u8[:]) -> const u8[:], i64, bool {
    guard wire.len >= rfc::DOT_FRAME_LEN_PREFIX_BYTES else { return "", 0, false; }
    let msg_len = goose_core::read_be_u16(wire, 0) as i64;
    let total = goose_core::add_sat_i64(rfc::DOT_FRAME_LEN_PREFIX_BYTES, msg_len);
    guard msg_len >= rfc::DNS_HEADER_LEN && total <= wire.len else {
        return "", 0, false;
    }
    return wire[rfc::DOT_FRAME_LEN_PREFIX_BYTES..total], total, true;
}

// Builds a complete RFC 7858 length-prefixed DNS query for `domain` and `qtype`.
// Leaves `out` unchanged on failure.
fn build_dot_query<B>(domain: const u8[:], qtype: u16, tx_id: u16, out: B&) -> bool {
    var raw_q: u8[..512] = [];
    guard build_query(domain, qtype, tx_id, raw_q) else { return false; }
    return encode_dot_frame(raw_q[..], out);
}

// Builds a complete RFC 7858 length-prefixed DNS query with an EDNS0 OPT record.
// Leaves `out` unchanged on failure.
fn build_dot_query_edns<B>(
    domain: const u8[:],
    qtype:  u16,
    tx_id:  u16,
    opt:    Edns0Options,
    out:    B&,
) -> bool {
    var raw_q: u8[..512] = [];
    guard build_query_edns(domain, qtype, tx_id, opt, raw_q) else { return false; }
    return encode_dot_frame(raw_q[..], out);
}

fn dot_write_all<Io>(io: Io&, data: const u8[:]) -> bool {
    var rem = data;
    while rem.len > 0 {
        let sent = core::stream_send(io, rem);
        guard sent > 0 && sent <= rem.len else { return false; }
        rem = rem[sent..];
    }
    return true;
}

fn dot_read_exact_until<Io>(
    io:         Io&,
    dst:        u8[:],
    timeout_ms: u32,
    deadline:   const core::Deadline&,
) -> bool {
    let total = dst.len;
    var off: i64 = 0;
    while off >= 0 && off < total {
        let rem_dur = core::remaining(deadline);
        let rem_ms: u32 = if timeout_ms == 0 {
            0
        } else {
            min(max(1, (rem_dur.nanos + 999999) / 1000000), 4294967295) as u32
        };
        let n = core::stream_recv(io, dst[off..total], rem_ms);
        if n > 0 {
            guard n <= total - off else { return false; }
            off += n;
            continue;
        }
        guard n == -2 && timeout_ms > 0 && !core::is_expired(deadline) else { return false; }
        let rem_ns = core::remaining(deadline).nanos;
        guard rem_ns > 0 else { return false; }
        core::sleep(core::Duration { nanos: min(rem_ns, 1000000) });
    }
    return true;
}

// Executes one RFC 7858 DNS-over-TLS query/response exchange over any established `<Io>` stream
// implementing `core::stream_send` and `core::stream_recv` (such as `tls::TlsIoStream<Io>`).
// Verifies matching `tx_id` before returning `true`.
fn dot_exchange_stream<Io>(
    io:         Io&,
    domain:     const u8[:],
    qtype:      u16,
    tx_id:      u16,
    out_resp:   Response&,
    timeout_ms: u32 = 5000,
) -> bool {
    out_resp = Response { .. };
    var req_frame: u8[..516] = [];
    guard build_dot_query(domain, qtype, tx_id, req_frame) else { return false; }
    guard dot_write_all(io, req_frame[..]) else { return false; }

    let deadline = core::deadline_after(core::Duration { nanos: (timeout_ms as i64) * 1000000 });
    var len_hdr: u8[2] = [0; 2];
    guard dot_read_exact_until(io, len_hdr[..], timeout_ms, deadline) else { return false; }
    let resp_len = goose_core::read_be_u16(len_hdr[..], 0) as i64;
    guard resp_len >= rfc::DNS_HEADER_LEN && resp_len <= DOT_STREAM_MAX_FRAME_BYTES else {
        return false;
    }

    var resp_buf: u8[..65535] = [];
    resp_buf.resize(resp_len, 0);
    guard dot_read_exact_until(io, resp_buf[..resp_len], timeout_ms, deadline) else {
        return false;
    }
    let parsed, ok_p = parse_response(resp_buf[..resp_len]);
    guard ok_p && parsed.tx_id == tx_id else { return false; }
    out_resp = parsed;
    return true;
}

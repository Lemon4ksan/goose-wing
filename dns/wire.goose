// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic zero-allocation DNS wire message codec conforming to RFC 1035 and RFC 2181.
// Supports wire message decoding, name compression pointer resolution, and query building.
// ============================================================================
// RFC 1035 DNS Wire Codec (dns/wire.goose)
// ----------------------------------------------------------------------------
//   [12 B header][questions][answers][authority][additional / EDNS0 OPT]
//     -> encode_name / decode_name / build_query{,_edns} / parse_response
//
// Usage:
//   var q: u8[..512] = [];
//   let ok = dns::build_query("example.com", rfc::DNS_QTYPE_A, 0x1234, q);
// ============================================================================
namespace wing_dns;

import std;
import core;
import rfc.dns;
import .svcb;
import .internal;

namespace core = wing_core;
namespace dns_internal = wing_dns_internal;
namespace rfc = wing_rfc;

// ---- DNS QTYPE, Flag, and EDNS0 Constants (RFC 1035, 2782, 6891, 9715) -

// RFC 1035 Section 3.2.2: TYPE values - authoritative name server.
const DNS_QTYPE_NS: u16 = 2;
// RFC 1035 Section 3.2.2: TYPE values - start of a zone of authority.
const DNS_QTYPE_SOA: u16 = 6;
// RFC 1035 Section 3.2.2: TYPE values - domain name pointer.
const DNS_QTYPE_PTR: u16 = 12;
// RFC 1035 Section 3.2.2: TYPE values - mail exchange.
const DNS_QTYPE_MX: u16 = 15;
// RFC 1035 Section 3.2.2: TYPE values - text strings.
const DNS_QTYPE_TXT: u16 = 16;
// RFC 2782 Section 1: The SRV RR - service location record type.
const DNS_QTYPE_SRV: u16 = 33;
// RFC 6891 Section 6.1: OPT Record Definition - EDNS0 pseudo-RR type.
const DNS_QTYPE_OPT: u16 = 41;

// RFC 1035 Section 4.1.1: Header section format - Truncation (TC) flag bit.
const DNS_FLAG_TC: u16 = 0x0200;
// RFC 6891 Section 6.1.3: OPT Record TTL Field Use - DNSSEC OK (DO) bit.
const DNS_EDNS_DO_BIT: u32 = 0x00008000;
// RFC 9715: Default EDNS0 requestor UDP payload size.
const DNS_EDNS_DEFAULT_UDP_SIZE: u16 = 1232;
// RFC 6891 Section 6.2.3: Minimum EDNS0 UDP payload size.
const DNS_EDNS_MIN_UDP_SIZE: u16 = 512;

// ---- DNS Response & Record Models ---------------------------------------

struct Edns0Options {
    udp_payload_size: u16  = DNS_EDNS_DEFAULT_UDP_SIZE,
    extended_rcode:   u8   = 0,
    version:          u8   = 0,
    dnssec_ok:        bool = false,
}

struct TxtRecord {
    data: u8[..1024] = [],
}

struct SrvRecord {
    priority: u16       = 0,
    weight:   u16       = 0,
    port:     u16       = 0,
    target:   u8[..255] = [],
}

struct MxRecord {
    preference: u16       = 0,
    exchange:   u8[..255] = [],
}

struct SoaRecord {
    mname:   u8[..255] = [],
    rname:   u8[..255] = [],
    serial:  u32       = 0,
    refresh: u32       = 0,
    retry:   u32       = 0,
    expire:  u32       = 0,
    minimum: u32       = 0,
}

struct Response {
    tx_id:               u16              = 0,
    rcode:               u8               = rfc::DNS_RCODE_NOERROR,
    extended_rcode:      u16              = 0,
    is_response:         bool             = false,
    truncated:           bool             = false,
    has_edns:            bool             = false,
    edns:                Edns0Options     = Edns0Options { udp_payload_size: 0, .. },
    question_count:      u16              = 0,
    answer_count:        u16              = 0,
    authority_count:     u16              = 0,
    additional_count:    u16              = 0,
    qtype:               u16              = 0,
    qclass:              u16              = 0,
    qname:               u8[..255]        = [],
    a_records:           u32[..8]         = [],
    aaaa_records:        u8[16][..8]      = [],
    txt_records:         TxtRecord[..4]   = [],
    srv_records:         SrvRecord[..4]   = [],
    mx_records:          MxRecord[..4]    = [],
    ns_records:          u8[..255][..4]   = [],
    ptr_records:         u8[..255][..4]   = [],
    soa_records:         SoaRecord[..2]   = [],
    svcb_records:        HttpsRecord[..4] = [],
    https_records:       HttpsRecord[..4] = [],
    min_ttl_sec:         u32              = 0,
    negative_ttl_sec:    u32              = 0,
    has_negative_ttl:    bool             = false,
    has_terminal_answer: bool             = false,
    has_error_cname:     bool             = false,
}

// ---- DNS Name Encoding and Compression Decoding (RFC 1035) --------------

// Encodes a human-readable domain name (e.g. "example.com") into DNS label wire format.
// Leaves `out` unchanged on failure.
//
// Example:
//   domain = "example.com", out = []
//   returns: true, out = "\x07example\x03com\x00"
fn encode_name<B>(domain: const u8[:], out: B&) -> bool {
    let clean = dns_internal::strip_trailing_dot(domain);
    guard dns_internal::is_valid_wire_domain(clean) else { return false; }
    return dns_internal::encode_clean_name(clean, out);
}

// Decodes a DNS domain name from raw wire format, resolving compression pointers (0xC0).
// Leaves `idx` and `out` unchanged if decoding fails.
//
// Example:
//   raw = "\x07example\x03com\x00", idx = 0
//   returns: true, idx = 13, out = "example.com"
checkfree fn decode_name<B>(raw: const u8[:], idx: i64&, out: B&) -> bool {
    var local_jumps = dns_internal::MAX_POINTER_JUMPS;
    return dns_internal::decode_name_with_budget(raw, idx, local_jumps, out);
}

// ---- Query Building and Response Parsing --------------------------------

// Appends an RFC 6891 EDNS0 OPT pseudo-RR (TYPE 41, zero options) to `out`.
// Leaves `out` unchanged on failure.
fn append_opt_record<B>(opt: Edns0Options, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    // RFC 6891 Section 6.2.3: Requestor's UDP payload size values lower than 512 MUST be treated as 512.
    let udp_size = max(opt.udp_payload_size, DNS_EDNS_MIN_UDP_SIZE);
    let do_hi: u8 = if opt.dnssec_ok { 0x80 } else { 0x00 };
    let opt_rr: const u8[11] = [
        0x00,
        (DNS_QTYPE_OPT >> 8) as u8, (DNS_QTYPE_OPT & 0xFF) as u8,
        (udp_size >> 8) as u8, (udp_size & 0xFF) as u8,
        opt.extended_rcode,
        opt.version,
        do_hi,
        0x00,
        0x00, 0x00,
    ];
    guard out.try_append(opt_rr[..]) else { return false; }
    committed = true;
    return true;
}

// Builds a standard 12-byte header + question DNS query.
// Leaves `out` unchanged on failure.
fn build_query<B>(domain: const u8[:], qtype: u16, tx_id: u16, out: B&) -> bool {
    let clean = dns_internal::strip_trailing_dot(domain);
    guard dns_internal::is_valid_wire_domain(clean) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard dns_internal::serialize_header(tx_id, 1, 0, rfc::DNS_FLAG_RD, out) else { return false; }
    guard dns_internal::serialize_question(clean, qtype, rfc::DNS_QCLASS_IN, out) else { return false; }
    committed = true;
    return true;
}

// Builds a DNS query with an EDNS0 OPT pseudo-RR in the Additional section (RFC 6891).
// Leaves `out` unchanged on failure.
fn build_query_edns<B>(
    domain: const u8[:],
    qtype:  u16,
    tx_id:  u16,
    opt:    Edns0Options,
    out:    B&,
) -> bool {
    let clean = dns_internal::strip_trailing_dot(domain);
    guard dns_internal::is_valid_wire_domain(clean) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard dns_internal::serialize_header(tx_id, 1, 1, rfc::DNS_FLAG_RD, out) else { return false; }
    guard dns_internal::serialize_question(clean, qtype, rfc::DNS_QCLASS_IN, out) else { return false; }
    guard append_opt_record(opt, out) else { return false; }
    committed = true;
    return true;
}

// Parses a complete DNS response wire message (RFC 1035 Section 4.1.1, RFC 6891).
//
// Example:
//   raw = "\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00..."
//   returns: Response { rcode: 0, answer_count: 1, .. }, true
checkfree fn parse_response(raw: const u8[:]) -> Response, bool {
    guard raw.len >= rfc::DNS_HEADER_LEN && raw.len <= rfc::DOH_MAX_MESSAGE_OCTETS else {
        return Response { .. }, false;
    }
    let flags = dns_internal::read_dns_u16(raw, 2);
    let is_resp = ((flags >> 15) & 1) == 1;
    // RFC 1035 Section 4.1.1: Header section format - OPCODE MUST be 0 (standard query)
    guard is_resp && ((flags >> 11) & 0x0F) == 0 else {
        return Response { .. }, false;
    }

    let rcode_lo = (flags & 0x0F) as u8;
    let ns_count = dns_internal::read_dns_u16(raw, 8);
    let ar_count = dns_internal::read_dns_u16(raw, 10);
    var resp = Response {
        tx_id:            dns_internal::read_dns_u16(raw, 0),
        rcode:            rcode_lo,
        extended_rcode:   rcode_lo,
        is_response:      true,
        truncated:        (flags & DNS_FLAG_TC) != 0,
        question_count:   dns_internal::read_dns_u16(raw, 4),
        answer_count:     dns_internal::read_dns_u16(raw, 6),
        authority_count:  ns_count,
        additional_count: ar_count,
        ..
    };
    let total_rrs = (resp.question_count as u32) +
        resp.answer_count +
        ns_count +
        ar_count;
    guard total_rrs <= dns_internal::MAX_TOTAL_PACKET_RRS else { return Response { .. }, false; }

    var rem_jumps = dns_internal::MAX_PACKET_POINTER_JUMPS;
    var off = rfc::DNS_HEADER_LEN;
    if resp.rcode != rfc::DNS_RCODE_NOERROR {
        if resp.question_count == 1 {
            let qname, qtype, qclass, ok_q = dns_internal::parse_questions(
                raw, off, resp.question_count, rem_jumps,
            );
            guard ok_q && resp.qname.try_set(qname[..]) else { return Response { .. }, false; }
            resp.qtype = qtype;
            resp.qclass = qclass;
        } else {
            guard dns_internal::skip_questions(raw, off, resp.question_count, rem_jumps) else {
                return Response { .. }, false;
            }
        }
        if resp.answer_count > 0 {
            guard dns_internal::skip_records_detect_cname(
                raw, off, resp.answer_count, rem_jumps, resp.has_error_cname,
            ) else {
                return Response { .. }, false;
            }
        }
        resp.answer_count = 0;
        guard dns_internal::parse_trailing_sections(resp, raw, off, ns_count, ar_count, rem_jumps) else {
            return Response { .. }, false;
        }
        guard off == raw.len else { return Response { .. }, false; }
        return resp, true;
    }

    guard resp.question_count == 1 else { return Response { .. }, false; }
    let qname, qtype, qclass, ok_q = dns_internal::parse_questions(
        raw, off, resp.question_count, rem_jumps,
    );
    guard ok_q && resp.qname.try_set(qname[..]) else { return Response { .. }, false; }
    resp.qtype = qtype;
    resp.qclass = qclass;
    guard dns_internal::parse_answers(resp, raw, off, qname[..], rem_jumps) else {
        return Response { .. }, false;
    }
    guard dns_internal::parse_trailing_sections(resp, raw, off, ns_count, ar_count, rem_jumps) else {
        return Response { .. }, false;
    }
    guard off == raw.len else { return Response { .. }, false; }
    return resp, true;
}

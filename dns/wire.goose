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
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs_base;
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

// Validates and encodes a dot-trimmed DNS domain name in a single pass with rollback on failure.
//
// Example:
//   clean = "example.com", out = []
//   returns: true, out = "\x07example\x03com\x00"
checkfree fn encode_validated_wire_name<B>(clean: const u8[:], out: B&) -> bool {
    guard clean.len >= 0 && clean.len <= 253 else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    if clean.len == 0 {
        guard out.try_push(0 as u8) else { return false; }
        committed = true;
        return true;
    }
    let clean_len = clean.len;
    var pos: i64 = 0;
    while pos >= 0 && pos < clean_len {
        var end = pos;
        while end >= 0 && end < clean_len && clean[end] != '.' {
            let b = clean[end];
            guard b > 0x20 && b < 0x7F else { return false; }
            end += 1;
        }
        let llen = end - pos;
        guard llen > 0 && llen <= 63 && end <= clean_len else { return false; }
        guard out.try_push(llen as u8) && out.try_append(clean[pos..end]) else { return false; }
        if end == clean_len { break; }
        guard end + 1 < clean_len else { return false; }
        pos = end + 1;
    }
    guard out.try_push(0 as u8) else { return false; }
    committed = true;
    return true;
}

// Builds a standard 12-byte header + question DNS query.
// Leaves `out` unchanged on failure.
fn build_query<B>(domain: const u8[:], qtype: u16, tx_id: u16, out: B&) -> bool {
    let clean = dns_internal::strip_trailing_dot(domain);
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard dns_internal::serialize_header(tx_id, 1, 0, rfc::DNS_FLAG_RD, out) else { return false; }
    guard encode_validated_wire_name(clean, out) else { return false; }
    let qtail: const u8[4] = [
        (qtype >> 8) as u8, (qtype & 0xFF) as u8,
        (rfc::DNS_QCLASS_IN >> 8) as u8, (rfc::DNS_QCLASS_IN & 0xFF) as u8,
    ];
    guard out.try_append(qtail[..]) else { return false; }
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
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard dns_internal::serialize_header(tx_id, 1, 1, rfc::DNS_FLAG_RD, out) else { return false; }
    guard encode_validated_wire_name(clean, out) else { return false; }
    let qtail: const u8[4] = [
        (qtype >> 8) as u8, (qtype & 0xFF) as u8,
        (rfc::DNS_QCLASS_IN >> 8) as u8, (rfc::DNS_QCLASS_IN & 0xFF) as u8,
    ];
    guard out.try_append(qtail[..]) else { return false; }
    guard append_opt_record(opt, out) else { return false; }
    committed = true;
    return true;
}

// Writes a DNS query into the caller-owned slice `out`; returns bytes written and success.
fn build_query_into(domain: const u8[:], qtype: u16, tx_id: u16, out: u8[:]) -> i64, bool {
    var sink = core::new_slice_sink(out);
    guard build_query(domain, qtype, tx_id, sink) else { return 0, false; }
    return sink.len, true;
}

// Writes an EDNS0 DNS query into the caller-owned slice `out`; returns bytes written and success.
fn build_query_edns_into(
    domain: const u8[:],
    qtype:  u16,
    tx_id:  u16,
    opt:    Edns0Options,
    out:    u8[:],
) -> i64, bool {
    var sink = core::new_slice_sink(out);
    guard build_query_edns(domain, qtype, tx_id, opt, sink) else { return 0, false; }
    return sink.len, true;
}

checkfree inline fn reset_dns_response(resp: Response&) {
    resp.tx_id = 0;
    resp.rcode = rfc::DNS_RCODE_NOERROR;
    resp.extended_rcode = 0;
    resp.is_response = false;
    resp.truncated = false;
    resp.has_edns = false;
    resp.edns = Edns0Options { udp_payload_size: 0, .. };
    resp.question_count = 0;
    resp.answer_count = 0;
    resp.authority_count = 0;
    resp.additional_count = 0;
    resp.qtype = 0;
    resp.qclass = 0;
    resp.qname.clear();
    resp.a_records.clear();
    resp.aaaa_records.clear();
    resp.txt_records.clear();
    resp.srv_records.clear();
    resp.mx_records.clear();
    resp.ns_records.clear();
    resp.ptr_records.clear();
    resp.soa_records.clear();
    resp.svcb_records.clear();
    resp.https_records.clear();
    resp.min_ttl_sec = 0;
    resp.negative_ttl_sec = 0;
    resp.has_negative_ttl = false;
    resp.has_terminal_answer = false;
    resp.has_error_cname = false;
}

// Decodes an uncompressed DNS QNAME directly into `out`.
// Returns `(ok, used_pointer)` so compressed QNAMEs fall back to the full pointer decoder.
//
// Example:
//   raw = "\x03api\x07example\x03com\x00...", off = 0
//   returns: ok = true, used_pointer = false, out = "api.example.com"
checkfree fn decode_fast_qname(raw: const u8[:], off: i64&, out: u8[..255]&) -> bool, bool {
    let saved_off = off;
    out.clear();
    let raw_len = raw.len;
    var cur = off;
    while cur >= 0 && cur < raw_len {
        let b = raw[cur];
        if b == 0 {
            off = cur + 1;
            return true, false;
        }
        if (b & rfc::DNS_POINTER_TAG) == rfc::DNS_POINTER_TAG {
            off = saved_off;
            out.clear();
            return false, true;
        }
        guard (b & 0xC0) == 0 && b <= 63 else {
            off = saved_off;
            out.clear();
            return false, false;
        }
        let llen = b as i64;
        let start = cur + 1;
        let end = start + llen;
        guard end <= raw.len else {
            off = saved_off;
            out.clear();
            return false, false;
        }
        for i in start..end {
            let ch = raw[i];
            guard ch > 0x20 && ch < 0x7F && ch != '.' else {
                off = saved_off;
                out.clear();
                return false, false;
            }
        }
        let sep_len: i64 = if out.len > 0 { 1 } else { 0 };
        guard out.len + sep_len + llen <= 253 else {
            off = saved_off;
            out.clear();
            return false, false;
        }
        if sep_len > 0 { out.push('.'); }
        out.append(raw[start..end]);
        cur = end;
    }
    off = saved_off;
    out.clear();
    return false, false;
}

checkfree inline fn push_fast_addr_rr(
    raw:      const u8[:],
    cur:      i64,
    rdlength: i64,
    rtype:    u16,
    resp:     Response&,
) -> bool {
    guard cur >= 0 && cur <= raw.len else { return false; }
    let rdata = raw[cur..];
    guard rdlength >= 0 && rdlength <= rdata.len else { return false; }
    if rtype == rfc::DNS_QTYPE_A {
        guard rdlength == 4 else { return false; }
        if resp.a_records.len < resp.a_records.cap {
            resp.a_records.push(goose_core::read_be_u32(rdata, 0));
        } else {
            // Bounded to 8 A records per response; extra records validated and skipped.
        }
        return true;
    }
    guard rdlength == 16 && rdata.len >= 16 else { return false; }
    if resp.aaaa_records.len < resp.aaaa_records.cap {
        var ip6: u8[16] = [0; 16];
        let src16 = rdata[..16];
        for i in 16 { ip6[i] = src16[i]; }
        resp.aaaa_records.push(ip6);
    } else {
        // Bounded to 8 AAAA records per response; extra records validated and skipped.
    }
    return true;
}

// Fast-path answer decoder for A/AAAA responses with 0xC0 0x0C owner pointers (zero 32 KiB copies).
// Returns `(ok, handled)`; falls back to `dns_internal::parse_answers` when `handled == false`.
//
// Example:
//   raw = standard_49B_A_packet, off = 33, resp.qtype = DNS_QTYPE_A
//   returns: ok = true, handled = true, resp.a_records = [0x5DB8D822]
checkfree fn try_parse_fast_addr_answers(raw: const u8[:], off: i64&, resp: Response&) -> bool, bool {
    let saved_off = off;
    var has_ttl = false;
    var saw_terminal = false;
    var cur = off;
    for _ in resp.answer_count {
        guard cur >= 0 && cur <= raw.len else { return false, true; }
        let rr_tail = raw[cur..];
        guard rr_tail.len >= 12 else { return false, true; }
        guard rr_tail[0] == 0xC0 && rr_tail[1] == 0x0C else {
            off = saved_off;
            resp.a_records.clear();
            resp.aaaa_records.clear();
            resp.min_ttl_sec = 0;
            return false, false;
        }
        let rtype = dns_internal::read_dns_u16(rr_tail, 2);
        let rclass = dns_internal::read_dns_u16(rr_tail, 4);
        let raw_ttl = goose_core::read_be_u32(rr_tail, 6);
        let rdlength = dns_internal::read_dns_u16(rr_tail, 10) as i64;
        cur += 12;
        guard rdlength >= 0 && cur <= raw.len && rdlength <= raw.len - cur else {
            return false, true;
        }
        if rclass != rfc::DNS_QCLASS_IN {
            cur += rdlength;
            continue;
        }
        if rtype == rfc::DNS_QTYPE_CNAME {
            off = saved_off;
            resp.a_records.clear();
            resp.aaaa_records.clear();
            resp.min_ttl_sec = 0;
            return false, false;
        }
        guard rtype == resp.qtype else {
            cur += rdlength;
            continue;
        }
        guard push_fast_addr_rr(raw, cur, rdlength, rtype, resp) else { return false, true; }
        let ttl: u32 = if (raw_ttl & 0x80000000) != 0 { 0 } else { raw_ttl };
        if !has_ttl || ttl < resp.min_ttl_sec {
            resp.min_ttl_sec = ttl;
            has_ttl = true;
        }
        saw_terminal = true;
        cur += rdlength;
    }
    resp.has_terminal_answer = saw_terminal;
    off = cur;
    return true, true;
}

checkfree fn parse_error_response_into(
    raw:       const u8[:],
    off:       i64&,
    ns_count:  u16,
    ar_count:  u16,
    rem_jumps: i64&,
    resp:      Response&,
) -> bool {
    if resp.question_count == 1 {
        let qname, qtype, qclass, ok_q = dns_internal::parse_questions(
            raw, off, resp.question_count, rem_jumps,
        );
        guard ok_q && resp.qname.try_set(qname[..]) else { return false; }
        resp.qtype = qtype;
        resp.qclass = qclass;
    } else {
        guard dns_internal::skip_questions(raw, off, resp.question_count, rem_jumps) else {
            return false;
        }
    }
    if resp.answer_count > 0 {
        guard dns_internal::skip_records_detect_cname(
            raw, off, resp.answer_count, rem_jumps, resp.has_error_cname,
        ) else {
            return false;
        }
    }
    resp.answer_count = 0;
    if ns_count > 0 || ar_count > 0 {
        guard dns_internal::parse_trailing_sections(resp, raw, off, ns_count, ar_count, rem_jumps) else {
            return false;
        }
    }
    return off == raw.len;
}

// Parses a complete DNS response wire message directly into caller-owned `resp` without
// zeroing unused record buffers (RFC 1035 Section 4.1.1, RFC 6891).
// Resets `resp` on failure.
//
// Example:
//   raw = "\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00...", resp = Response { .. }
//   returns: true, resp.rcode = 0, resp.answer_count = 1
checkfree fn parse_response_into(raw: const u8[:], resp: Response&) -> bool {
    reset_dns_response(resp);
    guard raw.len >= rfc::DNS_HEADER_LEN && raw.len <= rfc::DOH_MAX_MESSAGE_OCTETS else {
        return false;
    }
    let flags = dns_internal::read_dns_u16(raw, 2);
    let is_resp = ((flags >> 15) & 1) == 1;
    // RFC 1035 Section 4.1.1: Header section format - OPCODE MUST be 0 (standard query)
    guard is_resp && ((flags >> 11) & 0x0F) == 0 else { return false; }

    let rcode_lo = (flags & 0x0F) as u8;
    let qd_count = dns_internal::read_dns_u16(raw, 4);
    let an_count = dns_internal::read_dns_u16(raw, 6);
    let ns_count = dns_internal::read_dns_u16(raw, 8);
    let ar_count = dns_internal::read_dns_u16(raw, 10);
    let total_rrs = (qd_count as u32) + an_count + ns_count + ar_count;
    guard total_rrs <= dns_internal::MAX_TOTAL_PACKET_RRS else { return false; }

    var committed = false;
    defer if !committed { reset_dns_response(resp); };

    resp.tx_id = dns_internal::read_dns_u16(raw, 0);
    resp.rcode = rcode_lo;
    resp.extended_rcode = rcode_lo;
    resp.is_response = true;
    resp.truncated = (flags & DNS_FLAG_TC) != 0;
    resp.question_count = qd_count;
    resp.answer_count = an_count;
    resp.authority_count = ns_count;
    resp.additional_count = ar_count;

    var rem_jumps = dns_internal::MAX_PACKET_POINTER_JUMPS;
    var off = rfc::DNS_HEADER_LEN;
    if rcode_lo != rfc::DNS_RCODE_NOERROR {
        guard parse_error_response_into(raw, off, ns_count, ar_count, rem_jumps, resp) else {
            return false;
        }
        committed = true;
        return true;
    }

    guard qd_count == 1 else { return false; }
    let ok_fq, used_ptr = decode_fast_qname(raw, off, resp.qname);
    if ok_fq {
        guard off >= 0 && off + 4 <= raw.len else { return false; }
        let qtype = dns_internal::read_dns_u16(raw, off);
        let qclass = dns_internal::read_dns_u16(raw, off + 2);
        guard qclass == rfc::DNS_QCLASS_IN else { return false; }
        resp.qtype = qtype;
        resp.qclass = qclass;
        off += 4;
    } else if used_ptr {
        let qname, qtype, qclass, ok_q = dns_internal::parse_questions(raw, off, qd_count, rem_jumps);
        guard ok_q && resp.qname.try_set(qname[..]) else { return false; }
        resp.qtype = qtype;
        resp.qclass = qclass;
    } else {
        return false;
    }

    var answers_done = an_count == 0;
    if !answers_done && (resp.qtype == rfc::DNS_QTYPE_A || resp.qtype == rfc::DNS_QTYPE_AAAA) {
        let ok_fast, handled = try_parse_fast_addr_answers(raw, off, resp);
        if handled {
            guard ok_fast else { return false; }
            answers_done = true;
        }
    }
    if !answers_done {
        var qname_copy: u8[..255] = [];
        guard qname_copy.try_set(resp.qname[..]) else { return false; }
        guard dns_internal::parse_answers(resp, raw, off, qname_copy[..], rem_jumps) else {
            return false;
        }
    }
    if ns_count > 0 || ar_count > 0 {
        guard dns_internal::parse_trailing_sections(resp, raw, off, ns_count, ar_count, rem_jumps) else {
            return false;
        }
    }
    guard off == raw.len else { return false; }
    committed = true;
    return true;
}

// Parses a complete DNS response wire message (RFC 1035 Section 4.1.1, RFC 6891).
//
// Example:
//   raw = "\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00..."
//   returns: Response { rcode: 0, answer_count: 1, .. }, true
checkfree fn parse_response(raw: const u8[:]) -> Response, bool {
    var resp = Response { .. };
    let ok = parse_response_into(raw, resp);
    return resp, ok;
}

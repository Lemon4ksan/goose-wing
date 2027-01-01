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
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.io.reactor;
import core.time.duration;
import core.time.sim;
import core.time.clock;
import core.ufcs_base;
import rfc.dns;
import .cache;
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
        var rem_ms: u32 = 0;
        if timeout_ms > 0 {
            guard !core::is_expired(deadline) else { return false; }
            let rem_dur = core::remaining(deadline);
            guard rem_dur.nanos > 0 else { return false; }
            rem_ms = min(max(1, (rem_dur.nanos + 999999) / 1000000), 4294967295) as u32;
        }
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

// ---- Non-Blocking Sans-IO Async UDP Resolver (RFC 1035, 5452) -----------

const ASYNC_UDP_MAX_INFLIGHT: i64 = 64;

// Lifecycle state of a single query slot inside AsyncUdpResolver.
// Default on a fresh AsyncDnsQuery is Free. Callers must call async_udp_resolver_release
// to return Resolved or TimedOut slots back to Free.
enum AsyncDnsQueryState {
    // Slot is unused and eligible for reuse by async_udp_resolver_start_query. Default state.
    Free,
    // Query datagram has been generated and is awaiting a matching response or deadline expiry.
    Pending,
    // A valid response matched tx_id, qtype, and qname before deadline_ns; ready for release.
    Resolved,
    // Deadline elapsed during async_udp_resolver_poll_timeouts and the slot was recorded in
    // out_timed_out_slots. Slots are left Pending if out_timed_out_slots is already full.
    TimedOut,
}

struct AsyncDnsQuery {
    state:         AsyncDnsQueryState = AsyncDnsQueryState.Free,
    tx_id:         u16                = 0,
    qtype:         u16                = rfc::DNS_QTYPE_A,
    domain:        u8[..255]          = [],
    deadline_ns:   u64                = 0,
    next_retry_ns: u64                = 0,
    retries_left:  u8                 = 0,
    user_tag:      u64                = 0,
}

// Non-blocking Sans-IO UDP DNS resolver state machine.
// Generates query datagrams, matches incoming responses by tx_id + qname + qtype (RFC 5452),
// and tracks retransmit/timeout deadlines with zero blocking epoll or sleep calls.
struct AsyncUdpResolver {
    timeout_ms:        u32                = 2000,
    retry_interval_ms: u32                = 500,
    max_retries:       u8                 = 2,
    rng:               goose_core::WyRand = goose_core::WyRand { state: 0 },
    edns:              Edns0Options       = Edns0Options { .. },
    queries:           AsyncDnsQuery[>..] = [],
}

fn async_udp_resolver_init(
    seed:              u64 = 0,
    timeout_ms:        u32 = 2000,
    retry_interval_ms: u32 = 500,
    max_retries:       u8  = 2,
) -> AsyncUdpResolver {
    let mixed = if seed != 0 {
        seed
    } else {
        (clock_ns() as u64) ^ core::as_nanos(core::monotonic_now()) ^ 0x9E3779B97F4A7C15
    };
    return AsyncUdpResolver {
        timeout_ms:        max(1, timeout_ms),
        retry_interval_ms: max(1, retry_interval_ms),
        max_retries:       max_retries,
        rng:               goose_core::WyRand { state: if mixed != 0 { mixed } else { 1 } },
        edns:              Edns0Options { .. },
        queries:           [],
    };
}

fn async_udp_tx_id_in_use(r: const AsyncUdpResolver&, tx_id: u16) -> bool {
    for &q in r.queries {
        if q.state == AsyncDnsQueryState.Pending && q.tx_id == tx_id {
            return true;
        }
    }
    return false;
}

fn async_udp_next_tx_id(r: AsyncUdpResolver&, now_ns: u64) -> u16 {
    if r.rng.state == 0 {
        r.rng.state = (clock_ns() as u64) ^ now_ns ^ 0x9E3779B97F4A7C15;
        if r.rng.state == 0 { r.rng.state = 1; }
    }
    for _ in 16 {
        let cand = ((r.rng.next_u64() ^ now_ns) & 0xFFFF) as u16;
        if cand != 0 && !async_udp_tx_id_in_use(r, cand) {
            return cand;
        }
    }
    let fallback = (r.rng.next_u64() & 0xFFFF) as u16;
    return if fallback != 0 { fallback } else { 1 };
}

fn async_udp_resolver_inflight_count(r: const AsyncUdpResolver&) -> i64 {
    var count: i64 = 0;
    for &q in r.queries {
        if q.state == AsyncDnsQueryState.Pending {
            count += 1;
        }
    }
    return count;
}

fn async_udp_resolver_release(r: AsyncUdpResolver&, slot: i32) {
    let idx = slot as i64;
    guard idx >= 0 && idx < r.queries.len else { return; }
    r.queries[idx] = AsyncDnsQuery { .. };
}

// Allocates a pending query slot and encodes an EDNS0 UDP DNS query packet into `out_wire`.
// Leaves `out_wire` unchanged on failure.
fn async_udp_resolver_start_query<B>(
    r:        AsyncUdpResolver&,
    domain:   const u8[:],
    qtype:    u16,
    now_ns:   u64,
    user_tag: u64,
    out_wire: B&,
) -> i32, bool {
    let clean = dns_internal::strip_trailing_dot(domain);
    guard clean.len > 0 && clean.len <= 255 && dns_internal::is_valid_wire_domain(clean) else {
        return -1, false;
    }

    var slot_idx: i64 = -1;
    for &q, i in r.queries {
        if q.state == AsyncDnsQueryState.Free {
            slot_idx = i;
            break;
        }
    }
    if slot_idx < 0 {
        guard r.queries.len < ASYNC_UDP_MAX_INFLIGHT else { return -1, false; }
        slot_idx = r.queries.len;
        r.queries.push(AsyncDnsQuery { .. });
    }
    guard slot_idx >= 0 && slot_idx < r.queries.len else { return -1, false; }

    let tx_id = async_udp_next_tx_id(r, now_ns);
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { out_wire.resize(saved_len); };
    guard build_query_edns(clean, qtype, tx_id, r.edns, out_wire) else {
        return -1, false;
    }

    let q .= r.queries[slot_idx];
    q = AsyncDnsQuery {
        state:         AsyncDnsQueryState.Pending,
        tx_id:         tx_id,
        qtype:         qtype,
        deadline_ns:   goose_core::add_sat_u64(now_ns, goose_core::mul_sat_u64(r.timeout_ms as u64, 1000000)),
        next_retry_ns: goose_core::add_sat_u64(now_ns, goose_core::mul_sat_u64(r.retry_interval_ms as u64, 1000000)),
        retries_left:  r.max_retries,
        user_tag:      user_tag,
        ..
    };
    guard q.domain.try_set(clean) else {
        q = AsyncDnsQuery { .. };
        return -1, false;
    }
    committed = true;
    return slot_idx as i32, true;
}

fn populate_addr_entry_from_response(
    resp:      const Response&,
    now_sec:   i64,
    out_entry: AddrCacheEntry&,
) -> bool {
    out_entry = AddrCacheEntry { .. };
    let has_addr = resp.a_records.len > 0 || resp.aaaa_records.len > 0;
    // RFC 2308 Section 2.2: A NOERROR response with ANCOUNT == 0, non-empty authority section,
    // and no SOA in the authority section is a referral (not a Type 1/2/3 NODATA response).
    let is_referral = resp.rcode == rfc::DNS_RCODE_NOERROR && !has_addr &&
        resp.answer_count == 0 && resp.authority_count > 0 && resp.soa_records.len == 0;
    guard !is_referral else { return false; }

    let is_nodata = resp.rcode == rfc::DNS_RCODE_NOERROR && !has_addr &&
        (resp.answer_count == 0 || !resp.has_terminal_answer);
    if resp.rcode == rfc::DNS_RCODE_NXDOMAIN || is_nodata {
        // RFC 2308 Section 5: Do not cache CNAME target NXDOMAIN under the alias, and preserve
        // TTL=0 (non-cacheable) when no positive SOA negative TTL is present.
        let neg_ttl: u32 = if !resp.has_error_cname && resp.has_negative_ttl {
            resp.negative_ttl_sec
        } else {
            0
        };
        out_entry = AddrCacheEntry {
            qtype:           resp.qtype,
            rcode:           resp.rcode,
            is_negative:     true,
            inserted_at_sec: now_sec,
            ttl_sec:         neg_ttl,
            ..
        };
        return out_entry.domain.try_set(resp.qname[..]);
    }
    guard resp.rcode == rfc::DNS_RCODE_NOERROR && has_addr else {
        return false;
    }
    out_entry = AddrCacheEntry {
        qtype:           resp.qtype,
        rcode:           resp.rcode,
        is_negative:     false,
        inserted_at_sec: now_sec,
        ttl_sec:         resp.min_ttl_sec,
        ..
    };
    guard out_entry.domain.try_set(resp.qname[..]) else { return false; }
    for ip4 in resp.a_records {
        if !out_entry.ipv4.try_push(ip4) { break; }
    }
    for ip6 in resp.aaaa_records {
        if !out_entry.ipv6.try_push(ip6) { break; }
    }
    return true;
}

// Processes a received UDP DNS response datagram without blocking, verifying tx_id, qname,
// qtype, and query deadline against active in-flight queries (RFC 5452 Section 9.1).
//
// Example:
//   ok = dns::async_udp_resolver_on_datagram(res, pkt, now_sec, now_ns, slot, entry)
//   returns: true if matched a non-expired pending query, with `entry` ready for `addr_cache_insert`
fn async_udp_resolver_on_datagram(
    r:         AsyncUdpResolver&,
    wire:      const u8[:],
    now_sec:   i64,
    now_ns:    u64,
    out_slot:  i32&,
    out_entry: AddrCacheEntry&,
) -> bool {
    out_slot = -1;
    out_entry = AddrCacheEntry { .. };
    let resp, ok_p = parse_response(wire);
    guard ok_p else { return false; }
    guard resp.is_response && !resp.truncated && resp.extended_rcode == resp.rcode else {
        return false;
    }
    let clean_qname = dns_internal::strip_trailing_dot(resp.qname[..]);
    for &q, i in r.queries {
        guard q.state == AsyncDnsQueryState.Pending else { continue; }
        guard q.tx_id == resp.tx_id && q.qtype == resp.qtype else { continue; }
        guard q.domain[..].eq_ascii_fold(clean_qname) else { continue; }
        guard now_ns < q.deadline_ns else { return false; }
        guard populate_addr_entry_from_response(resp, now_sec, out_entry) else { return false; }
        q.state = AsyncDnsQueryState.Resolved;
        out_slot = i as i32;
        return true;
    }
    return false;
}

// Advances non-blocking retransmit and timeout deadlines at `now_ns`.
// Appends any timed-out slot IDs to `out_timed_out_slots` and emits at most one due retry
// packet into `out_retry_wire` (returning true when a retry packet was written).
fn async_udp_resolver_poll_timeouts<B>(
    r:                   AsyncUdpResolver&,
    now_ns:              u64,
    out_retry_slot:      i32&,
    out_retry_wire:      B&,
    out_timed_out_slots: i32[:],
    out_timed_out_count: i64&,
) -> bool {
    out_retry_slot = -1;
    out_timed_out_count = 0;
    let retry_ns = goose_core::mul_sat_u64(r.retry_interval_ms as u64, 1000000);
    let next_retry_at = goose_core::add_sat_u64(now_ns, retry_ns);
    var has_retry = false;
    for &q, i in r.queries {
        guard q.state == AsyncDnsQueryState.Pending else { continue; }
        if now_ns >= q.deadline_ns {
            if out_timed_out_count >= 0 && out_timed_out_count < out_timed_out_slots.len {
                q.state = AsyncDnsQueryState.TimedOut;
                out_timed_out_slots[out_timed_out_count] = i as i32;
                out_timed_out_count += 1;
            }
            continue;
        }
        guard !has_retry && now_ns >= q.next_retry_ns && q.retries_left > 0 else { continue; }
        let new_tx = async_udp_next_tx_id(r, now_ns);
        let saved_len = out_retry_wire.len;
        if build_query_edns(q.domain[..], q.qtype, new_tx, r.edns, out_retry_wire) {
            q.tx_id = new_tx;
            q.retries_left -= 1;
            q.next_retry_ns = next_retry_at;
            out_retry_slot = i as i32;
            has_retry = true;
        } else {
            out_retry_wire.resize(saved_len);
        }
    }
    return has_retry;
}
